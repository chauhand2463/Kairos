//! One session per tool grant, with the counters that show whether its traffic
//! was complete.

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use serde::Serialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::State;
use crate::contract::{Capability, ExchangeResult, Outcome, SessionInfo, version};
use crate::control::ControlError;
use crate::dns;

const CLOSE_GRACE: Duration = Duration::from_secs(10);

#[derive(Debug, Default)]
pub struct Counters {
    pub completed: AtomicU64,
    pub denied: AtomicU64,
    pub unresolved: AtomicU64,
    pub refused: AtomicU64,
    pub failed: AtomicU64,
    pub truncated: AtomicU64,
    pub unrecorded: AtomicU64,
}

/// `complete` is false whenever the tool may have seen less than it asked for.
/// A name without an address and a refused connection are answers.
#[derive(Debug, Serialize)]
pub struct SessionReport {
    pub schema_version: String,
    pub grant_id: String,
    pub complete: bool,
    pub completed: u64,
    pub denied: u64,
    pub unresolved: u64,
    pub refused: u64,
    pub failed: u64,
    pub truncated: u64,
    pub unrecorded: u64,
}

pub fn count(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

pub struct Session {
    pub grant: String,
    /// The only address that may use this session. DNS clients send no credential,
    /// so without this one tool run could spend another run's grant.
    pub client: IpAddr,
    expiry: OffsetDateTime,
    pub info: SessionInfo,
    pub dns_port: Option<u16>,
    pub counters: Counters,
    pub cancelled: CancellationToken,
    pub tasks: TaskTracker,
    slots: Arc<Semaphore>,
}

impl Session {
    /// Waits for one of the assessment's concurrent request slots.
    pub async fn slot(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.slots).acquire_owned().await.ok()
    }

    async fn close(&self) -> SessionReport {
        self.cancelled.cancel();
        self.tasks.close();
        let drained = tokio::time::timeout(CLOSE_GRACE, self.tasks.wait())
            .await
            .is_ok();
        let read = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        let counters = &self.counters;
        let mut report = SessionReport {
            schema_version: version(),
            grant_id: self.info.grant_id.clone(),
            complete: false,
            completed: read(&counters.completed),
            denied: read(&counters.denied),
            unresolved: read(&counters.unresolved),
            refused: read(&counters.refused),
            failed: read(&counters.failed),
            truncated: read(&counters.truncated),
            unrecorded: read(&counters.unrecorded) + u64::from(!drained),
        };
        report.complete = report.denied + report.failed + report.truncated + report.unrecorded == 0;
        report
    }
}

#[derive(Debug)]
pub enum OpenError {
    Control(ControlError),
    Full,
    Expired,
    /// Open for another client, or closed before.
    NotReusable,
    Io(std::io::Error),
}

impl fmt::Display for OpenError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Control(error) => error.fmt(formatter),
            Self::Full => formatter.write_str("too many sessions"),
            Self::Expired => formatter.write_str("the grant has expired"),
            Self::NotReusable => formatter.write_str("the grant was already used"),
            Self::Io(error) => write!(formatter, "no DNS port: {error}"),
        }
    }
}

#[derive(Default)]
struct Tables {
    sessions: HashMap<String, Arc<Session>>,
    slots: HashMap<String, Weak<Semaphore>>,
    /// Closed grants until they expire. A tool holds its own grant: reopening it
    /// would reset the counters that show what the tool was denied.
    closed: HashMap<String, OffsetDateTime>,
}

#[derive(Default)]
pub struct Sessions {
    tables: Mutex<Tables>,
}

impl Sessions {
    pub async fn get(&self, grant: &str, client: IpAddr) -> Option<Arc<Session>> {
        let tables = self.tables.lock().await;
        let session = tables.sessions.get(grant)?;
        (session.client == client).then(|| Arc::clone(session))
    }

    /// Opens the session for a grant, or returns the one that is already open.
    pub async fn open(
        &self,
        state: &Arc<State>,
        grant: &str,
        client: IpAddr,
    ) -> Result<Arc<Session>, OpenError> {
        if let Some(session) = self.get(grant, client).await {
            return Ok(session);
        }
        let info = state
            .control
            .session(grant)
            .await
            .map_err(OpenError::Control)?;
        let now = OffsetDateTime::now_utc();
        let expiry =
            OffsetDateTime::parse(&info.expires_at, &Rfc3339).map_err(|_| OpenError::Expired)?;
        let lifetime = Duration::try_from(expiry - now).map_err(|_| OpenError::Expired)?;

        let mut tables = self.tables.lock().await;
        if let Some(session) = tables.sessions.get(grant) {
            return if session.client == client {
                Ok(Arc::clone(session))
            } else {
                Err(OpenError::NotReusable)
            };
        }
        tables.closed.retain(|_, expiry| *expiry > now);
        if tables.closed.contains_key(grant) {
            return Err(OpenError::NotReusable);
        }
        if tables.sessions.len() >= state.config.max_sessions {
            return Err(OpenError::Full);
        }
        // Runs of the same assessment share its concurrency limit.
        tables.slots.retain(|_, slots| slots.strong_count() > 0);
        let slots = tables
            .slots
            .get(&info.assessment_id)
            .and_then(Weak::upgrade)
            .unwrap_or_else(|| Arc::new(Semaphore::new(info.max_concurrent_requests)));
        tables
            .slots
            .insert(info.assessment_id.clone(), Arc::downgrade(&slots));
        let sockets = match info.capability {
            Capability::Dns => Some(
                dns::bind(state.config.listen.ip())
                    .await
                    .map_err(OpenError::Io)?,
            ),
            Capability::Web | Capability::PassiveSource => None,
        };
        let session = Arc::new(Session {
            grant: grant.to_owned(),
            client,
            expiry,
            info,
            dns_port: sockets.as_ref().map(|sockets| sockets.port),
            counters: Counters::default(),
            cancelled: CancellationToken::new(),
            tasks: TaskTracker::new(),
            slots,
        });
        if let Some(sockets) = sockets {
            dns::serve(Arc::clone(state), Arc::clone(&session), sockets);
        }
        tables
            .sessions
            .insert(grant.to_owned(), Arc::clone(&session));
        drop(tables);

        let state = Arc::clone(state);
        let expiring = Arc::clone(&session);
        tokio::spawn(async move {
            tokio::select! {
                () = tokio::time::sleep(lifetime) => {
                    state.sessions.close(&expiring.grant, client).await;
                }
                () = expiring.cancelled.cancelled() => {}
            }
        });
        Ok(session)
    }

    pub async fn close(&self, grant: &str, client: IpAddr) -> Option<SessionReport> {
        let session = {
            let mut tables = self.tables.lock().await;
            if tables.sessions.get(grant)?.client != client {
                return None;
            }
            let session = tables.sessions.remove(grant)?;
            tables.closed.insert(grant.to_owned(), session.expiry);
            session
        };
        Some(session.close().await)
    }
}

/// An allowed request in progress. However it ends, exactly one result is sent.
pub struct Exchange {
    state: Arc<State>,
    session: Arc<Session>,
    started: Instant,
    result: Option<ExchangeResult>,
    _slot: OwnedSemaphorePermit,
}

impl Exchange {
    pub fn new(
        state: Arc<State>,
        session: Arc<Session>,
        decision_id: String,
        slot: OwnedSemaphorePermit,
    ) -> Self {
        Self {
            state,
            session,
            started: Instant::now(),
            result: Some(ExchangeResult {
                schema_version: version(),
                decision_id,
                outcome: Outcome::Failed,
                http_status: None,
                bytes_received: 0,
                connected_ip: None,
                tls_certificate_sha256: None,
                duration_ms: 0,
                detail: Some("interrupted before a full answer".to_owned()),
            }),
            _slot: slot,
        }
    }

    pub fn connected(&mut self, address: IpAddr, certificate: Option<String>) {
        if let Some(result) = &mut self.result {
            result.connected_ip = Some(address);
            result.tls_certificate_sha256 = certificate;
        }
    }

    pub fn status(&mut self, status: u16) {
        if let Some(result) = &mut self.result {
            result.http_status = Some(status);
        }
    }

    /// Adds received bytes and returns the total.
    pub fn received(&mut self, bytes: usize) -> u64 {
        match &mut self.result {
            Some(result) => {
                result.bytes_received = result
                    .bytes_received
                    .saturating_add(u64::try_from(bytes).unwrap_or(u64::MAX));
                result.bytes_received
            }
            None => 0,
        }
    }

    pub fn complete(mut self) {
        self.finish(Outcome::Completed, None);
    }

    pub fn incomplete(mut self, outcome: Outcome, detail: &str) {
        self.finish(outcome, Some(detail.chars().take(500).collect()));
    }

    fn finish(&mut self, outcome: Outcome, detail: Option<String>) {
        let Some(mut result) = self.result.take() else {
            return;
        };
        result.outcome = outcome;
        result.detail = detail;
        result.duration_ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let counters = &self.session.counters;
        count(match outcome {
            Outcome::Completed => &counters.completed,
            Outcome::Refused => &counters.refused,
            Outcome::Failed => &counters.failed,
            Outcome::Truncated => &counters.truncated,
        });
        let state = Arc::clone(&self.state);
        let session = Arc::clone(&self.session);
        self.session.tasks.spawn(async move {
            if let Err(error) = state.control.record(&session.grant, &result).await {
                count(&session.counters.unrecorded);
                eprintln!("result of {} was not recorded: {error}", result.decision_id);
            }
        });
    }
}

impl Drop for Exchange {
    fn drop(&mut self) {
        let detail = "interrupted before a full answer".to_owned();
        self.finish(Outcome::Failed, Some(detail));
    }
}
