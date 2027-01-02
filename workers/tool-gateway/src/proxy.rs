//! HTTP proxy for tools. TLS is opened here so that policy sees every path.
//!
//! A denied or failed request closes the connection instead of answering. An
//! error page written by the gateway would look like the target's own answer.

use std::error::Error;
use std::fmt;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, Full, Limited};
use hyper::body::{Body, Frame, Incoming};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::http::uri::Authority;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::Serialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc2822;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::OwnedSemaphorePermit;
use tokio::time::{Instant, Sleep, timeout};

use crate::contract::{Outcome, Question, Verdict, WebQuestion, version};
use crate::control::{ControlError, GRANT_HEADER, RUNNER_HEADER};
use crate::session::{Exchange, OpenError, Session, count};
use crate::{State, dns, tls};

type BoxError = Box<dyn Error + Send + Sync>;
type ProxyBody = BoxBody<Bytes, BoxError>;
type ProxyResponse = Response<ProxyBody>;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_ATTEMPTS: usize = 2;
const REQUEST_DEADLINE: Duration = Duration::from_secs(60);
/// How long a host that says "slow down" is left alone if it names no time itself.
const SLOW_DOWN_SECONDS: u64 = 5;
const MAX_SLOW_DOWN_SECONDS: u64 = 86_400;
/// A request waits this long for such a host. The tools give up after 60 seconds.
const MAX_HOLD: Duration = Duration::from_secs(30);
const SLOW_DOWN: &str = "the site asked to slow down";
/// Matches `MAX_RUNNER_RESULT_BYTES` in the API.
const MAX_RUNNER_BODY: usize = 27_000_000;

/// Returned to hyper to close the connection without any response.
#[derive(Debug)]
struct Closed(String);

impl fmt::Display for Closed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Error for Closed {}

fn closed(reason: impl Into<String>) -> BoxError {
    Box::new(Closed(reason.into()))
}

#[derive(Debug, Clone)]
struct Destination {
    scheme: &'static str,
    host: String,
    port: u16,
}

impl Destination {
    fn new(scheme: &'static str, authority: &Authority, port: Option<u16>) -> Option<Self> {
        let host = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        // Credentials in a URL would be sent to the target by mistake.
        if host.is_empty() || authority.as_str().contains('@') {
            return None;
        }
        Some(Self {
            scheme,
            host,
            port: authority.port_u16().or(port)?,
        })
    }

    fn host_header(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        match (self.scheme, self.port) {
            ("http", 80) | ("https", 443) => host,
            (_, port) => format!("{host}:{port}"),
        }
    }
}

pub async fn serve(state: Arc<State>, listener: TcpListener) {
    loop {
        let Ok((stream, peer)) = listener.accept().await else {
            // Usually out of file descriptors; let running requests finish.
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let Ok(permit) = Arc::clone(&state.connections).acquire_owned().await else {
            return;
        };
        let permit = Arc::new(permit);
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let client = peer.ip().to_canonical();
            let service = service_fn(move |request| {
                front(Arc::clone(&state), Arc::clone(&permit), client, request)
            });
            let _ = http_server()
                .serve_connection(TokioIo::new(stream), service)
                .with_upgrades()
                .await;
        });
    }
}

fn http_server() -> hyper::server::conn::http1::Builder {
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(HANDSHAKE_TIMEOUT);
    builder
}

async fn front(
    state: Arc<State>,
    connection: Arc<OwnedSemaphorePermit>,
    client: IpAddr,
    request: Request<Incoming>,
) -> Result<ProxyResponse, BoxError> {
    if request.method() != Method::CONNECT && request.uri().scheme().is_none() {
        return local(&state, client, request).await;
    }
    let session = match credentials(request.headers()) {
        Some(grant) => state.sessions.get(&grant, client).await,
        None => None,
    };
    let Some(session) = session else {
        let mut response = text(StatusCode::PROXY_AUTHENTICATION_REQUIRED, "no session\n");
        response.headers_mut().insert(
            header::PROXY_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"kairos\""),
        );
        return Ok(response);
    };
    if request.method() == Method::CONNECT {
        return Ok(tunnel(&state, &session, connection, request));
    }
    let destination = request
        .uri()
        .authority()
        .filter(|_| request.uri().scheme_str() == Some("http"))
        .and_then(|authority| Destination::new("http", authority, Some(80)));
    let Some(destination) = destination else {
        count(&session.counters.denied);
        return Err(closed("only http:// and CONNECT are proxied"));
    };
    guarded(state, session, destination, request).await
}

/// The gateway's own endpoints. A grant can only open and close its own session.
async fn local(
    state: &Arc<State>,
    client: IpAddr,
    request: Request<Incoming>,
) -> Result<ProxyResponse, BoxError> {
    if request.method() == Method::POST && request.uri().path().starts_with("/runner/") {
        return relay(state, request).await;
    }
    let grant = request
        .headers()
        .get(GRANT_HEADER)
        .and_then(|value| value.to_str().ok());
    Ok(match (request.method(), request.uri().path(), grant) {
        (&Method::GET, "/health", _) => text(StatusCode::OK, "ok\n"),
        (&Method::GET, "/ca.pem", _) => text(StatusCode::OK, &state.authority.certificate_pem),
        (&Method::POST, "/session", Some(grant)) => {
            match state.sessions.open(state, grant, client).await {
                Ok(session) => json(&serde_json::json!({
                    "grant_id": session.info.grant_id,
                    "capability": session.info.capability,
                    "dns_port": session.dns_port,
                    "expires_at": session.info.expires_at,
                }))?,
                Err(error) => {
                    eprintln!("session refused: {error}");
                    match error {
                        OpenError::Control(ControlError::Rejected)
                        | OpenError::Expired
                        | OpenError::NotReusable => text(StatusCode::FORBIDDEN, "grant rejected\n"),
                        _ => text(StatusCode::SERVICE_UNAVAILABLE, "unavailable\n"),
                    }
                }
            }
        }
        (&Method::DELETE, "/session", Some(grant)) => {
            match state.sessions.close(grant, client).await {
                Some(report) => json(&report)?,
                None => text(StatusCode::NOT_FOUND, "no session\n"),
            }
        }
        _ => text(StatusCode::NOT_FOUND, "not found\n"),
    })
}

/// The tool runner has no route to the control plane either. Only its two calls
/// pass, and the control plane checks the runner's own credential.
async fn relay(state: &Arc<State>, request: Request<Incoming>) -> Result<ProxyResponse, BoxError> {
    let path = request.uri().path().to_owned();
    if !matches!(path.as_str(), "/runner/claim" | "/runner/results") {
        return Ok(text(StatusCode::NOT_FOUND, "not found\n"));
    }
    let read = |name: &str| {
        let value = request.headers().get(name)?.to_str().ok()?;
        Some(value.to_owned())
    };
    let Some(token) = read(RUNNER_HEADER) else {
        return Ok(text(StatusCode::UNAUTHORIZED, "unauthorized\n"));
    };
    let grant = read(GRANT_HEADER);
    let body = Limited::new(request.into_body(), MAX_RUNNER_BODY).collect();
    let Ok(Ok(body)) = timeout(REQUEST_DEADLINE, body).await else {
        return Ok(text(StatusCode::BAD_REQUEST, "incomplete or too large\n"));
    };
    let relayed = state
        .control
        .relay(&path, &token, grant.as_deref(), body.to_bytes())
        .await;
    match relayed {
        Ok(relayed) => {
            let mut response = Response::new(
                Full::new(relayed.body)
                    .map_err(|never| match never {})
                    .boxed(),
            );
            *response.status_mut() = relayed.status;
            if let Some(grant) = relayed.grant {
                response.headers_mut().insert(GRANT_HEADER, grant);
            }
            Ok(response)
        }
        Err(error) => {
            eprintln!("runner call failed: {error}");
            Ok(text(StatusCode::SERVICE_UNAVAILABLE, "unavailable\n"))
        }
    }
}

fn credentials(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(header::PROXY_AUTHORIZATION)?.to_str().ok()?;
    let (scheme, encoded) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = String::from_utf8(STANDARD.decode(encoded.trim()).ok()?).ok()?;
    decoded
        .split_once(':')
        .map(|(_, password)| password.to_owned())
}

/// Accepts CONNECT and serves the tunnel's requests. Nothing is contacted yet.
fn tunnel(
    state: &Arc<State>,
    session: &Arc<Session>,
    connection: Arc<OwnedSemaphorePermit>,
    request: Request<Incoming>,
) -> ProxyResponse {
    let destination = request
        .uri()
        .authority()
        .and_then(|authority| Destination::new("https", authority, None));
    let Some(destination) = destination else {
        count(&session.counters.denied);
        return text(StatusCode::BAD_REQUEST, "bad authority\n");
    };
    let acceptor = match state.authority.acceptor(&destination.host) {
        Ok(acceptor) => acceptor,
        Err(error) => {
            count(&session.counters.denied);
            eprintln!("no certificate for {:?}: {error}", destination.host);
            return text(StatusCode::BAD_REQUEST, "bad host\n");
        }
    };
    let (state, session) = (Arc::clone(state), Arc::clone(session));
    let tasks = session.tasks.clone();
    tasks.spawn(async move {
        let _connection = connection;
        let cancelled = session.cancelled.clone();
        let counters = Arc::clone(&session);
        let serving = async move {
            let accepted = timeout(HANDSHAKE_TIMEOUT, async {
                let upgraded = hyper::upgrade::on(request).await?;
                let stream = acceptor.accept(TokioIo::new(upgraded)).await?;
                Ok::<_, BoxError>(stream)
            })
            .await;
            let Ok(Ok(stream)) = accepted else {
                // The tool asked for this host and got nothing.
                count(&counters.counters.failed);
                return;
            };
            let service = service_fn(move |request| {
                inside(
                    Arc::clone(&state),
                    Arc::clone(&session),
                    destination.clone(),
                    request,
                )
            });
            let _ = http_server()
                .serve_connection(TokioIo::new(stream), service)
                .await;
        };
        tokio::select! { () = cancelled.cancelled() => {}, () = serving => {} }
    });
    Response::new(empty())
}

async fn inside(
    state: Arc<State>,
    session: Arc<Session>,
    destination: Destination,
    request: Request<Incoming>,
) -> Result<ProxyResponse, BoxError> {
    // The tunnel was opened for one origin; another Host would be a bypass.
    let same_origin = request.uri().authority().is_none()
        && request
            .headers()
            .get(header::HOST)
            .and_then(|value| Authority::try_from(value.as_bytes()).ok())
            .and_then(|authority| Destination::new("https", &authority, Some(443)))
            .is_some_and(|host| host.host == destination.host && host.port == destination.port);
    if !same_origin {
        count(&session.counters.denied);
        return Err(closed("request does not match its tunnel"));
    }
    guarded(state, session, destination, request).await
}

async fn guarded(
    state: Arc<State>,
    session: Arc<Session>,
    destination: Destination,
    request: Request<Incoming>,
) -> Result<ProxyResponse, BoxError> {
    let cancelled = session.cancelled.clone();
    tokio::select! {
        () = cancelled.cancelled() => Err(closed("session ended")),
        response = forward(state, session, destination, request) => response,
    }
}

async fn forward(
    state: Arc<State>,
    session: Arc<Session>,
    destination: Destination,
    request: Request<Incoming>,
) -> Result<ProxyResponse, BoxError> {
    if !request.body().is_end_stream() {
        count(&session.counters.denied);
        return Err(closed("request bodies are not allowed"));
    }
    let slot = session
        .slot()
        .await
        .ok_or_else(|| closed("session ended"))?;
    let mut question = WebQuestion {
        schema_version: version(),
        method: request.method().as_str().to_owned(),
        scheme: destination.scheme.to_owned(),
        host: destination.host.clone(),
        port: destination.port,
        path: match request.uri().path() {
            "" => "/".to_owned(),
            path => path.to_owned(),
        },
        resolved_ips: Vec::new(),
    };
    question.resolved_ips = match destination.host.parse::<IpAddr>() {
        Ok(address) => vec![address],
        Err(_) => {
            // Policy first: a forbidden name must never reach a resolver.
            ask(&state, &session, &question).await?;
            match dns::resolve(state.config.dns_upstream, &destination.host).await {
                Ok(addresses) if addresses.is_empty() => {
                    count(&session.counters.unresolved);
                    return Err(closed("host has no address"));
                }
                Ok(addresses) => addresses,
                Err(error) => {
                    count(&session.counters.failed);
                    return Err(closed(format!("host lookup failed: {error}")));
                }
            }
        }
    };
    let verdict = ask(&state, &session, &question).await?;
    let mut exchange = Exchange::new(
        Arc::clone(&state),
        Arc::clone(&session),
        verdict.decision_id,
        slot,
    );
    let addresses = question.resolved_ips;
    if !addresses
        .iter()
        .all(|address| state.guard.permits(*address))
    {
        exchange.incomplete(Outcome::Failed, "address is on the gateway deny list");
        return Err(closed("address is on the gateway deny list"));
    }
    tokio::time::sleep(Duration::from_millis(verdict.wait_ms)).await;
    if !may_contact(&state, &destination.host).await {
        exchange.incomplete(Outcome::Failed, SLOW_DOWN);
        return Err(closed(SLOW_DOWN));
    }

    let deadline = Instant::now() + REQUEST_DEADLINE;
    let sent = tokio::time::timeout_at(
        deadline,
        send(&state, &destination, &addresses, &mut exchange, &request),
    )
    .await
    .unwrap_or_else(|_| Err(closed("the target took too long to answer")));
    let response = match sent {
        Ok(response) => response,
        Err(error) => {
            let outcome = if error.is::<Refused>() {
                Outcome::Refused
            } else {
                Outcome::Failed
            };
            exchange.incomplete(outcome, &error.to_string());
            return Err(error);
        }
    };
    exchange.status(response.status().as_u16());
    let asked = response.headers().get(header::RETRY_AFTER);
    let asked = asked.map(|value| value.to_str().unwrap_or_default());
    if let Some(pause) = slow_down(response.status(), asked, OffsetDateTime::now_utc()) {
        let until = Instant::now() + pause;
        let mut paused = state.paused.lock().await;
        let entry = paused.entry(destination.host).or_insert(until);
        *entry = until.max(*entry);
        // It says nothing about the page, so it must not pass for an answer.
        exchange.incomplete(Outcome::Failed, SLOW_DOWN);
        return Err(closed(SLOW_DOWN));
    }
    let (mut parts, body) = response.into_parts();
    strip_connection_headers(&mut parts.headers);
    let body = TrackedBody {
        inner: body,
        exchange: Some(exchange),
        limit: state.config.max_response_bytes,
        deadline: Box::pin(tokio::time::sleep_until(deadline)),
    };
    Ok(Response::from_parts(parts, body.boxed()))
}

/// How long the host asks to be left alone. `None` if it does not ask.
fn slow_down(status: StatusCode, asked: Option<&str>, now: OffsetDateTime) -> Option<Duration> {
    let asks = status == StatusCode::TOO_MANY_REQUESTS
        || (status == StatusCode::SERVICE_UNAVAILABLE && asked.is_some());
    if !asks {
        return None;
    }
    let asked = asked.unwrap_or_default();
    let seconds = asked.parse().ok().or_else(|| {
        let until = OffsetDateTime::parse(asked, &Rfc2822).ok()?;
        u64::try_from((until - now).whole_seconds()).ok()
    });
    let seconds = seconds.filter(|seconds| *seconds > 0);
    Some(Duration::from_secs(
        seconds
            .unwrap_or(SLOW_DOWN_SECONDS)
            .min(MAX_SLOW_DOWN_SECONDS),
    ))
}

/// Waits until the host may be contacted again. False if that takes too long.
async fn may_contact(state: &State, host: &str) -> bool {
    let give_up = Instant::now() + MAX_HOLD;
    loop {
        let until = state.paused.lock().await.get(host).copied();
        match until {
            Some(until) if until > give_up => return false,
            // Asked again afterwards: another answer may have made the wait longer.
            Some(until) if until > Instant::now() => tokio::time::sleep_until(until).await,
            _ => return true,
        }
    }
}

/// Returns only allowing verdicts; everything else closes the connection.
async fn ask(
    state: &State,
    session: &Session,
    question: &WebQuestion,
) -> Result<Verdict, BoxError> {
    let question = Question {
        schema_version: version(),
        dns: None,
        web: Some(question.clone()),
    };
    match state.control.decide(&session.grant, &question).await {
        Ok(verdict) if verdict.allows() => Ok(verdict),
        Ok(verdict) => {
            count(&session.counters.denied);
            Err(closed(format!("denied by {}", verdict.decision_id)))
        }
        Err(error) => {
            count(&session.counters.failed);
            eprintln!("no web decision: {error}");
            Err(closed(error.to_string()))
        }
    }
}

/// Every address answered that nothing listens on this port.
#[derive(Debug)]
pub struct Refused;

impl std::fmt::Display for Refused {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("connection refused")
    }
}

impl std::error::Error for Refused {}

/// Tries every address, and those that stay silent once more. One silent or
/// unreachable address is enough to leave the question open.
pub async fn connect(addresses: &[IpAddr], port: u16) -> Result<(IpAddr, TcpStream), BoxError> {
    if addresses.is_empty() {
        return Err(closed("no address"));
    }
    let mut waiting = addresses.to_vec();
    let mut failure = None;
    for _ in 0..CONNECT_ATTEMPTS {
        let mut silent = Vec::new();
        for address in waiting {
            match timeout(CONNECT_TIMEOUT, TcpStream::connect((address, port))).await {
                Ok(Ok(stream)) => return Ok((address, stream)),
                Ok(Err(error)) if error.kind() == std::io::ErrorKind::ConnectionRefused => {}
                Ok(Err(error)) => failure = Some(closed(format!("connection failed: {error}"))),
                Err(_) => silent.push(address),
            }
        }
        waiting = silent;
    }
    if !waiting.is_empty() {
        return Err(closed("connection timed out"));
    }
    Err(failure.unwrap_or_else(|| Box::new(Refused)))
}

/// Connects to an approved address only; the hostname is never resolved again.
async fn send(
    state: &State,
    destination: &Destination,
    addresses: &[IpAddr],
    exchange: &mut Exchange,
    request: &Request<Incoming>,
) -> Result<Response<Incoming>, BoxError> {
    let (address, stream) = connect(addresses, destination.port).await?;
    exchange.connected(address, None);
    if destination.scheme == "http" {
        return exchange_http(stream, destination, request).await;
    }
    let name = tls::server_name(&destination.host)?;
    let stream = timeout(HANDSHAKE_TIMEOUT, state.connector.connect(name, stream))
        .await
        .map_err(|_| closed("TLS handshake timed out"))?
        .map_err(|error| closed(format!("TLS failed: {error}")))?;
    let certificate = stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(<[_]>::first)
        .map(tls::fingerprint);
    exchange.connected(address, certificate);
    exchange_http(stream, destination, request).await
}

async fn exchange_http<S>(
    stream: S,
    destination: &Destination,
    request: &Request<Incoming>,
) -> Result<Response<Incoming>, BoxError>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    // Ends when the response body is read or dropped.
    tokio::spawn(connection);
    let path = request
        .uri()
        .path_and_query()
        .map_or("/", |path| path.as_str());
    let mut outgoing = Request::new(Empty::<Bytes>::new());
    *outgoing.method_mut() = request.method().clone();
    *outgoing.uri_mut() = Uri::try_from(path)?;
    let mut headers = request.headers().clone();
    strip_connection_headers(&mut headers);
    for name in [header::CONTENT_LENGTH, header::EXPECT] {
        headers.remove(name);
    }
    headers.insert(
        header::HOST,
        HeaderValue::from_str(&destination.host_header())?,
    );
    *outgoing.headers_mut() = headers;
    Ok(sender.send_request(outgoing).await?)
}

fn strip_connection_headers(headers: &mut HeaderMap) {
    let listed: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| name.trim().parse().ok())
        .collect();
    let fixed = [
        header::CONNECTION,
        header::PROXY_AUTHENTICATE,
        header::PROXY_AUTHORIZATION,
        header::TE,
        header::TRAILER,
        header::TRANSFER_ENCODING,
        header::UPGRADE,
        // Would invite the tool to switch to a protocol the gateway cannot see.
        header::ALT_SVC,
        HeaderName::from_static("keep-alive"),
        HeaderName::from_static("proxy-connection"),
        HeaderName::from_static(GRANT_HEADER),
    ];
    for name in listed.into_iter().chain(fixed) {
        headers.remove(name);
    }
}

/// Streams the target's body and reports whether all of it arrived. Going over a
/// limit is an error for the tool, never a shorter body that looks complete.
struct TrackedBody {
    inner: Incoming,
    exchange: Option<Exchange>,
    limit: u64,
    deadline: Pin<Box<Sleep>>,
}

impl TrackedBody {
    fn stop(
        &mut self,
        outcome: Outcome,
        reason: &str,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if let Some(exchange) = self.exchange.take() {
            exchange.incomplete(outcome, reason);
        }
        Poll::Ready(Some(Err(closed(reason))))
    }
}

impl Body for TrackedBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if self.deadline.as_mut().poll(context).is_ready() {
            return self.stop(Outcome::Truncated, "response took too long");
        }
        match Pin::new(&mut self.inner).poll_frame(context) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Ok(frame))) => {
                let size = frame.data_ref().map_or(0, Bytes::len);
                let total = self
                    .exchange
                    .as_mut()
                    .map_or(0, |exchange| exchange.received(size));
                if total > self.limit {
                    return self.stop(Outcome::Truncated, "response exceeded the size limit");
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(error))) => {
                let reason = format!("response broke off: {error}");
                self.stop(Outcome::Failed, &reason)
            }
            Poll::Ready(None) => {
                if let Some(exchange) = self.exchange.take() {
                    exchange.complete();
                }
                Poll::Ready(None)
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for TrackedBody {
    fn drop(&mut self) {
        // hyper does not poll again once a body with a known length has ended.
        // Otherwise the exchange reports itself as interrupted.
        if self.inner.is_end_stream()
            && let Some(exchange) = self.exchange.take()
        {
            exchange.complete();
        }
    }
}

fn empty() -> ProxyBody {
    Empty::new().map_err(|never| match never {}).boxed()
}

fn text(status: StatusCode, message: &str) -> ProxyResponse {
    let body = Full::new(Bytes::copy_from_slice(message.as_bytes()));
    let mut response = Response::new(body.map_err(|never| match never {}).boxed());
    *response.status_mut() = status;
    response
}

fn json<T: Serialize>(value: &T) -> Result<ProxyResponse, BoxError> {
    let mut response = text(StatusCode::OK, &serde_json::to_string(value)?);
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_wait_is_read_from_the_answer() {
        let now = OffsetDateTime::parse("Sat, 02 Jan 2027 10:00:00 GMT", &Rfc2822).unwrap();
        let seconds = |status: u16, asked| {
            slow_down(StatusCode::from_u16(status).unwrap(), asked, now).map(|wait| wait.as_secs())
        };
        assert_eq!(seconds(429, Some("120")), Some(120));
        assert_eq!(seconds(503, Some("30")), Some(30));
        assert_eq!(
            seconds(429, Some("Sat, 02 Jan 2027 10:01:30 GMT")),
            Some(90)
        );
        for unusable in [None, Some("0"), Some("-3"), Some("soon")] {
            assert_eq!(seconds(429, unusable), Some(SLOW_DOWN_SECONDS));
        }
        let past = Some("Sat, 02 Jan 2027 09:00:00 GMT");
        assert_eq!(seconds(429, past), Some(SLOW_DOWN_SECONDS));
        assert_eq!(
            seconds(429, Some("18446744073709551615")),
            Some(MAX_SLOW_DOWN_SECONDS)
        );
        assert_eq!(seconds(503, None), None);
        assert_eq!(seconds(200, Some("30")), None);
    }
}
