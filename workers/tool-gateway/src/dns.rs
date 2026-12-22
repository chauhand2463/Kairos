//! The only DNS path for tools and for the gateway itself.
//!
//! DNS clients cannot send a credential, so every DNS session gets its own port.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::time::timeout;

use crate::State;
use crate::contract::{DnsQuestion, Outcome, Question, version};
use crate::session::{Exchange, Session, count};
use crate::wire::{self, Query};

const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(5);
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_UDP_ANSWER: usize = 512;
const MAX_PENDING: usize = 512;

pub struct Sockets {
    pub port: u16,
    udp: UdpSocket,
    tcp: TcpListener,
}

/// Binds UDP and TCP on one free port.
pub async fn bind(address: IpAddr) -> io::Result<Sockets> {
    let mut last = io::Error::other("no free DNS port");
    for _ in 0..16 {
        let udp = UdpSocket::bind((address, 0)).await?;
        let port = udp.local_addr()?.port();
        match TcpListener::bind((address, port)).await {
            Ok(tcp) => return Ok(Sockets { port, udp, tcp }),
            Err(error) => last = error,
        }
    }
    Err(last)
}

pub fn serve(state: Arc<State>, session: Arc<Session>, sockets: Sockets) {
    let pending = Arc::new(Semaphore::new(MAX_PENDING));
    let udp = Arc::new(sockets.udp);
    let tracker = session.tasks.clone();

    let (udp_state, udp_session) = (Arc::clone(&state), Arc::clone(&session));
    let udp_pending = Arc::clone(&pending);
    tracker.spawn(async move {
        let cancelled = udp_session.cancelled.clone();
        let serving = async {
            let mut buffer = [0_u8; 4096];
            loop {
                let Ok((length, peer)) = udp.recv_from(&mut buffer).await else {
                    continue;
                };
                if peer.ip().to_canonical() != udp_session.client {
                    continue;
                }
                // A full queue drops the packet; the client's retry is its signal.
                let Ok(permit) = Arc::clone(&udp_pending).try_acquire_owned() else {
                    count(&udp_session.counters.failed);
                    continue;
                };
                let message = buffer.get(..length).unwrap_or_default().to_vec();
                let (state, session) = (Arc::clone(&udp_state), Arc::clone(&udp_session));
                let socket = Arc::clone(&udp);
                udp_session.tasks.spawn(async move {
                    let _permit = permit;
                    let Some(mut answer) = guarded(&state, &session, &message).await else {
                        return;
                    };
                    if answer.len() > MAX_UDP_ANSWER {
                        let Some(short) = wire::truncated_response(&message) else {
                            return;
                        };
                        answer = short;
                    }
                    let _ = socket.send_to(&answer, peer).await;
                });
            }
        };
        tokio::select! { () = cancelled.cancelled() => {}, () = serving => {} }
    });

    tracker.spawn(async move {
        let cancelled = session.cancelled.clone();
        let tcp = sockets.tcp;
        let serving = async {
            loop {
                let Ok((mut stream, peer)) = tcp.accept().await else {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                if peer.ip().to_canonical() != session.client {
                    continue;
                }
                let Ok(permit) = Arc::clone(&pending).try_acquire_owned() else {
                    count(&session.counters.failed);
                    continue;
                };
                let (state, session_ref) = (Arc::clone(&state), Arc::clone(&session));
                session.tasks.spawn(async move {
                    let _permit = permit;
                    // An idle client must not keep an ended session open.
                    tokio::select! {
                        () = session_ref.cancelled.cancelled() => {}
                        () = serve_stream(&state, &session_ref, &mut stream) => {}
                    }
                });
            }
        };
        tokio::select! { () = cancelled.cancelled() => {}, () = serving => {} }
    });
}

async fn serve_stream(state: &Arc<State>, session: &Arc<Session>, stream: &mut TcpStream) {
    while let Ok(Ok(message)) = timeout(IDLE_TIMEOUT, read_frame(stream)).await {
        let Some(answer) = answer(state, session, &message).await else {
            return;
        };
        if write_frame(stream, &answer).await.is_err() {
            return;
        }
    }
}

async fn guarded(state: &Arc<State>, session: &Arc<Session>, message: &[u8]) -> Option<Vec<u8>> {
    tokio::select! {
        () = session.cancelled.cancelled() => None,
        answer = answer(state, session, message) => answer,
    }
}

/// Asks policy, waits for the rate limit, then relays the upstream answer.
async fn answer(state: &Arc<State>, session: &Arc<Session>, message: &[u8]) -> Option<Vec<u8>> {
    let Some(query) = wire::parse_query(message) else {
        count(&session.counters.denied);
        return wire::error_response(message, wire::FORMERR);
    };
    let slot = session.slot().await?;
    let question = Question {
        schema_version: version(),
        dns: Some(DnsQuestion {
            schema_version: version(),
            name: query.name.clone(),
            record_type: wire::type_name(query.record_type),
        }),
        web: None,
    };
    let verdict = match state.control.decide(&session.grant, &question).await {
        Ok(verdict) => verdict,
        Err(error) => {
            count(&session.counters.failed);
            eprintln!("no DNS decision: {error}");
            return wire::error_response(message, wire::SERVFAIL);
        }
    };
    if !verdict.allows() {
        count(&session.counters.denied);
        return wire::error_response(message, wire::REFUSED);
    }
    let mut exchange = Exchange::new(
        Arc::clone(state),
        Arc::clone(session),
        verdict.decision_id,
        slot,
    );
    tokio::time::sleep(Duration::from_millis(verdict.wait_ms)).await;
    match lookup(state.config.dns_upstream, &query.name, query.record_type).await {
        Ok(mut answer) => {
            wire::set_id(&mut answer, query.id);
            exchange.received(answer.len());
            // A failing server is not the same as a name that does not exist.
            match wire::response_code(&answer) {
                Some(0 | 3) => exchange.complete(),
                code => exchange.incomplete(
                    Outcome::Failed,
                    &format!("resolver answered with code {code:?}"),
                ),
            }
            Some(answer)
        }
        Err(error) => {
            exchange.incomplete(Outcome::Failed, &format!("DNS lookup failed: {error}"));
            wire::error_response(message, wire::SERVFAIL)
        }
    }
}

/// Resolves a host for the gateway's own connection. Any failed half is an error,
/// because a missing address set could hide one that policy must reject.
pub async fn resolve(upstream: SocketAddr, host: &str) -> io::Result<Vec<IpAddr>> {
    let (v4, v6) = tokio::try_join!(
        lookup(upstream, host, wire::TYPE_A),
        lookup(upstream, host, wire::TYPE_AAAA)
    )?;
    let mut addresses = Vec::new();
    for answer in [v4, v6] {
        match wire::response_code(&answer) {
            Some(0) => {}
            Some(3) => continue,
            code => return Err(io::Error::other(format!("resolver code {code:?}"))),
        }
        let found = wire::addresses(&answer)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed DNS answer"))?;
        addresses.extend(found);
    }
    addresses.sort_unstable();
    addresses.dedup();
    Ok(addresses)
}

async fn lookup(upstream: SocketAddr, name: &str, record_type: u16) -> io::Result<Vec<u8>> {
    let mut random = [0_u8; 2];
    getrandom::fill(&mut random).map_err(|error| io::Error::other(error.to_string()))?;
    let query = Query {
        id: u16::from_be_bytes(random),
        name: name.to_owned(),
        record_type,
    };
    let message = wire::build_query(query.id, name, record_type)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid DNS name"))?;
    timeout(UPSTREAM_TIMEOUT, async {
        let answer = ask_udp(upstream, &message, &query).await?;
        if wire::is_truncated(&answer) {
            return ask_tcp(upstream, &message, &query).await;
        }
        Ok(answer)
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "resolver timed out"))?
}

async fn ask_udp(upstream: SocketAddr, message: &[u8], query: &Query) -> io::Result<Vec<u8>> {
    let local: IpAddr = if upstream.is_ipv4() {
        Ipv4Addr::UNSPECIFIED.into()
    } else {
        Ipv6Addr::UNSPECIFIED.into()
    };
    let socket = UdpSocket::bind((local, 0)).await?;
    socket.connect(upstream).await?;
    let mut buffer = [0_u8; 4096];
    loop {
        socket.send(message).await?;
        // One lost packet must not turn a live host into a failure.
        let resend_at = tokio::time::Instant::now() + Duration::from_millis(1500);
        while let Ok(received) = tokio::time::timeout_at(resend_at, socket.recv(&mut buffer)).await
        {
            let answer = buffer.get(..received?).unwrap_or_default();
            if wire::answers(answer, query) {
                return Ok(answer.to_vec());
            }
        }
    }
}

async fn ask_tcp(upstream: SocketAddr, message: &[u8], query: &Query) -> io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect(upstream).await?;
    write_frame(&mut stream, message).await?;
    let answer = read_frame(&mut stream).await?;
    if !wire::answers(&answer, query) || wire::is_truncated(&answer) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "resolver sent an unrelated or cut-off answer",
        ));
    }
    Ok(answer)
}

async fn read_frame<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<Vec<u8>> {
    let length = usize::from(stream.read_u16().await?);
    let mut message = vec![0; length];
    stream.read_exact(&mut message).await?;
    Ok(message)
}

async fn write_frame<S: AsyncWrite + Unpin>(stream: &mut S, message: &[u8]) -> io::Result<()> {
    let length = u16::try_from(message.len()).map_err(io::Error::other)?;
    let mut frame = length.to_be_bytes().to_vec();
    frame.extend(message);
    stream.write_all(&frame).await
}
