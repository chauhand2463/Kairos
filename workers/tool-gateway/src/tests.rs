//! The whole gateway against a scripted control plane, resolver and target.
//! Everything listens on loopback, which only these tests may reach.

use std::collections::VecDeque;
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_rustls::rustls::pki_types::ServerName;

use crate::config::Config;
use crate::{State, proxy, tls, wire};

const GRANT: &str = "grant-token-for-tests";
const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

type Log<T> = Arc<Mutex<Vec<T>>>;

#[derive(Clone, Default)]
struct Control {
    questions: Log<Value>,
    results: Log<Value>,
    /// Scripted decisions; ALLOW once they run out.
    decisions: Arc<Mutex<VecDeque<&'static str>>>,
    broken: Arc<Mutex<bool>>,
}

struct Rig {
    gateway: SocketAddr,
    state: Arc<State>,
    control: Control,
    lookups: Log<String>,
    target: SocketAddr,
    target_requests: Log<String>,
}

async fn listener() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind((LOCAL, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    (listener, address)
}

async fn control_plane(control: Control, capability: &'static str) -> SocketAddr {
    let (listener, address) = listener().await;
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let control = control.clone();
            let service = service_fn(move |request: Request<hyper::body::Incoming>| {
                let control = control.clone();
                async move {
                    assert_eq!(
                        request.headers()["x-kairos-gateway-token"],
                        "gateway-secret"
                    );
                    let known = request.headers()["x-kairos-tool-grant"] == GRANT;
                    let path = request.uri().path().to_owned();
                    let body = request.into_body().collect().await.unwrap().to_bytes();
                    let (status, answer) = if *control.broken.lock().unwrap() {
                        (StatusCode::INTERNAL_SERVER_ERROR, json!({}))
                    } else if !known {
                        (StatusCode::FORBIDDEN, json!({}))
                    } else if path == "/gateway/session" {
                        (
                            StatusCode::OK,
                            json!({
                                "schema_version": "1.0", "grant_id": "grt_1",
                                "assessment_id": "asmt_1", "tool_id": "tool",
                                "capability": capability, "max_concurrent_requests": 2,
                                "expires_at": "2999-01-01T00:00:00Z",
                            }),
                        )
                    } else if path == "/gateway/decisions" {
                        let mut questions = control.questions.lock().unwrap();
                        questions.push(serde_json::from_slice(&body).unwrap());
                        let decision = control
                            .decisions
                            .lock()
                            .unwrap()
                            .pop_front()
                            .unwrap_or("ALLOW");
                        (
                            StatusCode::OK,
                            json!({
                                "schema_version": "1.0", "decision": decision, "wait_ms": 0,
                                "decision_id": format!("dec_{}", questions.len()),
                                "reasons": ["scripted"],
                            }),
                        )
                    } else {
                        let result = serde_json::from_slice(&body).unwrap();
                        control.results.lock().unwrap().push(result);
                        (StatusCode::NO_CONTENT, json!({}))
                    };
                    let body = if status == StatusCode::NO_CONTENT {
                        Bytes::new()
                    } else {
                        Bytes::from(answer.to_string())
                    };
                    let mut response = Response::new(Full::new(body));
                    *response.status_mut() = status;
                    Ok::<_, Infallible>(response)
                }
            });
            tokio::spawn(
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service),
            );
        }
    });
    address
}

/// Answers every A question with loopback and every AAAA question with nothing.
async fn resolver(lookups: Log<String>) -> SocketAddr {
    let socket = UdpSocket::bind((LOCAL, 0)).await.unwrap();
    let address = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = [0_u8; 1024];
        loop {
            let (length, peer) = socket.recv_from(&mut buffer).await.unwrap();
            let message = &buffer[..length];
            let query = wire::parse_query(message).unwrap();
            lookups.lock().unwrap().push(query.name.clone());
            let ips: &[IpAddr] = if query.record_type == wire::TYPE_A && query.name != "none.test" {
                &[LOCAL]
            } else {
                &[]
            };
            let answer = wire::tests::answer(message, ips);
            socket.send_to(&answer, peer).await.unwrap();
        }
    });
    address
}

async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read_u8().await {
            Ok(byte) => head.push(byte),
            Err(_) => break,
        }
    }
    String::from_utf8(head).unwrap()
}

/// A raw target, so that tests control exactly what goes over the wire.
async fn target(requests: Log<String>, acceptor: Option<tokio_rustls::TlsAcceptor>) -> SocketAddr {
    async fn answer<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, requests: Log<String>) {
        let head = read_head(&mut stream).await;
        if head.is_empty() {
            return;
        }
        let path = head.split(' ').nth(1).unwrap().to_owned();
        requests.lock().unwrap().push(head);
        let body = "x".repeat(5000);
        let answer = match path.as_str() {
            "/big" => format!("HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n{body}"),
            "/broken" => "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort".to_owned(),
            "/chunked" => "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nAlt-Svc: h3=\":443\"\r\n\r\n5\r\nhello\r\n0\r\n\r\n".to_owned(),
            "/slow" => "HTTP/1.1 429 Slow\r\nRetry-After: 1\r\nContent-Length: 5\r\n\r\nhello".to_owned(),
            "/much-later" => "HTTP/1.1 429 Slow\r\nRetry-After: 600\r\nContent-Length: 5\r\n\r\nhello".to_owned(),
            _ => "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello".to_owned(),
        };
        let _ = stream.write_all(answer.as_bytes()).await;
        let _ = stream.shutdown().await;
    }
    let (listener, address) = listener().await;
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let requests = Arc::clone(&requests);
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                match acceptor {
                    Some(acceptor) => {
                        if let Ok(stream) = acceptor.accept(stream).await {
                            answer(stream, requests).await;
                        }
                    }
                    None => answer(stream, requests).await,
                }
            });
        }
    });
    address
}

async fn rig(capability: &'static str, trusted_tls: Option<bool>) -> Rig {
    guarded_rig(capability, trusted_tls, true).await
}

async fn guarded_rig(
    capability: &'static str,
    trusted_tls: Option<bool>,
    allow_loopback: bool,
) -> Rig {
    let control = Control::default();
    let lookups = Log::default();
    let target_requests = Log::default();
    let target_ca = tls::Authority::generate().unwrap();
    let acceptor = trusted_tls.map(|_| target_ca.acceptor("app.test").unwrap());
    let target = target(Arc::clone(&target_requests), acceptor).await;
    let mut state = State::new(Config {
        listen: SocketAddr::from((LOCAL, 0)),
        control_url: format!(
            "http://{}",
            control_plane(control.clone(), capability).await
        ),
        token: "gateway-secret".to_owned(),
        dns_upstream: resolver(Arc::clone(&lookups)).await,
        denied_networks: Vec::new(),
        extra_ca_pem: (trusted_tls == Some(true)).then(|| target_ca.certificate_pem.into_bytes()),
        max_response_bytes: 1000,
        max_sessions: 4,
    })
    .unwrap();
    state.guard.allow_loopback = allow_loopback;
    let (listener, gateway) = listener().await;
    let state = Arc::new(state);
    tokio::spawn(proxy::serve(Arc::clone(&state), listener));
    Rig {
        gateway,
        state,
        control,
        lookups,
        target,
        target_requests,
    }
}

async fn send<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, request: &str) -> String {
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut answer))
        .await
        .expect("the gateway kept the connection open");
    String::from_utf8(answer).unwrap()
}

impl Rig {
    async fn call(&self, request: &str) -> String {
        let mut stream = TcpStream::connect(self.gateway).await.unwrap();
        send(&mut stream, request).await
    }

    async fn session(&self, method: &str) -> Value {
        let answer = self
            .call(&format!(
                "{method} /session HTTP/1.1\r\nHost: g\r\nX-Kairos-Tool-Grant: {GRANT}\r\nConnection: close\r\n\r\n"
            ))
            .await;
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        serde_json::from_str(answer.split("\r\n\r\n").nth(1).unwrap()).unwrap()
    }

    fn credentials() -> String {
        format!(
            "Proxy-Authorization: Basic {}",
            STANDARD.encode(format!("run:{GRANT}"))
        )
    }

    async fn get(&self, host: &str, path: &str) -> String {
        self.call(&format!(
            "GET http://{host}:{}{path} HTTP/1.1\r\nHost: ignored.test\r\n{}\r\nX-Kept: yes\r\nConnection: close, x-dropped\r\nX-Dropped: 1\r\n\r\n",
            self.target.port(),
            Self::credentials(),
        ))
        .await
    }

    /// Opens a tunnel to `app.test` and trusts only the gateway's CA.
    async fn tunnel(&self, request: &str) -> std::io::Result<String> {
        let mut stream = TcpStream::connect(self.gateway).await?;
        let connect = format!(
            "CONNECT app.test:{} HTTP/1.1\r\nHost: app.test\r\n{}\r\n\r\n",
            self.target.port(),
            Self::credentials()
        );
        stream.write_all(connect.as_bytes()).await?;
        assert!(read_head(&mut stream).await.starts_with("HTTP/1.1 200"));
        let pem = self.state.authority.certificate_pem.as_bytes();
        let mut stream = tls::connector(Some(pem))
            .unwrap()
            .connect(ServerName::try_from("app.test").unwrap(), stream)
            .await?;
        Ok(send(&mut stream, request).await)
    }

    fn results(&self) -> Vec<Value> {
        self.control.results.lock().unwrap().clone()
    }

    fn contacted(&self) -> usize {
        self.target_requests.lock().unwrap().len()
    }
}

#[tokio::test]
async fn an_allowed_request_reaches_the_target_and_is_recorded() {
    let rig = rig("WEB", None).await;
    rig.session("POST").await;
    let answer = rig.get("App.test", "/page?token=secret").await;
    assert!(
        answer.starts_with("HTTP/1.1 200") && answer.ends_with("hello"),
        "{answer}"
    );

    let request = rig.target_requests.lock().unwrap()[0].to_ascii_lowercase();
    assert!(request.starts_with("get /page?token=secret http/1.1"));
    assert!(request.contains(&format!("host: app.test:{}", rig.target.port())));
    assert!(request.contains("x-kept: yes"));
    for leaked in ["proxy-authorization", "x-dropped", "ignored.test"] {
        assert!(!request.contains(leaked), "{leaked} reached the target");
    }

    let questions = rig.control.questions.lock().unwrap().clone();
    assert_eq!(questions[0]["web"]["resolved_ips"], json!([]));
    assert_eq!(questions[1]["web"]["resolved_ips"], json!(["127.0.0.1"]));
    assert_eq!(
        questions[1]["web"]["path"], "/page",
        "the query string stays private"
    );

    let report = rig.session("DELETE").await;
    assert_eq!(
        (report["complete"].clone(), report["completed"].clone()),
        (json!(true), json!(1))
    );
    assert_eq!(rig.results()[0]["outcome"], "COMPLETED");
    assert_eq!(rig.results()[0]["decision_id"], "dec_2");
    assert_eq!(rig.results()[0]["bytes_received"], 5);
}

#[tokio::test]
async fn a_denied_name_is_never_looked_up_or_contacted() {
    let rig = rig("WEB", None).await;
    rig.session("POST").await;
    rig.control.decisions.lock().unwrap().push_back("DENY");
    assert_eq!(
        rig.get("app.test", "/").await,
        "",
        "a denial must not look like an answer"
    );
    assert!(rig.lookups.lock().unwrap().is_empty());
    assert_eq!(rig.contacted(), 0);
    let report = rig.session("DELETE").await;
    assert_eq!(
        (report["complete"].clone(), report["denied"].clone()),
        (json!(false), json!(1))
    );
}

#[tokio::test]
async fn denied_addresses_and_unknown_decisions_are_not_contacted() {
    for decision in ["DENY", "NEEDS_APPROVAL", "SOMETHING_NEW"] {
        let rig = rig("WEB", None).await;
        rig.session("POST").await;
        rig.control
            .decisions
            .lock()
            .unwrap()
            .extend(["ALLOW", decision]);
        assert_eq!(rig.get("app.test", "/").await, "", "{decision}");
        assert_eq!(rig.contacted(), 0, "{decision}");
    }
}

#[tokio::test]
async fn nothing_moves_while_the_control_plane_is_down() {
    let rig = rig("WEB", None).await;
    rig.session("POST").await;
    *rig.control.broken.lock().unwrap() = true;
    assert_eq!(rig.get("app.test", "/").await, "");
    assert!(rig.lookups.lock().unwrap().is_empty());
    assert_eq!(rig.contacted(), 0);
    assert_eq!(rig.session("DELETE").await["complete"], false);
}

#[tokio::test]
async fn the_address_guard_overrides_an_allowing_policy() {
    let rig = guarded_rig("WEB", None, false).await;
    rig.session("POST").await;
    assert_eq!(rig.get("app.test", "/").await, "");
    assert_eq!(rig.contacted(), 0);
    assert_eq!(rig.session("DELETE").await["failed"], 1);
    assert_eq!(
        rig.results()[0]["detail"],
        "address is on the gateway deny list"
    );
}

#[tokio::test]
async fn incomplete_responses_are_errors_and_are_reported() {
    for (path, outcome) in [("/big", "TRUNCATED"), ("/broken", "FAILED")] {
        let rig = rig("WEB", None).await;
        rig.session("POST").await;
        let answer = rig.get("app.test", path).await;
        let body = answer.split("\r\n\r\n").nth(1).unwrap_or_default();
        let promised = if path == "/big" { 5000 } else { 100 };
        assert!(body.len() < promised, "{path} looked complete");
        let report = rig.session("DELETE").await;
        assert_eq!(report["complete"], false, "{path}");
        assert_eq!(rig.results()[0]["outcome"], outcome, "{path}");
    }
}

#[tokio::test]
async fn a_host_that_says_slow_down_is_left_alone_and_leaves_a_gap() {
    let rig = rig("WEB", None).await;
    rig.session("POST").await;
    assert_eq!(rig.get("app.test", "/slow").await, "", "it is no answer");
    let started = Instant::now();
    assert!(rig.get("app.test", "/page").await.ends_with("hello"));
    assert!(started.elapsed() >= Duration::from_millis(900));

    // Longer than a tool waits: not contacted at all, but other hosts are.
    assert_eq!(rig.get("app.test", "/much-later").await, "");
    assert_eq!(rig.get("app.test", "/page").await, "");
    assert_eq!(rig.contacted(), 3);
    assert!(rig.get("other.test", "/page").await.ends_with("hello"));

    let report = rig.session("DELETE").await;
    assert_eq!(
        (report["complete"].clone(), report["failed"].clone()),
        (json!(false), json!(3))
    );
    let results = rig.results();
    let refused: Vec<_> = results
        .iter()
        .filter(|r| r["outcome"] == "FAILED")
        .collect();
    assert_eq!(refused.len(), 3, "each one is on record");
    for result in refused {
        assert_eq!(result["detail"], "the site asked to slow down");
    }
}

#[tokio::test]
async fn chunked_responses_complete_without_alt_svc() {
    let rig = rig("WEB", None).await;
    rig.session("POST").await;
    let answer = rig.get("app.test", "/chunked").await;
    assert!(answer.contains("hello"));
    assert!(!answer.to_ascii_lowercase().contains("alt-svc"));
    assert_eq!(rig.session("DELETE").await["complete"], true);
}

#[tokio::test]
async fn an_unresolvable_host_is_counted_but_is_not_a_gap() {
    let rig = rig("WEB", None).await;
    rig.session("POST").await;
    assert_eq!(rig.get("none.test", "/").await, "");
    let report = rig.session("DELETE").await;
    assert_eq!(
        (report["unresolved"].clone(), report["complete"].clone()),
        (json!(1), json!(true))
    );
}

#[tokio::test]
async fn a_refused_connection_is_an_answer_and_not_a_gap() {
    let mut rig = rig("WEB", None).await;
    rig.session("POST").await;
    // Bound and dropped again, so nothing listens there.
    let (unused, address) = listener().await;
    drop(unused);
    rig.target = address;
    assert_eq!(rig.get("app.test", "/").await, "");
    let report = rig.session("DELETE").await;
    assert_eq!(
        (report["refused"].clone(), report["failed"].clone()),
        (json!(1), json!(0))
    );
    assert_eq!(report["complete"], true);
    assert_eq!(rig.results()[0]["outcome"], "REFUSED");
    assert_eq!(rig.results()[0]["detail"], "connection refused");
}

#[tokio::test]
async fn one_silent_or_unreachable_address_keeps_the_question_open() {
    let (unused, address) = listener().await;
    drop(unused);
    // The limited broadcast address fails at once, without any traffic.
    let unreachable = IpAddr::V4(Ipv4Addr::BROADCAST);
    let refused = proxy::connect(&[LOCAL], address.port()).await.unwrap_err();
    assert!(refused.is::<proxy::Refused>());
    for addresses in [[LOCAL, unreachable], [unreachable, LOCAL]] {
        let open = proxy::connect(&addresses, address.port())
            .await
            .unwrap_err();
        assert!(!open.is::<proxy::Refused>(), "{open}");
    }
}

#[tokio::test]
async fn requests_without_a_session_are_refused() {
    let rig = rig("WEB", None).await;
    assert!(rig.get("app.test", "/").await.starts_with("HTTP/1.1 407"));
    let answer = rig
        .call("POST /session HTTP/1.1\r\nHost: g\r\nX-Kairos-Tool-Grant: other\r\nConnection: close\r\n\r\n")
        .await;
    assert!(answer.starts_with("HTTP/1.1 403"), "{answer}");
    rig.session("POST").await;
    rig.session("DELETE").await;
    assert!(rig.get("app.test", "/").await.starts_with("HTTP/1.1 407"));
    assert_eq!(rig.contacted(), 0);
}

#[tokio::test]
async fn request_bodies_are_refused() {
    let rig = rig("WEB", None).await;
    rig.session("POST").await;
    let answer = rig
        .call(&format!(
            "GET http://app.test:{}/ HTTP/1.1\r\nHost: app.test\r\n{}\r\nContent-Length: 4\r\n\r\nbody",
            rig.target.port(),
            Rig::credentials()
        ))
        .await;
    assert_eq!(answer, "");
    assert_eq!(rig.contacted(), 0);
}

#[tokio::test]
async fn https_paths_are_visible_to_policy() {
    let rig = rig("WEB", Some(true)).await;
    rig.session("POST").await;
    let port = rig.target.port();
    let answer = rig
        .tunnel(&format!(
            "GET /login HTTP/1.1\r\nHost: app.test:{port}\r\nConnection: close\r\n\r\n"
        ))
        .await
        .unwrap();
    assert!(
        answer.starts_with("HTTP/1.1 200") && answer.ends_with("hello"),
        "{answer}"
    );
    let questions = rig.control.questions.lock().unwrap().clone();
    assert_eq!(questions[1]["web"]["path"], "/login");
    assert_eq!(questions[1]["web"]["scheme"], "https");
    assert_eq!(rig.session("DELETE").await["complete"], true);
    let fingerprint = rig.results()[0]["tls_certificate_sha256"].clone();
    assert_eq!(fingerprint.as_str().unwrap().len(), 64);
}

#[tokio::test]
async fn a_tunnel_cannot_ask_for_another_host() {
    let rig = rig("WEB", Some(true)).await;
    rig.session("POST").await;
    let answer = rig
        .tunnel("GET / HTTP/1.1\r\nHost: other.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(answer, "");
    assert_eq!(rig.contacted(), 0);
    assert_eq!(rig.session("DELETE").await["denied"], 1);
}

#[tokio::test]
async fn an_untrusted_target_certificate_fails_the_request() {
    let rig = rig("WEB", Some(false)).await;
    rig.session("POST").await;
    let port = rig.target.port();
    let answer = rig
        .tunnel(&format!(
            "GET / HTTP/1.1\r\nHost: app.test:{port}\r\nConnection: close\r\n\r\n"
        ))
        .await
        .unwrap();
    assert_eq!(answer, "");
    assert_eq!(rig.contacted(), 0);
    assert_eq!(rig.session("DELETE").await["failed"], 1);
    assert!(
        rig.results()[0]["detail"]
            .as_str()
            .unwrap()
            .contains("TLS failed")
    );
}

async fn dns_over_udp(port: u16, name: &str) -> Vec<u8> {
    let socket = UdpSocket::bind((LOCAL, 0)).await.unwrap();
    let query = wire::build_query(42, name, wire::TYPE_A).unwrap();
    socket.send_to(&query, (LOCAL, port)).await.unwrap();
    let mut buffer = [0_u8; 1024];
    let length = tokio::time::timeout(Duration::from_secs(5), socket.recv(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    buffer[..length].to_vec()
}

#[tokio::test]
async fn dns_queries_are_decided_one_by_one() {
    let rig = rig("DNS", None).await;
    let opened = rig.session("POST").await;
    assert_eq!(
        rig.session("POST").await,
        opened,
        "opening twice is one session"
    );
    let port = u16::try_from(opened["dns_port"].as_u64().unwrap()).unwrap();

    let answer = dns_over_udp(port, "App.test").await;
    assert_eq!(answer[..2], [0, 42]);
    assert_eq!(wire::addresses(&answer).unwrap(), [LOCAL]);

    rig.control.decisions.lock().unwrap().push_back("DENY");
    let refused = dns_over_udp(port, "other.test").await;
    assert_eq!(wire::response_code(&refused), Some(wire::REFUSED));
    assert_eq!(*rig.lookups.lock().unwrap(), ["app.test"]);

    let mut tcp = TcpStream::connect((LOCAL, port)).await.unwrap();
    let query = wire::build_query(7, "app.test", wire::TYPE_A).unwrap();
    tcp.write_u16(u16::try_from(query.len()).unwrap())
        .await
        .unwrap();
    tcp.write_all(&query).await.unwrap();
    let length = usize::from(tcp.read_u16().await.unwrap());
    let mut answer = vec![0; length];
    tcp.read_exact(&mut answer).await.unwrap();
    assert_eq!(wire::addresses(&answer).unwrap(), [LOCAL]);

    let report = rig.session("DELETE").await;
    assert_eq!(
        (report["completed"].clone(), report["denied"].clone()),
        (json!(2), json!(1))
    );
    assert_eq!(report["complete"], false);
}

/// The same call from another container's address.
async fn call_from_elsewhere(rig: &Rig, request: &str) -> String {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket
        .bind(SocketAddr::from((Ipv4Addr::new(127, 0, 0, 2), 0)))
        .unwrap();
    let mut stream = socket.connect(rig.gateway).await.unwrap();
    send(&mut stream, request).await
}

#[tokio::test]
async fn a_session_belongs_to_the_client_that_opened_it() {
    let rig = rig("DNS", None).await;
    let port = u16::try_from(rig.session("POST").await["dns_port"].as_u64().unwrap()).unwrap();
    for (method, status) in [("POST", 403), ("DELETE", 404)] {
        let request = format!(
            "{method} /session HTTP/1.1\r\nHost: g\r\nX-Kairos-Tool-Grant: {GRANT}\r\nConnection: close\r\n\r\n"
        );
        let answer = call_from_elsewhere(&rig, &request).await;
        assert!(
            answer.starts_with(&format!("HTTP/1.1 {status}")),
            "{answer}"
        );
    }
    let proxied = format!(
        "GET http://app.test:{}/ HTTP/1.1\r\nHost: app.test\r\n{}\r\nConnection: close\r\n\r\n",
        rig.target.port(),
        Rig::credentials()
    );
    let answer = call_from_elsewhere(&rig, &proxied).await;
    assert!(answer.starts_with("HTTP/1.1 407"), "{answer}");

    let other = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0))
        .await
        .unwrap();
    let query = wire::build_query(42, "app.test", wire::TYPE_A).unwrap();
    other.send_to(&query, (LOCAL, port)).await.unwrap();
    // Answered after the packet above, which therefore was already dropped.
    dns_over_udp(port, "app.test").await;
    assert_eq!(rig.control.questions.lock().unwrap().len(), 1);
    assert_eq!(rig.session("DELETE").await["complete"], true);
}

#[tokio::test]
async fn a_closed_session_cannot_be_opened_again() {
    let rig = rig("WEB", None).await;
    rig.session("POST").await;
    rig.control.decisions.lock().unwrap().push_back("DENY");
    rig.get("app.test", "/").await;
    assert_eq!(rig.session("DELETE").await["denied"], 1);
    let answer = rig
        .call(&format!(
            "POST /session HTTP/1.1\r\nHost: g\r\nX-Kairos-Tool-Grant: {GRANT}\r\nConnection: close\r\n\r\n"
        ))
        .await;
    assert!(answer.starts_with("HTTP/1.1 403"), "{answer}");
}

#[tokio::test]
async fn only_the_two_runner_calls_are_relayed() {
    let rig = rig("WEB", None).await;
    let call = |path: &'static str, token: &'static str| {
        let body = r#"{"some":"report"}"#;
        format!(
            "POST {path} HTTP/1.1\r\nHost: g\r\n{token}X-Kairos-Tool-Grant: {GRANT}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    };
    let token = "X-Kairos-Runner-Token: runner\r\n";
    for (path, token, status) in [
        ("/runner/results", token, 204),
        ("/runner/results", "", 401),
        ("/runner/../assessments", token, 404),
        ("/runner/other", token, 404),
    ] {
        let answer = rig.call(&call(path, token)).await;
        assert!(
            answer.starts_with(&format!("HTTP/1.1 {status}")),
            "{path}: {answer}"
        );
    }
    assert_eq!(rig.results(), [json!({"some": "report"})]);
}
