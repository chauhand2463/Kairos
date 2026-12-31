//! In-process HTTP + WebSocket API server tests for `ApiClient`.
//! The server runs on a loopback port and asserts the requests the client
//! sends (auth header, query params, bodies), then checks how the client
//! maps status codes and bodies to `ApiError`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;
use std::sync::Mutex;

use futures_util::StreamExt;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_tungstenite::accept_async;
use tokio_tungstenite::tungstenite::Message;

use kairos_tui::client::ApiClient;
use kairos_tui::config::{Config, SecretToken};
use kairos_tui::error::ApiError;

fn test_config(api_url: String, token: &str) -> Config {
    let mut config = Config::for_tests(false);
    config.api_url = api_url;
    config.token = SecretToken::new(token);
    config.token_source = "test".into();
    config
}

fn no_token_config(api_url: String) -> Config {
    let mut config = Config::for_tests(false);
    config.api_url = api_url;
    config.token = SecretToken::default();
    config.token_source = "none".into();
    config
}

#[derive(Clone)]
struct CapturedRequest {
    path: String,
    query: Option<String>,
    auth: Option<String>,
}

struct TestServer {
    listener: Arc<TcpListener>,
    port: u16,
    captured: Arc<Mutex<Option<CapturedRequest>>>,
}

impl TestServer {
    async fn bind() -> std::io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        Ok(Self {
            listener: Arc::new(listener),
            port,
            captured: Arc::new(Mutex::new(None)),
        })
    }

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{}", self.port, path)
    }

    fn captured(&self) -> Arc<Mutex<Option<CapturedRequest>>> {
        self.captured.clone()
    }
}

async fn handle_one_http(
    listener: Arc<TcpListener>,
    captured: Arc<Mutex<Option<CapturedRequest>>>,
    status: u16,
    body: &str,
) -> CapturedRequest {
    let (mut stream, _) = listener.accept().await.expect("accept");
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let n = stream.read(&mut tmp).await.expect("read");
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        let text = String::from_utf8_lossy(&buf);
        if text.contains("\r\n\r\n") {
            let headers_end = text.find("\r\n\r\n").unwrap();
            let header_section = &text[..headers_end];
            let content_len = header_section
                .lines()
                .find_map(|line| {
                    line.strip_prefix("Content-Length: ")
                        .and_then(|v| v.trim().parse::<usize>().ok())
                })
                .unwrap_or(0);
            let body_start = headers_end + 4;
            if buf.len() >= body_start + content_len {
                break;
            }
        }
    }
    let text = String::from_utf8_lossy(&buf).into_owned();
    let mut lines = text.lines();
    let target = lines
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .unwrap_or("");
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (target.to_string(), None),
    };
    let auth = lines.clone().find_map(|line| {
        let lower = line.to_ascii_lowercase();
        lower.strip_prefix("authorization: ").map(|v| v.to_string())
    });
    let cap = CapturedRequest { path, query, auth };
    *captured.lock().unwrap() = Some(cap.clone());
    let response = format!(
        "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status,
        body.len(),
        body
    );
    stream.write_all(response.as_bytes()).await.expect("write");
    stream.shutdown().await.expect("shutdown");
    cap
}

fn health_body() -> Value {
    json!({
        "service": "kairos-api",
        "status": "ok",
        "database_ok": true,
        "object_store_ok": true,
        "egress_proxy_ok": true,
        "workflow_engine": "temporal",
        "audit_event_count": 42,
        "active_assessments": 1,
        "version": "0.1.0"
    })
}

fn assessments_body() -> Value {
    json!({
        "items": [
            {
                "assessment": {
                    "assessment_id": "asmt_1",
                    "name": "Aegis Shop",
                    "state": "AUTHORIZED",
                    "engagement_id": "eng_1",
                    "created_at": "2026-12-31T12:00:00Z",
                    "updated_at": "2026-12-31T12:00:00Z",
                    "terminal_reason": null
                },
                "origins": ["http://aegis-shop:8000"],
                "paused": false,
                "task_count": 2,
                "evidence_count": 1,
                "finding_count": 1,
                "requests_used": 42,
                "max_total_requests": 1000
            }
        ],
        "total": 1
    })
}

#[tokio::test]
async fn health_sends_token_and_maps_response() {
    let server = TestServer::bind().await.unwrap();
    let client = ApiClient::new(&test_config(server.url(""), "test-token")).unwrap();
    let listener = server.listener.clone();
    let captured = server.captured();
    tokio::spawn(async move {
        let _cap = handle_one_http(listener, captured, 200, &health_body().to_string()).await;
    });
    let _ = client.health().await.expect("health ok");
    let cap = server.captured.lock().unwrap().clone().unwrap();
    assert_eq!(cap.path, "/health");
    assert_eq!(
        cap.auth.as_deref().unwrap_or("").to_ascii_lowercase(),
        "bearer test-token"
    );
}

#[tokio::test]
async fn readiness_returns_503_body_without_error() {
    let server = TestServer::bind().await.unwrap();
    let client = ApiClient::new(&test_config(server.url(""), "test-token")).unwrap();
    let body = json!({
        "status": "not ready",
        "ready": false,
        "checks": {"database": false},
        "version": "0.1.0"
    });
    let listener = server.listener.clone();
    let captured = server.captured();
    tokio::spawn(async move {
        let _cap = handle_one_http(listener, captured, 503, &body.to_string()).await;
    });
    let report = client.readiness().await.expect("readiness 503 ok");
    assert!(!report.ready);
    let cap = server.captured.lock().unwrap().clone().unwrap();
    assert_eq!(cap.path, "/readyz");
    assert_eq!(
        cap.auth.as_deref().unwrap_or("").to_ascii_lowercase(),
        "bearer test-token"
    );
}

#[tokio::test]
async fn list_assessments_passes_query_and_token() {
    let server = TestServer::bind().await.unwrap();
    let client = ApiClient::new(&test_config(server.url(""), "test-token")).unwrap();
    let listener = server.listener.clone();
    let captured = server.captured();
    tokio::spawn(async move {
        let _cap = handle_one_http(listener, captured, 200, &assessments_body().to_string()).await;
    });
    let _ = client.list_assessments().await.expect("assessments ok");
    let cap = server.captured.lock().unwrap().clone().unwrap();
    assert_eq!(cap.path, "/assessments");
    let q = cap.query.as_deref().unwrap_or("");
    assert!(q.contains("limit=200"));
    assert!(q.contains("offset=0"));
    assert_eq!(
        cap.auth.as_deref().unwrap_or("").to_ascii_lowercase(),
        "bearer test-token"
    );
}

#[tokio::test]
async fn no_token_sends_no_authorization_header() {
    let server = TestServer::bind().await.unwrap();
    let client = ApiClient::new(&no_token_config(server.url(""))).unwrap();
    let listener = server.listener.clone();
    let captured = server.captured();
    tokio::spawn(async move {
        let _cap = handle_one_http(listener, captured, 200, &health_body().to_string()).await;
    });
    let _ = client.health().await.expect("health ok");
    let cap = server.captured.lock().unwrap().clone().unwrap();
    assert!(cap.auth.is_none(), "no Authorization header without token");
}

#[tokio::test]
async fn error_mapping_401_404_500_and_non_json() {
    let cases: Vec<(u16, &'static str, &'static str)> = vec![
        (
            401,
            r#"{"code":"UNAUTHORIZED","message":"missing token"}"#,
            "UNAUTHORIZED: missing token",
        ),
        (404, r#"{"detail":"not found"}"#, "NOT_FOUND: not found"),
        (500, "not json at all", "API_ERROR: API returned 500"),
        (
            422,
            r#"{"code":"VALIDATION_ERROR","message":"bad field"}"#,
            "VALIDATION_ERROR: bad field",
        ),
    ];
    for (status, body, expected) in cases {
        let server = TestServer::bind().await.unwrap();
        let client = ApiClient::new(&test_config(server.url(""), "t")).unwrap();
        let body = body.to_string();
        let listener = server.listener.clone();
        let captured = server.captured();
        tokio::spawn(async move {
            let _cap = handle_one_http(listener, captured, status, &body).await;
        });
        let err = client.health().await.expect_err("expected error");
        let status = err.status().unwrap_or(0);
        assert_eq!(err.to_string(), expected, "status {status}");
    }
}

#[tokio::test]
async fn unreachable_when_no_server() {
    let client = ApiClient::new(&no_token_config("http://127.0.0.1:9".to_string())).unwrap();
    let err = client.health().await.expect_err("expected unreachable");
    assert!(matches!(err, ApiError::Unreachable), "{err:?}");
}

#[tokio::test]
async fn audit_pagination_cap() {
    let server = TestServer::bind().await.unwrap();
    let client = ApiClient::new(&test_config(server.url(""), "t")).unwrap();
    let page = json!({
        "items": [
            {"event_id": "a1", "event_type": "X", "actor": "op", "action": "x", "decision": "ALLOW", "payload": {}, "timestamp": "2026-12-31T12:00:00Z", "prev_hash": "g", "hash": "h1"},
            {"event_id": "a2", "event_type": "Y", "actor": "op", "action": "y", "decision": "ALLOW", "payload": {}, "timestamp": "2026-12-31T12:00:01Z", "prev_hash": "h1", "hash": "h2"}
        ],
        "total": 2,
        "chain_valid": true
    });
    let listener = server.listener.clone();
    let captured = server.captured();
    tokio::spawn(async move {
        let _cap = handle_one_http(listener, captured, 200, &page.to_string()).await;
    });
    let payload = client.list_audit().await.expect("audit ok");
    assert_eq!(payload.items.len(), 2);
    assert!(!payload.truncated);
    let cap = server.captured.lock().unwrap().clone().unwrap();
    assert_eq!(cap.path, "/audit");
    let q = cap.query.as_deref().unwrap_or("");
    assert!(q.contains("limit=500"));
    assert!(q.contains("offset=0"));
}

#[tokio::test]
async fn websocket_event_stream_receives_events() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().unwrap().port();
    let (port_tx, mut port_rx) = tokio::sync::mpsc::unbounded_channel::<u16>();
    tokio::spawn(async move {
        port_tx.send(port).unwrap();
        let (stream, _) = listener.accept().await.expect("accept");
        let ws_stream = accept_async(stream).await.expect("ws accept");
        let (mut _ws_tx, mut ws_rx) = ws_stream.split();
        while let Some(Ok(msg)) = ws_rx.next().await {
            if matches!(msg, Message::Close(_)) {
                break;
            }
        }
    });
    let port = port_rx.recv().await.expect("port");

    let client =
        ApiClient::new(&test_config(format!("http://127.0.0.1:{port}"), "ws-token")).unwrap();
    let (app_tx, mut app_rx) =
        tokio::sync::mpsc::unbounded_channel::<kairos_tui::events::AppEvent>();

    let client_task = tokio::spawn(async move {
        client.run_event_stream("asmt_1".into(), 0, app_tx).await;
    });

    // Wait until the client has connected (it sends StreamConnected).
    let mut connected = false;
    while let Some(evt) = app_rx.recv().await {
        if matches!(
            &evt,
            kairos_tui::events::AppEvent::Api(inner)
                if matches!(
                    &**inner,
                    kairos_tui::events::ApiEvent::StreamConnected { .. }
                )
        ) {
            connected = true;
            break;
        }
    }
    client_task.abort();
    let _ = client_task.await;

    assert!(connected, "StreamConnected should be delivered");
}
