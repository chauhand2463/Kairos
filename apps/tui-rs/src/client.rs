//! The only module that talks to the Application API. HTTP + WebSocket, no
//! platform service imports, and every error message is safe to display.

use std::time::Duration;

use futures_util::StreamExt;
use reqwest::{Client, Method, StatusCode};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tokio::sync::mpsc::UnboundedSender;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;

use crate::config::{Config, SecretToken};
use crate::error::ApiError;
use crate::events::{ApiEvent, AppEvent};
use crate::models::{
    AssessmentDetail, AssessmentListResponse, AssetListResponse, AuditEventListResponse,
    AuditPayload, AuditVerificationResult, CreateAssessmentRequest, EndpointListResponse,
    EventPage, EvidenceListResponse, EvidenceView, FindingListResponse, FindingReplay,
    GenerateReportRequest, InventorySnapshot, MappingSnapshot, OutboxMessage, PossibleCveResponse,
    ProbeActionRequest, ProbeResponse, ProviderDiscoverResult, ProviderProfile, ProviderTestResult,
    ProvidersPayload, ProxyExchange, ProxyTrafficList, ReadinessReport, ReportArtifact,
    ReportArtifactListResponse, ReportContent, RoutingConfig, ScopeUpdateRequest, SystemHealth,
};
use crate::validation::validate_id;

pub const AUDIT_PAGE_SIZE: usize = 500;
pub const MAX_AUDIT_EVENTS: usize = 5000;

/// Query filters for the proxy traffic list. `None` or empty means no filter.
#[derive(Debug, Clone, Default)]
pub struct ProxyQuery {
    pub limit: usize,
    pub offset: usize,
    pub assessment_id: Option<String>,
    pub method: Option<String>,
    pub status_code: Option<u16>,
    pub decision: Option<String>,
    pub search: Option<String>,
}

struct Fetched {
    status: u16,
    text: String,
}

#[derive(Clone)]
pub struct ApiClient {
    http: Client,
    base_url: String,
    token: SecretToken,
}

impl std::fmt::Debug for ApiClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiClient")
            .field("base_url", &self.base_url)
            .field("token", &self.token)
            .finish()
    }
}

/// Extract `code`/`message` (or FastAPI `detail`) from an error body without
/// keeping request data. Falls back to safe status-derived text.
pub fn parse_error_body(status: u16, text: &str) -> ApiError {
    let parsed: Option<Value> = serde_json::from_str(text).ok();
    let mut code = String::new();
    let mut message = String::new();
    if let Some(Value::Object(map)) = parsed {
        if let Some(Value::String(value)) = map.get("code") {
            code = value.chars().take(100).collect();
        }
        if let Some(Value::String(value)) = map.get("message") {
            message = value.chars().take(400).collect();
        } else if let Some(Value::String(value)) = map.get("detail") {
            message = value.chars().take(400).collect();
        }
    }
    ApiError::Http {
        status,
        code,
        message,
    }
}

fn transport_error(error: &reqwest::Error) -> ApiError {
    if error.is_timeout() {
        ApiError::Timeout
    } else if error.is_connect() {
        ApiError::Unreachable
    } else if error.is_decode() {
        ApiError::Transport("Decode".into())
    } else if error.is_body() {
        ApiError::Transport("Body".into())
    } else {
        ApiError::Transport("Request".into())
    }
}

fn decode<T: DeserializeOwned>(text: &str, model: &'static str) -> Result<T, ApiError> {
    serde_json::from_str(text).map_err(|_| ApiError::InvalidResponse(model))
}

fn segment(value: &str) -> Result<String, ApiError> {
    validate_id(value).map_err(|_| ApiError::InvalidResponse("identifier"))?;
    Ok(value.to_string())
}

impl ApiClient {
    pub fn new(config: &Config) -> Result<Self, ApiError> {
        let timeout = Duration::from_secs(config.timeout_secs);
        let mut headers = reqwest::header::HeaderMap::new();
        if !config.token.is_empty() {
            let value = format!("Bearer {}", config.token.expose());
            let header = HeaderValue::from_str(&value).map_err(|_| {
                ApiError::Config("API token contains characters not valid in a header".into())
            })?;
            headers.insert(reqwest::header::AUTHORIZATION, header);
        }
        let http = Client::builder()
            .timeout(timeout)
            .connect_timeout(Duration::from_secs(5.min(config.timeout_secs)))
            .default_headers(headers)
            .user_agent(concat!("kairos-tui/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|_| ApiError::Config("could not construct HTTP client".into()))?;
        Ok(Self {
            http,
            base_url: config.api_url.clone(),
            token: config.token.clone(),
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base_url, path)
    }

    async fn fetch(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&Value>,
    ) -> Result<Fetched, ApiError> {
        let mut request = self.http.request(method, self.url(path)).query(query);
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request.send().await.map_err(|e| transport_error(&e))?;
        let status = response.status().as_u16();
        let bytes = response.bytes().await.map_err(|e| transport_error(&e))?;
        let text = String::from_utf8_lossy(&bytes).into_owned();
        Ok(Fetched { status, text })
    }

    fn check(fetched: Fetched) -> Result<String, ApiError> {
        if fetched.status >= 400 {
            Err(parse_error_body(fetched.status, &fetched.text))
        } else {
            Ok(fetched.text)
        }
    }

    async fn get_text(&self, path: &str, query: &[(&str, String)]) -> Result<String, ApiError> {
        let fetched = self.fetch(Method::GET, path, query, None).await?;
        Self::check(fetched)
    }

    async fn get<T: DeserializeOwned>(
        &self,
        path: &str,
        query: &[(&str, String)],
        model: &'static str,
    ) -> Result<T, ApiError> {
        let text = self.get_text(path, query).await?;
        decode(&text, model)
    }

    async fn post<T: DeserializeOwned>(
        &self,
        path: &str,
        body: Option<&Value>,
        model: &'static str,
    ) -> Result<T, ApiError> {
        let fetched = self.fetch(Method::POST, path, &[], body).await?;
        let text = Self::check(fetched)?;
        decode(&text, model)
    }

    async fn put<T: DeserializeOwned>(
        &self,
        path: &str,
        body: &Value,
        model: &'static str,
    ) -> Result<T, ApiError> {
        let fetched = self.fetch(Method::PUT, path, &[], Some(body)).await?;
        let text = Self::check(fetched)?;
        decode(&text, model)
    }

    // ------------------------------------------------------------- health

    pub async fn health(&self) -> Result<SystemHealth, ApiError> {
        self.get("/health", &[], "SystemHealth").await
    }

    pub async fn readiness(&self) -> Result<ReadinessReport, ApiError> {
        // /readyz answers 503 with a valid body when not ready.
        let fetched = self.fetch(Method::GET, "/readyz", &[], None).await?;
        if fetched.status == 200 || fetched.status == 503 {
            decode(&fetched.text, "ReadinessReport")
        } else {
            Err(parse_error_body(fetched.status, &fetched.text))
        }
    }

    // -------------------------------------------------------- assessments

    pub async fn list_assessments(&self) -> Result<AssessmentListResponse, ApiError> {
        let query = vec![("limit", "200".to_string()), ("offset", "0".to_string())];
        self.get("/assessments", &query, "AssessmentListResponse")
            .await
    }

    pub async fn get_assessment(&self, assessment_id: &str) -> Result<AssessmentDetail, ApiError> {
        let id = segment(assessment_id)?;
        self.get(&format!("/assessments/{id}"), &[], "AssessmentDetail")
            .await
    }

    pub async fn create_assessment(
        &self,
        request: &CreateAssessmentRequest,
    ) -> Result<AssessmentDetail, ApiError> {
        let body = serde_json::to_value(request).map_err(|_| ApiError::InvalidJson)?;
        self.post("/assessments", Some(&body), "AssessmentDetail")
            .await
    }

    pub async fn start(&self, assessment_id: &str) -> Result<AssessmentDetail, ApiError> {
        let id = segment(assessment_id)?;
        self.post(
            &format!("/assessments/{id}/start"),
            None,
            "AssessmentDetail",
        )
        .await
    }

    pub async fn pause(&self, assessment_id: &str) -> Result<AssessmentDetail, ApiError> {
        let id = segment(assessment_id)?;
        let body = json!({});
        self.post(
            &format!("/assessments/{id}/pause"),
            Some(&body),
            "AssessmentDetail",
        )
        .await
    }

    pub async fn resume(&self, assessment_id: &str) -> Result<AssessmentDetail, ApiError> {
        let id = segment(assessment_id)?;
        let body = json!({});
        self.post(
            &format!("/assessments/{id}/resume"),
            Some(&body),
            "AssessmentDetail",
        )
        .await
    }

    pub async fn cancel(
        &self,
        assessment_id: &str,
        reason: &str,
    ) -> Result<AssessmentDetail, ApiError> {
        let id = segment(assessment_id)?;
        let body = json!({ "reason": reason });
        self.post(
            &format!("/assessments/{id}/cancel"),
            Some(&body),
            "AssessmentDetail",
        )
        .await
    }

    pub async fn revoke(
        &self,
        assessment_id: &str,
        reason: &str,
    ) -> Result<AssessmentDetail, ApiError> {
        let id = segment(assessment_id)?;
        let body = json!({ "reason": reason });
        self.post(
            &format!("/assessments/{id}/revoke"),
            Some(&body),
            "AssessmentDetail",
        )
        .await
    }

    pub async fn update_scope(
        &self,
        assessment_id: &str,
        request: &ScopeUpdateRequest,
    ) -> Result<AssessmentDetail, ApiError> {
        let id = segment(assessment_id)?;
        let body = serde_json::to_value(request).map_err(|_| ApiError::InvalidJson)?;
        self.put(
            &format!("/assessments/{id}/scope"),
            &body,
            "AssessmentDetail",
        )
        .await
    }

    pub async fn policy_check(
        &self,
        assessment_id: &str,
        request: &ProbeActionRequest,
    ) -> Result<ProbeResponse, ApiError> {
        let id = segment(assessment_id)?;
        let body = serde_json::to_value(request).map_err(|_| ApiError::InvalidJson)?;
        self.post(
            &format!("/assessments/{id}/policy-check"),
            Some(&body),
            "ProbeResponse",
        )
        .await
    }

    // --------------------------------------------------- recon & findings

    pub async fn get_inventory(&self, assessment_id: &str) -> Result<InventorySnapshot, ApiError> {
        let id = segment(assessment_id)?;
        self.get(
            &format!("/assessments/{id}/inventory"),
            &[],
            "InventorySnapshot",
        )
        .await
    }

    pub async fn get_mapping(&self, assessment_id: &str) -> Result<MappingSnapshot, ApiError> {
        let id = segment(assessment_id)?;
        self.get(
            &format!("/assessments/{id}/mapping"),
            &[],
            "MappingSnapshot",
        )
        .await
    }

    pub async fn list_assets(&self, assessment_id: &str) -> Result<AssetListResponse, ApiError> {
        let id = segment(assessment_id)?;
        let query = vec![("limit", "500".to_string()), ("offset", "0".to_string())];
        self.get(
            &format!("/assessments/{id}/assets"),
            &query,
            "AssetListResponse",
        )
        .await
    }

    pub async fn list_endpoints(
        &self,
        assessment_id: &str,
    ) -> Result<EndpointListResponse, ApiError> {
        let id = segment(assessment_id)?;
        let query = vec![("limit", "500".to_string()), ("offset", "0".to_string())];
        self.get(
            &format!("/assessments/{id}/endpoints"),
            &query,
            "EndpointListResponse",
        )
        .await
    }

    pub async fn list_possible_cves(
        &self,
        assessment_id: &str,
    ) -> Result<PossibleCveResponse, ApiError> {
        let id = segment(assessment_id)?;
        self.get(
            &format!("/assessments/{id}/possible-cves"),
            &[],
            "PossibleCveResponse",
        )
        .await
    }

    pub async fn list_findings(
        &self,
        assessment_id: &str,
    ) -> Result<FindingListResponse, ApiError> {
        let id = segment(assessment_id)?;
        self.get(
            &format!("/assessments/{id}/findings"),
            &[],
            "FindingListResponse",
        )
        .await
    }

    pub async fn list_evidence(
        &self,
        assessment_id: &str,
    ) -> Result<EvidenceListResponse, ApiError> {
        let id = segment(assessment_id)?;
        self.get(
            &format!("/assessments/{id}/evidence"),
            &[],
            "EvidenceListResponse",
        )
        .await
    }

    pub async fn get_evidence(&self, evidence_id: &str) -> Result<EvidenceView, ApiError> {
        let id = segment(evidence_id)?;
        self.get(&format!("/evidence/{id}"), &[], "EvidenceView")
            .await
    }

    pub async fn get_finding_replay(
        &self,
        assessment_id: &str,
        finding_id: &str,
    ) -> Result<FindingReplay, ApiError> {
        let assessment = segment(assessment_id)?;
        let finding = segment(finding_id)?;
        self.get(
            &format!("/assessments/{assessment}/findings/{finding}/replay"),
            &[],
            "FindingReplay",
        )
        .await
    }

    // -------------------------------------------------------------- reports

    pub async fn list_reports(
        &self,
        assessment_id: &str,
    ) -> Result<ReportArtifactListResponse, ApiError> {
        let id = segment(assessment_id)?;
        self.get(
            &format!("/assessments/{id}/reports"),
            &[],
            "ReportArtifactListResponse",
        )
        .await
    }

    pub async fn generate_report(
        &self,
        assessment_id: &str,
        request: &GenerateReportRequest,
    ) -> Result<ReportArtifact, ApiError> {
        let id = segment(assessment_id)?;
        let body = serde_json::to_value(request).map_err(|_| ApiError::InvalidJson)?;
        self.post(
            &format!("/assessments/{id}/reports"),
            Some(&body),
            "ReportArtifact",
        )
        .await
    }

    pub async fn get_report(
        &self,
        assessment_id: &str,
        report_id: &str,
    ) -> Result<ReportContent, ApiError> {
        let assessment = segment(assessment_id)?;
        let report = segment(report_id)?;
        self.get(
            &format!("/assessments/{assessment}/reports/{report}"),
            &[],
            "ReportContent",
        )
        .await
    }

    // ---------------------------------------------------------- audit & events

    /// Fetch up to `MAX_AUDIT_EVENTS` audit events in pages of `AUDIT_PAGE_SIZE`.
    pub async fn list_audit(&self) -> Result<AuditPayload, ApiError> {
        let mut items = Vec::new();
        let mut total: u64;
        let mut offset = 0usize;
        loop {
            let query = vec![
                ("limit", AUDIT_PAGE_SIZE.to_string()),
                ("offset", offset.to_string()),
            ];
            let page: AuditEventListResponse =
                self.get("/audit", &query, "AuditEventListResponse").await?;
            total = page.total;
            let received = page.items.len();
            items.extend(page.items);
            offset += received;
            if offset as u64 >= total || received == 0 || items.len() >= MAX_AUDIT_EVENTS {
                break;
            }
        }
        let truncated = (total as usize) > items.len();
        if items.len() > MAX_AUDIT_EVENTS {
            items.truncate(MAX_AUDIT_EVENTS);
        }
        Ok(AuditPayload {
            items,
            total,
            truncated,
        })
    }

    pub async fn verify_audit(&self) -> Result<AuditVerificationResult, ApiError> {
        self.post("/audit/verify", None, "AuditVerificationResult")
            .await
    }

    pub async fn list_events(
        &self,
        assessment_id: &str,
        since_seq: u64,
    ) -> Result<EventPage, ApiError> {
        let id = segment(assessment_id)?;
        let query = vec![("since_seq", since_seq.to_string())];
        self.get(&format!("/assessments/{id}/events"), &query, "EventPage")
            .await
    }

    // -------------------------------------------------------------- proxy

    pub async fn list_proxy_traffic(
        &self,
        query: &ProxyQuery,
    ) -> Result<ProxyTrafficList, ApiError> {
        let limit = if query.limit == 0 {
            100
        } else {
            query.limit.min(1000)
        };
        let mut params: Vec<(&str, String)> = vec![
            ("limit", limit.to_string()),
            ("offset", query.offset.to_string()),
        ];
        if let Some(value) = query.assessment_id.as_deref().filter(|v| !v.is_empty()) {
            params.push(("assessment_id", value.to_string()));
        }
        if let Some(value) = query.method.as_deref().filter(|v| !v.is_empty()) {
            params.push(("method", value.to_ascii_uppercase()));
        }
        if let Some(value) = query.status_code {
            params.push(("status_code", value.to_string()));
        }
        if let Some(value) = query.decision.as_deref().filter(|v| !v.is_empty()) {
            params.push(("decision", value.to_ascii_uppercase()));
        }
        if let Some(value) = query.search.as_deref().filter(|v| !v.is_empty()) {
            params.push(("search", value.to_string()));
        }
        self.get("/proxy/traffic", &params, "ProxyTrafficList")
            .await
    }

    pub async fn get_proxy_traffic(&self, exchange_id: &str) -> Result<ProxyExchange, ApiError> {
        let id = segment(exchange_id)?;
        self.get(&format!("/proxy/traffic/{id}"), &[], "ProxyExchange")
            .await
    }

    // ---------------------------------------------------------- providers

    pub async fn list_providers(&self) -> Result<ProvidersPayload, ApiError> {
        self.get("/providers", &[], "ProvidersPayload").await
    }

    pub async fn create_provider(&self, body: &Value) -> Result<ProviderProfile, ApiError> {
        self.post("/providers", Some(body), "ProviderProfile").await
    }

    pub async fn update_provider(
        &self,
        provider_id: &str,
        body: &Value,
    ) -> Result<ProviderProfile, ApiError> {
        let id = segment(provider_id)?;
        self.put(&format!("/providers/{id}"), body, "ProviderProfile")
            .await
    }

    pub async fn delete_provider(&self, provider_id: &str) -> Result<(), ApiError> {
        let id = segment(provider_id)?;
        let fetched = self
            .fetch(Method::DELETE, &format!("/providers/{id}"), &[], None)
            .await?;
        Self::check(fetched).map(|_| ())
    }

    pub async fn test_provider(&self, provider_id: &str) -> Result<ProviderTestResult, ApiError> {
        let id = segment(provider_id)?;
        self.post(&format!("/providers/{id}/test"), None, "ProviderTestResult")
            .await
    }

    pub async fn discover_provider_models(
        &self,
        provider_id: &str,
    ) -> Result<ProviderDiscoverResult, ApiError> {
        let id = segment(provider_id)?;
        self.post(
            &format!("/providers/{id}/discover"),
            None,
            "ProviderDiscoverResult",
        )
        .await
    }

    pub async fn update_provider_routing(&self, body: &Value) -> Result<RoutingConfig, ApiError> {
        self.put("/providers/routing/default", body, "RoutingConfig")
            .await
    }

    // --------------------------------------------------------- event stream

    fn websocket_base(&self) -> Option<String> {
        if let Some(rest) = self.base_url.strip_prefix("https://") {
            Some(format!("wss://{rest}"))
        } else {
            self.base_url
                .strip_prefix("http://")
                .map(|rest| format!("ws://{rest}"))
        }
    }

    /// Connect, replay the outbox, then stream live events. Reconnects until
    /// the receiver is dropped (task aborted or UI shut down).
    pub async fn run_event_stream(
        self,
        assessment_id: String,
        since_seq: u64,
        tx: UnboundedSender<AppEvent>,
    ) {
        let mut next_seq = since_seq;
        loop {
            if tx.is_closed() {
                return;
            }
            match self.stream_once(&assessment_id, next_seq, &tx).await {
                Ok(last_seq) => {
                    next_seq = last_seq.saturating_add(1);
                    let _ = send_api(
                        &tx,
                        ApiEvent::StreamError {
                            assessment_id: assessment_id.clone(),
                            message: "connection closed; reconnecting".into(),
                        },
                    );
                }
                Err(message) => {
                    let _ = send_api(
                        &tx,
                        ApiEvent::StreamError {
                            assessment_id: assessment_id.clone(),
                            message,
                        },
                    );
                }
            }
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
    }

    async fn stream_once(
        &self,
        assessment_id: &str,
        since_seq: u64,
        tx: &UnboundedSender<AppEvent>,
    ) -> Result<u64, String> {
        let Some(base) = self.websocket_base() else {
            return Err("base URL is not http(s)".into());
        };
        validate_id(assessment_id).map_err(|_| "invalid assessment id".to_string())?;
        let url = format!("{base}/assessments/{assessment_id}/events?since_seq={since_seq}");
        let mut request = url
            .as_str()
            .into_client_request()
            .map_err(|_| "invalid WebSocket URL".to_string())?;
        if !self.token.is_empty() {
            let header = HeaderValue::from_str(&format!("Bearer {}", self.token.expose()))
                .map_err(|_| "invalid API token header".to_string())?;
            request.headers_mut().insert("Authorization", header);
        }
        let (mut socket, _) = connect_async(request)
            .await
            .map_err(|_| "unable to connect event stream".to_string())?;
        let _ = send_api(
            tx,
            ApiEvent::StreamConnected {
                assessment_id: assessment_id.to_string(),
            },
        );
        let mut last_seq = since_seq.saturating_sub(1);
        while let Some(frame) = socket.next().await {
            match frame {
                Ok(Message::Text(text)) => {
                    let parsed: Result<OutboxMessage, _> = serde_json::from_str(text.as_str());
                    match parsed {
                        Ok(message) => {
                            if message.seq > last_seq {
                                last_seq = message.seq;
                            }
                            if send_api(tx, ApiEvent::StreamEvent(Box::new(message))).is_err() {
                                return Ok(last_seq);
                            }
                        }
                        Err(_) => {
                            let _ = send_api(
                                tx,
                                ApiEvent::StreamError {
                                    assessment_id: assessment_id.to_string(),
                                    message: "received an invalid event frame".into(),
                                },
                            );
                        }
                    }
                }
                Ok(Message::Close(_)) => return Ok(last_seq.max(since_seq)),
                Ok(_) => {}
                Err(_) => return Err("event stream interrupted".into()),
            }
        }
        Ok(last_seq.max(since_seq))
    }
}

fn send_api(tx: &UnboundedSender<AppEvent>, event: ApiEvent) -> Result<(), ()> {
    tx.send(AppEvent::Api(Box::new(event))).map_err(|_| ())
}

/// Convert a validated response status into a readable `u16` check helper.
pub fn is_success_status(status: StatusCode) -> bool {
    status.is_success()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_body_parses_code_and_message() {
        let error = parse_error_body(
            403,
            r#"{"code":"SCOPE_VIOLATION","message":"origin outside scope"}"#,
        );
        assert_eq!(error.to_string(), "SCOPE_VIOLATION: origin outside scope");
        let error = parse_error_body(422, r#"{"detail":"expires_at must be in the future"}"#);
        assert_eq!(
            error.to_string(),
            "VALIDATION_ERROR: expires_at must be in the future"
        );
        let error = parse_error_body(500, "not json");
        assert_eq!(error.to_string(), "API_ERROR: API returned 500");
        let error = parse_error_body(400, "");
        assert_eq!(error.to_string(), "BAD_REQUEST: API returned 400");
    }

    #[test]
    fn error_body_truncates_long_messages() {
        let long = "x".repeat(2000);
        let error = parse_error_body(400, &format!(r#"{{"code":"BAD","message":"{long}"}}"#));
        match error {
            ApiError::Http { message, .. } => assert_eq!(message.chars().count(), 400),
            other => panic!("unexpected error {other:?}"),
        }
    }

    #[test]
    fn decode_reports_model_name_on_wrong_shape() {
        let result: Result<SystemHealth, _> = decode("{}", "SystemHealth");
        assert!(matches!(
            result,
            Err(ApiError::InvalidResponse("SystemHealth"))
        ));
    }

    #[test]
    fn segment_rejects_path_traversal() {
        assert!(segment("asmt_1").is_ok());
        assert!(segment("../audit").is_err());
        assert!(segment("a/b").is_err());
        assert!(segment("").is_err());
    }

    #[test]
    fn success_status_helper() {
        assert!(is_success_status(StatusCode::NO_CONTENT));
        assert!(!is_success_status(StatusCode::INTERNAL_SERVER_ERROR));
    }
}
