//! Shared fixtures and helpers for the integration tests.
#![allow(dead_code)]

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use kairos_tui::app::{App, EventsState, StreamState};
use kairos_tui::events::AppEvent;
use kairos_tui::models::{
    AssessmentDetail, AssessmentListResponse, AssetListResponse, AuditEvent,
    AuditEventListResponse, AuditPayload, EndpointListResponse, Evidence, EvidenceListResponse,
    Finding, FindingListResponse, InventorySnapshot, MappingSnapshot, OutboxMessage,
    PossibleCveResponse, ProvidersPayload, ProxyTrafficList, ReadinessReport,
    ReportArtifactListResponse, SystemHealth,
};
use kairos_tui::ui;
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

pub const SIZES: [(u16, u16); 5] = [(40, 12), (60, 20), (80, 24), (120, 40), (160, 50)];

pub fn from_json<T: DeserializeOwned>(value: Value) -> T {
    serde_json::from_value(value).expect("fixture JSON matches the model")
}

pub fn health() -> SystemHealth {
    from_json(json!({
        "service": "kairos-api",
        "status": "ok",
        "database_ok": true,
        "object_store_ok": true,
        "egress_proxy_ok": true,
        "workflow_engine": "temporal",
        "audit_event_count": 42,
        "active_assessments": 1,
        "version": "0.1.0"
    }))
}

pub fn readiness() -> ReadinessReport {
    from_json(json!({
        "status": "ready",
        "ready": true,
        "checks": {"database": true, "object_store": true, "workflow": true},
        "version": "0.1.0"
    }))
}

fn assessment(id: &str, name: &str, state: &str) -> Value {
    json!({
        "assessment_id": id,
        "name": name,
        "state": state,
        "engagement_id": "eng_1",
        "created_at": "2026-12-31T12:00:00Z",
        "updated_at": "2026-12-31T12:00:00Z",
        "terminal_reason": null
    })
}

pub fn assessments() -> AssessmentListResponse {
    from_json(json!({
        "items": [
            {
                "assessment": assessment("asmt_1", "Aegis Shop", "AUTHORIZED"),
                "origins": ["http://aegis-shop:8000"],
                "paused": false,
                "task_count": 2,
                "evidence_count": 1,
                "finding_count": 1,
                "requests_used": 42,
                "max_total_requests": 1000
            },
            {
                "assessment": assessment("asmt_2", "Lab crAPI", "COMPLETED"),
                "origins": ["http://crapi:8888"],
                "paused": false,
                "task_count": 4,
                "evidence_count": 3,
                "finding_count": 2,
                "requests_used": 120,
                "max_total_requests": 500
            }
        ],
        "total": 2
    }))
}

pub fn evidence_value(id: &str) -> Value {
    json!({
        "evidence_id": id,
        "assessment_id": "asmt_1",
        "task_id": "task_1",
        "type": "HTTP_EXCHANGE",
        "target": {
            "url": "http://aegis-shop:8000/api/products/1",
            "method": "GET"
        },
        "context": {"auth_profile": "anonymous"},
        "artifacts": {
            "request_ref": "obj://requests/req_1",
            "response_ref": "obj://responses/res_1"
        },
        "integrity": {"algorithm": "sha256", "request_hash": "abc123"},
        "observed_at": "2026-12-31T12:00:00Z"
    })
}

pub fn evidence() -> Evidence {
    from_json(evidence_value("ev_1"))
}

pub fn detail() -> AssessmentDetail {
    from_json(json!({
        "assessment": assessment("asmt_1", "Aegis Shop", "AUTHORIZED"),
        "rules": {
            "engagement_id": "eng_1",
            "target": {
                "origins": ["http://aegis-shop:8000"],
                "allowed_paths": ["/"],
                "excluded_paths": ["/admin"]
            },
            "authorization": {
                "approved": true,
                "approved_by": "security-owner",
                "expires_at": "2027-01-01T00:00:00Z"
            },
            "constraints": {
                "max_requests_per_second": 3.0,
                "max_concurrent_requests": 5,
                "max_total_requests": 1000,
                "max_total_duration_seconds": 3600,
                "destructive_testing": false,
                "state_modification": false,
                "allowed_categories": ["reconnaissance", "injection"],
                "prohibited_categories": ["denial_of_service"]
            },
            "allowed_action_types": ["HTTP_REQUEST", "PROBE"],
            "permitted_profiles": ["anonymous"],
            "allow_wildcard_origins": false,
            "allow_private_ranges": true,
            "allowed_private_cidrs": ["172.18.0.0/16"],
            "scan_profile": "PASSIVE",
            "allow_weaponized": false,
            "program_name": "Aegis Program",
            "authorization_source": "Aegis Security",
            "evidence_of_authorization": "SEC-1",
            "engagement_type": "LAB"
        },
        "scope_entries": [
            {
                "scope_id": "scope_1",
                "assessment_id": "asmt_1",
                "origin": "http://aegis-shop:8000",
                "path": "/",
                "methods": ["GET", "POST"],
                "excluded": false
            },
            {
                "scope_id": "scope_2",
                "assessment_id": "asmt_1",
                "origin": "http://aegis-shop:8000",
                "path": "/admin",
                "methods": ["GET"],
                "excluded": true,
                "notes": "excluded by program"
            }
        ],
        "auth_profiles": [
            {
                "profile_id": "anonymous",
                "assessment_id": "asmt_1",
                "name": "Anonymous",
                "role": "anonymous",
                "login_type": "none"
            }
        ],
        "auth_sessions": [
            {
                "assessment_id": "asmt_1",
                "profile_id": "anonymous",
                "status": "READY",
                "observed_at": "2026-12-31T12:00:00Z"
            }
        ],
        "tasks": [
            {
                "task_id": "task_1",
                "assessment_id": "asmt_1",
                "status": "COMPLETED",
                "objective": "Map product endpoints",
                "skill_ref": "skill.mapping.web",
                "auth_profile_id": "anonymous",
                "risk_level": "PASSIVE"
            }
        ],
        "executions": [
            {
                "execution_id": "exec_1",
                "action_id": "act_1",
                "assessment_id": "asmt_1",
                "task_id": "task_1",
                "status": "SUCCEEDED",
                "http_status": 200,
                "worker_id": "worker-1"
            }
        ],
        "evidence": [evidence_value("ev_1")],
        "preflight": {
            "assessment_id": "asmt_1",
            "passed": true,
            "checks": [
                {"name": "scope", "passed": true, "detail": "origin in scope"},
                {"name": "proxy", "passed": true, "detail": "egress proxy reachable"}
            ],
            "checked_at": "2026-12-31T12:00:00Z"
        },
        "paused": false,
        "requests_used": 42
    }))
}

pub fn mapping() -> MappingSnapshot {
    from_json(json!({
        "assessment_id": "asmt_1",
        "status": "COMPLETE",
        "stages": [
            {
                "tool_id": "mapping.web",
                "status": "COMPLETE",
                "objective": "Map the web surface",
                "runs": [
                    {
                        "tool_run_id": "run_1",
                        "status": "COMPLETE",
                        "input_count": 1,
                        "requested_at": "2026-12-31T12:00:00Z"
                    }
                ]
            }
        ],
        "assets": [
            {"kind": "host", "state": "ACTIVE", "scope_status": "IN_SCOPE", "count": 1}
        ]
    }))
}

pub fn assets() -> AssetListResponse {
    from_json(json!({
        "items": [
            {
                "asset_id": "asset_1",
                "engagement_id": "eng_1",
                "kind": "host",
                "canonical_key": "aegis-shop",
                "state": "ACTIVE",
                "scope_status": "IN_SCOPE"
            }
        ],
        "total": 1
    }))
}

pub fn endpoints() -> EndpointListResponse {
    from_json(json!({
        "items": [
            {
                "endpoint_id": "ep_1",
                "method": "GET",
                "origin": "http://aegis-shop:8000",
                "path": "/api/products",
                "source": "recon",
                "parameters": ["q"],
                "status_code": 200,
                "scope_status": "IN_SCOPE"
            }
        ],
        "total": 1
    }))
}

pub fn inventory() -> InventorySnapshot {
    from_json(json!({
        "assessment_id": "asmt_1",
        "routes": [
            {
                "method": "GET",
                "path_template": "/api/products",
                "observed_url": "http://aegis-shop:8000/api/products?id=1",
                "evidence_ref": "ev_1",
                "first_seen_at": "2026-12-31T12:00:00Z"
            }
        ],
        "parameters": [
            {
                "route_method": "GET",
                "route_path_template": "/api/products",
                "name": "id",
                "location": "query",
                "observed_type": "string",
                "source": "recon",
                "owning_profile": "anonymous",
                "evidence_ref": "ev_1",
                "first_seen_at": "2026-12-31T12:00:00Z"
            }
        ],
        "forms": [
            {
                "method": "POST",
                "action_url": "http://aegis-shop:8000/login",
                "path_template": "/login",
                "field_names": ["email", "password"],
                "owning_profile": "anonymous",
                "evidence_ref": "ev_1",
                "first_seen_at": "2026-12-31T12:00:00Z"
            }
        ],
        "objects": [
            {
                "object_type": "product",
                "object_value": "1",
                "owning_profile": "anonymous",
                "evidence_ref": "ev_1",
                "created_at": "2026-12-31T12:00:00Z"
            }
        ]
    }))
}

pub fn cves() -> PossibleCveResponse {
    from_json(json!({
        "assessment_id": "asmt_1",
        "items": [
            {
                "technology": "Node.js",
                "version": "18.0.0",
                "origins": ["http://aegis-shop:8000"],
                "status": "MATCHED",
                "cves": [
                    {
                        "facts": {
                            "cve_id": "CVE-2023-0001",
                            "description": "Example issue",
                            "severity": "HIGH",
                            "cvss_score": 7.5,
                            "verification_level": "LAB_VERIFIED"
                        },
                        "requires": ["http"]
                    }
                ],
                "total": 1
            }
        ]
    }))
}

pub fn finding_value(id: &str, title: &str, rating: &str) -> Value {
    json!({
        "finding_id": id,
        "assessment_id": "asmt_1",
        "title": title,
        "classification": {"cwe": "CWE-89", "owasp_category": "A03:2021"},
        "severity": {
            "rating": rating,
            "cvss_version": "3.1",
            "score": 8.1,
            "rationale": "High impact on product data"
        },
        "confidence": {"status": "Confirmed", "score": 0.95},
        "affected": {
            "url": "http://aegis-shop:8000/api/products",
            "method": "GET",
            "parameter": "q"
        },
        "proof": {
            "evidence_refs": ["ev_1"],
            "reproduction_steps": ["Send q=' OR 1=1"],
            "verified": true
        },
        "remediation": {"summary": "Use parameterized queries."}
    })
}

pub fn finding() -> Finding {
    from_json(finding_value(
        "find_1",
        "SQL injection in product search",
        "HIGH",
    ))
}

pub fn findings() -> FindingListResponse {
    from_json(json!({
        "items": [finding_value("find_1", "SQL injection in product search", "HIGH")],
        "total": 1
    }))
}

pub fn evidence_list() -> EvidenceListResponse {
    from_json(json!({
        "items": [evidence_value("ev_1")],
        "total": 1
    }))
}

pub fn outbox_events() -> Vec<OutboxMessage> {
    vec![
        from_json(json!({
            "event_id": "evt_1",
            "assessment_id": "asmt_1",
            "seq": 1,
            "event_type": "ASSESSMENT_CREATED",
            "payload": {"state": "AUTHORIZED"},
            "created_at": "2026-12-31T12:00:00Z"
        })),
        from_json(json!({
            "event_id": "evt_2",
            "assessment_id": "asmt_1",
            "seq": 2,
            "event_type": "TASK_UPDATED",
            "payload": {"task_id": "task_1", "status": "COMPLETED"},
            "created_at": "2026-12-31T12:00:05Z"
        })),
    ]
}

pub fn proxy() -> ProxyTrafficList {
    from_json(json!({
        "items": [
            {
                "exchange_id": "ex_1",
                "assessment_id": "asmt_1",
                "action_id": "act_1",
                "method": "GET",
                "url": "http://aegis-shop:8000/api/products",
                "status_code": 200,
                "response_time_ms": 12,
                "request_headers": {"Accept": "application/json"},
                "response_headers": {"Content-Type": "application/json"},
                "resolved_ips": ["172.18.0.5"],
                "decision": "ALLOW",
                "created_at": "2026-12-31T12:00:01Z"
            }
        ],
        "total": 1,
        "limit": 50,
        "offset": 0
    }))
}

pub fn reports() -> ReportArtifactListResponse {
    from_json(json!({
        "items": [
            {
                "report_id": "report_1",
                "assessment_id": "asmt_1",
                "format": "JSON",
                "object_ref": "obj://reports/report_1.json",
                "sha256": "abc123def456",
                "version": 1,
                "created_at": "2026-12-31T12:05:00Z"
            }
        ],
        "total": 1
    }))
}

pub fn audit_events() -> Vec<AuditEvent> {
    vec![
        from_json(json!({
            "event_id": "aud_1",
            "assessment_id": "asmt_1",
            "event_type": "ASSESSMENT_CREATED",
            "actor": "operator",
            "action": "assessments.create",
            "decision": "ALLOW",
            "payload": {"assessment_id": "asmt_1"},
            "timestamp": "2026-12-31T12:00:00Z",
            "prev_hash": "genesis",
            "hash": "abcdef0123456789abcdef"
        })),
        from_json(json!({
            "event_id": "aud_2",
            "assessment_id": "asmt_1",
            "event_type": "GATEWAY_RESULT",
            "actor": "tool-runner",
            "action": "gateway.result",
            "decision": "ALLOW",
            "payload": {"tool_id": "tool-web", "grant_id": "grant_1", "outcome": "OK"},
            "timestamp": "2026-12-31T12:00:03Z",
            "prev_hash": "abcdef0123456789abcdef",
            "hash": "1234567890abcdef1234"
        })),
    ]
}

pub fn audit_payload() -> AuditPayload {
    let items = audit_events();
    AuditPayload {
        total: items.len() as u64,
        items,
        truncated: false,
    }
}

pub fn audit_response() -> AuditEventListResponse {
    from_json(json!({
        "items": [{
            "event_id": "aud_1",
            "assessment_id": "asmt_1",
            "event_type": "ASSESSMENT_CREATED",
            "actor": "operator",
            "action": "assessments.create",
            "decision": "ALLOW",
            "payload": {"assessment_id": "asmt_1"},
            "timestamp": "2026-12-31T12:00:00Z",
            "prev_hash": "genesis",
            "hash": "abcdef0123456789abcdef"
        }],
        "total": 1,
        "chain_valid": true
    }))
}

pub fn providers() -> ProvidersPayload {
    from_json(json!({
        "presets": [
            {
                "preset_id": "openai_compatible",
                "display_name": "OpenAI-compatible",
                "kind": "openai_compatible",
                "default_base_url": "https://api.openai.com/v1"
            }
        ],
        "providers": [
            {
                "provider_id": "local_llm",
                "display_name": "Local OpenAI-compatible",
                "kind": "openai_compatible",
                "base_url": "http://llm:8080/v1",
                "default_model": "qwen2.5",
                "api_key_configured": true,
                "api_key_masked": "sk-***abcd",
                "enabled": true,
                "timeout_seconds": 60.0,
                "max_retries": 2,
                "supports_json_mode": true,
                "available_models": ["qwen2.5", "llama3"],
                "last_check_ok": true
            }
        ],
        "routing": {
            "default_provider_id": "local_llm",
            "default_model_id": "qwen2.5",
            "task_models": {},
            "explicit_fallbacks": []
        }
    }))
}

pub fn events_state() -> EventsState {
    let mut state = EventsState::default();
    for event in outbox_events() {
        state.last_seq = state.last_seq.max(event.seq);
        state.by_seq.insert(event.seq, event);
    }
    state.state = StreamState::Live;
    state
}

/// App populated with realistic data for every screen, without any network client.
pub fn sample_app() -> App {
    let mut app = App::for_test(false);
    app.selected_assessment = Some("asmt_1".to_string());
    app.dashboard.health.succeed(health());
    app.dashboard.readiness.succeed(readiness());
    app.assessments.resource.succeed(assessments());
    app.detail.resource.succeed(detail());
    app.detail.mapping.succeed(mapping());
    app.detail.assets.succeed(assets());
    app.detail.endpoints.succeed(endpoints());
    app.detail.inventory.succeed(inventory());
    app.detail.cves.succeed(cves());
    app.findings.resource.succeed(findings());
    app.evidence.resource.succeed(evidence_list());
    app.events = events_state();
    app.proxy.resource.succeed(proxy());
    app.reports.resource.succeed(reports());
    app.audit.resource.succeed(audit_payload());
    app.providers.resource.succeed(providers());
    app
}

pub fn render_text(app: &mut App, width: u16, height: u16, splash: bool) -> String {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("terminal");
    terminal
        .draw(|frame| {
            if splash {
                ui::render_splash(frame, app);
            } else {
                ui::render(frame, app);
            }
        })
        .expect("draw");
    let buffer = terminal.backend().buffer();
    let width = usize::from(width);
    let mut out = String::new();
    for row in buffer.content().chunks(width) {
        for cell in row {
            out.push_str(cell.symbol());
        }
        out.push('\n');
    }
    out
}

pub fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

pub fn press(app: &mut App, code: KeyCode) {
    app.handle_event(AppEvent::Input(crossterm::event::Event::Key(key(code))));
}

pub fn press_with(app: &mut App, code: KeyCode, modifiers: KeyModifiers) {
    app.handle_event(AppEvent::Input(crossterm::event::Event::Key(
        KeyEvent::new(code, modifiers),
    )));
}

pub fn type_str(app: &mut App, text: &str) {
    for ch in text.chars() {
        press(app, KeyCode::Char(ch));
    }
}
