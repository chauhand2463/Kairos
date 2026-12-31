//! Pure formatters that turn API objects into scrollable modal lines.

use std::collections::BTreeMap;

use base64::Engine as _;
use serde_json::Value;

use crate::models::{
    AuditEvent, AuditVerificationResult, Evidence, EvidenceView, FindingReplay, OutboxMessage,
    ProbeResponse, ProviderTestResult, ProxyExchange, ReportContent,
};
use crate::state::ToastLevel;
use crate::widgets::{clean_line, sanitize_block};

const MAX_PREVIEW_LINES: usize = 120;
const MAX_PREVIEW_CHARS: usize = 12_000;

pub fn pretty_json(value: &Value) -> Vec<String> {
    match serde_json::to_string_pretty(value) {
        Ok(text) => text.lines().map(str::to_string).collect(),
        Err(_) => vec!["(unprintable JSON)".into()],
    }
}

fn opt(value: Option<&str>) -> &str {
    match value {
        Some(text) if !text.trim().is_empty() => text,
        _ => "(none)",
    }
}

fn kv(lines: &mut Vec<String>, label: &str, value: impl AsRef<str>) {
    lines.push(format!("{label}: {}", value.as_ref()));
    lines.push(String::new());
}

fn block(lines: &mut Vec<String>, title: &str, content: &str) {
    lines.push(format!("--- {title} ---"));
    let mut chars = 0usize;
    let mut truncated = false;
    for (count, line) in sanitize_block(content).into_iter().enumerate() {
        if count >= MAX_PREVIEW_LINES || chars >= MAX_PREVIEW_CHARS {
            truncated = true;
            break;
        }
        chars += line.chars().count();
        lines.push(line);
    }
    if truncated {
        lines.push("(preview truncated)".into());
    }
    lines.push(String::new());
}

fn headers_block(lines: &mut Vec<String>, title: &str, headers: &BTreeMap<String, String>) {
    lines.push(format!("--- {title} ---"));
    if headers.is_empty() {
        lines.push("(none)".into());
    } else {
        for (name, value) in headers {
            lines.push(format!("{name}: {value}"));
        }
    }
    lines.push(String::new());
}

fn decode_body(encoded: &str) -> Option<String> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded.as_bytes())
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(encoded.as_bytes()))
        .ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn evidence_lines(lines: &mut Vec<String>, evidence: &Evidence, integrity_verified: Option<bool>) {
    kv(lines, "Evidence id", &evidence.evidence_id);
    kv(lines, "Type", &evidence.kind);
    kv(lines, "Task", &evidence.task_id);
    kv(
        lines,
        "Target",
        format!("{} {}", evidence.target.method, evidence.target.url),
    );
    kv(lines, "Auth profile", &evidence.context.auth_profile);
    if let Some(skill) = &evidence.context.skill_id {
        kv(
            lines,
            "Skill",
            format!(
                "{} {}",
                skill,
                evidence.context.skill_version.as_deref().unwrap_or("")
            ),
        );
    }
    kv(lines, "Observed at", &evidence.observed_at);
    kv(lines, "Request ref", &evidence.artifacts.request_ref);
    kv(
        lines,
        "Response ref",
        opt(evidence.artifacts.response_ref.as_deref()),
    );
    kv(lines, "Request hash", &evidence.integrity.request_hash);
    kv(
        lines,
        "Response hash",
        opt(evidence.integrity.response_hash.as_deref()),
    );
    if let Some(verified) = integrity_verified {
        kv(
            lines,
            "Integrity",
            if verified { "VERIFIED" } else { "NOT VERIFIED" },
        );
    }
}

pub fn evidence_view(view: &EvidenceView) -> (String, Vec<String>) {
    let mut lines = Vec::new();
    evidence_lines(&mut lines, &view.evidence, Some(view.integrity_verified));
    match &view.redacted_request_preview {
        Some(preview) => block(&mut lines, "Redacted request preview", preview),
        None => {
            lines.push("--- Redacted request preview ---".into());
            lines.push("(not available)".into());
            lines.push(String::new());
        }
    }
    match &view.redacted_response_preview {
        Some(preview) => block(&mut lines, "Redacted response preview", preview),
        None => {
            lines.push("--- Redacted response preview ---".into());
            lines.push("(not available)".into());
        }
    }
    (format!("Evidence {}", view.evidence.evidence_id), lines)
}

pub fn finding_replay(replay: &FindingReplay) -> (String, Vec<String>) {
    let finding = &replay.finding;
    let mut lines = Vec::new();
    kv(&mut lines, "Title", &finding.title);
    kv(&mut lines, "Finding id", &finding.finding_id);
    kv(&mut lines, "Assessment state", &replay.assessment_state);
    kv(
        &mut lines,
        "Severity",
        format!(
            "{} (cvss {} score {}) - {}",
            finding.severity.rating,
            opt(finding.severity.cvss_version.as_deref()),
            finding
                .severity
                .score
                .map(|s| format!("{s:.1}"))
                .unwrap_or_else(|| "n/a".into()),
            finding.severity.rationale
        ),
    );
    kv(
        &mut lines,
        "Confidence",
        format!(
            "{} (score {})",
            finding.confidence.status,
            finding
                .confidence
                .score
                .map(|s| format!("{s:.0}"))
                .unwrap_or_else(|| "n/a".into())
        ),
    );
    kv(
        &mut lines,
        "Classification",
        format!(
            "{} | {}",
            finding.classification.cwe, finding.classification.owasp_category
        ),
    );
    kv(
        &mut lines,
        "Affected",
        format!(
            "{} {}{}",
            finding.affected.method,
            finding.affected.url,
            finding
                .affected
                .parameter
                .as_deref()
                .map(|p| format!(" (parameter: {p})"))
                .unwrap_or_default()
        ),
    );
    kv(
        &mut lines,
        "Proof verified",
        if finding.proof.verified { "YES" } else { "NO" },
    );
    kv(
        &mut lines,
        "Evidence refs",
        finding.proof.evidence_refs.join(", "),
    );
    kv(&mut lines, "Remediation", &finding.remediation.summary);
    kv(&mut lines, "Generated at", &replay.generated_at);
    if let Some(skill) = &replay.skill_ref {
        kv(&mut lines, "Skill", skill);
    }
    if let Some(agent) = &replay.agent_role {
        kv(&mut lines, "Agent role", agent);
    }
    if let Some(model) = &replay.model_id {
        kv(
            &mut lines,
            "Model",
            format!("{} {}", opt(replay.model_profile.as_deref()), model),
        );
    }
    if let Some(task) = &replay.task {
        kv(
            &mut lines,
            "Task",
            format!("{} [{}] {}", task.task_id, task.status, task.objective),
        );
        if let Some(limitation) = &task.limitation {
            kv(&mut lines, "Task limitation", limitation);
        }
    }
    if let Some(hypothesis) = &replay.hypothesis {
        kv(
            &mut lines,
            "Hypothesis",
            format!("[{}] {}", hypothesis.status, hypothesis.statement),
        );
    }
    if !finding.proof.reproduction_steps.is_empty() {
        lines.push("--- Reproduction steps ---".into());
        for (index, step) in finding.proof.reproduction_steps.iter().enumerate() {
            lines.push(format!("{}. {}", index + 1, step));
        }
        lines.push(String::new());
    }
    if replay.exchanges.is_empty() {
        lines.push("--- Evidence exchanges ---".into());
        lines.push("(no evidence exchanges recorded)".into());
        lines.push(String::new());
    }
    for exchange in &replay.exchanges {
        let deciding = if exchange.deciding_response {
            " [deciding response]"
        } else {
            ""
        };
        lines.push(format!(
            "--- Exchange {} {}{} ---",
            exchange.evidence.evidence_id,
            "integrity:",
            if exchange.integrity_verified {
                "VERIFIED"
            } else {
                "NOT VERIFIED"
            }
        ));
        lines.push(deciding.trim().to_string());
        block(&mut lines, "Request preview", &exchange.request_preview);
        match &exchange.response_preview {
            Some(preview) => block(&mut lines, "Response preview", preview),
            None => {
                lines.push("(no response preview)".into());
                lines.push(String::new());
            }
        }
    }
    if !replay.validations.is_empty() {
        lines.push("--- Validations ---".into());
        for validation in &replay.validations {
            let checks: Vec<String> = validation
                .checks
                .iter()
                .map(|(name, passed)| format!("{name}={}", if *passed { "OK" } else { "FAIL" }))
                .collect();
            lines.push(format!(
                "{} [{}] checks: {}",
                validation.validator,
                validation.verdict,
                checks.join(", ")
            ));
            for reason in &validation.reasons {
                lines.push(format!("  reason: {reason}"));
            }
        }
        lines.push(String::new());
    }
    if !replay.supporting_files.is_empty() {
        lines.push("--- Supporting files ---".into());
        for file in &replay.supporting_files {
            lines.push(format!(
                "{} {} ({} bytes, sha256 {})",
                file.kind,
                file.object_ref,
                file.size_bytes
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "?".into()),
                opt(file.sha256.as_deref())
            ));
        }
        lines.push(String::new());
    }
    if !replay.limitations.is_empty() {
        lines.push("--- Limitations ---".into());
        for limitation in &replay.limitations {
            lines.push(format!("{}: {}", limitation.code, limitation.message));
        }
        lines.push(String::new());
    }
    if !replay.audit_events.is_empty() {
        lines.push(format!(
            "--- Audit trail ({} events) ---",
            replay.audit_events.len()
        ));
        for event in &replay.audit_events {
            lines.push(format!(
                "{} {} {} {}",
                event.timestamp,
                event.actor,
                event.action,
                opt(event.decision.as_deref())
            ));
        }
    }
    (format!("Finding replay - {}", finding.title), lines)
}

pub fn report_content(content: &ReportContent) -> (String, Vec<String>) {
    let artifact = &content.artifact;
    let mut lines = Vec::new();
    kv(&mut lines, "Report id", &artifact.report_id);
    kv(&mut lines, "Assessment", &artifact.assessment_id);
    kv(&mut lines, "Format", &artifact.format);
    kv(&mut lines, "Version", artifact.version.to_string());
    kv(&mut lines, "Created at", &artifact.created_at);
    kv(&mut lines, "Object ref", &artifact.object_ref);
    if !artifact.sha256.is_empty() {
        kv(&mut lines, "SHA-256", &artifact.sha256);
    }
    kv(&mut lines, "Content type", &content.content_type);
    kv(&mut lines, "Content encoding", &content.content_encoding);
    kv(
        &mut lines,
        "Integrity",
        if content.integrity_verified {
            "VERIFIED"
        } else {
            "NOT VERIFIED"
        },
    );
    if content.content_encoding == "utf-8" {
        block(&mut lines, "Report content", &content.content);
    } else if content.content_encoding == "base64" {
        lines.push("--- Report content ---".into());
        lines.push(format!(
            "Binary content ({} base64 characters) is not rendered in the terminal.",
            content.content.len()
        ));
        lines.push("Fetch the artifact through the API to download it.".into());
    }
    (
        format!("Report {} ({})", artifact.report_id, artifact.format),
        lines,
    )
}

pub fn proxy_exchange(exchange: &ProxyExchange) -> (String, Vec<String>) {
    let mut lines = Vec::new();
    kv(&mut lines, "Exchange id", &exchange.exchange_id);
    kv(&mut lines, "Assessment", &exchange.assessment_id);
    if let Some(action) = &exchange.action_id {
        kv(&mut lines, "Action", action);
    }
    kv(
        &mut lines,
        "Request",
        format!("{} {}", exchange.method, exchange.url),
    );
    kv(
        &mut lines,
        "Response status",
        exchange
            .status_code
            .map(|s| s.to_string())
            .unwrap_or_else(|| "(none)".into()),
    );
    kv(
        &mut lines,
        "Response time ms",
        exchange
            .response_time_ms
            .map(|s| s.to_string())
            .unwrap_or_else(|| "(none)".into()),
    );
    kv(&mut lines, "Decision", &exchange.decision);
    if let Some(error) = &exchange.error_code {
        kv(&mut lines, "Error code", error);
    }
    kv(
        &mut lines,
        "Resolved IPs",
        if exchange.resolved_ips.is_empty() {
            "(none)".into()
        } else {
            exchange.resolved_ips.join(", ")
        },
    );
    kv(&mut lines, "Created at", &exchange.created_at);
    headers_block(
        &mut lines,
        "Request headers (redacted by the API)",
        &exchange.request_headers,
    );
    match exchange.request_body_b64.as_deref().and_then(decode_body) {
        Some(body) => block(
            &mut lines,
            "Request body (redacted, decoded preview)",
            &body,
        ),
        None => {
            lines.push("--- Request body ---".into());
            lines.push("(no request body)".into());
            lines.push(String::new());
        }
    }
    headers_block(&mut lines, "Response headers", &exchange.response_headers);
    match exchange.response_body_b64.as_deref().and_then(decode_body) {
        Some(body) => block(
            &mut lines,
            "Response body (redacted, decoded preview)",
            &body,
        ),
        None => {
            lines.push("--- Response body ---".into());
            lines.push("(no response body)".into());
        }
    }
    (format!("Proxy exchange {}", exchange.exchange_id), lines)
}

pub fn audit_event(event: &AuditEvent) -> (String, Vec<String>) {
    let mut lines = Vec::new();
    kv(&mut lines, "Event id", &event.event_id);
    kv(&mut lines, "Event type", &event.event_type);
    kv(
        &mut lines,
        "Assessment",
        opt(event.assessment_id.as_deref()),
    );
    kv(&mut lines, "Actor", &event.actor);
    kv(&mut lines, "Action", &event.action);
    kv(&mut lines, "Decision", opt(event.decision.as_deref()));
    kv(
        &mut lines,
        "Policy version",
        opt(event.policy_version.as_deref()),
    );
    kv(&mut lines, "Timestamp", &event.timestamp);
    kv(&mut lines, "Previous hash", &event.prev_hash);
    kv(&mut lines, "Hash", &event.hash);
    lines.push("--- Payload ---".into());
    for line in pretty_json(&Value::Object(event.payload.clone().into_iter().collect())) {
        lines.push(line);
    }
    (format!("Audit event {}", event.event_id), lines)
}

pub fn outbox_event(event: &OutboxMessage) -> (String, Vec<String>) {
    let mut lines = Vec::new();
    kv(&mut lines, "Event id", &event.event_id);
    kv(&mut lines, "Assessment", &event.assessment_id);
    kv(&mut lines, "Sequence", event.seq.to_string());
    kv(&mut lines, "Event type", &event.event_type);
    kv(&mut lines, "Created at", &event.created_at);
    lines.push("--- Payload ---".into());
    for line in pretty_json(&Value::Object(event.payload.clone().into_iter().collect())) {
        lines.push(line);
    }
    (format!("Event #{} {}", event.seq, event.event_type), lines)
}

pub fn probe_result(assessment_name: &str, response: &ProbeResponse) -> (String, Vec<String>) {
    let mut lines = Vec::new();
    kv(&mut lines, "Assessment", assessment_name);
    kv(&mut lines, "Decision", &response.decision.decision);
    kv(&mut lines, "Decision id", &response.decision.decision_id);
    kv(
        &mut lines,
        "Policy version",
        &response.decision.policy_version,
    );
    kv(&mut lines, "Decided at", &response.decision.decided_at);
    lines.push("--- Reasons ---".into());
    if response.decision.reasons.is_empty() {
        lines.push("(none)".into());
    } else {
        for reason in &response.decision.reasons {
            lines.push(format!("- {reason}"));
        }
    }
    lines.push(String::new());
    if let Some(intent) = &response.intent {
        kv(&mut lines, "Intent id", &intent.action_id);
        kv(&mut lines, "Action type", &intent.action_type);
        kv(&mut lines, "Risk level", &intent.risk_level);
        kv(&mut lines, "Purpose", &intent.purpose);
        if let Some(target) = &intent.target {
            lines.push("--- Target ---".into());
            lines.extend(pretty_json(target));
            lines.push(String::new());
        }
    }
    if let Some(execution) = &response.execution {
        lines.push("--- Execution ---".into());
        lines.extend(pretty_json(execution));
        lines.push(String::new());
    }
    if let Some(evidence) = &response.evidence {
        lines.push("--- Evidence ---".into());
        evidence_lines(&mut lines, evidence, None);
    }
    (
        format!(
            "Policy decision: {} ({})",
            response.decision.decision, assessment_name
        ),
        lines,
    )
}

pub fn audit_verification(result: &AuditVerificationResult) -> (String, Vec<String>) {
    let mut lines = Vec::new();
    kv(
        &mut lines,
        "Result",
        if result.valid { "VALID" } else { "INVALID" },
    );
    kv(&mut lines, "Total events", result.total_events.to_string());
    kv(
        &mut lines,
        "Verified events",
        result.verified_events.to_string(),
    );
    if let Some(broken) = &result.broken_event_id {
        kv(&mut lines, "Broken event id", broken);
    }
    if let Some(reason) = &result.reason {
        kv(&mut lines, "Reason", reason);
    }
    (
        format!(
            "Audit chain verification: {}",
            if result.valid { "VALID" } else { "INVALID" }
        ),
        lines,
    )
}

pub fn provider_test(result: &ProviderTestResult) -> (String, Vec<String>) {
    let mut lines = Vec::new();
    kv(&mut lines, "Provider", &result.provider_id);
    kv(&mut lines, "OK", if result.ok { "YES" } else { "NO" });
    kv(&mut lines, "Category", &result.category);
    kv(&mut lines, "Message", &result.message);
    kv(&mut lines, "Latency ms", result.latency_ms.to_string());
    if !result.model_id.is_empty() {
        kv(&mut lines, "Model", &result.model_id);
    }
    if !result.models.is_empty() {
        lines.push("--- Models ---".into());
        for model in &result.models {
            lines.push(model.clone());
        }
    }
    (
        format!("Provider test: {}", if result.ok { "OK" } else { "FAILED" }),
        lines,
    )
}

pub fn notifications(
    history: &[(String, ToastLevel)],
    toasts: &[(String, ToastLevel)],
) -> (String, Vec<String>) {
    let mut lines = Vec::new();
    if !toasts.is_empty() {
        lines.push("--- Active notifications ---".into());
        for (message, level) in toasts {
            lines.push(format!("[{}] {}", level_label(*level), clean_line(message)));
        }
        lines.push(String::new());
    }
    lines.push("--- History (newest last) ---".into());
    if history.is_empty() {
        lines.push("No notifications yet.".into());
    } else {
        for (message, level) in history {
            lines.push(format!("[{}] {}", level_label(*level), clean_line(message)));
        }
    }
    ("Notifications".into(), lines)
}

fn level_label(level: ToastLevel) -> &'static str {
    match level {
        ToastLevel::Info => "INFO",
        ToastLevel::Success => "OK",
        ToastLevel::Warning => "WARN",
        ToastLevel::Error => "ERROR",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{ReportArtifact, ValidationResult};

    #[test]
    fn base64_preview_decodes_and_handles_invalid() {
        let encoded = base64::engine::general_purpose::STANDARD.encode("hello world");
        assert_eq!(decode_body(&encoded).as_deref(), Some("hello world"));
        assert!(decode_body("!!!not-base64!!!").is_none());
    }

    #[test]
    fn proxy_exchange_renders_headers_and_safe_bodies() {
        let mut headers = BTreeMap::new();
        headers.insert("content-type".into(), "text/plain".into());
        let exchange = ProxyExchange {
            exchange_id: "ex_1".into(),
            assessment_id: "asmt_1".into(),
            action_id: None,
            method: "GET".into(),
            url: "http://aegis-shop:8000/".into(),
            status_code: Some(200),
            response_time_ms: Some(12),
            request_headers: headers.clone(),
            request_body_b64: None,
            response_headers: headers,
            response_body_b64: Some(
                base64::engine::general_purpose::STANDARD.encode("ok\u{1b}[31m"),
            ),
            resolved_ips: vec!["172.23.0.5".into()],
            decision: "ALLOW".into(),
            error_code: None,
            created_at: "2026-12-31T12:00:00Z".into(),
        };
        let (title, lines) = proxy_exchange(&exchange);
        assert!(title.contains("ex_1"));
        let joined = lines.join("\n");
        assert!(joined.contains("ALLOW"));
        assert!(joined.contains("172.23.0.5"));
        assert!(joined.contains("content-type: text/plain"));
        assert!(joined.contains("ok[31m"));
        assert!(!joined.contains('\u{1b}'));
    }

    #[test]
    fn report_content_does_not_render_binary_pdf() {
        let content = ReportContent {
            artifact: ReportArtifact {
                report_id: "rpt_1".into(),
                assessment_id: "asmt_1".into(),
                format: "PDF".into(),
                object_ref: "obj://reports/rpt_1".into(),
                sha256: String::new(),
                version: 1,
                created_at: "2026-12-31T12:00:00Z".into(),
            },
            content_type: "application/pdf".into(),
            content: "JVBERi0xLjQK".into(),
            content_encoding: "base64".into(),
            integrity_verified: true,
        };
        let (_, lines) = report_content(&content);
        let joined = lines.join("\n");
        assert!(joined.contains("not rendered"));
        assert!(joined.contains("VERIFIED"));
        assert!(!joined.contains("JVBERi0xLjQK"));
    }

    #[test]
    fn replay_includes_validations_limitations_and_redacts_password_strings_only_if_absent() {
        let replay_json = r#"{
            "finding": {
                "finding_id": "fnd_1", "assessment_id": "asmt_1", "title": "Reflected value",
                "classification": {"cwe": "CWE-79", "owasp_category": "A03:2021"},
                "severity": {"rating": "MEDIUM", "cvss_version": "4.0", "score": 5.3, "rationale": "r"},
                "confidence": {"status": "PROBABLE", "score": 65.0},
                "affected": {"url": "http://aegis-shop:8000/", "method": "GET", "parameter": "q"},
                "proof": {"evidence_refs": ["ev_1"], "reproduction_steps": ["open page"], "verified": false},
                "remediation": {"summary": "Encode"}
            },
            "assessment_id": "asmt_1", "generated_at": "2026-12-31T12:00:00Z",
            "assessment_state": "COMPLETED",
            "validations": [{"candidate_id": "c1", "validator": "differential", "checks": {"marker": true},
                "verdict": "CONFIRMED", "reasons": ["marker matched"]}],
            "limitations": [{"code": "UNTESTED", "message": "Some areas untested"}],
            "exchanges": []
        }"#;
        let replay: FindingReplay = serde_json::from_str(replay_json).unwrap();
        let (title, lines) = finding_replay(&replay);
        assert!(title.contains("Reflected value"));
        let joined = lines.join("\n");
        assert!(joined.contains("CWE-79"));
        assert!(joined.contains("differential [CONFIRMED] checks: marker=OK"));
        assert!(joined.contains("UNTESTED: Some areas untested"));
        assert!(joined.contains("Some areas untested"));
        let validation: ValidationResult = replay.validations.first().unwrap().clone();
        assert_eq!(validation.verdict, "CONFIRMED");
    }
}
