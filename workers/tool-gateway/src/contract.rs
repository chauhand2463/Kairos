//! Mirrors `contracts/gateway.py`. The golden fixtures keep both sides in step.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Capability {
    PassiveSource,
    Dns,
    Web,
}

/// Unknown values fail to parse, so a new kind of decision is never an allow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Decision {
    Allow,
    Deny,
    NeedsApproval,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Outcome {
    Completed,
    Refused,
    Failed,
    Truncated,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionInfo {
    pub schema_version: String,
    pub grant_id: String,
    pub assessment_id: String,
    pub tool_id: String,
    pub capability: Capability,
    pub max_concurrent_requests: usize,
    pub expires_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsQuestion {
    pub schema_version: String,
    pub name: String,
    pub record_type: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebQuestion {
    pub schema_version: String,
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub resolved_ips: Vec<IpAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Question {
    pub schema_version: String,
    pub dns: Option<DnsQuestion>,
    pub web: Option<WebQuestion>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Verdict {
    pub schema_version: String,
    pub decision_id: String,
    pub decision: Decision,
    pub reasons: Vec<String>,
    pub wait_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExchangeResult {
    pub schema_version: String,
    pub decision_id: String,
    pub outcome: Outcome,
    pub http_status: Option<u16>,
    pub bytes_received: u64,
    pub connected_ip: Option<IpAddr>,
    pub tls_certificate_sha256: Option<String>,
    pub duration_ms: u64,
    pub detail: Option<String>,
}

pub fn version() -> String {
    "1.0".to_owned()
}

#[cfg(test)]
mod tests {
    use serde::de::DeserializeOwned;

    use super::*;

    fn round_trips<T: DeserializeOwned + Serialize>(golden: &str) -> T {
        let expected: serde_json::Value = serde_json::from_str(golden).unwrap();
        let parsed: T = serde_json::from_str(golden).unwrap();
        assert_eq!(serde_json::to_value(&parsed).unwrap(), expected);
        parsed
    }

    #[test]
    fn python_golden_fixtures_round_trip() {
        round_trips::<SessionInfo>(include_str!(
            "../../../tests/fixtures/golden/gateway_session.json"
        ));
        round_trips::<Question>(include_str!(
            "../../../tests/fixtures/golden/gateway_question.json"
        ));
        round_trips::<ExchangeResult>(include_str!(
            "../../../tests/fixtures/golden/gateway_result.json"
        ));
        let verdict: Verdict = round_trips(include_str!(
            "../../../tests/fixtures/golden/gateway_verdict.json"
        ));
        assert_eq!(verdict.decision, Decision::Allow);
    }

    #[test]
    fn an_unknown_decision_is_an_error() {
        assert!(serde_json::from_str::<Decision>("\"MAYBE\"").is_err());
    }
}
