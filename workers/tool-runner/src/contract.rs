//! Mirrors `contracts/runner.py`. The golden fixtures keep both sides in step.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Job {
    pub schema_version: String,
    pub tool_run_id: String,
    pub tool_id: String,
    pub inputs: Vec<String>,
    pub requests_per_second: u32,
    pub concurrency: u32,
    pub timeout_seconds: u64,
    pub max_output_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Outcome {
    Exited,
    TimedOut,
    OutputLimit,
    NotStarted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayReport {
    pub schema_version: String,
    pub grant_id: String,
    pub complete: bool,
    pub completed: u64,
    pub denied: u64,
    pub unresolved: u64,
    pub failed: u64,
    pub truncated: u64,
    pub unrecorded: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobResult {
    pub schema_version: String,
    pub tool_run_id: String,
    pub tool_version: String,
    pub image_digest: String,
    pub outcome: Outcome,
    pub exit_code: Option<i32>,
    pub started_at: String,
    pub finished_at: String,
    pub output_base64: String,
    pub output_sha256: String,
    pub gateway_report: Option<GatewayReport>,
    pub detail: Option<String>,
}

#[cfg(test)]
mod tests {
    use serde::de::DeserializeOwned;

    use super::*;

    fn round_trips<T: DeserializeOwned + Serialize>(golden: &str) {
        let expected: serde_json::Value = serde_json::from_str(golden).unwrap();
        let parsed: T = serde_json::from_str(golden).unwrap();
        assert_eq!(serde_json::to_value(&parsed).unwrap(), expected);
    }

    #[test]
    fn python_golden_fixtures_round_trip() {
        round_trips::<Job>(include_str!("../../../tests/fixtures/golden/tool_job.json"));
        round_trips::<JobResult>(include_str!(
            "../../../tests/fixtures/golden/tool_job_result.json"
        ));
    }
}
