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
    pub wildcard_zones: Vec<String>,
    pub crawl: Option<CrawlLimits>,
}

/// Where a crawler may go on the job's only origin, and how far.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrawlLimits {
    pub schema_version: String,
    pub allowed_paths: Vec<String>,
    pub excluded_paths: Vec<String>,
    pub max_depth: u32,
    pub max_pages: u32,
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
pub struct FoundHost {
    pub schema_version: String,
    pub host: String,
    pub sources: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsAnswer {
    pub schema_version: String,
    pub host: String,
    pub status: String,
    pub ttl: Option<u32>,
    pub addresses: Vec<String>,
    pub aliases: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebAnswer {
    pub schema_version: String,
    pub origin: String,
    pub status_code: u16,
    pub title: Option<String>,
    pub web_server: Option<String>,
    pub content_type: Option<String>,
    pub location: Option<String>,
    pub technologies: Vec<String>,
}

/// A form on a page. Fields are names only, never values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageForm {
    pub schema_version: String,
    pub method: String,
    pub origin: String,
    pub path: String,
    pub fields: Vec<String>,
}

/// An address found by a crawler. Parameters are names only, never values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageAnswer {
    pub schema_version: String,
    pub origin: String,
    pub path: String,
    pub method: String,
    pub status_code: Option<u16>,
    pub parameters: Vec<String>,
    pub linked_from: Option<String>,
    pub too_deep: bool,
    pub forms: Vec<PageForm>,
}

/// One line of output. Exactly one of the four parts is set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub schema_version: String,
    pub line: usize,
    pub found: Option<FoundHost>,
    pub dns: Option<DnsAnswer>,
    pub web: Option<WebAnswer>,
    pub page: Option<PageAnswer>,
}

/// A random name made up by this runner, directly below `zone`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WildcardProbe {
    pub schema_version: String,
    pub zone: String,
    pub host: String,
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
    pub refused: u64,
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
    pub records: Vec<Record>,
    pub records_rejected: u64,
    pub wildcard_probes: Vec<WildcardProbe>,
    pub gateway_report: Option<GatewayReport>,
    pub detail: Option<String>,
}

pub fn version() -> String {
    "1.0".to_owned()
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
