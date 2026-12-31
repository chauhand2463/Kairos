//! Wire DTOs mirroring `contracts/` and `contracts/api_models.py`.
//!
//! Read models are tolerant of additive fields (no `deny_unknown_fields`), while
//! required identity fields stay required so a wrong endpoint is rejected as an
//! invalid response instead of silently rendering empty data.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

fn default_true() -> bool {
    true
}

fn default_http_method() -> String {
    "GET".to_string()
}

fn default_provider_timeout() -> f64 {
    60.0
}

fn default_provider_retries() -> u32 {
    2
}

fn default_limit() -> usize {
    100
}

fn default_version() -> String {
    "0.1.0".to_string()
}

// ---------------------------------------------------------------------------
// Health
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
pub struct SystemHealth {
    #[serde(default = "default_version")]
    pub service: String,
    pub status: String,
    pub database_ok: bool,
    pub object_store_ok: bool,
    pub egress_proxy_ok: bool,
    pub workflow_engine: String,
    #[serde(default)]
    pub audit_chain_valid: Option<bool>,
    #[serde(default)]
    pub tool_runner_online: Option<bool>,
    #[serde(default)]
    pub audit_event_count: u64,
    #[serde(default)]
    pub active_assessments: u64,
    #[serde(default = "default_version")]
    pub version: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ReadinessReport {
    pub status: String,
    pub ready: bool,
    #[serde(default)]
    pub checks: BTreeMap<String, bool>,
    #[serde(default = "default_version")]
    pub version: String,
}

// ---------------------------------------------------------------------------
// Assessments & rules
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
pub struct Assessment {
    pub assessment_id: String,
    pub name: String,
    pub state: String,
    pub engagement_id: String,
    pub created_at: String,
    pub updated_at: String,
    #[serde(default)]
    pub terminal_reason: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct EngagementTarget {
    pub origins: Vec<String>,
    pub allowed_paths: Vec<String>,
    #[serde(default)]
    pub excluded_paths: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AuthorizationGrant {
    pub approved: bool,
    pub approved_by: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct EngagementConstraints {
    #[serde(default = "default_rps")]
    pub max_requests_per_second: f64,
    #[serde(default = "default_concurrent")]
    pub max_concurrent_requests: u32,
    #[serde(default = "default_total_requests")]
    pub max_total_requests: u64,
    #[serde(default = "default_duration")]
    pub max_total_duration_seconds: u32,
    #[serde(default)]
    pub destructive_testing: bool,
    #[serde(default)]
    pub state_modification: bool,
    #[serde(default = "default_allowed_categories")]
    pub allowed_categories: Vec<String>,
    #[serde(default = "default_prohibited_categories")]
    pub prohibited_categories: Vec<String>,
}

fn default_rps() -> f64 {
    3.0
}
fn default_concurrent() -> u32 {
    5
}
fn default_total_requests() -> u64 {
    10_000
}
fn default_duration() -> u32 {
    3600
}
fn default_allowed_categories() -> Vec<String> {
    vec![
        "reconnaissance".into(),
        "authorization".into(),
        "injection".into(),
        "access_control".into(),
    ]
}
fn default_prohibited_categories() -> Vec<String> {
    vec!["denial_of_service".into(), "persistence".into()]
}

impl Default for EngagementConstraints {
    fn default() -> Self {
        Self {
            max_requests_per_second: default_rps(),
            max_concurrent_requests: default_concurrent(),
            max_total_requests: default_total_requests(),
            max_total_duration_seconds: default_duration(),
            destructive_testing: false,
            state_modification: false,
            allowed_categories: default_allowed_categories(),
            prohibited_categories: default_prohibited_categories(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct DiscoveryScope {
    #[serde(default)]
    pub root_domains: Vec<String>,
    #[serde(default)]
    pub excluded_hosts: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EngagementRules {
    pub engagement_id: String,
    pub target: EngagementTarget,
    pub authorization: AuthorizationGrant,
    pub constraints: EngagementConstraints,
    #[serde(default)]
    pub allowed_action_types: Vec<String>,
    #[serde(default = "default_permitted_profiles")]
    pub permitted_profiles: Vec<String>,
    #[serde(default)]
    pub allow_wildcard_origins: bool,
    #[serde(default)]
    pub allow_private_ranges: bool,
    #[serde(default)]
    pub allowed_private_cidrs: Vec<String>,
    #[serde(default = "default_scan_profile")]
    pub scan_profile: String,
    #[serde(default)]
    pub allow_weaponized: bool,
    #[serde(default)]
    pub discovery: Option<DiscoveryScope>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub program_name: String,
    #[serde(default)]
    pub authorization_source: String,
    #[serde(default)]
    pub program_policy_reference: Option<String>,
    #[serde(default)]
    pub evidence_of_authorization: Option<String>,
    #[serde(default = "default_engagement_type")]
    pub engagement_type: String,
}

fn default_permitted_profiles() -> Vec<String> {
    vec!["anonymous".into()]
}
fn default_scan_profile() -> String {
    "PASSIVE".into()
}
fn default_engagement_type() -> String {
    "LAB".into()
}

#[derive(Debug, Clone, Deserialize)]
pub struct ScopeEntry {
    pub scope_id: String,
    pub assessment_id: String,
    pub origin: String,
    pub path: String,
    #[serde(default)]
    pub methods: Vec<String>,
    #[serde(default)]
    pub excluded: bool,
    #[serde(default)]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AuthProfile {
    pub profile_id: String,
    pub assessment_id: String,
    pub name: String,
    pub role: String,
    pub login_type: String,
    #[serde(default)]
    pub username_secret_ref: Option<String>,
    #[serde(default)]
    pub password_secret_ref: Option<String>,
    #[serde(default)]
    pub login_url: Option<String>,
    #[serde(default)]
    pub session_probe_path: Option<String>,
    #[serde(default)]
    pub login_method: String,
    #[serde(default)]
    pub username_field: Option<String>,
    #[serde(default)]
    pub password_field: Option<String>,
    #[serde(default)]
    pub success_statuses: Vec<u16>,
    #[serde(default)]
    pub session_token_source: String,
    #[serde(default)]
    pub session_token_name: Option<String>,
    #[serde(default)]
    pub session_header: Option<String>,
    #[serde(default)]
    pub session_header_template: Option<String>,
    #[serde(default)]
    pub session_secret_ref: Option<String>,
    #[serde(default)]
    pub probe_method: String,
    #[serde(default)]
    pub probe_expected_statuses: Vec<u16>,
    #[serde(default)]
    pub identity_json_path: Option<String>,
    #[serde(default)]
    pub identity_secret_ref: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AuthenticationResult {
    pub assessment_id: String,
    pub profile_id: String,
    pub status: String,
    #[serde(default)]
    pub session_secret_ref: Option<String>,
    #[serde(default)]
    pub evidence_ids: Vec<String>,
    #[serde(default)]
    pub error_code: Option<String>,
    #[serde(default)]
    pub probe_status: Option<u16>,
    #[serde(default)]
    pub observed_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Task {
    pub task_id: String,
    pub assessment_id: String,
    pub status: String,
    pub objective: String,
    #[serde(default)]
    pub skill_ref: Option<String>,
    #[serde(default)]
    pub auth_profile_id: String,
    #[serde(default)]
    pub risk_level: String,
    #[serde(default)]
    pub dependencies: Vec<String>,
    #[serde(default)]
    pub max_iterations: u32,
    #[serde(default)]
    pub max_runtime_seconds: u32,
    #[serde(default)]
    pub expected_evidence: Vec<String>,
    #[serde(default)]
    pub error_code: Option<String>,
    #[serde(default)]
    pub limitation: Option<String>,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub updated_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ExecutionResult {
    pub execution_id: String,
    #[serde(default)]
    pub action_id: String,
    #[serde(default)]
    pub assessment_id: String,
    #[serde(default)]
    pub task_id: String,
    pub status: String,
    #[serde(default)]
    pub error_code: Option<String>,
    #[serde(default)]
    pub started_at: String,
    #[serde(default)]
    pub finished_at: String,
    #[serde(default)]
    pub http_status: Option<u16>,
    #[serde(default)]
    pub request_ref: Option<String>,
    #[serde(default)]
    pub response_ref: Option<String>,
    #[serde(default)]
    pub evidence_refs: Vec<String>,
    #[serde(default)]
    pub worker_id: String,
    #[serde(default)]
    pub metadata: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EvidenceTarget {
    pub url: String,
    #[serde(default = "default_http_method")]
    pub method: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EvidenceContext {
    pub auth_profile: String,
    #[serde(default)]
    pub skill_id: Option<String>,
    #[serde(default)]
    pub skill_version: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EvidenceArtifacts {
    pub request_ref: String,
    #[serde(default)]
    pub response_ref: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EvidenceIntegrity {
    #[serde(default = "default_sha256")]
    pub algorithm: String,
    pub request_hash: String,
    #[serde(default)]
    pub response_hash: Option<String>,
}

fn default_sha256() -> String {
    "sha256".into()
}

#[derive(Debug, Clone, Deserialize)]
pub struct Evidence {
    pub evidence_id: String,
    pub assessment_id: String,
    pub task_id: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub target: EvidenceTarget,
    pub context: EvidenceContext,
    pub artifacts: EvidenceArtifacts,
    pub integrity: EvidenceIntegrity,
    pub observed_at: String,
    #[serde(default)]
    pub redacted_ref: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PreflightCheck {
    pub name: String,
    pub passed: bool,
    pub detail: String,
    #[serde(default)]
    pub error_code: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PreflightReport {
    pub assessment_id: String,
    pub passed: bool,
    #[serde(default)]
    pub checks: Vec<PreflightCheck>,
    pub checked_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AssessmentSummary {
    pub assessment: Assessment,
    #[serde(default)]
    pub origins: Vec<String>,
    #[serde(default)]
    pub paused: bool,
    #[serde(default)]
    pub task_count: u64,
    #[serde(default)]
    pub evidence_count: u64,
    #[serde(default)]
    pub finding_count: u64,
    #[serde(default)]
    pub requests_used: u64,
    #[serde(default = "default_max_requests")]
    pub max_total_requests: u64,
}

fn default_max_requests() -> u64 {
    10_000
}

#[derive(Debug, Clone, Deserialize)]
pub struct AssessmentDetail {
    pub assessment: Assessment,
    pub rules: EngagementRules,
    #[serde(default)]
    pub scope_entries: Vec<ScopeEntry>,
    #[serde(default)]
    pub auth_profiles: Vec<AuthProfile>,
    #[serde(default)]
    pub auth_sessions: Vec<AuthenticationResult>,
    #[serde(default)]
    pub tasks: Vec<Task>,
    #[serde(default)]
    pub executions: Vec<ExecutionResult>,
    #[serde(default)]
    pub evidence: Vec<Evidence>,
    #[serde(default)]
    pub preflight: Option<PreflightReport>,
    #[serde(default)]
    pub paused: bool,
    #[serde(default)]
    pub requests_used: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AssessmentListResponse {
    #[serde(default)]
    pub items: Vec<AssessmentSummary>,
    #[serde(default)]
    pub total: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TaskListResponse {
    #[serde(default)]
    pub items: Vec<Task>,
    #[serde(default)]
    pub total: u64,
}

// ---------------------------------------------------------------------------
// Recon / ASM / inventory
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
pub struct Asset {
    pub asset_id: String,
    #[serde(default)]
    pub engagement_id: String,
    pub kind: String,
    pub canonical_key: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub scope_status: String,
    #[serde(default)]
    pub first_seen_at: String,
    #[serde(default)]
    pub last_seen_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WebEndpoint {
    pub endpoint_id: String,
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub origin: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub parameters: Vec<String>,
    #[serde(default)]
    pub status_code: Option<u16>,
    #[serde(default)]
    pub scope_status: String,
    #[serde(default)]
    pub first_seen_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct InventoryRoute {
    pub method: String,
    pub path_template: String,
    #[serde(default)]
    pub observed_url: String,
    #[serde(default)]
    pub evidence_ref: Option<String>,
    #[serde(default)]
    pub first_seen_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct InventoryParameter {
    pub route_method: String,
    pub route_path_template: String,
    pub name: String,
    pub location: String,
    #[serde(default)]
    pub observed_type: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub owning_profile: String,
    #[serde(default)]
    pub evidence_ref: Option<String>,
    #[serde(default)]
    pub first_seen_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct InventoryForm {
    pub method: String,
    #[serde(default)]
    pub action_url: String,
    #[serde(default)]
    pub path_template: String,
    #[serde(default)]
    pub field_names: Vec<String>,
    #[serde(default)]
    pub owning_profile: String,
    #[serde(default)]
    pub evidence_ref: Option<String>,
    #[serde(default)]
    pub first_seen_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct InventoryObject {
    pub object_type: String,
    pub object_value: String,
    #[serde(default)]
    pub owning_profile: String,
    #[serde(default)]
    pub evidence_ref: Option<String>,
    #[serde(default)]
    pub created_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct InventorySnapshot {
    pub assessment_id: String,
    #[serde(default)]
    pub routes: Vec<InventoryRoute>,
    #[serde(default)]
    pub parameters: Vec<InventoryParameter>,
    #[serde(default)]
    pub forms: Vec<InventoryForm>,
    #[serde(default)]
    pub objects: Vec<InventoryObject>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AssetCount {
    pub kind: String,
    pub state: String,
    pub scope_status: String,
    pub count: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MappingRun {
    pub tool_run_id: String,
    pub status: String,
    #[serde(default)]
    pub input_count: u64,
    #[serde(default)]
    pub requested_at: String,
    #[serde(default)]
    pub claimed_at: Option<String>,
    #[serde(default)]
    pub run: Option<Value>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MappingStage {
    pub tool_id: String,
    pub status: String,
    #[serde(default)]
    pub objective: Option<String>,
    #[serde(default)]
    pub limitation: Option<String>,
    #[serde(default)]
    pub runs: Vec<MappingRun>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MappingSnapshot {
    pub assessment_id: String,
    pub status: String,
    #[serde(default)]
    pub stages: Vec<MappingStage>,
    #[serde(default)]
    pub assets: Vec<AssetCount>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct CveFacts {
    pub cve_id: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub cvss_score: Option<f64>,
    #[serde(default)]
    pub cvss_version: Option<String>,
    #[serde(default)]
    pub verification_level: String,
    #[serde(default)]
    pub known_exploited_since: Option<String>,
    #[serde(default)]
    pub disputed: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PossibleCve {
    pub facts: CveFacts,
    #[serde(default)]
    pub requires: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TechnologyCves {
    pub technology: String,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub origins: Vec<String>,
    pub status: String,
    #[serde(default)]
    pub version_is_partial: bool,
    #[serde(default)]
    pub cves: Vec<PossibleCve>,
    #[serde(default)]
    pub total: u64,
    #[serde(default)]
    pub without_versions: u64,
    #[serde(default)]
    pub list_updated_at: Option<String>,
    #[serde(default)]
    pub list_is_old: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PossibleCveResponse {
    pub assessment_id: String,
    #[serde(default)]
    pub items: Vec<TechnologyCves>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AssetListResponse {
    #[serde(default)]
    pub items: Vec<Asset>,
    #[serde(default)]
    pub total: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EndpointListResponse {
    #[serde(default)]
    pub items: Vec<WebEndpoint>,
    #[serde(default)]
    pub total: u64,
}

// ---------------------------------------------------------------------------
// Findings, evidence views, reports, replay
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
pub struct FindingClassification {
    pub cwe: String,
    pub owasp_category: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FindingSeverity {
    pub rating: String,
    #[serde(default)]
    pub cvss_version: Option<String>,
    #[serde(default)]
    pub score: Option<f64>,
    pub rationale: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FindingConfidence {
    pub status: String,
    #[serde(default)]
    pub score: Option<f64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FindingAffected {
    pub url: String,
    #[serde(default = "default_http_method")]
    pub method: String,
    #[serde(default)]
    pub parameter: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FindingProof {
    #[serde(default)]
    pub evidence_refs: Vec<String>,
    #[serde(default)]
    pub reproduction_steps: Vec<String>,
    #[serde(default)]
    pub verified: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FindingRemediation {
    pub summary: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Finding {
    pub finding_id: String,
    pub assessment_id: String,
    pub title: String,
    pub classification: FindingClassification,
    pub severity: FindingSeverity,
    pub confidence: FindingConfidence,
    pub affected: FindingAffected,
    pub proof: FindingProof,
    pub remediation: FindingRemediation,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Hypothesis {
    pub hypothesis_id: String,
    pub assessment_id: String,
    pub task_id: String,
    pub statement: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub evidence_refs: Vec<String>,
    #[serde(default)]
    pub skill_ref: Option<String>,
    #[serde(default)]
    pub created_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FindingListResponse {
    #[serde(default)]
    pub items: Vec<Finding>,
    #[serde(default)]
    pub total: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EvidenceListResponse {
    #[serde(default)]
    pub items: Vec<Evidence>,
    #[serde(default)]
    pub total: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EvidenceView {
    pub evidence: Evidence,
    #[serde(default)]
    pub redacted_request_preview: Option<String>,
    #[serde(default)]
    pub redacted_response_preview: Option<String>,
    #[serde(default)]
    pub integrity_verified: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ReportArtifact {
    pub report_id: String,
    pub assessment_id: String,
    pub format: String,
    #[serde(default)]
    pub object_ref: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub version: u32,
    #[serde(default)]
    pub created_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ReportArtifactListResponse {
    #[serde(default)]
    pub items: Vec<ReportArtifact>,
    #[serde(default)]
    pub total: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ReportContent {
    pub artifact: ReportArtifact,
    #[serde(default)]
    pub content_type: String,
    #[serde(default)]
    pub content: String,
    #[serde(default)]
    pub content_encoding: String,
    #[serde(default)]
    pub integrity_verified: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ReportLimitation {
    pub code: String,
    pub message: String,
    #[serde(default)]
    pub task_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ReplayEvidence {
    pub evidence: Evidence,
    #[serde(default)]
    pub integrity_verified: bool,
    #[serde(default)]
    pub deciding_response: bool,
    #[serde(default)]
    pub request_preview: String,
    #[serde(default)]
    pub response_preview: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ValidationResult {
    pub candidate_id: String,
    pub validator: String,
    #[serde(default)]
    pub checks: BTreeMap<String, bool>,
    #[serde(default)]
    pub markers_matched: Vec<String>,
    #[serde(default)]
    pub evidence_refs: Vec<String>,
    pub verdict: String,
    #[serde(default)]
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ReplaySupportingFile {
    pub kind: String,
    #[serde(default)]
    pub object_ref: String,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub size_bytes: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FindingReplay {
    pub finding: Finding,
    pub assessment_id: String,
    #[serde(default)]
    pub generated_at: String,
    pub assessment_state: String,
    #[serde(default)]
    pub skill_ref: Option<String>,
    #[serde(default)]
    pub skill_id: Option<String>,
    #[serde(default)]
    pub skill_version: Option<String>,
    #[serde(default)]
    pub agent_role: Option<String>,
    #[serde(default)]
    pub model_profile: Option<String>,
    #[serde(default)]
    pub model_id: Option<String>,
    #[serde(default)]
    pub task: Option<Task>,
    #[serde(default)]
    pub hypothesis: Option<Hypothesis>,
    #[serde(default)]
    pub exchanges: Vec<ReplayEvidence>,
    #[serde(default)]
    pub validations: Vec<ValidationResult>,
    #[serde(default)]
    pub supporting_files: Vec<ReplaySupportingFile>,
    #[serde(default)]
    pub audit_events: Vec<AuditEvent>,
    #[serde(default)]
    pub limitations: Vec<ReportLimitation>,
}

// ---------------------------------------------------------------------------
// Audit & events
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
pub struct AuditEvent {
    pub event_id: String,
    #[serde(default)]
    pub assessment_id: Option<String>,
    pub event_type: String,
    pub actor: String,
    pub action: String,
    #[serde(default)]
    pub decision: Option<String>,
    #[serde(default)]
    pub policy_version: Option<String>,
    #[serde(default)]
    pub payload: BTreeMap<String, Value>,
    #[serde(default)]
    pub timestamp: String,
    #[serde(default)]
    pub prev_hash: String,
    #[serde(default)]
    pub hash: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AuditEventListResponse {
    #[serde(default)]
    pub items: Vec<AuditEvent>,
    #[serde(default)]
    pub total: u64,
    #[serde(default)]
    pub chain_valid: Option<bool>,
}

#[derive(Debug, Clone, Default)]
pub struct AuditPayload {
    pub items: Vec<AuditEvent>,
    pub total: u64,
    pub truncated: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AuditVerificationResult {
    pub valid: bool,
    #[serde(default)]
    pub total_events: u64,
    #[serde(default)]
    pub verified_events: u64,
    #[serde(default)]
    pub broken_event_id: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OutboxMessage {
    pub event_id: String,
    pub assessment_id: String,
    pub seq: u64,
    pub event_type: String,
    #[serde(default)]
    pub payload: BTreeMap<String, Value>,
    #[serde(default)]
    pub created_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EventPage {
    #[serde(default)]
    pub items: Vec<OutboxMessage>,
    #[serde(default)]
    pub next_seq: u64,
}

// ---------------------------------------------------------------------------
// Policy probe
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
pub struct ProbeActionIntent {
    #[serde(default)]
    pub action_id: String,
    #[serde(default)]
    pub action_type: String,
    #[serde(default)]
    pub purpose: String,
    #[serde(default)]
    pub risk_level: String,
    #[serde(default)]
    pub target: Option<Value>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PolicyDecision {
    pub decision_id: String,
    #[serde(default)]
    pub intent_id: String,
    #[serde(default)]
    pub assessment_id: String,
    pub decision: String,
    #[serde(default)]
    pub reasons: Vec<String>,
    #[serde(default)]
    pub policy_version: String,
    #[serde(default)]
    pub decided_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProbeResponse {
    #[serde(default)]
    pub intent: Option<ProbeActionIntent>,
    pub decision: PolicyDecision,
    #[serde(default)]
    pub execution: Option<Value>,
    #[serde(default)]
    pub evidence: Option<Evidence>,
}

// ---------------------------------------------------------------------------
// Proxy traffic
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
pub struct ProxyExchange {
    pub exchange_id: String,
    pub assessment_id: String,
    #[serde(default)]
    pub action_id: Option<String>,
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub status_code: Option<u16>,
    #[serde(default)]
    pub response_time_ms: Option<i64>,
    #[serde(default)]
    pub request_headers: BTreeMap<String, String>,
    #[serde(default)]
    pub request_body_b64: Option<String>,
    #[serde(default)]
    pub response_headers: BTreeMap<String, String>,
    #[serde(default)]
    pub response_body_b64: Option<String>,
    #[serde(default)]
    pub resolved_ips: Vec<String>,
    #[serde(default = "default_decision")]
    pub decision: String,
    #[serde(default)]
    pub error_code: Option<String>,
    #[serde(default)]
    pub created_at: String,
}

fn default_decision() -> String {
    "ALLOW".into()
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProxyTrafficList {
    #[serde(default)]
    pub items: Vec<ProxyExchange>,
    #[serde(default)]
    pub total: u64,
    #[serde(default = "default_limit")]
    pub limit: usize,
    #[serde(default)]
    pub offset: usize,
}

// ---------------------------------------------------------------------------
// Providers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ProviderPreset {
    #[serde(default)]
    pub preset_id: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub default_base_url: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ProviderProfile {
    #[serde(default)]
    pub provider_id: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub base_url: String,
    #[serde(default)]
    pub default_model: String,
    #[serde(default)]
    pub api_key_configured: bool,
    #[serde(default)]
    pub api_key_masked: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_provider_timeout")]
    pub timeout_seconds: f64,
    #[serde(default = "default_provider_retries")]
    pub max_retries: u32,
    #[serde(default = "default_true")]
    pub supports_json_mode: bool,
    #[serde(default)]
    pub available_models: Vec<String>,
    #[serde(default)]
    pub last_check_ok: Option<bool>,
    #[serde(default)]
    pub last_check_error: Option<String>,
    #[serde(default)]
    pub last_checked_at: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct RoutingConfig {
    #[serde(default)]
    pub default_provider_id: Option<String>,
    #[serde(default)]
    pub default_model_id: Option<String>,
    #[serde(default)]
    pub task_models: BTreeMap<String, Value>,
    #[serde(default)]
    pub explicit_fallbacks: Vec<Value>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ProvidersPayload {
    #[serde(default)]
    pub presets: Vec<ProviderPreset>,
    #[serde(default)]
    pub providers: Vec<ProviderProfile>,
    #[serde(default)]
    pub routing: RoutingConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProviderTestResult {
    #[serde(default)]
    pub ok: bool,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub latency_ms: u64,
    #[serde(default)]
    pub provider_id: String,
    #[serde(default)]
    pub model_id: String,
    #[serde(default)]
    pub models: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProviderDiscoverResult {
    #[serde(default)]
    pub provider_id: String,
    #[serde(default)]
    pub models: Vec<String>,
    #[serde(default)]
    pub count: usize,
}

// ---------------------------------------------------------------------------
// Request payloads
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct AuthProfileDraft {
    pub profile_id: String,
    pub name: String,
    pub role: String,
    pub login_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub login_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_probe_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    pub login_method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username_field: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password_field: Option<String>,
    pub success_statuses: Vec<u16>,
    pub session_token_source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_token_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_header: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_header_template: Option<String>,
    pub probe_method: String,
    pub probe_expected_statuses: Vec<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity_json_path: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CreateAssessmentRequest {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub engagement_id: Option<String>,
    pub target_origins: Vec<String>,
    pub allowed_paths: Vec<String>,
    pub excluded_paths: Vec<String>,
    pub approved_by: String,
    pub expires_at: String,
    pub allow_wildcard_origins: bool,
    pub allow_private_ranges: bool,
    pub allowed_private_cidrs: Vec<String>,
    pub constraints: EngagementConstraints,
    pub permitted_profiles: Vec<String>,
    pub auth_profiles: Vec<AuthProfileDraft>,
    pub scan_profile: String,
    pub allow_weaponized: bool,
    pub discovery: Option<DiscoveryScope>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    pub program_name: String,
    pub authorization_source: String,
    pub program_policy_reference: Option<String>,
    pub evidence_of_authorization: Option<String>,
    pub engagement_type: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProbeActionRequest {
    pub origin: String,
    pub path: String,
    pub method: String,
    pub auth_profile: String,
    pub risk_level: String,
    pub purpose: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct LifecycleRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScopeUpdateRequest {
    pub target: EngagementTarget,
    pub allow_wildcard_origins: bool,
    pub allow_private_ranges: bool,
    pub allowed_private_cidrs: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GenerateReportRequest {
    pub format: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_assessment_list_response() {
        let json = r#"{
            "items": [{
                "assessment": {
                    "assessment_id": "asmt_001", "name": "Aegis", "state": "AUTHORIZED",
                    "engagement_id": "eng_001",
                    "created_at": "2026-11-28T12:00:00Z", "updated_at": "2026-11-28T12:01:00Z",
                    "terminal_reason": null
                },
                "origins": ["http://aegis-shop:8000"], "paused": false,
                "task_count": 2, "evidence_count": 1, "finding_count": 0,
                "requests_used": 3, "max_total_requests": 100
            }],
            "total": 1
        }"#;
        let parsed: AssessmentListResponse = serde_json::from_str(json).unwrap();
        assert_eq!(parsed.total, 1);
        assert_eq!(parsed.items.len(), 1);
        assert_eq!(
            parsed.items.first().map(|i| i.assessment.name.as_str()),
            Some("Aegis")
        );
    }

    #[test]
    fn parses_finding_with_all_fields() {
        let json = r#"{
            "finding_id": "fnd_1", "assessment_id": "asmt_1", "title": "Reflected value",
            "classification": {"cwe": "CWE-79", "owasp_category": "A03:2021"},
            "severity": {"rating": "MEDIUM", "cvss_version": "4.0", "score": 5.3, "rationale": "r"},
            "confidence": {"status": "PROBABLE", "score": 65.0},
            "affected": {"url": "http://aegis-shop:8000/", "method": "GET", "parameter": null},
            "proof": {"evidence_refs": ["ev_1"], "reproduction_steps": [], "verified": false},
            "remediation": {"summary": "Encode"}
        }"#;
        let finding: Finding = serde_json::from_str(json).unwrap();
        assert_eq!(finding.classification.cwe, "CWE-79");
        assert_eq!(finding.severity.rating, "MEDIUM");
        assert!(!finding.proof.verified);
    }

    #[test]
    fn create_request_serializes_contract_field_names() {
        let request = CreateAssessmentRequest {
            name: "Lab".into(),
            engagement_id: None,
            target_origins: vec!["http://aegis-shop:8000".into()],
            allowed_paths: vec!["/".into()],
            excluded_paths: vec![],
            approved_by: "owner".into(),
            expires_at: "2026-12-31T00:00:00Z".into(),
            allow_wildcard_origins: false,
            allow_private_ranges: true,
            allowed_private_cidrs: vec!["172.23.0.0/16".into()],
            constraints: EngagementConstraints::default(),
            permitted_profiles: vec!["anonymous".into()],
            auth_profiles: vec![],
            scan_profile: "PASSIVE".into(),
            allow_weaponized: false,
            discovery: None,
            notes: None,
            program_name: String::new(),
            authorization_source: String::new(),
            program_policy_reference: None,
            evidence_of_authorization: None,
            engagement_type: "LAB".into(),
        };
        let value = serde_json::to_value(&request).unwrap();
        assert_eq!(value["target_origins"][0], "http://aegis-shop:8000");
        assert_eq!(
            value["constraints"]["allowed_categories"][0],
            "reconnaissance"
        );
        assert!(value.get("engagement_id").is_none());
        assert_eq!(value["scan_profile"], "PASSIVE");
    }

    #[test]
    fn provider_payload_defaults_are_safe() {
        let parsed: ProvidersPayload = serde_json::from_str("{}").unwrap();
        assert!(parsed.providers.is_empty());
        let profile: ProviderProfile = serde_json::from_str(r#"{"provider_id":"openai"}"#).unwrap();
        assert!(profile.enabled);
        assert_eq!(profile.max_retries, 2);
    }

    #[test]
    fn parses_event_page_and_health() {
        let page: EventPage = serde_json::from_str(
            r#"{"items":[{"event_id":"evt_1","assessment_id":"asmt_1","seq":3,
                "event_type":"STATE_CHANGED","payload":{},"created_at":"2026-01-01T00:00:00Z"}],
                "next_seq":3}"#,
        )
        .unwrap();
        assert_eq!(page.items.len(), 1);
        let health: SystemHealth = serde_json::from_str(
            r#"{"status":"ok","database_ok":true,"object_store_ok":true,
                "egress_proxy_ok":false,"workflow_engine":"local-durable-runner"}"#,
        )
        .unwrap();
        assert_eq!(health.audit_chain_valid, None);
        assert_eq!(health.tool_runner_online, None);
    }
}
