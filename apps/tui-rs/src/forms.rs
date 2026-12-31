//! Pure form definitions, client-side validation, and request builders.
//! The server re-validates everything; these checks give immediate feedback.

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use serde_json::{Map, Value, json};

use crate::models::{
    AssessmentDetail, AuthProfileDraft, CreateAssessmentRequest, EngagementConstraints,
    EngagementTarget, GenerateReportRequest, ProbeActionRequest, ProviderPreset, ProviderProfile,
    ScopeUpdateRequest,
};
use crate::state::{Form, FormField};
use crate::validation::{
    normalize_origin, parse_statuses, proof_problems, split_list,
    validate_absolute_http_url_checked, validate_cidr, validate_discovery, validate_expiry_future,
    validate_header_name, validate_http_method, validate_id, validate_json_path, validate_origin,
    validate_parameter_name, validate_path, validate_token,
};

pub const SCAN_PROFILES: &[&str] = &["PASSIVE", "ACTIVE", "DEEP", "WEAPONIZED"];
pub const ENGAGEMENT_TYPES: &[&str] = &["LAB", "REAL_WORLD"];
pub const LOGIN_TYPES: &[&str] = &["UI_FORM", "API_JSON"];
pub const TOKEN_SOURCES: &[&str] = &["COOKIE", "HEADER", "JSON_BODY"];
pub const RISK_LEVELS: &[&str] = &["PASSIVE", "LOW", "CONTROLLED", "STATE_CHANGING"];
pub const REPORT_FORMATS: &[&str] = &["JSON", "MARKDOWN", "HTML", "PDF", "SARIF"];
pub const HTTP_METHODS: &[&str] = &["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"];

#[derive(Debug, Clone)]
pub enum FormPurpose {
    PolicyCheck { assessment_id: String },
    ScopeEdit { assessment_id: String },
    CancelAssessment { assessment_id: String, name: String },
    RevokeAssessment { assessment_id: String, name: String },
    ProviderCreate,
    ProviderEdit { provider_id: String },
    ReportGenerate { assessment_id: String },
}

impl FormPurpose {
    pub fn is_provider(&self) -> bool {
        matches!(self, Self::ProviderCreate | Self::ProviderEdit { .. })
    }
}

#[derive(Debug, Clone)]
pub struct CreateWizard {
    pub step: usize,
    pub forms: Vec<Form>,
    pub error: Option<String>,
    pub submitting: bool,
}

impl CreateWizard {
    pub fn new(now: DateTime<Utc>) -> Self {
        Self {
            step: 0,
            forms: create_forms(now),
            error: None,
            submitting: false,
        }
    }

    pub fn current_form(&self) -> Option<&Form> {
        self.forms.get(self.step)
    }

    pub fn current_form_mut(&mut self) -> Option<&mut Form> {
        let step = self.step;
        self.forms.get_mut(step)
    }
}

fn expiry_default(now: DateTime<Utc>) -> String {
    (now + Duration::hours(1)).to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// The three form steps of the create wizard: engagement, scope, auth profile.
pub fn create_forms(now: DateTime<Utc>) -> Vec<Form> {
    let step0 = Form::new(vec![
        FormField::text("name", "Assessment name", "").with_required(),
        FormField::choice(
            "engagement_type",
            "Engagement type",
            ENGAGEMENT_TYPES,
            "LAB",
        ),
        FormField::text("approved_by", "Approved by", "").with_required(),
        FormField::text(
            "expires_at",
            "Authorization expires at (RFC3339 UTC)",
            &expiry_default(now),
        )
        .with_required(),
        FormField::text("program_name", "Program name (REAL_WORLD)", ""),
        FormField::text("authorization_source", "Permission from (REAL_WORLD)", ""),
        FormField::text(
            "evidence_of_authorization",
            "Proof reference or link (REAL_WORLD)",
            "",
        ),
        FormField::text(
            "program_policy_reference",
            "Program policy reference (optional)",
            "",
        ),
        FormField::text("notes", "Notes (optional)", ""),
    ])
    .with_description(vec![
        "Step 1 of 4 - engagement and written authorization.".into(),
        "REAL_WORLD engagements also require recorded proof of permission.".into(),
    ]);

    let step1 = Form::new(vec![
        FormField::text("target_origins", "Target origins (comma separated)", "").with_required(),
        FormField::text("allowed_paths", "Allowed paths (comma separated)", "/").with_required(),
        FormField::text("excluded_paths", "Excluded paths (comma separated)", ""),
        FormField::choice("scan_profile", "Scan profile", SCAN_PROFILES, "PASSIVE"),
        FormField::toggle("allow_wildcard_origins", "Allow wildcard origins", false),
        FormField::toggle("allow_private_ranges", "Allow private ranges", false),
        FormField::text(
            "allowed_private_cidrs",
            "Allowed private CIDRs (e.g. 172.23.0.0/16)",
            "",
        ),
        FormField::toggle("allow_weaponized", "Allow weaponized profile", false),
        FormField::text("discovery_roots", "Discovery root domains (optional)", ""),
        FormField::text(
            "discovery_excluded",
            "Discovery excluded hosts (optional)",
            "",
        ),
    ])
    .with_description(vec![
        "Step 2 of 4 - scope and rules of engagement.".into(),
        "Origins require scheme://host:port. Private ranges need explicit CIDRs.".into(),
        "Loopback, link-local, multicast and reserved ranges are always blocked.".into(),
    ]);

    let step2 = Form::new(vec![
        FormField::toggle("add_auth_profile", "Add an authenticated profile", false),
        FormField::text("profile_id", "Profile id", "user"),
        FormField::text("name", "Profile name", ""),
        FormField::text("role", "Role (lowercase token)", "user"),
        FormField::choice("login_type", "Login type", LOGIN_TYPES, "UI_FORM"),
        FormField::text("login_url", "Login URL", ""),
        FormField::text("session_probe_path", "Session probe path", "/"),
        FormField::text("username", "Username", ""),
        FormField::masked("password", "Password (write-only)"),
        FormField::choice("login_method", "Login method", HTTP_METHODS, "POST"),
        FormField::text("username_field", "Username field", "username"),
        FormField::text("password_field", "Password field", "password"),
        FormField::text("success_statuses", "Login success statuses", "200"),
        FormField::choice(
            "session_token_source",
            "Session token source",
            TOKEN_SOURCES,
            "HEADER",
        ),
        FormField::text(
            "session_token_name",
            "Session token name (header/cookie/path)",
            "",
        ),
        FormField::text("session_header", "Session header to send", "Authorization"),
        FormField::text(
            "session_header_template",
            "Session header template (optional, {value})",
            "",
        ),
        FormField::choice("probe_method", "Probe method", HTTP_METHODS, "GET"),
        FormField::text("probe_expected_statuses", "Probe expected statuses", "200"),
        FormField::text(
            "identity_json_path",
            "Identity JSON path (optional, $...)",
            "",
        ),
    ])
    .with_description(vec![
        "Step 3 of 4 - optional authenticated profile.".into(),
        "Credentials are write-only; they are sent once and never shown again.".into(),
    ]);
    vec![step0, step1, step2]
}

fn trimmed(form: &Form, key: &str) -> String {
    form.value(key).trim().to_string()
}

fn require_text(form: &Form, key: &str, label: &str) -> Result<String, String> {
    let value = trimmed(form, key);
    if value.is_empty() {
        return Err(format!("{label} is required"));
    }
    Ok(value)
}

fn parse_origins(raw: &str, allow_wildcard: bool) -> Result<Vec<String>, String> {
    let items = split_list(raw);
    if items.is_empty() {
        return Err("at least one target origin is required".into());
    }
    let mut origins = Vec::new();
    for item in items {
        let normalized = normalize_origin(&item);
        let origin = validate_origin(&normalized, allow_wildcard)?;
        if !origins.contains(&origin) {
            origins.push(origin);
        }
    }
    Ok(origins)
}

fn parse_paths(raw: &str, label: &str, required: bool) -> Result<Vec<String>, String> {
    let items = split_list(raw);
    if items.is_empty() {
        if required {
            return Err(format!("{label} requires at least one path"));
        }
        return Ok(Vec::new());
    }
    let mut paths = Vec::new();
    for item in items {
        let path = validate_path(&item).map_err(|error| format!("{label}: {error}"))?;
        if !paths.contains(&path) {
            paths.push(path);
        }
    }
    Ok(paths)
}

fn parse_cidrs(raw: &str, allow_private: bool) -> Result<Vec<String>, String> {
    let items = split_list(raw);
    let mut cidrs = Vec::new();
    for item in &items {
        let cidr = validate_cidr(item)?;
        if !cidrs.contains(&cidr) {
            cidrs.push(cidr);
        }
    }
    if allow_private && cidrs.is_empty() {
        return Err("allow_private_ranges=true requires at least one allowed CIDR".into());
    }
    if !allow_private && !cidrs.is_empty() {
        return Err("allowed_private_cidrs requires allow_private_ranges to be enabled".into());
    }
    Ok(cidrs)
}

struct ScopeParts {
    origins: Vec<String>,
    allowed_paths: Vec<String>,
    excluded_paths: Vec<String>,
    cidrs: Vec<String>,
}

fn parse_scope_form(form: &Form) -> Result<ScopeParts, String> {
    let allow_wildcard = form.is_on("allow_wildcard_origins");
    let allow_private = form.is_on("allow_private_ranges");
    let origins = parse_origins(form.value("target_origins"), allow_wildcard)?;
    let allowed_paths = parse_paths(form.value("allowed_paths"), "allowed_paths", true)?;
    let excluded_paths = parse_paths(form.value("excluded_paths"), "excluded_paths", false)?;
    let cidrs = parse_cidrs(form.value("allowed_private_cidrs"), allow_private)?;
    Ok(ScopeParts {
        origins,
        allowed_paths,
        excluded_paths,
        cidrs,
    })
}

fn validate_step0(form: &Form, now: DateTime<Utc>) -> Result<(), String> {
    let name = require_text(form, "name", "name")?;
    if name.chars().count() > 200 {
        return Err("name must be at most 200 characters".into());
    }
    let engagement_type = form.value("engagement_type");
    if !ENGAGEMENT_TYPES.contains(&engagement_type) {
        return Err("engagement_type must be LAB or REAL_WORLD".into());
    }
    let approved_by = require_text(form, "approved_by", "approved_by")?;
    if approved_by.chars().count() > 200 {
        return Err("approved_by must be at most 200 characters".into());
    }
    validate_expiry_future(now, form.value("expires_at"))?;
    if engagement_type == "REAL_WORLD" {
        let problems = proof_problems(
            &trimmed(form, "program_name"),
            &trimmed(form, "authorization_source"),
            opt_nonempty(&trimmed(form, "evidence_of_authorization")).as_deref(),
            opt_nonempty(&trimmed(form, "program_policy_reference")).as_deref(),
        );
        if !problems.is_empty() {
            return Err(format!(
                "REAL_WORLD engagements need proof of permission: {}",
                problems.join("; ")
            ));
        }
    }
    if form.value("notes").chars().count() > 2000 {
        return Err("notes must be at most 2000 characters".into());
    }
    Ok(())
}

fn opt_nonempty(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn validate_step1(form: &Form) -> Result<(), String> {
    parse_scope_form(form)?;
    let scan_profile = form.value("scan_profile");
    if !SCAN_PROFILES.contains(&scan_profile) {
        return Err("scan_profile must be PASSIVE, ACTIVE, DEEP or WEAPONIZED".into());
    }
    if scan_profile == "WEAPONIZED" && !form.is_on("allow_weaponized") {
        return Err("WEAPONIZED scan profile requires allow_weaponized=true".into());
    }
    let roots: Vec<String> = split_list(form.value("discovery_roots"))
        .into_iter()
        .map(|item| crate::validation::normalize_domain_input(&item))
        .filter(|item| !item.is_empty())
        .collect();
    let excluded: Vec<String> = split_list(form.value("discovery_excluded"))
        .into_iter()
        .map(|item| crate::validation::normalize_domain_input(&item))
        .filter(|item| !item.is_empty())
        .collect();
    validate_discovery(&roots, &excluded)?;
    Ok(())
}

fn validate_step2(form: &Form) -> Result<Option<AuthProfileDraft>, String> {
    if !form.is_on("add_auth_profile") {
        return Ok(None);
    }
    let profile_id = require_text(form, "profile_id", "profile_id")?;
    validate_id(&profile_id)?;
    if profile_id == "anonymous" {
        return Err("profile id 'anonymous' is reserved for the anonymous profile".into());
    }
    let name = require_text(form, "name", "profile name")?;
    if name.chars().count() > 100 {
        return Err("profile name must be at most 100 characters".into());
    }
    let role = require_text(form, "role", "role")?;
    validate_token(&role)?;
    let login_type = form.value("login_type");
    if !LOGIN_TYPES.contains(&login_type) {
        return Err("login_type must be UI_FORM or API_JSON".into());
    }
    let username = require_text(form, "username", "username")?;
    let password = require_text(form, "password", "password")?;
    if username.chars().count() > 500 || password.chars().count() > 500 {
        return Err("credentials must be at most 500 characters".into());
    }
    let login_url = require_text(form, "login_url", "login_url")?;
    validate_absolute_http_url_checked(&login_url)?;
    let session_probe_path = require_text(form, "session_probe_path", "session_probe_path")?;
    validate_path(&session_probe_path)?;
    let login_method = validate_http_method(form.value("login_method"))?;
    let username_field = require_text(form, "username_field", "username_field")?;
    validate_parameter_name(&username_field)?;
    let password_field = require_text(form, "password_field", "password_field")?;
    validate_parameter_name(&password_field)?;
    let success_statuses = parse_statuses(form.value("success_statuses"))?;
    let session_token_source = form.value("session_token_source");
    if !TOKEN_SOURCES.contains(&session_token_source) {
        return Err("session_token_source must be COOKIE, HEADER or JSON_BODY".into());
    }
    let session_token_name = require_text(form, "session_token_name", "session_token_name")?;
    match session_token_source {
        "COOKIE" => validate_parameter_name(&session_token_name)?,
        "JSON_BODY" => validate_json_path(&session_token_name)?,
        _ => validate_header_name(&session_token_name)?,
    }
    if session_token_name.chars().count() > 200 {
        return Err("session_token_name must be at most 200 characters".into());
    }
    let session_header = require_text(form, "session_header", "session_header")?;
    validate_header_name(&session_header)?;
    let template = opt_nonempty(form.value("session_header_template"));
    if let Some(template) = &template {
        if !template.contains("{value}") {
            return Err("session_header_template must contain a '{value}' placeholder".into());
        }
        if template.chars().count() > 500 {
            return Err("session_header_template must be at most 500 characters".into());
        }
    }
    let probe_method = validate_http_method(form.value("probe_method"))?;
    let probe_expected_statuses = parse_statuses(form.value("probe_expected_statuses"))?;
    let identity_json_path = opt_nonempty(form.value("identity_json_path"));
    if let Some(path) = &identity_json_path {
        validate_json_path(path)?;
        if path.chars().count() > 500 {
            return Err("identity_json_path must be at most 500 characters".into());
        }
    }
    Ok(Some(AuthProfileDraft {
        profile_id,
        name,
        role,
        login_type: login_type.to_string(),
        login_url: Some(login_url),
        session_probe_path: Some(session_probe_path),
        username: Some(username),
        password: Some(password),
        login_method,
        username_field: Some(username_field),
        password_field: Some(password_field),
        success_statuses,
        session_token_source: session_token_source.to_string(),
        session_token_name: Some(session_token_name),
        session_header: Some(session_header),
        session_header_template: template,
        probe_method,
        probe_expected_statuses,
        identity_json_path,
    }))
}

/// Validate one wizard step (0..=2) without advancing.
pub fn validate_create_step(wizard: &CreateWizard, now: DateTime<Utc>) -> Result<(), String> {
    match wizard.step {
        0 => wizard
            .forms
            .first()
            .map(|f| validate_step0(f, now))
            .unwrap_or(Ok(())),
        1 => wizard.forms.get(1).map(validate_step1).unwrap_or(Ok(())),
        2 => wizard
            .forms
            .get(2)
            .map(|f| validate_step2(f).map(|_| ()))
            .unwrap_or(Ok(())),
        _ => Ok(()),
    }
}

/// Validate every step and build the API request payload.
pub fn build_create_request(
    wizard: &CreateWizard,
    now: DateTime<Utc>,
) -> Result<CreateAssessmentRequest, String> {
    let step0 = wizard.forms.first().ok_or("missing engagement form")?;
    let step1 = wizard.forms.get(1).ok_or("missing scope form")?;
    let step2 = wizard.forms.get(2).ok_or("missing auth form")?;
    validate_step0(step0, now)?;
    validate_step1(step1)?;
    let draft = validate_step2(step2)?;

    let scope = parse_scope_form(step1)?;
    let allow_wildcard = step1.is_on("allow_wildcard_origins");
    let allow_private = step1.is_on("allow_private_ranges");
    let scan_profile = step1.value("scan_profile").to_string();
    let allow_weaponized = step1.is_on("allow_weaponized");

    let roots: Vec<String> = split_list(step1.value("discovery_roots"))
        .into_iter()
        .map(|item| crate::validation::normalize_domain_input(&item))
        .filter(|item| !item.is_empty())
        .collect();
    let excluded: Vec<String> = split_list(step1.value("discovery_excluded"))
        .into_iter()
        .map(|item| crate::validation::normalize_domain_input(&item))
        .filter(|item| !item.is_empty())
        .collect();
    let discovery = validate_discovery(&roots, &excluded)?;

    let expires_at = DateTime::parse_from_rfc3339(&trimmed(step0, "expires_at"))
        .map_err(|_| "expires_at must be an RFC3339 timestamp".to_string())?
        .with_timezone(&Utc)
        .to_rfc3339_opts(SecondsFormat::Secs, true);

    let mut permitted_profiles = vec!["anonymous".to_string()];
    let mut auth_profiles = Vec::new();
    if let Some(draft) = draft {
        if !permitted_profiles.contains(&draft.profile_id) {
            permitted_profiles.push(draft.profile_id.clone());
        }
        auth_profiles.push(draft);
    }

    Ok(CreateAssessmentRequest {
        name: trimmed(step0, "name"),
        engagement_id: None,
        target_origins: scope.origins,
        allowed_paths: scope.allowed_paths,
        excluded_paths: scope.excluded_paths,
        approved_by: trimmed(step0, "approved_by"),
        expires_at,
        allow_wildcard_origins: allow_wildcard,
        allow_private_ranges: allow_private,
        allowed_private_cidrs: scope.cidrs,
        constraints: EngagementConstraints::default(),
        permitted_profiles,
        auth_profiles,
        scan_profile,
        allow_weaponized,
        discovery,
        notes: opt_nonempty(step0.value("notes")),
        program_name: trimmed(step0, "program_name"),
        authorization_source: trimmed(step0, "authorization_source"),
        program_policy_reference: opt_nonempty(step0.value("program_policy_reference")),
        evidence_of_authorization: opt_nonempty(step0.value("evidence_of_authorization")),
        engagement_type: step0.value("engagement_type").to_string(),
    })
}

/// Non-secret review text for the wizard's final step.
pub fn create_summary(wizard: &CreateWizard) -> Vec<String> {
    let Some(step0) = wizard.forms.first() else {
        return Vec::new();
    };
    let Some(step1) = wizard.forms.get(1) else {
        return Vec::new();
    };
    let Some(step2) = wizard.forms.get(2) else {
        return Vec::new();
    };
    let mut lines = vec![
        format!("Name: {}", trimmed(step0, "name")),
        format!("Engagement type: {}", step0.value("engagement_type")),
        format!("Approved by: {}", trimmed(step0, "approved_by")),
        format!("Expires at: {}", trimmed(step0, "expires_at")),
        format!("Target origins: {}", trimmed(step1, "target_origins")),
        format!("Allowed paths: {}", trimmed(step1, "allowed_paths")),
        format!("Excluded paths: {}", trimmed(step1, "excluded_paths")),
        format!("Scan profile: {}", step1.value("scan_profile")),
        format!(
            "Wildcard origins: {} | Private ranges: {} | Weaponized: {}",
            step1.is_on("allow_wildcard_origins"),
            step1.is_on("allow_private_ranges"),
            step1.is_on("allow_weaponized")
        ),
        format!(
            "Allowed private CIDRs: {}",
            trimmed(step1, "allowed_private_cidrs")
        ),
        format!("Discovery roots: {}", trimmed(step1, "discovery_roots")),
        format!(
            "Discovery exclusions: {}",
            trimmed(step1, "discovery_excluded")
        ),
    ];
    if step0.value("engagement_type") == "REAL_WORLD" {
        lines.push(format!("Program: {}", trimmed(step0, "program_name")));
        lines.push(format!(
            "Permission from: {}",
            trimmed(step0, "authorization_source")
        ));
        lines.push(format!(
            "Proof: {}",
            trimmed(step0, "evidence_of_authorization")
        ));
        lines.push(format!(
            "Program rules: {}",
            trimmed(step0, "program_policy_reference")
        ));
    }
    if step2.is_on("add_auth_profile") {
        lines.push(format!(
            "Auth profile: {} ({}) login_type={} | username stored write-only | password: {}",
            trimmed(step2, "profile_id"),
            trimmed(step2, "role"),
            step2.value("login_type"),
            if trimmed(step2, "password").is_empty() {
                "(empty)"
            } else {
                "(set, hidden)"
            }
        ));
    } else {
        lines.push("Auth profile: none (anonymous only)".into());
    }
    lines
}

// ---------------------------------------------------------------------------
// Lifecycle, scope edit, policy check, reports
// ---------------------------------------------------------------------------

pub fn cancel_form(name: &str) -> Form {
    Form::new(vec![
        FormField::text("reason", "Cancellation reason", "Cancelled by operator").with_required(),
    ])
    .with_description(vec![format!(
        "Cancel assessment '{name}'? Cancelling stops the run in a terminal CANCELLED state."
    )])
}

pub fn revoke_form(name: &str) -> Form {
    Form::new(vec![
        FormField::text("reason", "Revocation reason", "").with_required(),
    ])
    .with_description(vec![
        format!("Revoke authorization for '{name}'?"),
        "Revoking is terminal: no further actions will be permitted for this engagement.".into(),
    ])
}

pub fn validate_reason(form: &Form) -> Result<String, String> {
    let reason = require_text(form, "reason", "reason")?;
    if reason.chars().count() > 500 {
        return Err("reason must be at most 500 characters".into());
    }
    Ok(reason)
}

pub fn scope_edit_form(detail: &AssessmentDetail) -> Form {
    let target = &detail.rules.target;
    Form::new(vec![
        FormField::text(
            "target_origins",
            "Target origins (comma separated)",
            &target.origins.join(", "),
        )
        .with_required(),
        FormField::text(
            "allowed_paths",
            "Allowed paths (comma separated)",
            &target.allowed_paths.join(", "),
        )
        .with_required(),
        FormField::text(
            "excluded_paths",
            "Excluded paths (comma separated)",
            &target.excluded_paths.join(", "),
        ),
        FormField::toggle(
            "allow_wildcard_origins",
            "Allow wildcard origins",
            detail.rules.allow_wildcard_origins,
        ),
        FormField::toggle(
            "allow_private_ranges",
            "Allow private ranges",
            detail.rules.allow_private_ranges,
        ),
        FormField::text(
            "allowed_private_cidrs",
            "Allowed private CIDRs (comma separated)",
            &detail.rules.allowed_private_cidrs.join(", "),
        ),
    ])
    .with_description(vec![
        format!("Edit scope for '{}'.", detail.assessment.name),
        "Origin and path rules are re-validated by the API; discovery settings stay unchanged."
            .into(),
    ])
}

pub fn validate_scope_edit(form: &Form) -> Result<ScopeUpdateRequest, String> {
    let scope = parse_scope_form(form)?;
    Ok(ScopeUpdateRequest {
        target: EngagementTarget {
            origins: scope.origins,
            allowed_paths: scope.allowed_paths,
            excluded_paths: scope.excluded_paths,
        },
        allow_wildcard_origins: form.is_on("allow_wildcard_origins"),
        allow_private_ranges: form.is_on("allow_private_ranges"),
        allowed_private_cidrs: scope.cidrs,
    })
}

pub fn policy_check_form(detail: &AssessmentDetail) -> Form {
    let first_origin = detail
        .rules
        .target
        .origins
        .first()
        .cloned()
        .unwrap_or_default();
    let first_profile = detail
        .rules
        .permitted_profiles
        .first()
        .cloned()
        .unwrap_or_else(|| "anonymous".into());
    Form::new(vec![
        FormField::text("origin", "Origin (scheme://host:port)", &first_origin).with_required(),
        FormField::text("path", "Path", "/").with_required(),
        FormField::choice("method", "Method", HTTP_METHODS, "GET"),
        FormField::text("auth_profile", "Auth profile", &first_profile).with_required(),
        FormField::choice("risk_level", "Risk level", RISK_LEVELS, "PASSIVE"),
        FormField::text(
            "purpose",
            "Purpose",
            "Phase 1 authorized HTTP probe through scope-aware egress proxy",
        )
        .with_required(),
    ])
    .with_description(vec![
        format!(
            "Policy dry-run for '{}' (nothing is executed by the check itself).",
            detail.assessment.name
        ),
        "This asks the policy engine for a decision without touching the target.".into(),
    ])
}

pub fn validate_policy_check(form: &Form) -> Result<ProbeActionRequest, String> {
    let origin_raw = require_text(form, "origin", "origin")?;
    let origin = validate_origin(&normalize_origin(&origin_raw), true)?;
    let path = validate_path(&trimmed(form, "path")).map_err(|error| format!("path: {error}"))?;
    let method = validate_http_method(form.value("method"))?;
    let auth_profile = require_text(form, "auth_profile", "auth_profile")?;
    validate_id(&auth_profile)?;
    let risk_level = form.value("risk_level").to_string();
    if !RISK_LEVELS.contains(&risk_level.as_str()) {
        return Err("risk_level must be PASSIVE, LOW, CONTROLLED or STATE_CHANGING".into());
    }
    let purpose = require_text(form, "purpose", "purpose")?;
    if purpose.chars().count() > 300 {
        return Err("purpose must be at most 300 characters".into());
    }
    Ok(ProbeActionRequest {
        origin,
        path,
        method,
        auth_profile,
        risk_level,
        purpose,
    })
}

pub fn report_generate_form() -> Form {
    Form::new(vec![FormField::choice(
        "format",
        "Report format",
        REPORT_FORMATS,
        "JSON",
    )])
    .with_description(vec![
        "Generate a report artifact from the current assessment state.".into(),
        "Incomplete assessments produce reports that state their limitations.".into(),
    ])
}

pub fn validate_report_generate(form: &Form) -> Result<GenerateReportRequest, String> {
    let format = form.value("format").to_string();
    if !REPORT_FORMATS.contains(&format.as_str()) {
        return Err("format must be JSON, MARKDOWN, HTML, PDF or SARIF".into());
    }
    Ok(GenerateReportRequest { format })
}

// ---------------------------------------------------------------------------
// Providers
// ---------------------------------------------------------------------------

pub fn provider_create_form(presets: &[ProviderPreset]) -> Form {
    let mut preset_ids: Vec<String> = presets
        .iter()
        .filter(|preset| !preset.preset_id.is_empty())
        .map(|preset| preset.preset_id.clone())
        .collect();
    if !preset_ids.iter().any(|id| id == "custom") {
        preset_ids.push("custom".into());
    }
    let default_preset = presets
        .iter()
        .find(|preset| !preset.preset_id.is_empty())
        .map(|preset| preset.preset_id.clone())
        .unwrap_or_else(|| "custom".into());
    let mut preset_field = FormField::choice(
        "preset",
        "Preset",
        &preset_ids.iter().map(String::as_str).collect::<Vec<_>>(),
        &default_preset,
    );
    // Choice options are owned strings; build the field with owned values.
    if let crate::state::FieldKind::Choice(options) = &mut preset_field.kind {
        *options = preset_ids;
    }
    Form::new(vec![
        FormField::text("provider_id", "Provider id", "").with_required(),
        preset_field,
        FormField::text("display_name", "Display name (optional)", ""),
        FormField::text("base_url", "Base URL (optional)", ""),
        FormField::text("default_model", "Default model (optional)", ""),
        FormField::masked("api_key", "API key (write-only, optional)"),
        FormField::toggle("enabled", "Enabled", true),
        FormField::text("timeout_seconds", "Timeout seconds (1-300)", "60"),
        FormField::text("max_retries", "Max retries (0-5)", "2"),
        FormField::toggle("supports_json_mode", "Supports JSON mode", true),
    ])
    .with_description(vec![
        "Add an AI provider. The API key is stored in the secret store and never shown again."
            .into(),
    ])
}

pub fn provider_edit_form(provider: &ProviderProfile) -> Form {
    Form::new(vec![
        FormField::text("display_name", "Display name", &provider.display_name),
        FormField::text("base_url", "Base URL", &provider.base_url),
        FormField::text("default_model", "Default model", &provider.default_model),
        FormField::masked("api_key", "New API key (leave blank to keep)"),
        FormField::toggle("enabled", "Enabled", provider.enabled),
        FormField::text(
            "timeout_seconds",
            "Timeout seconds (1-300)",
            &provider.timeout_seconds.to_string(),
        ),
        FormField::text(
            "max_retries",
            "Max retries (0-5)",
            &provider.max_retries.to_string(),
        ),
        FormField::toggle(
            "supports_json_mode",
            "Supports JSON mode",
            provider.supports_json_mode,
        ),
    ])
    .with_description(vec![format!(
        "Edit provider '{}'. Leave the API key blank to keep the stored key.",
        provider.provider_id
    )])
}

fn provider_common(form: &Form, mut body: Map<String, Value>) -> Result<Value, String> {
    let timeout_raw = require_text(form, "timeout_seconds", "timeout_seconds")?;
    let timeout: f64 = timeout_raw
        .parse()
        .map_err(|_| "timeout_seconds must be a number".to_string())?;
    if !timeout.is_finite() || timeout <= 0.0 || timeout > 300.0 {
        return Err("timeout_seconds must be greater than 0 and at most 300".into());
    }
    let retries_raw = require_text(form, "max_retries", "max_retries")?;
    let retries: u32 = retries_raw
        .parse()
        .map_err(|_| "max_retries must be an integer".to_string())?;
    if retries > 5 {
        return Err("max_retries must be between 0 and 5".into());
    }
    let base_url = trimmed(form, "base_url");
    if !base_url.is_empty() {
        validate_absolute_http_url_checked(&base_url)
            .map_err(|error| format!("base_url: {error}"))?;
    }
    let display_name = trimmed(form, "display_name");
    if display_name.chars().count() > 120 {
        return Err("display_name must be at most 120 characters".into());
    }
    let default_model = trimmed(form, "default_model");
    if default_model.chars().count() > 200 {
        return Err("default_model must be at most 200 characters".into());
    }
    let api_key = trimmed(form, "api_key");
    if api_key.chars().count() > 512 {
        return Err("api_key must be at most 512 characters".into());
    }
    body.insert("enabled".into(), json!(form.is_on("enabled")));
    body.insert("timeout_seconds".into(), json!(timeout));
    body.insert("max_retries".into(), json!(retries));
    body.insert(
        "supports_json_mode".into(),
        json!(form.is_on("supports_json_mode")),
    );
    body.insert("default_model".into(), json!(default_model));
    if !display_name.is_empty() {
        body.insert("display_name".into(), json!(display_name));
    }
    if !base_url.is_empty() {
        body.insert("base_url".into(), json!(base_url));
    }
    if !api_key.is_empty() {
        body.insert("api_key".into(), json!(api_key));
    }
    Ok(Value::Object(body))
}

pub fn validate_provider_create(form: &Form) -> Result<Value, String> {
    let provider_id = require_text(form, "provider_id", "provider_id")?;
    if provider_id.is_empty()
        || provider_id.len() > 48
        || !provider_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err("provider_id must be 1-48 characters of letters, digits, '-' or '_'".into());
    }
    let preset = require_text(form, "preset", "preset")?;
    let mut body = Map::new();
    body.insert("provider_id".into(), json!(provider_id));
    body.insert("preset".into(), json!(preset));
    provider_common(form, body)
}

pub fn validate_provider_edit(form: &Form) -> Result<Value, String> {
    provider_common(form, Map::new())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Assessment, AuthorizationGrant, EngagementRules};
    use chrono::TimeZone;

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 31, 12, 0, 0).unwrap()
    }

    fn fill_step0(wizard: &mut CreateWizard, name: &str) {
        let form = &mut wizard.forms[0];
        form.set_value("name", name);
        form.set_value("approved_by", "security-owner");
    }

    fn fill_step1(wizard: &mut CreateWizard, origin: &str) {
        let form = &mut wizard.forms[1];
        form.set_value("target_origins", origin);
        form.set_value("allowed_paths", "/");
    }

    #[test]
    fn minimal_wizard_builds_valid_request() {
        let mut wizard = CreateWizard::new(now());
        fill_step0(&mut wizard, "Aegis baseline");
        fill_step1(&mut wizard, "http://aegis-shop:8000");
        let request = build_create_request(&wizard, now()).unwrap();
        assert_eq!(request.name, "Aegis baseline");
        assert_eq!(request.target_origins, vec!["http://aegis-shop:8000"]);
        assert_eq!(request.expires_at, "2026-12-31T13:00:00Z");
        assert_eq!(request.engagement_type, "LAB");
        assert_eq!(request.scan_profile, "PASSIVE");
        assert_eq!(request.permitted_profiles, vec!["anonymous"]);
        assert!(request.auth_profiles.is_empty());
        assert!(request.discovery.is_none());
        assert!(!request.constraints.destructive_testing);
    }

    #[test]
    fn step0_requires_fields_and_future_expiry() {
        let mut wizard = CreateWizard::new(now());
        assert!(validate_create_step(&wizard, now()).is_err());
        fill_step0(&mut wizard, "Aegis");
        wizard.forms[0].set_value("expires_at", "2020-01-01T00:00:00Z");
        let error = validate_create_step(&wizard, now()).unwrap_err();
        assert!(error.contains("future"));
        wizard.forms[0].set_value("expires_at", "not-a-date");
        assert!(validate_create_step(&wizard, now()).is_err());
        wizard.forms[0].set_value("expires_at", "2027-01-01T00:00:00Z");
        assert!(validate_create_step(&wizard, now()).is_ok());
    }

    #[test]
    fn real_world_requires_proof_of_permission() {
        let mut wizard = CreateWizard::new(now());
        fill_step0(&mut wizard, "Bounty");
        wizard.forms[0].set_value("engagement_type", "REAL_WORLD");
        let error = validate_create_step(&wizard, now()).unwrap_err();
        assert!(error.contains("proof of permission"));
        wizard.forms[0].set_value("program_name", "Acme Bug Bounty");
        wizard.forms[0].set_value("authorization_source", "Acme Security Team");
        wizard.forms[0].set_value("evidence_of_authorization", "SEC-1042");
        assert!(validate_create_step(&wizard, now()).is_ok());
        fill_step1(&mut wizard, "https://shop.acme.test:443");
        let request = build_create_request(&wizard, now()).unwrap();
        assert_eq!(request.engagement_type, "REAL_WORLD");
        assert_eq!(request.program_name, "Acme Bug Bounty");
        assert_eq!(
            request.evidence_of_authorization.as_deref(),
            Some("SEC-1042")
        );
        assert!(request.program_policy_reference.is_none());
    }

    #[test]
    fn step1_scope_validation_matches_contract() {
        let mut wizard = CreateWizard::new(now());
        fill_step0(&mut wizard, "Aegis");
        // Explicit port required; bare host gets default port via normalization.
        fill_step1(&mut wizard, "aegis-shop:8000");
        wizard.step = 1;
        assert!(validate_create_step(&wizard, now()).is_ok());
        fill_step1(&mut wizard, "http://aegis-shop:8000/path");
        assert!(validate_create_step(&wizard, now()).is_err());
        fill_step1(&mut wizard, "http://aegis-shop:8000");
        wizard.forms[1].set_value("allowed_paths", "");
        assert!(validate_create_step(&wizard, now()).is_err());
        wizard.forms[1].set_value("allowed_paths", "/api, /health");
        wizard.forms[1].set_value("excluded_paths", "/admin");
        assert!(validate_create_step(&wizard, now()).is_ok());

        // Wildcards require opt-in.
        fill_step1(&mut wizard, "https://*.example.test:443");
        assert!(validate_create_step(&wizard, now()).is_err());
        wizard.forms[1].set_value("allow_wildcard_origins", "true");
        assert!(validate_create_step(&wizard, now()).is_ok());

        // Private ranges require CIDRs and forbid loopback.
        wizard.forms[1].set_value("allow_private_ranges", "true");
        assert!(validate_create_step(&wizard, now()).is_err());
        wizard.forms[1].set_value("allowed_private_cidrs", "127.0.0.0/8");
        assert!(validate_create_step(&wizard, now()).is_err());
        wizard.forms[1].set_value("allowed_private_cidrs", "172.23.0.0/16");
        assert!(validate_create_step(&wizard, now()).is_ok());

        // Weaponized requires opt-in; active profiles accepted with default categories.
        wizard.forms[1].set_value("allowed_private_cidrs", "");
        wizard.forms[1].set_value("allow_private_ranges", "false");
        wizard.forms[1].set_value("scan_profile", "ACTIVE");
        assert!(validate_create_step(&wizard, now()).is_ok());
        wizard.forms[1].set_value("scan_profile", "WEAPONIZED");
        assert!(validate_create_step(&wizard, now()).is_err());
        wizard.forms[1].set_value("allow_weaponized", "true");
        assert!(validate_create_step(&wizard, now()).is_ok());
    }

    #[test]
    fn step1_discovery_and_private_cidrs() {
        let mut wizard = CreateWizard::new(now());
        fill_step0(&mut wizard, "Aegis");
        fill_step1(&mut wizard, "http://aegis-shop:8000");
        wizard.step = 1;
        wizard.forms[1].set_value("discovery_roots", "aegis.test");
        wizard.forms[1].set_value("discovery_excluded", "admin.aegis.test");
        let request = {
            let mut wizard = wizard.clone();
            wizard.forms[1].set_value("allowed_private_cidrs", "172.23.0.0/16");
            // CIDRs without the private toggle are rejected.
            assert!(build_create_request(&wizard, now()).is_err());
            wizard.forms[1].set_value("allowed_private_cidrs", "");
            build_create_request(&wizard, now()).unwrap()
        };
        let discovery = request.discovery.expect("discovery present");
        assert_eq!(discovery.root_domains, vec!["aegis.test"]);
        assert_eq!(discovery.excluded_hosts, vec!["admin.aegis.test"]);

        wizard.forms[1].set_value("discovery_excluded", "outside.test");
        assert!(validate_create_step(&wizard, now()).is_err());
        wizard.forms[1].set_value("discovery_roots", "");
        wizard.forms[1].set_value("discovery_excluded", "");
        assert!(validate_create_step(&wizard, now()).is_ok());
    }

    #[test]
    fn step2_auth_profile_requires_all_credentials_and_hides_password() {
        let mut wizard = CreateWizard::new(now());
        fill_step0(&mut wizard, "Aegis");
        fill_step1(&mut wizard, "http://aegis-shop:8000");
        wizard.step = 2;
        wizard.forms[2].set_value("add_auth_profile", "true");
        // Missing credentials/URLs are rejected.
        assert!(validate_create_step(&wizard, now()).is_err());

        let form = &mut wizard.forms[2];
        form.set_value("profile_id", "shopper");
        form.set_value("name", "Shopper");
        form.set_value("role", "user");
        form.set_value("login_url", "http://aegis-shop:8000/login");
        form.set_value("session_probe_path", "/account");
        form.set_value("username", "alice");
        form.set_value("password", "secret-value");
        form.set_value("session_token_source", "JSON_BODY");
        form.set_value("session_token_name", "$.token");
        form.set_value("session_header", "Authorization");
        form.set_value("session_header_template", "Bearer {value}");
        assert!(validate_create_step(&wizard, now()).is_ok());

        let request = build_create_request(&wizard, now()).unwrap();
        assert_eq!(request.permitted_profiles, vec!["anonymous", "shopper"]);
        let draft = request.auth_profiles.first().unwrap();
        assert_eq!(draft.profile_id, "shopper");
        assert_eq!(draft.password.as_deref(), Some("secret-value"));
        assert_eq!(draft.login_type, "UI_FORM");

        let summary = create_summary(&wizard).join("\n");
        assert!(!summary.contains("secret-value"));
        assert!(summary.contains("hidden") || summary.contains("set"));
    }

    #[test]
    fn auth_profile_validation_rejects_bad_values() {
        let mut wizard = CreateWizard::new(now());
        fill_step0(&mut wizard, "Aegis");
        fill_step1(&mut wizard, "http://aegis-shop:8000");
        wizard.step = 2;
        let base = {
            let form = &mut wizard.forms[2];
            form.set_value("add_auth_profile", "true");
            form.set_value("profile_id", "shopper");
            form.set_value("name", "Shopper");
            form.set_value("role", "user");
            form.set_value("login_url", "http://aegis-shop:8000/login");
            form.set_value("session_probe_path", "/account");
            form.set_value("username", "alice");
            form.set_value("password", "secret-value");
            form.set_value("session_token_source", "HEADER");
            form.set_value("session_token_name", "X-Session");
            form.set_value("session_header", "Authorization");
            form.clone()
        };
        assert!(validate_create_step(&wizard, now()).is_ok());
        wizard.forms[2] = base.clone();
        wizard.forms[2].set_value("profile_id", "anonymous");
        assert!(validate_create_step(&wizard, now()).is_err());
        wizard.forms[2] = base.clone();
        wizard.forms[2].set_value("login_url", "ftp://x");
        assert!(validate_create_step(&wizard, now()).is_err());
        wizard.forms[2] = base.clone();
        wizard.forms[2].set_value("session_token_source", "JSON_BODY");
        wizard.forms[2].set_value("session_token_name", "token");
        assert!(validate_create_step(&wizard, now()).is_err());
        wizard.forms[2] = base.clone();
        wizard.forms[2].set_value("session_header_template", "Bearer token");
        assert!(validate_create_step(&wizard, now()).is_err());
        wizard.forms[2] = base.clone();
        wizard.forms[2].set_value("success_statuses", "99");
        assert!(validate_create_step(&wizard, now()).is_err());
        wizard.forms[2] = base;
        wizard.forms[2].set_value("session_token_source", "COOKIE");
        wizard.forms[2].set_value("session_token_name", "session");
        assert!(validate_create_step(&wizard, now()).is_ok());
    }

    fn detail_fixture() -> AssessmentDetail {
        AssessmentDetail {
            assessment: Assessment {
                assessment_id: "asmt_1".into(),
                name: "Aegis".into(),
                state: "AUTHORIZED".into(),
                engagement_id: "eng_1".into(),
                created_at: "2026-12-31T12:00:00Z".into(),
                updated_at: "2026-12-31T12:00:00Z".into(),
                terminal_reason: None,
            },
            rules: EngagementRules {
                engagement_id: "eng_1".into(),
                target: EngagementTarget {
                    origins: vec!["http://aegis-shop:8000".into()],
                    allowed_paths: vec!["/".into()],
                    excluded_paths: vec![],
                },
                authorization: AuthorizationGrant {
                    approved: true,
                    approved_by: "owner".into(),
                    expires_at: "2027-01-01T00:00:00Z".into(),
                },
                constraints: EngagementConstraints::default(),
                allowed_action_types: vec![],
                permitted_profiles: vec!["anonymous".into()],
                allow_wildcard_origins: false,
                allow_private_ranges: true,
                allowed_private_cidrs: vec!["172.23.0.0/16".into()],
                scan_profile: "PASSIVE".into(),
                allow_weaponized: false,
                discovery: None,
                notes: None,
                program_name: String::new(),
                authorization_source: String::new(),
                program_policy_reference: None,
                evidence_of_authorization: None,
                engagement_type: "LAB".into(),
            },
            scope_entries: vec![],
            auth_profiles: vec![],
            auth_sessions: vec![],
            tasks: vec![],
            executions: vec![],
            evidence: vec![],
            preflight: None,
            paused: false,
            requests_used: 0,
        }
    }

    #[test]
    fn policy_check_and_scope_edit_validate() {
        let detail = detail_fixture();
        let form = policy_check_form(&detail);
        let request = validate_policy_check(&form).unwrap();
        assert_eq!(request.origin, "http://aegis-shop:8000");
        assert_eq!(request.path, "/");
        assert_eq!(request.method, "GET");
        assert_eq!(request.auth_profile, "anonymous");
        assert_eq!(request.risk_level, "PASSIVE");

        let mut bad = policy_check_form(&detail);
        bad.set_value("origin", "http://aegis-shop:8000/admin");
        assert!(validate_policy_check(&bad).is_err());
        let mut bad = policy_check_form(&detail);
        bad.set_value("path", "relative");
        assert!(validate_policy_check(&bad).is_err());
        let mut bad = policy_check_form(&detail);
        bad.set_value("purpose", "");
        assert!(validate_policy_check(&bad).is_err());

        let form = scope_edit_form(&detail);
        let request = validate_scope_edit(&form).unwrap();
        assert_eq!(request.target.origins, vec!["http://aegis-shop:8000"]);
        assert!(request.allow_private_ranges);
        assert_eq!(request.allowed_private_cidrs, vec!["172.23.0.0/16"]);

        let mut bad = scope_edit_form(&detail);
        bad.set_value("allowed_private_cidrs", "");
        assert!(validate_scope_edit(&bad).is_err());
        let mut bad = scope_edit_form(&detail);
        bad.set_value("excluded_paths", "admin");
        assert!(validate_scope_edit(&bad).is_err());
    }

    #[test]
    fn lifecycle_and_report_forms() {
        let form = cancel_form("Aegis");
        assert_eq!(validate_reason(&form).unwrap(), "Cancelled by operator");
        let form = revoke_form("Aegis");
        assert!(validate_reason(&form).is_err());
        let mut form = revoke_form("Aegis");
        form.set_value("reason", "Program ended");
        assert_eq!(validate_reason(&form).unwrap(), "Program ended");

        let form = report_generate_form();
        assert_eq!(validate_report_generate(&form).unwrap().format, "JSON");
        let mut form = report_generate_form();
        form.set_value("format", "SARIF");
        assert_eq!(validate_report_generate(&form).unwrap().format, "SARIF");
    }

    #[test]
    fn provider_forms_build_payloads_and_keep_blank_key() {
        let presets = vec![ProviderPreset {
            preset_id: "openai".into(),
            display_name: "OpenAI".into(),
            kind: "openai".into(),
            default_base_url: "https://api.openai.com/v1".into(),
        }];
        let mut form = provider_create_form(&presets);
        assert!(validate_provider_create(&form).is_err());
        form.set_value("provider_id", "local-llm");
        form.set_value("preset", "custom");
        form.set_value("base_url", "https://llm.internal.test/v1");
        form.set_value("api_key", "sk-secret");
        form.set_value("timeout_seconds", "30");
        form.set_value("max_retries", "1");
        let body = validate_provider_create(&form).unwrap();
        assert_eq!(body["provider_id"], "local-llm");
        assert_eq!(body["preset"], "custom");
        assert_eq!(body["api_key"], "sk-secret");
        assert_eq!(body["timeout_seconds"], 30.0);
        assert_eq!(body["max_retries"], 1);
        assert_eq!(body["enabled"], true);

        let mut bad = form.clone();
        bad.set_value("provider_id", "bad id");
        assert!(validate_provider_create(&bad).is_err());
        let mut bad = form.clone();
        bad.set_value("timeout_seconds", "0");
        assert!(validate_provider_create(&bad).is_err());
        let mut bad = form.clone();
        bad.set_value("base_url", "ftp://x");
        assert!(validate_provider_create(&bad).is_err());

        let profile = ProviderProfile {
            provider_id: "local-llm".into(),
            display_name: "Local".into(),
            kind: "openai_compatible".into(),
            base_url: "https://llm.internal.test/v1".into(),
            default_model: "m1".into(),
            api_key_configured: true,
            api_key_masked: Some("sk-***".into()),
            enabled: true,
            timeout_seconds: 60.0,
            max_retries: 2,
            supports_json_mode: true,
            available_models: vec![],
            last_check_ok: None,
            last_check_error: None,
            last_checked_at: None,
        };
        let form = provider_edit_form(&profile);
        let body = validate_provider_edit(&form).unwrap();
        assert!(body.get("api_key").is_none());
        assert_eq!(body["default_model"], "m1");
        let mut form = provider_edit_form(&profile);
        form.set_value("api_key", "sk-new");
        let body = validate_provider_edit(&form).unwrap();
        assert_eq!(body["api_key"], "sk-new");
    }
}
