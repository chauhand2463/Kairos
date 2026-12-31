//! Application state machine: resources per screen, selection, modals, tasks.
//! The UI thread owns this struct; background tasks only send `AppEvent`s.

mod actions;
mod apply;
mod keys;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde_json::Value;
use tokio::sync::mpsc::UnboundedSender;
use tokio::task::JoinHandle;

use crate::client::{ApiClient, ProxyQuery};
use crate::config::Config;
use crate::error::TuiError;
use crate::events::{ApiEvent, AppEvent};
use crate::forms::CreateWizard;
use crate::models::{
    AssessmentDetail, AssessmentListResponse, AssessmentSummary, AssetListResponse, AuditEvent,
    AuditPayload, EndpointListResponse, Evidence, EvidenceListResponse, Finding,
    FindingListResponse, InventorySnapshot, MappingSnapshot, OutboxMessage, PossibleCveResponse,
    ProvidersPayload, ProxyTrafficList, ReadinessReport, ReportArtifactListResponse, SystemHealth,
};
use crate::state::{Form, Resource, TextInput, Toast, ToastLevel};

pub const EVENT_REPLAY_PAGE: usize = 500;
pub const PROXY_PAGE_SIZE: usize = 50;
pub const TOAST_TTL: Duration = Duration::from_secs(5);
pub const MAX_TOASTS: usize = 5;
pub const MAX_HISTORY: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Dashboard,
    Assessments,
    Detail,
    Findings,
    Evidence,
    Events,
    Proxy,
    Reports,
    Audit,
    Providers,
    Gateway,
    Settings,
    Help,
}

impl Tab {
    pub const ALL: [Tab; 13] = [
        Tab::Dashboard,
        Tab::Assessments,
        Tab::Detail,
        Tab::Findings,
        Tab::Evidence,
        Tab::Events,
        Tab::Proxy,
        Tab::Reports,
        Tab::Audit,
        Tab::Providers,
        Tab::Gateway,
        Tab::Settings,
        Tab::Help,
    ];

    pub const fn index(self) -> usize {
        match self {
            Tab::Dashboard => 0,
            Tab::Assessments => 1,
            Tab::Detail => 2,
            Tab::Findings => 3,
            Tab::Evidence => 4,
            Tab::Events => 5,
            Tab::Proxy => 6,
            Tab::Reports => 7,
            Tab::Audit => 8,
            Tab::Providers => 9,
            Tab::Gateway => 10,
            Tab::Settings => 11,
            Tab::Help => 12,
        }
    }

    pub const fn title(self) -> &'static str {
        match self {
            Tab::Dashboard => "Dashboard",
            Tab::Assessments => "Assessments",
            Tab::Detail => "Detail",
            Tab::Findings => "Findings",
            Tab::Evidence => "Evidence",
            Tab::Events => "Events",
            Tab::Proxy => "Proxy",
            Tab::Reports => "Reports",
            Tab::Audit => "Audit",
            Tab::Providers => "Providers",
            Tab::Gateway => "Gateway",
            Tab::Settings => "Settings",
            Tab::Help => "Help",
        }
    }

    pub const fn key_hint(self) -> &'static str {
        match self {
            Tab::Dashboard => "1",
            Tab::Assessments => "2",
            Tab::Detail => "3",
            Tab::Findings => "4",
            Tab::Evidence => "5",
            Tab::Events => "6",
            Tab::Proxy => "7",
            Tab::Reports => "8",
            Tab::Audit => "9",
            Tab::Providers => "0",
            Tab::Gateway => "g",
            Tab::Settings => ",",
            Tab::Help => "?",
        }
    }

    pub fn step(self, forward: bool) -> Self {
        let len = Self::ALL.len();
        let index = self.index();
        let next = if forward {
            (index + 1) % len
        } else {
            (index + len - 1) % len
        };
        Self::ALL.get(next).copied().unwrap_or(Tab::Dashboard)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchTarget {
    Assessments,
    Findings,
    Evidence,
    Events,
    Proxy,
    Audit,
    Gateway,
}

impl SearchTarget {
    pub const fn from_tab(tab: Tab) -> Option<Self> {
        match tab {
            Tab::Assessments => Some(SearchTarget::Assessments),
            Tab::Findings => Some(SearchTarget::Findings),
            Tab::Evidence => Some(SearchTarget::Evidence),
            Tab::Events => Some(SearchTarget::Events),
            Tab::Proxy => Some(SearchTarget::Proxy),
            Tab::Audit => Some(SearchTarget::Audit),
            Tab::Gateway => Some(SearchTarget::Gateway),
            _ => None,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            SearchTarget::Assessments => "assessments",
            SearchTarget::Findings => "findings",
            SearchTarget::Evidence => "evidence",
            SearchTarget::Events => "events",
            SearchTarget::Proxy => "proxy traffic",
            SearchTarget::Audit => "audit events",
            SearchTarget::Gateway => "gateway activity",
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum AssessmentGroup {
    #[default]
    All,
    Active,
    Paused,
    Done,
    Failed,
}

impl AssessmentGroup {
    pub const ALL: [Self; 5] = [
        Self::All,
        Self::Active,
        Self::Paused,
        Self::Done,
        Self::Failed,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "ALL",
            Self::Active => "ACTIVE",
            Self::Paused => "PAUSED",
            Self::Done => "DONE",
            Self::Failed => "FAILED",
        }
    }

    pub fn next(self) -> Self {
        let index = Self::ALL.iter().position(|g| *g == self).unwrap_or(0);
        Self::ALL
            .get((index + 1) % Self::ALL.len())
            .copied()
            .unwrap_or(Self::All)
    }

    pub fn matches(self, state: &str, paused: bool) -> bool {
        let upper = state.to_ascii_uppercase();
        let has = |needle: &str| upper.contains(needle);
        let failed = has("FAIL") || has("CANCEL") || has("REVOK");
        let done = has("COMPLETE") || has("DONE") || has("FINISH") || has("REPORT");
        let is_paused = paused || has("PAUS");
        match self {
            Self::All => true,
            Self::Paused => is_paused,
            Self::Failed => failed,
            Self::Done => done && !failed,
            Self::Active => !is_paused && !failed && !done,
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum SeverityFilter {
    #[default]
    All,
    Critical,
    High,
    Medium,
    Low,
}

impl SeverityFilter {
    pub const ALL: [Self; 5] = [
        Self::All,
        Self::Critical,
        Self::High,
        Self::Medium,
        Self::Low,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "ALL",
            Self::Critical => "CRITICAL",
            Self::High => "HIGH",
            Self::Medium => "MEDIUM",
            Self::Low => "LOW",
        }
    }

    pub fn next(self) -> Self {
        let index = Self::ALL.iter().position(|f| *f == self).unwrap_or(0);
        Self::ALL
            .get((index + 1) % Self::ALL.len())
            .copied()
            .unwrap_or(Self::All)
    }

    pub fn matches(self, rating: &str) -> bool {
        match self {
            Self::All => true,
            other => rating.eq_ignore_ascii_case(other.label()),
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum DecisionFilter {
    #[default]
    All,
    Allow,
    Deny,
}

impl DecisionFilter {
    pub const ALL: [Self; 3] = [Self::All, Self::Allow, Self::Deny];

    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "ALL",
            Self::Allow => "ALLOW",
            Self::Deny => "DENY",
        }
    }

    pub fn next(self) -> Self {
        let index = Self::ALL.iter().position(|d| *d == self).unwrap_or(0);
        Self::ALL
            .get((index + 1) % Self::ALL.len())
            .copied()
            .unwrap_or(Self::All)
    }

    pub const fn api_value(self) -> Option<&'static str> {
        match self {
            Self::All => None,
            Self::Allow => Some("ALLOW"),
            Self::Deny => Some("DENY"),
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum EventCategory {
    #[default]
    All,
    Assessment,
    Policy,
    Evidence,
    Report,
    Gateway,
    Tool,
}

impl EventCategory {
    pub const ALL: [Self; 7] = [
        Self::All,
        Self::Assessment,
        Self::Policy,
        Self::Evidence,
        Self::Report,
        Self::Gateway,
        Self::Tool,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "ALL",
            Self::Assessment => "ASSESSMENT",
            Self::Policy => "POLICY",
            Self::Evidence => "EVIDENCE",
            Self::Report => "REPORT",
            Self::Gateway => "GATEWAY",
            Self::Tool => "TOOL",
        }
    }

    pub fn next(self) -> Self {
        let index = Self::ALL.iter().position(|c| *c == self).unwrap_or(0);
        Self::ALL
            .get((index + 1) % Self::ALL.len())
            .copied()
            .unwrap_or(Self::All)
    }

    pub fn matches(self, event_type: &str, payload_text: &str) -> bool {
        let haystack = format!("{event_type} {payload_text}").to_ascii_uppercase();
        let has = |needles: &[&str]| needles.iter().any(|n| haystack.contains(n));
        match self {
            Self::All => true,
            Self::Assessment => has(&[
                "ASSESSMENT",
                "STATE_CHANGED",
                "LIFECYCLE",
                "TASK",
                "EXECUTION",
                "SCOPE",
                "AUTHORIZATION",
            ]),
            Self::Policy => has(&["POLICY", "DECISION", "GRANT", "APPROVAL"]),
            Self::Evidence => has(&["EVIDENCE", "AUTHENTICATION", "AUTH_SESSION"]),
            Self::Report => has(&["REPORT", "FINDING", "VALIDATION", "HYPOTHESIS"]),
            Self::Gateway => has(&["GATEWAY", "EGRESS", "GRANT", "TOOL_"]),
            Self::Tool => has(&["TOOL", "MAPPING", "RECON", "RUN"]),
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum DetailSection {
    #[default]
    Overview,
    Scope,
    Recon,
    Tasks,
    Auth,
}

impl DetailSection {
    pub const ALL: [Self; 5] = [
        Self::Overview,
        Self::Scope,
        Self::Recon,
        Self::Tasks,
        Self::Auth,
    ];

    pub const fn title(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Scope => "Scope & Rules",
            Self::Recon => "Recon",
            Self::Tasks => "Tasks & Executions",
            Self::Auth => "Auth & Preflight",
        }
    }

    pub fn step(self, forward: bool) -> Self {
        let index = Self::ALL.iter().position(|s| *s == self).unwrap_or(0);
        let len = Self::ALL.len();
        let next = if forward {
            (index + 1) % len
        } else {
            (index + len - 1) % len
        };
        Self::ALL.get(next).copied().unwrap_or(Self::Overview)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamState {
    Idle,
    Connecting,
    Live,
    Error(String),
}

#[derive(Debug, Default)]
pub struct DashboardState {
    pub health: Resource<SystemHealth>,
    pub readiness: Resource<ReadinessReport>,
}

#[derive(Debug)]
pub struct AssessmentsState {
    pub resource: Resource<AssessmentListResponse>,
    pub search: TextInput,
    pub group: AssessmentGroup,
    pub selected: usize,
}

impl Default for AssessmentsState {
    fn default() -> Self {
        Self {
            resource: Resource::default(),
            search: TextInput::default(),
            group: AssessmentGroup::All,
            selected: 0,
        }
    }
}

#[derive(Debug, Default)]
pub struct DetailState {
    pub resource: Resource<AssessmentDetail>,
    pub section: DetailSection,
    pub scroll: usize,
    pub mapping: Resource<MappingSnapshot>,
    pub assets: Resource<AssetListResponse>,
    pub endpoints: Resource<EndpointListResponse>,
    pub inventory: Resource<InventorySnapshot>,
    pub cves: Resource<PossibleCveResponse>,
}

#[derive(Debug, Default)]
pub struct FindingsState {
    pub resource: Resource<FindingListResponse>,
    pub search: TextInput,
    pub severity: SeverityFilter,
    pub selected: usize,
}

#[derive(Debug, Default)]
pub struct EvidenceState {
    pub resource: Resource<EvidenceListResponse>,
    pub search: TextInput,
    pub selected: usize,
}

#[derive(Debug)]
pub struct EventsState {
    pub by_seq: BTreeMap<u64, OutboxMessage>,
    pub search: TextInput,
    pub category: EventCategory,
    pub selected: usize,
    pub last_seq: u64,
    pub state: StreamState,
    pub enabled: bool,
}

impl Default for EventsState {
    fn default() -> Self {
        Self {
            by_seq: BTreeMap::new(),
            search: TextInput::default(),
            category: EventCategory::All,
            selected: 0,
            last_seq: 0,
            state: StreamState::Idle,
            enabled: true,
        }
    }
}

#[derive(Debug)]
pub struct ProxyState {
    pub resource: Resource<ProxyTrafficList>,
    pub search: TextInput,
    pub decision: DecisionFilter,
    pub this_assessment: bool,
    pub offset: usize,
    pub selected: usize,
    pub generation: u64,
    pub limit: usize,
}

impl Default for ProxyState {
    fn default() -> Self {
        Self {
            resource: Resource::default(),
            search: TextInput::default(),
            decision: DecisionFilter::All,
            this_assessment: false,
            offset: 0,
            selected: 0,
            generation: 0,
            limit: PROXY_PAGE_SIZE,
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum ReportPane {
    #[default]
    Findings,
    Artifacts,
}

impl ReportPane {
    pub const fn title(self) -> &'static str {
        match self {
            Self::Findings => "Findings",
            Self::Artifacts => "Report artifacts",
        }
    }

    pub const fn next(self) -> Self {
        match self {
            Self::Findings => Self::Artifacts,
            Self::Artifacts => Self::Findings,
        }
    }
}

#[derive(Debug, Default)]
pub struct ReportsState {
    pub resource: Resource<ReportArtifactListResponse>,
    pub pane: ReportPane,
    pub finding_selected: usize,
    pub selected: usize,
}

#[derive(Debug, Default)]
pub struct AuditState {
    pub resource: Resource<AuditPayload>,
    pub search: TextInput,
    pub selected: usize,
    pub last_verify: Option<crate::models::AuditVerificationResult>,
}

#[derive(Debug, Default)]
pub struct GatewayState {
    pub search: TextInput,
    pub selected: usize,
}

#[derive(Debug, Default)]
pub struct ProvidersState {
    pub resource: Resource<ProvidersPayload>,
    pub selected: usize,
}

#[derive(Debug, Clone)]
pub enum ConfirmAction {
    DeleteProvider { provider_id: String },
}

#[derive(Debug, Clone)]
pub enum Modal {
    Info {
        title: String,
        lines: Vec<String>,
        scroll: usize,
    },
    Form {
        purpose: crate::forms::FormPurpose,
        form: Form,
        submitting: bool,
    },
    ConfirmStart {
        assessment_id: String,
        name: String,
        expected: String,
        input: TextInput,
        lines: Vec<String>,
        error: Option<String>,
        submitting: bool,
    },
    Confirm {
        title: String,
        lines: Vec<String>,
        action: ConfirmAction,
        error: Option<String>,
        submitting: bool,
    },
    CreateWizard {
        wizard: CreateWizard,
    },
}

/// One gateway-activity row derived from an audit event.
#[derive(Debug, Clone)]
pub struct GatewayRow {
    pub event: AuditEvent,
    pub signal: &'static str,
    pub tool: String,
    pub target: String,
    pub verdict: String,
}

fn payload_str(payload: &BTreeMap<String, Value>, key: &str) -> String {
    payload
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

/// Classify an audit event as gateway/tool-runner activity.
pub fn gateway_row(event: &AuditEvent) -> Option<GatewayRow> {
    let payload = &event.payload;
    if event.event_type == "GATEWAY_RESULT" {
        let grant_id = payload_str(payload, "grant_id");
        let tool = payload_str(payload, "tool_id");
        let outcome = payload_str(payload, "outcome");
        let target = if let Some(Value::String(grant)) = payload.get("grant_id") {
            format!("grant {grant}")
        } else {
            "gateway result".to_string()
        };
        let _ = grant_id;
        return Some(GatewayRow {
            event: event.clone(),
            signal: "RESULT",
            tool: if tool.is_empty() { "-".into() } else { tool },
            target,
            verdict: if outcome.is_empty() {
                "-".into()
            } else {
                outcome
            },
        });
    }
    if event.action == "tool_grant" {
        let tool = payload_str(payload, "tool_id");
        return Some(GatewayRow {
            event: event.clone(),
            signal: "GRANT",
            tool: if tool.is_empty() { "-".into() } else { tool },
            target: "tool run grant".into(),
            verdict: event.decision.clone().unwrap_or_else(|| "-".into()),
        });
    }
    if event.action == "tool_egress" {
        let tool = payload_str(payload, "tool_id");
        let (signal, destination) = gateway_destination(payload.get("question"));
        return Some(GatewayRow {
            event: event.clone(),
            signal,
            tool: if tool.is_empty() { "-".into() } else { tool },
            target: destination,
            verdict: event.decision.clone().unwrap_or_else(|| "-".into()),
        });
    }
    if event.action == "tool_run" {
        let tool = payload_str(payload, "tool_id");
        let status = payload_str(payload, "status");
        let mut counts = Vec::new();
        if let Some(Value::Number(n)) = payload.get("assets") {
            counts.push(format!("{n} assets"));
        }
        if let Some(Value::Number(n)) = payload.get("observations") {
            counts.push(format!("{n} obs"));
        }
        if let Some(Value::Number(n)) = payload.get("relationships") {
            counts.push(format!("{n} rel"));
        }
        return Some(GatewayRow {
            event: event.clone(),
            signal: "TOOL RUN",
            tool: if tool.is_empty() { "-".into() } else { tool },
            target: if counts.is_empty() {
                "-".into()
            } else {
                counts.join(" | ")
            },
            verdict: if status.is_empty() {
                "-".into()
            } else {
                status
            },
        });
    }
    if event.event_type.starts_with("GATEWAY") || event.action.starts_with("tool_") {
        return Some(GatewayRow {
            event: event.clone(),
            signal: "GATEWAY",
            tool: payload_str(payload, "tool_id"),
            target: event.action.clone(),
            verdict: event.decision.clone().unwrap_or_else(|| "-".into()),
        });
    }
    None
}

fn gateway_destination(question: Option<&Value>) -> (&'static str, String) {
    let Some(Value::Object(map)) = question else {
        return ("EGRESS", "-".into());
    };
    if let Some(Value::Object(dns)) = map.get("dns") {
        let name = dns.get("name").and_then(Value::as_str).unwrap_or("");
        let record = dns.get("record_type").and_then(Value::as_str).unwrap_or("");
        let text = [name, record]
            .into_iter()
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        return ("DNS", if text.is_empty() { "-".into() } else { text });
    }
    if let Some(Value::Object(web)) = map.get("web") {
        let method = web.get("method").and_then(Value::as_str);
        let scheme = web.get("scheme").and_then(Value::as_str);
        let host = web.get("host").and_then(Value::as_str);
        let port = web.get("port").and_then(Value::as_u64);
        let path = web.get("path").and_then(Value::as_str).unwrap_or("");
        if let (Some(method), Some(scheme), Some(host), Some(port)) = (method, scheme, host, port) {
            return ("WEB", format!("{method} {scheme}://{host}:{port}{path}"));
        }
    }
    ("EGRESS", "-".into())
}

pub struct App {
    pub(crate) client: Option<ApiClient>,
    pub(crate) tx: Option<UnboundedSender<AppEvent>>,
    pub(crate) stream_task: Option<JoinHandle<()>>,
    pub api_url: String,
    pub token_source: String,
    pub token_file: PathBuf,
    pub log_file: PathBuf,
    pub timeout_secs: u64,
    pub refresh_secs: u64,
    pub ascii: bool,
    pub tab: Tab,
    pub dashboard: DashboardState,
    pub assessments: AssessmentsState,
    pub selected_assessment: Option<String>,
    pub detail: DetailState,
    pub findings: FindingsState,
    pub evidence: EvidenceState,
    pub events: EventsState,
    pub proxy: ProxyState,
    pub reports: ReportsState,
    pub audit: AuditState,
    pub gateway: GatewayState,
    pub providers: ProvidersState,
    pub help_scroll: usize,
    pub modal: Option<Modal>,
    pub toasts: Vec<Toast>,
    pub notifications: Vec<(String, ToastLevel)>,
    pub search: Option<SearchTarget>,
    pub quit: bool,
    pub tick: u64,
    pub last_auto_refresh: Instant,
    pub(crate) pending_start: bool,
    pub(crate) pending_policy: bool,
    pub(crate) refresh_interval: Duration,
}

impl App {
    pub fn new(config: &Config, tx: UnboundedSender<AppEvent>) -> Result<Self, TuiError> {
        let client = ApiClient::new(config).map_err(|error| TuiError::Config(error.to_string()))?;
        let mut app = Self::with_state(config, Some(client), Some(tx));
        app.load_health();
        app.load_readiness();
        app.load_assessments();
        Ok(app)
    }

    /// Headless/offline state used by `--check`: never spawns tasks or claims live data.
    pub fn offline(config: &Config) -> Self {
        Self::with_state(config, None, None)
    }

    /// Deterministic state for tests: no client, no task sender.
    pub fn for_test(ascii: bool) -> Self {
        Self::with_state(&Config::for_tests(ascii), None, None)
    }

    fn with_state(
        config: &Config,
        client: Option<ApiClient>,
        tx: Option<UnboundedSender<AppEvent>>,
    ) -> Self {
        Self {
            client,
            tx,
            stream_task: None,
            api_url: config.api_url.clone(),
            token_source: config.token_source.clone(),
            token_file: config.token_file.clone(),
            log_file: config.log_file.clone(),
            timeout_secs: config.timeout_secs,
            refresh_secs: config.refresh_secs,
            ascii: config.ascii,
            tab: Tab::Dashboard,
            dashboard: DashboardState::default(),
            assessments: AssessmentsState::default(),
            selected_assessment: None,
            detail: DetailState::default(),
            findings: FindingsState::default(),
            evidence: EvidenceState::default(),
            events: EventsState::default(),
            proxy: ProxyState::default(),
            reports: ReportsState::default(),
            audit: AuditState::default(),
            gateway: GatewayState::default(),
            providers: ProvidersState::default(),
            help_scroll: 0,
            modal: None,
            toasts: Vec::new(),
            notifications: Vec::new(),
            search: None,
            quit: false,
            tick: 0,
            last_auto_refresh: Instant::now(),
            pending_start: false,
            pending_policy: false,
            refresh_interval: Duration::from_secs(config.refresh_secs),
        }
    }

    pub fn handle_event(&mut self, event: AppEvent) {
        match event {
            AppEvent::Input(crossterm::event::Event::Key(key)) => {
                if key.kind != crossterm::event::KeyEventKind::Release {
                    self.handle_key(key);
                }
            }
            AppEvent::Input(crossterm::event::Event::Paste(text)) => self.handle_paste(&text),
            AppEvent::Input(_) => {}
            AppEvent::Api(event) => self.handle_api_event(*event),
            AppEvent::Tick => self.tick(),
        }
    }

    // ------------------------------------------------------------ notifications

    pub fn notify(&mut self, level: ToastLevel, message: impl Into<String>) {
        let message: String = message.into().chars().take(600).collect();
        self.notifications.push((message.clone(), level));
        if self.notifications.len() > MAX_HISTORY {
            let excess = self.notifications.len() - MAX_HISTORY;
            self.notifications.drain(0..excess);
        }
        self.toasts.push(Toast::new(message, level));
        if self.toasts.len() > MAX_TOASTS {
            let excess = self.toasts.len() - MAX_TOASTS;
            self.toasts.drain(0..excess);
        }
    }

    pub fn info(&mut self, message: impl Into<String>) {
        self.notify(ToastLevel::Info, message);
    }

    pub fn success(&mut self, message: impl Into<String>) {
        self.notify(ToastLevel::Success, message);
    }

    pub fn warn(&mut self, message: impl Into<String>) {
        self.notify(ToastLevel::Warning, message);
    }

    pub fn error(&mut self, message: impl Into<String>) {
        self.notify(ToastLevel::Error, message);
    }

    pub fn open_info(&mut self, title: impl Into<String>, lines: Vec<String>) {
        self.modal = Some(Modal::Info {
            title: title.into(),
            lines,
            scroll: 0,
        });
    }

    // ------------------------------------------------------------ selections

    pub fn selected_summary(&self) -> Option<&AssessmentSummary> {
        let id = self.selected_assessment.as_deref()?;
        self.assessments
            .resource
            .data
            .as_ref()?
            .items
            .iter()
            .find(|item| item.assessment.assessment_id == id)
    }

    pub fn selected_name(&self) -> String {
        if let Some(id) = &self.selected_assessment {
            if let Some(detail) = &self.detail.resource.data
                && &detail.assessment.assessment_id == id
            {
                return detail.assessment.name.clone();
            }
            if let Some(summary) = self.selected_summary() {
                return summary.assessment.name.clone();
            }
            return id.clone();
        }
        "No assessment selected".into()
    }

    pub fn detail_for_selected(&self) -> Option<&AssessmentDetail> {
        let id = self.selected_assessment.as_deref()?;
        let detail = self.detail.resource.data.as_ref()?;
        (detail.assessment.assessment_id == id).then_some(detail)
    }

    // ------------------------------------------------------------- filtering

    pub fn filtered_assessments(&self) -> Vec<&AssessmentSummary> {
        let Some(data) = &self.assessments.resource.data else {
            return Vec::new();
        };
        let query = self.assessments.search.value().trim().to_ascii_lowercase();
        data.items
            .iter()
            .filter(|summary| {
                let assessment = &summary.assessment;
                if !self
                    .assessments
                    .group
                    .matches(&assessment.state, summary.paused)
                {
                    return false;
                }
                if query.is_empty() {
                    return true;
                }
                let haystack = format!(
                    "{} {} {} {} {}",
                    assessment.name,
                    assessment.assessment_id,
                    assessment.state,
                    assessment.engagement_id,
                    summary.origins.join(" ")
                )
                .to_ascii_lowercase();
                haystack.contains(&query)
            })
            .collect()
    }

    pub fn filtered_findings(&self) -> Vec<&Finding> {
        let Some(data) = &self.findings.resource.data else {
            return Vec::new();
        };
        let query = self.findings.search.value().trim().to_ascii_lowercase();
        data.items
            .iter()
            .filter(|finding| {
                if !self.findings.severity.matches(&finding.severity.rating) {
                    return false;
                }
                if query.is_empty() {
                    return true;
                }
                let haystack = format!(
                    "{} {} {} {} {} {} {}",
                    finding.finding_id,
                    finding.title,
                    finding.classification.cwe,
                    finding.classification.owasp_category,
                    finding.affected.url,
                    finding.severity.rating,
                    finding.confidence.status
                )
                .to_ascii_lowercase();
                haystack.contains(&query)
            })
            .collect()
    }

    pub fn filtered_evidence(&self) -> Vec<&Evidence> {
        let Some(data) = &self.evidence.resource.data else {
            return Vec::new();
        };
        let query = self.evidence.search.value().trim().to_ascii_lowercase();
        data.items
            .iter()
            .filter(|evidence| {
                if query.is_empty() {
                    return true;
                }
                let haystack = format!(
                    "{} {} {} {} {} {}",
                    evidence.evidence_id,
                    evidence.kind,
                    evidence.task_id,
                    evidence.target.url,
                    evidence.context.auth_profile,
                    evidence.observed_at
                )
                .to_ascii_lowercase();
                haystack.contains(&query)
            })
            .collect()
    }

    pub fn filtered_events(&self) -> Vec<&OutboxMessage> {
        let query = self.events.search.value().trim().to_ascii_lowercase();
        self.events
            .by_seq
            .values()
            .filter(|event| {
                let payload_text = serde_json::to_string(&event.payload).unwrap_or_default();
                if !self
                    .events
                    .category
                    .matches(&event.event_type, &payload_text)
                {
                    return false;
                }
                if query.is_empty() {
                    return true;
                }
                let haystack = format!(
                    "{} {} {} {}",
                    event.seq, event.event_type, event.event_id, payload_text
                )
                .to_ascii_lowercase();
                haystack.contains(&query)
            })
            .collect()
    }

    pub fn filtered_audit(&self) -> Vec<&AuditEvent> {
        let Some(data) = &self.audit.resource.data else {
            return Vec::new();
        };
        let query = self.audit.search.value().trim().to_ascii_lowercase();
        data.items
            .iter()
            .rev()
            .filter(|event| {
                if query.is_empty() {
                    return true;
                }
                let payload_text = serde_json::to_string(&event.payload).unwrap_or_default();
                let haystack = format!(
                    "{} {} {} {} {} {} {}",
                    event.event_id,
                    event.event_type,
                    event.actor,
                    event.action,
                    event.decision.as_deref().unwrap_or(""),
                    event.assessment_id.as_deref().unwrap_or(""),
                    payload_text
                )
                .to_ascii_lowercase();
                haystack.contains(&query)
            })
            .collect()
    }

    pub fn gateway_rows(&self) -> Vec<GatewayRow> {
        let query = self.gateway.search.value().trim().to_ascii_lowercase();
        self.filtered_audit()
            .into_iter()
            .filter_map(gateway_row)
            .filter(|row| {
                if query.is_empty() {
                    return true;
                }
                let haystack = format!(
                    "{} {} {} {} {} {}",
                    row.signal,
                    row.tool,
                    row.target,
                    row.verdict,
                    row.event.action,
                    row.event.event_type
                )
                .to_ascii_lowercase();
                haystack.contains(&query)
            })
            .collect()
    }

    pub fn filtered_proxy(&self) -> Vec<&crate::models::ProxyExchange> {
        match &self.proxy.resource.data {
            Some(data) => data.items.iter().collect(),
            None => Vec::new(),
        }
    }

    pub fn filtered_reports(&self) -> Vec<&crate::models::ReportArtifact> {
        match &self.reports.resource.data {
            Some(data) => data.items.iter().collect(),
            None => Vec::new(),
        }
    }

    pub fn provider_list(&self) -> Vec<&crate::models::ProviderProfile> {
        match &self.providers.resource.data {
            Some(data) => data.providers.iter().collect(),
            None => Vec::new(),
        }
    }

    // ------------------------------------------------------------- navigation

    pub fn switch_tab(&mut self, tab: Tab) {
        if self.tab == tab {
            self.search = None;
            return;
        }
        if self.tab == Tab::Events {
            self.stop_stream();
        }
        self.tab = tab;
        self.search = None;
        self.on_tab_entered();
    }

    pub(crate) fn on_tab_entered(&mut self) {
        match self.tab {
            Tab::Dashboard => {
                if self.dashboard.health.is_stale(self.refresh_interval)
                    && self.dashboard.health.data.is_none()
                {
                    self.load_health();
                }
                if self.dashboard.readiness.data.is_none() {
                    self.load_readiness();
                }
                if self.assessments.resource.data.is_none() {
                    self.load_assessments();
                }
            }
            Tab::Assessments => {
                if self.assessments.resource.data.is_none() {
                    self.load_assessments();
                }
            }
            Tab::Detail => {
                if self.detail.resource.data.is_none() {
                    self.load_detail();
                }
                self.load_detail_extras();
            }
            Tab::Findings => {
                if self.findings.resource.data.is_none() {
                    self.load_findings();
                }
            }
            Tab::Evidence => {
                if self.evidence.resource.data.is_none() {
                    self.load_evidence();
                }
            }
            Tab::Events => {
                if self.events.enabled {
                    self.start_stream();
                }
            }
            Tab::Proxy => {
                if self.proxy.resource.data.is_none() {
                    self.reload_proxy();
                }
            }
            Tab::Reports => {
                if self.reports.resource.data.is_none() {
                    self.load_reports();
                }
                if self.findings.resource.data.is_none() {
                    self.load_findings();
                }
            }
            Tab::Audit | Tab::Gateway => {
                if self.audit.resource.data.is_none() {
                    self.load_audit();
                }
            }
            Tab::Providers => {
                if self.providers.resource.data.is_none() {
                    self.load_providers();
                }
            }
            Tab::Settings => {
                if self.dashboard.health.data.is_none() && !self.dashboard.health.loading {
                    self.load_health();
                }
                if self.dashboard.readiness.data.is_none() && !self.dashboard.readiness.loading {
                    self.load_readiness();
                }
            }
            Tab::Help => {}
        }
    }

    pub fn refresh_current_tab(&mut self) {
        self.load_tab(self.tab);
        self.info(format!(
            "Refreshing {} from the Application API",
            self.tab.title()
        ));
    }

    pub(crate) fn load_tab(&mut self, tab: Tab) {
        match tab {
            Tab::Dashboard => {
                self.load_health();
                self.load_readiness();
                self.load_assessments();
            }
            Tab::Assessments => self.load_assessments(),
            Tab::Detail => {
                self.load_detail();
                self.load_detail_extras();
            }
            Tab::Findings => self.load_findings(),
            Tab::Evidence => self.load_evidence(),
            Tab::Events => {
                if self.events.enabled {
                    self.stop_stream();
                    self.start_stream();
                }
            }
            Tab::Proxy => self.reload_proxy(),
            Tab::Reports => {
                self.load_reports();
                self.load_findings();
            }
            Tab::Audit | Tab::Gateway => self.load_audit(),
            Tab::Providers => self.load_providers(),
            Tab::Settings => {
                self.load_health();
                self.load_readiness();
            }
            Tab::Help => {}
        }
    }

    pub fn select_assessment(&mut self, id: String) {
        if self.selected_assessment.as_deref() == Some(id.as_str()) {
            return;
        }
        self.selected_assessment = Some(id);
        self.reset_assessment_data();
        self.load_detail();
        self.on_selection_changed_for_tab();
    }

    fn reset_assessment_data(&mut self) {
        self.stop_stream();
        self.pending_start = false;
        self.pending_policy = false;
        self.detail = DetailState::default();
        self.findings.resource.reset();
        self.findings.selected = 0;
        self.evidence.resource.reset();
        self.evidence.selected = 0;
        self.reports.resource.reset();
        self.reports.pane = ReportPane::Findings;
        self.reports.finding_selected = 0;
        self.reports.selected = 0;
        self.events.by_seq.clear();
        self.events.selected = 0;
        self.events.last_seq = 0;
        self.events.state = StreamState::Idle;
        self.proxy.selected = 0;
    }

    fn on_selection_changed_for_tab(&mut self) {
        match self.tab {
            Tab::Detail => self.load_detail_extras(),
            Tab::Findings => self.load_findings(),
            Tab::Evidence => self.load_evidence(),
            Tab::Reports => {
                self.load_reports();
                self.load_findings();
            }
            Tab::Events => {
                if self.events.enabled {
                    self.start_stream();
                }
            }
            Tab::Proxy if self.proxy.this_assessment => {
                self.proxy.offset = 0;
                self.proxy.selected = 0;
                self.reload_proxy();
            }
            _ => {}
        }
    }

    // ------------------------------------------------------------- task spawn

    pub(crate) fn spawn(
        &self,
        future: impl std::future::Future<Output = ApiEvent> + Send + 'static,
    ) {
        let Some(tx) = self.tx.clone() else {
            return;
        };
        tokio::spawn(async move {
            let event = future.await;
            let _ = tx.send(AppEvent::Api(Box::new(event)));
        });
    }

    // ------------------------------------------------------------- loaders

    pub(crate) fn load_health(&mut self) {
        if self.dashboard.health.loading {
            return;
        }
        self.dashboard.health.begin();
        let Some(client) = self.client.clone() else {
            return;
        };
        self.spawn(async move { ApiEvent::Health(client.health().await) });
    }

    pub(crate) fn load_readiness(&mut self) {
        if self.dashboard.readiness.loading {
            return;
        }
        self.dashboard.readiness.begin();
        let Some(client) = self.client.clone() else {
            return;
        };
        self.spawn(async move { ApiEvent::Readiness(client.readiness().await) });
    }

    pub(crate) fn load_assessments(&mut self) {
        if self.assessments.resource.loading {
            return;
        }
        self.assessments.resource.begin();
        let Some(client) = self.client.clone() else {
            return;
        };
        self.spawn(async move { ApiEvent::Assessments(client.list_assessments().await) });
    }

    pub(crate) fn load_detail(&mut self) {
        let Some(id) = self.selected_assessment.clone() else {
            return;
        };
        if self.detail.resource.loading {
            return;
        }
        self.detail.resource.begin();
        let Some(client) = self.client.clone() else {
            return;
        };
        self.spawn(async move {
            let result = client.get_assessment(&id).await;
            ApiEvent::Detail {
                assessment_id: id,
                result,
            }
        });
    }

    pub(crate) fn load_detail_extras(&mut self) {
        let Some(id) = self.selected_assessment.clone() else {
            return;
        };
        let Some(client) = self.client.clone() else {
            // Mark the resources as attempted so the UI shows loading consistently.
            if self.detail.mapping.data.is_none() && !self.detail.mapping.loading {
                self.detail.mapping.begin();
            }
            if self.detail.assets.data.is_none() && !self.detail.assets.loading {
                self.detail.assets.begin();
            }
            if self.detail.endpoints.data.is_none() && !self.detail.endpoints.loading {
                self.detail.endpoints.begin();
            }
            if self.detail.inventory.data.is_none() && !self.detail.inventory.loading {
                self.detail.inventory.begin();
            }
            if self.detail.cves.data.is_none() && !self.detail.cves.loading {
                self.detail.cves.begin();
            }
            return;
        };
        if !self.detail.mapping.loading {
            self.detail.mapping.begin();
            let c = client.clone();
            let id2 = id.clone();
            self.spawn(async move {
                ApiEvent::Mapping {
                    assessment_id: id2.clone(),
                    result: c.get_mapping(&id2).await,
                }
            });
        }
        if !self.detail.assets.loading {
            self.detail.assets.begin();
            let c = client.clone();
            let id2 = id.clone();
            self.spawn(async move {
                ApiEvent::Assets {
                    assessment_id: id2.clone(),
                    result: c.list_assets(&id2).await,
                }
            });
        }
        if !self.detail.endpoints.loading {
            self.detail.endpoints.begin();
            let c = client.clone();
            let id2 = id.clone();
            self.spawn(async move {
                ApiEvent::Endpoints {
                    assessment_id: id2.clone(),
                    result: c.list_endpoints(&id2).await,
                }
            });
        }
        if !self.detail.inventory.loading {
            self.detail.inventory.begin();
            let c = client.clone();
            let id2 = id.clone();
            self.spawn(async move {
                ApiEvent::Inventory {
                    assessment_id: id2.clone(),
                    result: c.get_inventory(&id2).await,
                }
            });
        }
        if !self.detail.cves.loading {
            self.detail.cves.begin();
            self.spawn(async move {
                let result = client.list_possible_cves(&id).await;
                ApiEvent::PossibleCves {
                    assessment_id: id,
                    result,
                }
            });
        }
    }

    pub(crate) fn load_findings(&mut self) {
        let Some(id) = self.selected_assessment.clone() else {
            return;
        };
        if self.findings.resource.loading {
            return;
        }
        self.findings.resource.begin();
        let Some(client) = self.client.clone() else {
            return;
        };
        self.spawn(async move {
            let result = client.list_findings(&id).await;
            ApiEvent::Findings {
                assessment_id: id,
                result,
            }
        });
    }

    pub(crate) fn load_evidence(&mut self) {
        let Some(id) = self.selected_assessment.clone() else {
            return;
        };
        if self.evidence.resource.loading {
            return;
        }
        self.evidence.resource.begin();
        let Some(client) = self.client.clone() else {
            return;
        };
        self.spawn(async move {
            let result = client.list_evidence(&id).await;
            ApiEvent::Evidence {
                assessment_id: id,
                result,
            }
        });
    }

    pub(crate) fn load_reports(&mut self) {
        let Some(id) = self.selected_assessment.clone() else {
            return;
        };
        if self.reports.resource.loading {
            return;
        }
        self.reports.resource.begin();
        let Some(client) = self.client.clone() else {
            return;
        };
        self.spawn(async move {
            let result = client.list_reports(&id).await;
            ApiEvent::Reports {
                assessment_id: id,
                result,
            }
        });
    }

    pub(crate) fn load_audit(&mut self) {
        if self.audit.resource.loading {
            return;
        }
        self.audit.resource.begin();
        let Some(client) = self.client.clone() else {
            return;
        };
        self.spawn(async move { ApiEvent::Audit(client.list_audit().await) });
    }

    pub(crate) fn load_providers(&mut self) {
        if self.providers.resource.loading {
            return;
        }
        self.providers.resource.begin();
        let Some(client) = self.client.clone() else {
            return;
        };
        self.spawn(async move { ApiEvent::Providers(client.list_providers().await) });
    }

    pub(crate) fn reload_proxy(&mut self) {
        self.proxy.generation = self.proxy.generation.wrapping_add(1);
        let generation = self.proxy.generation;
        self.proxy.resource.begin();
        let query = ProxyQuery {
            limit: self.proxy.limit,
            offset: self.proxy.offset,
            assessment_id: if self.proxy.this_assessment {
                self.selected_assessment.clone()
            } else {
                None
            },
            method: None,
            status_code: None,
            decision: self.proxy.decision.api_value().map(str::to_string),
            search: {
                let value = self.proxy.search.value().trim();
                (!value.is_empty()).then(|| value.to_string())
            },
        };
        let Some(client) = self.client.clone() else {
            return;
        };
        self.spawn(async move {
            let result = client.list_proxy_traffic(&query).await;
            ApiEvent::ProxyTraffic { generation, result }
        });
    }

    // ------------------------------------------------------------- streaming

    pub(crate) fn start_stream(&mut self) {
        self.stop_stream_task();
        let Some(id) = self.selected_assessment.clone() else {
            self.events.state = StreamState::Idle;
            return;
        };
        if !self.events.enabled {
            self.events.state = StreamState::Idle;
            return;
        }
        self.events.state = StreamState::Connecting;
        self.spawn_replay_request(&id);
    }

    pub(crate) fn spawn_replay_request(&mut self, assessment_id: &str) {
        let since = self.events.last_seq;
        let id = assessment_id.to_string();
        let Some(client) = self.client.clone() else {
            return;
        };
        self.spawn(async move {
            let result = client.list_events(&id, since).await;
            ApiEvent::EventsReplay {
                assessment_id: id,
                result,
            }
        });
    }

    pub(crate) fn spawn_stream_websocket(&mut self) {
        let Some(id) = self.selected_assessment.clone() else {
            return;
        };
        let Some(client) = self.client.clone() else {
            return;
        };
        let Some(tx) = self.tx.clone() else {
            return;
        };
        let since = self.events.last_seq;
        let handle = tokio::spawn(client.run_event_stream(id, since, tx));
        self.stream_task = Some(handle);
    }

    pub(crate) fn stop_stream_task(&mut self) {
        if let Some(handle) = self.stream_task.take() {
            handle.abort();
        }
    }

    pub fn stop_stream(&mut self) {
        self.stop_stream_task();
        self.events.state = StreamState::Idle;
    }

    pub(crate) fn merge_event(&mut self, event: OutboxMessage) {
        if let Some(id) = &self.selected_assessment {
            if &event.assessment_id != id {
                return;
            }
        } else {
            return;
        }
        let len_before = self.filtered_events().len();
        let was_tail = len_before == 0 || self.events.selected + 1 >= len_before;
        let seq = event.seq;
        if seq > self.events.last_seq {
            self.events.last_seq = seq;
        }
        self.events.by_seq.entry(seq).or_insert(event);
        let len_after = self.filtered_events().len();
        if len_after > 0 && (was_tail || self.events.selected >= len_after) {
            self.events.selected = len_after - 1;
        }
    }

    // ------------------------------------------------------------- helpers

    pub(crate) fn search_input(&self, target: SearchTarget) -> &TextInput {
        match target {
            SearchTarget::Assessments => &self.assessments.search,
            SearchTarget::Findings => &self.findings.search,
            SearchTarget::Evidence => &self.evidence.search,
            SearchTarget::Events => &self.events.search,
            SearchTarget::Proxy => &self.proxy.search,
            SearchTarget::Audit => &self.audit.search,
            SearchTarget::Gateway => &self.gateway.search,
        }
    }

    pub(crate) fn search_input_mut(&mut self, target: SearchTarget) -> &mut TextInput {
        match target {
            SearchTarget::Assessments => &mut self.assessments.search,
            SearchTarget::Findings => &mut self.findings.search,
            SearchTarget::Evidence => &mut self.evidence.search,
            SearchTarget::Events => &mut self.events.search,
            SearchTarget::Proxy => &mut self.proxy.search,
            SearchTarget::Audit => &mut self.audit.search,
            SearchTarget::Gateway => &mut self.gateway.search,
        }
    }

    pub(crate) fn after_filter_change(&mut self, target: SearchTarget) {
        match target {
            SearchTarget::Assessments => self.assessments.selected = 0,
            SearchTarget::Findings => self.findings.selected = 0,
            SearchTarget::Evidence => self.evidence.selected = 0,
            SearchTarget::Events => self.events.selected = 0,
            SearchTarget::Audit => self.audit.selected = 0,
            SearchTarget::Gateway => self.gateway.selected = 0,
            SearchTarget::Proxy => {
                self.proxy.selected = 0;
                self.proxy.offset = 0;
                self.reload_proxy();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tab_order_and_search_targets() {
        assert_eq!(Tab::Dashboard.step(true), Tab::Assessments);
        assert_eq!(Tab::Dashboard.step(false), Tab::Help);
        assert_eq!(Tab::Help.step(true), Tab::Dashboard);
        for tab in Tab::ALL {
            let index = Tab::ALL
                .iter()
                .position(|candidate| *candidate == tab)
                .unwrap();
            assert_eq!(tab.index(), index);
            assert!(!tab.title().is_empty());
            assert!(!tab.key_hint().is_empty());
        }
        assert_eq!(SearchTarget::from_tab(Tab::Help), None);
        assert_eq!(
            SearchTarget::from_tab(Tab::Proxy),
            Some(SearchTarget::Proxy)
        );
        for target in [
            SearchTarget::Assessments,
            SearchTarget::Findings,
            SearchTarget::Evidence,
            SearchTarget::Events,
            SearchTarget::Proxy,
            SearchTarget::Audit,
            SearchTarget::Gateway,
        ] {
            assert!(!target.label().is_empty());
        }
    }

    #[test]
    fn assessment_groups_classify_states() {
        assert!(AssessmentGroup::All.matches("CREATED", false));
        assert!(AssessmentGroup::Active.matches("AUTHORIZED", false));
        assert!(AssessmentGroup::Active.matches("RUNNING", false));
        assert!(!AssessmentGroup::Active.matches("RUNNING", true));
        assert!(AssessmentGroup::Paused.matches("RUNNING", true));
        assert!(AssessmentGroup::Paused.matches("PAUSED", false));
        assert!(AssessmentGroup::Done.matches("COMPLETED", false));
        assert!(AssessmentGroup::Done.matches("COMPLETED_WITH_LIMITATIONS", false));
        assert!(!AssessmentGroup::Done.matches("FAILED", false));
        assert!(AssessmentGroup::Failed.matches("FAILED", false));
        assert!(AssessmentGroup::Failed.matches("CANCELLED", false));
        assert!(AssessmentGroup::Failed.matches("REVOKED", false));
        assert_eq!(AssessmentGroup::Failed.next(), AssessmentGroup::All);
    }

    #[test]
    fn filters_cycle() {
        assert_eq!(SeverityFilter::All.next(), SeverityFilter::Critical);
        assert_eq!(SeverityFilter::Low.next(), SeverityFilter::All);
        assert!(SeverityFilter::High.matches("high"));
        assert!(!SeverityFilter::High.matches("LOW"));
        assert_eq!(DecisionFilter::Allow.api_value(), Some("ALLOW"));
        assert_eq!(DecisionFilter::All.api_value(), None);
        assert_eq!(DecisionFilter::Deny.next(), DecisionFilter::All);
        assert!(EventCategory::Evidence.matches("EVIDENCE_RECORDED", "{}"));
        assert!(EventCategory::Gateway.matches("GATEWAY_RESULT", "{}"));
        assert!(EventCategory::Tool.matches("TOOL_RUN", "{}"));
        assert!(EventCategory::Tool.matches("TOOL_RUN", "{}"));
        assert!(!EventCategory::Report.matches("STATE_CHANGED", "{\"state\":\"RUNNING\"}"));
        assert!(EventCategory::Assessment.matches("STATE_CHANGED", "{}"));
        assert_eq!(EventCategory::Tool.next(), EventCategory::All);
    }

    #[test]
    fn detail_sections_step_and_wrap() {
        assert_eq!(DetailSection::Overview.step(true), DetailSection::Scope);
        assert_eq!(DetailSection::Overview.step(false), DetailSection::Auth);
        assert_eq!(DetailSection::Auth.step(true), DetailSection::Overview);
        for section in DetailSection::ALL {
            assert!(!section.title().is_empty());
        }
    }

    #[test]
    fn gateway_rows_classify_tool_events() {
        let mut payload = BTreeMap::new();
        payload.insert("tool_id".to_string(), Value::String("nmap".into()));
        let event = AuditEvent {
            event_id: "evt_1".into(),
            assessment_id: Some("asmt_1".into()),
            event_type: "TOOL".into(),
            actor: "runner".into(),
            action: "tool_grant".into(),
            decision: Some("ALLOW".into()),
            policy_version: None,
            payload,
            timestamp: "2026-12-31T12:00:00Z".into(),
            prev_hash: String::new(),
            hash: String::new(),
        };
        let row = gateway_row(&event).expect("gateway row");
        assert_eq!(row.signal, "GRANT");
        assert_eq!(row.tool, "nmap");
        assert_eq!(row.verdict, "ALLOW");

        let mut payload = BTreeMap::new();
        payload.insert(
            "question".to_string(),
            serde_json::json!({"web": {"method": "GET", "scheme": "http", "host": "aegis-shop", "port": 8000, "path": "/"}}),
        );
        payload.insert("tool_id".to_string(), Value::String("nuclei".into()));
        let event = AuditEvent {
            action: "tool_egress".into(),
            payload,
            ..event
        };
        let row = gateway_row(&event).expect("egress row");
        assert_eq!(row.signal, "WEB");
        assert_eq!(row.target, "GET http://aegis-shop:8000/");

        let benign = AuditEvent {
            action: "assessment_created".into(),
            event_type: "ASSESSMENT".into(),
            payload: BTreeMap::new(),
            ..event
        };
        assert!(gateway_row(&benign).is_none());
    }

    #[test]
    fn search_and_filters_apply_to_resources() {
        let mut app = App::for_test(false);
        app.assessments.resource.succeed(AssessmentListResponse {
            items: vec![make_summary("asmt_1", "Aegis Shop", "RUNNING", false)],
            total: 1,
        });
        assert_eq!(app.filtered_assessments().len(), 1);
        app.assessments.search.set("shop");
        assert_eq!(app.filtered_assessments().len(), 1);
        app.assessments.search.set("other");
        assert!(app.filtered_assessments().is_empty());
        app.assessments.search.clear();
        app.assessments.group = AssessmentGroup::Failed;
        assert!(app.filtered_assessments().is_empty());
    }

    pub(crate) fn make_summary(
        id: &str,
        name: &str,
        state: &str,
        paused: bool,
    ) -> AssessmentSummary {
        AssessmentSummary {
            assessment: crate::models::Assessment {
                assessment_id: id.into(),
                name: name.into(),
                state: state.into(),
                engagement_id: "eng_1".into(),
                created_at: "2026-12-31T12:00:00Z".into(),
                updated_at: "2026-12-31T12:00:00Z".into(),
                terminal_reason: None,
            },
            origins: vec!["http://aegis-shop:8000".into()],
            paused,
            task_count: 0,
            evidence_count: 0,
            finding_count: 0,
            requests_used: 0,
            max_total_requests: 100,
        }
    }
}
