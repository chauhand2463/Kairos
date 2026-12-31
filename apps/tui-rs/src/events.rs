//! Messages delivered to the UI loop: terminal input, API results, and ticks.

use crossterm::event::Event as TerminalEvent;

use crate::error::ApiError;
use crate::models::{
    AssessmentDetail, AssessmentListResponse, AssetListResponse, AuditPayload,
    AuditVerificationResult, EndpointListResponse, EventPage, EvidenceListResponse, EvidenceView,
    FindingListResponse, FindingReplay, InventorySnapshot, MappingSnapshot, OutboxMessage,
    PossibleCveResponse, ProbeResponse, ProviderTestResult, ProvidersPayload, ProxyExchange,
    ProxyTrafficList, ReadinessReport, ReportArtifact, ReportArtifactListResponse, ReportContent,
    ScopeUpdateRequest, SystemHealth,
};

/// Results of background work. The UI thread owns all state and applies these.
// ApiEvent is boxed inside AppEvent::Api, so one large variant costs nothing.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone)]
pub enum ApiEvent {
    Health(Result<SystemHealth, ApiError>),
    Readiness(Result<ReadinessReport, ApiError>),
    Assessments(Result<AssessmentListResponse, ApiError>),
    Detail {
        assessment_id: String,
        result: Result<AssessmentDetail, ApiError>,
    },
    Action {
        assessment_id: String,
        action: &'static str,
        result: Result<AssessmentDetail, ApiError>,
    },
    Created(Result<AssessmentDetail, ApiError>),
    ScopeUpdated {
        assessment_id: String,
        request: ScopeUpdateRequest,
        result: Result<AssessmentDetail, ApiError>,
    },
    Mapping {
        assessment_id: String,
        result: Result<MappingSnapshot, ApiError>,
    },
    Assets {
        assessment_id: String,
        result: Result<AssetListResponse, ApiError>,
    },
    Endpoints {
        assessment_id: String,
        result: Result<EndpointListResponse, ApiError>,
    },
    Inventory {
        assessment_id: String,
        result: Result<InventorySnapshot, ApiError>,
    },
    PossibleCves {
        assessment_id: String,
        result: Result<PossibleCveResponse, ApiError>,
    },
    Findings {
        assessment_id: String,
        result: Result<FindingListResponse, ApiError>,
    },
    Evidence {
        assessment_id: String,
        result: Result<EvidenceListResponse, ApiError>,
    },
    EvidenceView {
        evidence_id: String,
        result: Result<EvidenceView, ApiError>,
    },
    Replay {
        finding_id: String,
        result: Result<FindingReplay, ApiError>,
    },
    Reports {
        assessment_id: String,
        result: Result<ReportArtifactListResponse, ApiError>,
    },
    ReportGenerated {
        assessment_id: String,
        result: Result<ReportArtifact, ApiError>,
    },
    ReportContent {
        report_id: String,
        result: Result<ReportContent, ApiError>,
    },
    ProxyTraffic {
        generation: u64,
        result: Result<ProxyTrafficList, ApiError>,
    },
    ProxyDetail {
        exchange_id: String,
        result: Result<ProxyExchange, ApiError>,
    },
    Providers(Result<ProvidersPayload, ApiError>),
    ProviderAction {
        action: &'static str,
        result: Result<String, ApiError>,
    },
    ProviderTest {
        provider_id: String,
        result: Result<ProviderTestResult, ApiError>,
    },
    Audit(Result<AuditPayload, ApiError>),
    AuditVerify(Result<AuditVerificationResult, ApiError>),
    PolicyCheck {
        assessment_id: String,
        result: Result<ProbeResponse, ApiError>,
    },
    EventsReplay {
        assessment_id: String,
        result: Result<EventPage, ApiError>,
    },
    StreamConnected {
        assessment_id: String,
    },
    StreamEvent(Box<OutboxMessage>),
    StreamError {
        assessment_id: String,
        message: String,
    },
}

#[derive(Debug)]
pub enum AppEvent {
    Input(TerminalEvent),
    Api(Box<ApiEvent>),
    Tick,
}
