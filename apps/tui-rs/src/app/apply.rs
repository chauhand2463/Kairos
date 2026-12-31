//! Application of background API results and ticks to UI state.

use std::time::Instant;

use crate::app::{App, ConfirmAction, EVENT_REPLAY_PAGE, Modal, StreamState, TOAST_TTL};
use crate::detail_views::{
    audit_verification, evidence_view, finding_replay, probe_result, provider_test, proxy_exchange,
    report_content,
};
use crate::events::ApiEvent;
use crate::forms::FormPurpose;
use crate::state::ToastLevel;

fn clamp_selected(selected: usize, len: usize) -> usize {
    if len == 0 { 0 } else { selected.min(len - 1) }
}

impl App {
    pub fn handle_api_event(&mut self, event: ApiEvent) {
        match event {
            ApiEvent::Health(result) => match result {
                Ok(health) => self.dashboard.health.succeed(health),
                Err(error) => self.dashboard.health.fail(error.to_string()),
            },
            ApiEvent::Readiness(result) => match result {
                Ok(readiness) => self.dashboard.readiness.succeed(readiness),
                Err(error) => self.dashboard.readiness.fail(error.to_string()),
            },
            ApiEvent::Assessments(result) => self.apply_assessments(result),
            ApiEvent::Detail {
                assessment_id,
                result,
            } => self.apply_detail(assessment_id, result),
            ApiEvent::Action {
                assessment_id,
                action,
                result,
            } => self.apply_action(assessment_id, action, result),
            ApiEvent::Created(result) => self.apply_created(result),
            ApiEvent::ScopeUpdated {
                assessment_id,
                request: _,
                result,
            } => self.apply_scope_updated(assessment_id, result),
            ApiEvent::Mapping {
                assessment_id,
                result,
            } => {
                if self.selected_assessment.as_deref() == Some(assessment_id.as_str()) {
                    match result {
                        Ok(value) => self.detail.mapping.succeed(value),
                        Err(error) => self.detail.mapping.fail(error.to_string()),
                    }
                }
            }
            ApiEvent::Assets {
                assessment_id,
                result,
            } => {
                if self.selected_assessment.as_deref() == Some(assessment_id.as_str()) {
                    match result {
                        Ok(value) => self.detail.assets.succeed(value),
                        Err(error) => self.detail.assets.fail(error.to_string()),
                    }
                }
            }
            ApiEvent::Endpoints {
                assessment_id,
                result,
            } => {
                if self.selected_assessment.as_deref() == Some(assessment_id.as_str()) {
                    match result {
                        Ok(value) => self.detail.endpoints.succeed(value),
                        Err(error) => self.detail.endpoints.fail(error.to_string()),
                    }
                }
            }
            ApiEvent::Inventory {
                assessment_id,
                result,
            } => {
                if self.selected_assessment.as_deref() == Some(assessment_id.as_str()) {
                    match result {
                        Ok(value) => self.detail.inventory.succeed(value),
                        Err(error) => self.detail.inventory.fail(error.to_string()),
                    }
                }
            }
            ApiEvent::PossibleCves {
                assessment_id,
                result,
            } => {
                if self.selected_assessment.as_deref() == Some(assessment_id.as_str()) {
                    match result {
                        Ok(value) => self.detail.cves.succeed(value),
                        Err(error) => self.detail.cves.fail(error.to_string()),
                    }
                }
            }
            ApiEvent::Findings {
                assessment_id,
                result,
            } => {
                if self.selected_assessment.as_deref() == Some(assessment_id.as_str()) {
                    match result {
                        Ok(value) => {
                            self.findings.resource.succeed(value);
                            let len = self.filtered_findings().len();
                            self.findings.selected = clamp_selected(self.findings.selected, len);
                            self.reports.finding_selected =
                                clamp_selected(self.reports.finding_selected, len);
                        }
                        Err(error) => self.findings.resource.fail(error.to_string()),
                    }
                }
            }
            ApiEvent::Evidence {
                assessment_id,
                result,
            } => {
                if self.selected_assessment.as_deref() == Some(assessment_id.as_str()) {
                    match result {
                        Ok(value) => {
                            self.evidence.resource.succeed(value);
                            let len = self.filtered_evidence().len();
                            self.evidence.selected = clamp_selected(self.evidence.selected, len);
                        }
                        Err(error) => self.evidence.resource.fail(error.to_string()),
                    }
                }
            }
            ApiEvent::EvidenceView {
                evidence_id,
                result,
            } => match result {
                Ok(view) => {
                    let (title, lines) = evidence_view(&view);
                    self.open_info(title, lines);
                }
                Err(error) => self.error(format!("Evidence {evidence_id}: {error}")),
            },
            ApiEvent::Replay { finding_id, result } => match result {
                Ok(replay) => {
                    let (title, lines) = finding_replay(&replay);
                    self.open_info(title, lines);
                }
                Err(error) => self.error(format!("Finding replay {finding_id}: {error}")),
            },
            ApiEvent::Reports {
                assessment_id,
                result,
            } => {
                if self.selected_assessment.as_deref() == Some(assessment_id.as_str()) {
                    match result {
                        Ok(value) => {
                            self.reports.resource.succeed(value);
                            let len = self.filtered_reports().len();
                            self.reports.selected = clamp_selected(self.reports.selected, len);
                        }
                        Err(error) => self.reports.resource.fail(error.to_string()),
                    }
                }
            }
            ApiEvent::ReportGenerated {
                assessment_id,
                result,
            } => self.apply_report_generated(assessment_id, result),
            ApiEvent::ReportContent { report_id, result } => match result {
                Ok(content) => {
                    let (title, lines) = report_content(&content);
                    self.open_info(title, lines);
                }
                Err(error) => self.error(format!("Report {report_id}: {error}")),
            },
            ApiEvent::ProxyTraffic { generation, result } => {
                if generation != self.proxy.generation {
                    return;
                }
                match result {
                    Ok(value) => {
                        self.proxy.resource.succeed(value);
                        let len = self.filtered_proxy().len();
                        self.proxy.selected = clamp_selected(self.proxy.selected, len);
                    }
                    Err(error) => self.proxy.resource.fail(error.to_string()),
                }
            }
            ApiEvent::ProxyDetail {
                exchange_id,
                result,
            } => match result {
                Ok(exchange) => {
                    let (title, lines) = proxy_exchange(&exchange);
                    self.open_info(title, lines);
                }
                Err(error) => self.error(format!("Proxy exchange {exchange_id}: {error}")),
            },
            ApiEvent::Providers(result) => match result {
                Ok(payload) => {
                    self.providers.resource.succeed(payload);
                    let len = self.provider_list().len();
                    self.providers.selected = clamp_selected(self.providers.selected, len);
                }
                Err(error) => self.providers.resource.fail(error.to_string()),
            },
            ApiEvent::ProviderAction { action, result } => {
                self.apply_provider_action(action, result)
            }
            ApiEvent::ProviderTest {
                provider_id: _,
                result,
            } => {
                match result {
                    Ok(test) => {
                        let (title, lines) = provider_test(&test);
                        self.open_info(title, lines);
                    }
                    Err(error) => self.error(format!("Provider test failed: {error}")),
                }
                self.load_providers();
            }
            ApiEvent::Audit(result) => match result {
                Ok(payload) => {
                    self.audit.resource.succeed(payload);
                    let len = self.filtered_audit().len();
                    self.audit.selected = clamp_selected(self.audit.selected, len);
                    let gateway_len = self.gateway_rows().len();
                    self.gateway.selected = clamp_selected(self.gateway.selected, gateway_len);
                }
                Err(error) => self.audit.resource.fail(error.to_string()),
            },
            ApiEvent::AuditVerify(result) => match result {
                Ok(verification) => {
                    let (title, lines) = audit_verification(&verification);
                    let level = if verification.valid {
                        ToastLevel::Success
                    } else {
                        ToastLevel::Error
                    };
                    self.notify(level, title.clone());
                    self.audit.last_verify = Some(verification);
                    self.open_info(title, lines);
                }
                Err(error) => self.error(format!("Audit verification failed: {error}")),
            },
            ApiEvent::PolicyCheck {
                assessment_id,
                result,
            } => self.apply_policy_check(assessment_id, result),
            ApiEvent::EventsReplay {
                assessment_id,
                result,
            } => self.apply_events_replay(assessment_id, result),
            ApiEvent::StreamConnected { assessment_id } => {
                if self.tab == crate::app::Tab::Events
                    && self.events.enabled
                    && self.selected_assessment.as_deref() == Some(assessment_id.as_str())
                {
                    self.events.state = StreamState::Live;
                }
            }
            ApiEvent::StreamEvent(event) => {
                if self.tab == crate::app::Tab::Events && self.events.enabled {
                    self.merge_event(*event);
                }
            }
            ApiEvent::StreamError {
                assessment_id,
                message,
            } => {
                if self.tab == crate::app::Tab::Events
                    && self.events.enabled
                    && self.selected_assessment.as_deref() == Some(assessment_id.as_str())
                {
                    self.events.state = StreamState::Error(message);
                }
            }
        }
    }

    fn apply_assessments(
        &mut self,
        result: Result<crate::models::AssessmentListResponse, crate::error::ApiError>,
    ) {
        match result {
            Ok(response) => {
                self.assessments.resource.succeed(response);
                let len = self.filtered_assessments().len();
                self.assessments.selected = clamp_selected(self.assessments.selected, len);
                if self.selected_assessment.is_none() {
                    let first = self
                        .assessments
                        .resource
                        .data
                        .as_ref()
                        .and_then(|data| data.items.first())
                        .map(|item| item.assessment.assessment_id.clone());
                    if let Some(id) = first {
                        self.select_assessment(id);
                    }
                }
            }
            Err(error) => self.assessments.resource.fail(error.to_string()),
        }
    }

    fn apply_detail(
        &mut self,
        assessment_id: String,
        result: Result<crate::models::AssessmentDetail, crate::error::ApiError>,
    ) {
        if self.selected_assessment.as_deref() != Some(assessment_id.as_str()) {
            return;
        }
        match result {
            Ok(detail) => {
                self.detail.resource.succeed(detail);
                if std::mem::take(&mut self.pending_start) {
                    if let Some(modal) = self.build_confirm_start() {
                        self.modal = Some(modal);
                    }
                } else if std::mem::take(&mut self.pending_policy) {
                    self.open_policy_check_form();
                }
            }
            Err(error) => {
                self.detail.resource.fail(error.to_string());
                if std::mem::take(&mut self.pending_start) {
                    self.error(format!("Could not load assessment before start: {error}"));
                }
                if std::mem::take(&mut self.pending_policy) {
                    self.error(format!(
                        "Could not load assessment before policy check: {error}"
                    ));
                }
            }
        }
    }

    fn apply_action(
        &mut self,
        assessment_id: String,
        action: &'static str,
        result: Result<crate::models::AssessmentDetail, crate::error::ApiError>,
    ) {
        let current = self.selected_assessment.as_deref() == Some(assessment_id.as_str());
        match result {
            Ok(detail) => {
                if current {
                    self.detail.resource.succeed(detail);
                }
                let closes = match (&self.modal, action) {
                    (
                        Some(Modal::ConfirmStart {
                            assessment_id: modal_id,
                            submitting: true,
                            ..
                        }),
                        "start",
                    ) => modal_id == &assessment_id,
                    (
                        Some(Modal::Form {
                            purpose:
                                FormPurpose::CancelAssessment {
                                    assessment_id: modal_id,
                                    ..
                                },
                            submitting: true,
                            ..
                        }),
                        "cancel",
                    ) => modal_id == &assessment_id,
                    (
                        Some(Modal::Form {
                            purpose:
                                FormPurpose::RevokeAssessment {
                                    assessment_id: modal_id,
                                    ..
                                },
                            submitting: true,
                            ..
                        }),
                        "revoke",
                    ) => modal_id == &assessment_id,
                    _ => false,
                };
                if closes {
                    self.modal = None;
                }
                self.success(action_success(action));
                self.load_assessments();
                if current
                    && matches!(action, "cancel" | "revoke")
                    && self.tab == crate::app::Tab::Events
                {
                    self.stop_stream();
                    self.start_stream();
                }
            }
            Err(error) => {
                let message = error.to_string();
                let handled = match (&mut self.modal, action) {
                    (
                        Some(Modal::ConfirmStart {
                            assessment_id: modal_id,
                            submitting,
                            error: modal_error,
                            ..
                        }),
                        "start",
                    ) if modal_id == &assessment_id => {
                        *submitting = false;
                        *modal_error = Some(message.clone());
                        true
                    }
                    (
                        Some(Modal::Form {
                            purpose:
                                FormPurpose::CancelAssessment {
                                    assessment_id: modal_id,
                                    ..
                                },
                            submitting,
                            form,
                        }),
                        "cancel",
                    ) if modal_id == &assessment_id => {
                        *submitting = false;
                        form.set_error(message.clone());
                        true
                    }
                    (
                        Some(Modal::Form {
                            purpose:
                                FormPurpose::RevokeAssessment {
                                    assessment_id: modal_id,
                                    ..
                                },
                            submitting,
                            form,
                        }),
                        "revoke",
                    ) if modal_id == &assessment_id => {
                        *submitting = false;
                        form.set_error(message.clone());
                        true
                    }
                    _ => false,
                };
                if !handled {
                    self.error(format!("{} failed: {}", action_verb(action), message));
                }
            }
        }
    }

    fn apply_created(
        &mut self,
        result: Result<crate::models::AssessmentDetail, crate::error::ApiError>,
    ) {
        match result {
            Ok(detail) => {
                if matches!(self.modal, Some(Modal::CreateWizard { .. })) {
                    self.modal = None;
                }
                let id = detail.assessment.assessment_id.clone();
                let name = detail.assessment.name.clone();
                self.success(format!("Assessment '{name}' created ({id})"));
                self.selected_assessment = Some(id);
                self.reset_assessment_data();
                self.detail.resource.succeed(detail);
                self.load_assessments();
                if self.tab != crate::app::Tab::Detail {
                    self.tab = crate::app::Tab::Detail;
                    self.search = None;
                }
                self.load_detail_extras();
            }
            Err(error) => {
                let message = error.to_string();
                let handled = if let Some(Modal::CreateWizard { wizard }) = &mut self.modal {
                    wizard.error = Some(message.clone());
                    wizard.submitting = false;
                    true
                } else {
                    false
                };
                if !handled {
                    self.error(format!("Assessment creation failed: {message}"));
                }
            }
        }
    }

    fn apply_scope_updated(
        &mut self,
        assessment_id: String,
        result: Result<crate::models::AssessmentDetail, crate::error::ApiError>,
    ) {
        let current = self.selected_assessment.as_deref() == Some(assessment_id.as_str());
        match result {
            Ok(detail) => {
                if current {
                    self.detail.resource.succeed(detail);
                }
                let closes = matches!(
                    &self.modal,
                    Some(Modal::Form {
                        purpose: FormPurpose::ScopeEdit { assessment_id: modal_id },
                        submitting: true,
                        ..
                    }) if modal_id == &assessment_id
                );
                if closes {
                    self.modal = None;
                }
                self.success("Scope updated");
                self.load_assessments();
                if self.proxy.this_assessment {
                    self.reload_proxy();
                }
            }
            Err(error) => {
                let message = error.to_string();
                let handled = if let Some(Modal::Form {
                    purpose:
                        FormPurpose::ScopeEdit {
                            assessment_id: modal_id,
                        },
                    form,
                    submitting,
                }) = &mut self.modal
                {
                    if modal_id == &assessment_id {
                        *submitting = false;
                        form.set_error(message.clone());
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };
                if !handled {
                    self.error(format!("Scope update failed: {message}"));
                }
                if current {
                    self.detail.resource.fail(message);
                }
            }
        }
    }

    fn apply_report_generated(
        &mut self,
        assessment_id: String,
        result: Result<crate::models::ReportArtifact, crate::error::ApiError>,
    ) {
        let current = self.selected_assessment.as_deref() == Some(assessment_id.as_str());
        match result {
            Ok(artifact) => {
                let closes = matches!(
                    &self.modal,
                    Some(Modal::Form {
                        purpose: FormPurpose::ReportGenerate { assessment_id: modal_id },
                        submitting: true,
                        ..
                    }) if modal_id == &assessment_id
                );
                if closes {
                    self.modal = None;
                }
                self.success(format!(
                    "Report {} generated ({})",
                    artifact.report_id, artifact.format
                ));
                if current {
                    self.load_reports();
                }
            }
            Err(error) => {
                let message = error.to_string();
                let handled = if let Some(Modal::Form {
                    purpose:
                        FormPurpose::ReportGenerate {
                            assessment_id: modal_id,
                        },
                    form,
                    submitting,
                }) = &mut self.modal
                {
                    if modal_id == &assessment_id {
                        *submitting = false;
                        form.set_error(message.clone());
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };
                if !handled {
                    self.error(format!("Report generation failed: {message}"));
                }
            }
        }
    }

    fn apply_provider_action(
        &mut self,
        action: &'static str,
        result: Result<String, crate::error::ApiError>,
    ) {
        match action {
            "provider_create" | "provider_update" => match result {
                Ok(provider_id) => {
                    let closes = matches!(
                        &self.modal,
                        Some(Modal::Form {
                            purpose: FormPurpose::ProviderCreate | FormPurpose::ProviderEdit { .. },
                            submitting: true,
                            ..
                        })
                    );
                    if closes {
                        self.modal = None;
                    }
                    let label = if action == "provider_create" {
                        "Provider created"
                    } else {
                        "Provider updated"
                    };
                    self.success(format!("{label}: {provider_id}"));
                    self.load_providers();
                }
                Err(error) => {
                    let message = error.to_string();
                    let handled = if let Some(Modal::Form {
                        purpose: FormPurpose::ProviderCreate | FormPurpose::ProviderEdit { .. },
                        form,
                        submitting,
                    }) = &mut self.modal
                    {
                        *submitting = false;
                        form.set_error(message.clone());
                        true
                    } else {
                        false
                    };
                    if !handled {
                        self.error(format!("Provider save failed: {message}"));
                    }
                }
            },
            "provider_delete" => match result {
                Ok(provider_id) => {
                    let closes = matches!(
                        &self.modal,
                        Some(Modal::Confirm {
                            action: ConfirmAction::DeleteProvider { .. },
                            submitting: true,
                            ..
                        })
                    );
                    if closes {
                        self.modal = None;
                    }
                    self.success(format!("Provider deleted: {provider_id}"));
                    self.load_providers();
                }
                Err(error) => {
                    let message = error.to_string();
                    let handled = if let Some(Modal::Confirm {
                        action: ConfirmAction::DeleteProvider { .. },
                        submitting,
                        error: modal_error,
                        ..
                    }) = &mut self.modal
                    {
                        *submitting = false;
                        *modal_error = Some(message.clone());
                        true
                    } else {
                        false
                    };
                    if !handled {
                        self.error(format!("Provider delete failed: {message}"));
                    }
                }
            },
            "provider_toggle" => match result {
                Ok(provider_id) => {
                    self.success(format!("Provider updated: {provider_id}"));
                    self.load_providers();
                }
                Err(error) => self.error(format!("Provider update failed: {error}")),
            },
            "routing_default" => match result {
                Ok(message) => {
                    self.success(message);
                    self.load_providers();
                }
                Err(error) => self.error(format!("Default routing update failed: {error}")),
            },
            "discover_provider" => match result {
                Ok(message) => {
                    self.success(message);
                    self.load_providers();
                }
                Err(error) => self.error(format!("Model discovery failed: {error}")),
            },
            _ => {}
        }
    }

    fn apply_policy_check(
        &mut self,
        assessment_id: String,
        result: Result<crate::models::ProbeResponse, crate::error::ApiError>,
    ) {
        if self.selected_assessment.as_deref() != Some(assessment_id.as_str()) {
            return;
        }
        match result {
            Ok(response) => {
                let name = self.selected_name();
                let (title, lines) = probe_result(&name, &response);
                let decision = response.decision.decision.clone();
                let level = if decision.eq_ignore_ascii_case("ALLOW") {
                    ToastLevel::Info
                } else {
                    ToastLevel::Warning
                };
                self.modal = Some(Modal::Info {
                    title,
                    lines,
                    scroll: 0,
                });
                self.notify(level, format!("Policy decision: {decision}"));
            }
            Err(error) => {
                let message = error.to_string();
                let handled = if let Some(Modal::Form {
                    purpose:
                        FormPurpose::PolicyCheck {
                            assessment_id: modal_id,
                        },
                    form,
                    submitting,
                }) = &mut self.modal
                {
                    if modal_id == &assessment_id {
                        *submitting = false;
                        form.set_error(message.clone());
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };
                if !handled {
                    self.error(format!("Policy check failed: {message}"));
                }
            }
        }
    }

    fn apply_events_replay(
        &mut self,
        assessment_id: String,
        result: Result<crate::models::EventPage, crate::error::ApiError>,
    ) {
        if self.tab != crate::app::Tab::Events
            || !self.events.enabled
            || self.selected_assessment.as_deref() != Some(assessment_id.as_str())
        {
            return;
        }
        match result {
            Ok(page) => {
                let before = self.events.last_seq;
                let received = page.items.len();
                for item in page.items {
                    self.merge_event(item);
                }
                let next = page.next_seq.max(self.events.last_seq);
                self.events.last_seq = next;
                if received >= EVENT_REPLAY_PAGE && next > before {
                    self.spawn_replay_request(&assessment_id);
                } else {
                    self.events.state = StreamState::Connecting;
                    self.spawn_stream_websocket();
                }
            }
            Err(error) => {
                self.events.state = StreamState::Error(error.to_string());
            }
        }
    }

    pub(crate) fn tick(&mut self) {
        self.tick = self.tick.wrapping_add(1);
        let now = Instant::now();
        self.toasts
            .retain(|toast| now.duration_since(toast.created) < TOAST_TTL);
        if self.modal.is_some() || self.refresh_secs == 0 {
            return;
        }
        if self.last_auto_refresh.elapsed() < self.refresh_interval {
            return;
        }
        self.last_auto_refresh = Instant::now();
        self.auto_refresh();
    }

    fn auto_refresh(&mut self) {
        let refresh = self.refresh_interval;
        match self.tab {
            crate::app::Tab::Dashboard | crate::app::Tab::Assessments => {
                if self.dashboard.health.is_stale(refresh) {
                    self.load_health();
                }
                if self.dashboard.readiness.is_stale(refresh) {
                    self.load_readiness();
                }
                if self.assessments.resource.is_stale(refresh) {
                    self.load_assessments();
                }
            }
            crate::app::Tab::Detail => {
                if self.detail.resource.is_stale(refresh) {
                    self.load_detail();
                }
                let extras_stale = self.detail.mapping.is_stale(refresh)
                    || self.detail.assets.is_stale(refresh)
                    || self.detail.endpoints.is_stale(refresh)
                    || self.detail.inventory.is_stale(refresh)
                    || self.detail.cves.is_stale(refresh);
                if extras_stale && !self.detail.resource.loading {
                    self.load_detail_extras();
                }
            }
            crate::app::Tab::Findings => {
                if self.findings.resource.is_stale(refresh) {
                    self.load_findings();
                }
            }
            crate::app::Tab::Evidence => {
                if self.evidence.resource.is_stale(refresh) {
                    self.load_evidence();
                }
            }
            crate::app::Tab::Proxy => {
                if self.proxy.resource.is_stale(refresh) && !self.proxy.resource.loading {
                    self.reload_proxy();
                }
            }
            crate::app::Tab::Reports => {
                if self.reports.resource.is_stale(refresh) {
                    self.load_reports();
                }
                if self.findings.resource.is_stale(refresh) {
                    self.load_findings();
                }
            }
            crate::app::Tab::Audit | crate::app::Tab::Gateway => {
                if self.audit.resource.is_stale(refresh) {
                    self.load_audit();
                }
            }
            crate::app::Tab::Providers => {
                if self.providers.resource.is_stale(refresh) {
                    self.load_providers();
                }
            }
            crate::app::Tab::Settings => {
                if self.dashboard.health.is_stale(refresh) {
                    self.load_health();
                }
                if self.dashboard.readiness.is_stale(refresh) {
                    self.load_readiness();
                }
            }
            crate::app::Tab::Events | crate::app::Tab::Help => {}
        }
    }
}

fn action_verb(action: &str) -> &'static str {
    match action {
        "start" => "Start",
        "pause" => "Pause",
        "resume" => "Resume",
        "cancel" => "Cancel",
        "revoke" => "Revoke",
        _ => "Action",
    }
}

fn action_success(action: &str) -> &'static str {
    match action {
        "start" => "Assessment started",
        "pause" => "Assessment paused",
        "resume" => "Assessment resumed",
        "cancel" => "Assessment cancelled",
        "revoke" => "Authorization revoked",
        _ => "Action completed",
    }
}
