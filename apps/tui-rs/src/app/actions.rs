//! API action helpers: form validation plus background task spawning.
//! Every network call runs in a spawned task and reports back as an `ApiEvent`.

use serde_json::json;

use crate::app::{App, ConfirmAction, Modal, Tab};
use crate::events::ApiEvent;
use crate::forms::{self, FormPurpose};
use crate::models::{ProviderProfile, RoutingConfig};
use crate::state::{Form, TextInput};
use crate::validation;

pub(crate) enum SubmitOutcome {
    Sent,
    Invalid(String),
}

impl App {
    // ------------------------------------------------------------ selection

    /// The assessment the operator is pointing at: the highlighted row on the
    /// Assessments list, otherwise the selected assessment.
    pub(crate) fn focused_assessment_id(&self) -> Option<String> {
        if self.tab == Tab::Assessments {
            let list = self.filtered_assessments();
            return list
                .get(self.assessments.selected)
                .map(|summary| summary.assessment.assessment_id.clone());
        }
        self.selected_assessment.clone()
    }

    pub(crate) fn ensure_selected(&mut self, id: &str) {
        if self.selected_assessment.as_deref() != Some(id) {
            self.select_assessment(id.to_string());
        }
    }

    // ------------------------------------------------------------ lifecycle

    pub(crate) fn begin_start(&mut self) {
        let Some(id) = self.focused_assessment_id() else {
            self.warn("Select an assessment first");
            return;
        };
        self.ensure_selected(&id);
        if self.detail_for_selected().is_some() {
            if let Some(modal) = self.build_confirm_start() {
                self.modal = Some(modal);
            } else {
                self.warn("Assessment detail is not available");
            }
        } else {
            self.pending_start = true;
            if !self.detail.resource.loading {
                self.load_detail();
            }
        }
    }

    pub(crate) fn build_confirm_start(&self) -> Option<Modal> {
        let detail = self.detail_for_selected()?;
        let assessment = &detail.assessment;
        let rules = &detail.rules;
        let expected = validation::expected_hostname(&rules.target.origins);
        let mut lines = vec![
            format!(
                "Start assessment '{}' ({})?",
                assessment.name, assessment.assessment_id
            ),
            format!(
                "Current state: {} | Engagement type: {}",
                assessment.state, rules.engagement_type
            ),
            format!("Target origins: {}", rules.target.origins.join(", ")),
            format!(
                "Allowed paths: {} | Excluded paths: {}",
                rules.target.allowed_paths.join(", "),
                if rules.target.excluded_paths.is_empty() {
                    "(none)".to_string()
                } else {
                    rules.target.excluded_paths.join(", ")
                }
            ),
            format!(
                "Scan profile: {} | Wildcards: {} | Private ranges: {} | Weaponized: {}",
                rules.scan_profile,
                rules.allow_wildcard_origins,
                rules.allow_private_ranges,
                rules.allow_weaponized
            ),
            format!(
                "Authorization approved by {} | expires {}",
                rules.authorization.approved_by, rules.authorization.expires_at
            ),
        ];
        if rules.engagement_type.eq_ignore_ascii_case("REAL_WORLD") {
            lines.push(format!("Program: {}", rules.program_name));
            lines.push(format!("Permission from: {}", rules.authorization_source));
            lines.push(format!(
                "Proof reference: {}",
                rules
                    .evidence_of_authorization
                    .as_deref()
                    .unwrap_or("(not recorded)")
            ));
            lines.push(format!(
                "Program policy: {}",
                rules
                    .program_policy_reference
                    .as_deref()
                    .unwrap_or("(not recorded)")
            ));
        }
        if expected.is_empty() {
            lines.push(
                "No single concrete hostname is available to type for confirmation. Start this engagement through the API or add a concrete origin."
                    .to_string(),
            );
        } else {
            lines.push(format!(
                "Type the authorized hostname '{expected}' to confirm. Nothing runs until you confirm."
            ));
        }
        Some(Modal::ConfirmStart {
            assessment_id: assessment.assessment_id.clone(),
            name: assessment.name.clone(),
            expected,
            input: TextInput::default(),
            lines,
            error: None,
            submitting: false,
        })
    }

    pub(crate) fn open_policy_check_form(&mut self) {
        let Some(detail) = self.detail_for_selected() else {
            self.warn("Load the assessment detail before running a policy check");
            return;
        };
        let assessment_id = detail.assessment.assessment_id.clone();
        let form = forms::policy_check_form(detail);
        self.modal = Some(Modal::Form {
            purpose: FormPurpose::PolicyCheck { assessment_id },
            form,
            submitting: false,
        });
    }

    pub(crate) fn begin_policy_check(&mut self) {
        let Some(id) = self.focused_assessment_id() else {
            self.warn("Select an assessment first");
            return;
        };
        self.ensure_selected(&id);
        if self.detail_for_selected().is_some() {
            self.open_policy_check_form();
        } else {
            self.pending_policy = true;
            if !self.detail.resource.loading {
                self.load_detail();
            }
        }
    }

    pub(crate) fn begin_cancel(&mut self) {
        let Some(id) = self.focused_assessment_id() else {
            self.warn("Select an assessment first");
            return;
        };
        let name = self
            .filtered_assessments()
            .get(self.assessments.selected)
            .filter(|_| self.tab == Tab::Assessments)
            .map(|summary| summary.assessment.name.clone())
            .or_else(|| {
                self.selected_summary()
                    .map(|summary| summary.assessment.name.clone())
            })
            .or_else(|| {
                self.detail_for_selected()
                    .filter(|detail| detail.assessment.assessment_id == id)
                    .map(|detail| detail.assessment.name.clone())
            })
            .unwrap_or_else(|| id.clone());
        self.ensure_selected(&id);
        let form = forms::cancel_form(&name);
        self.modal = Some(Modal::Form {
            purpose: FormPurpose::CancelAssessment {
                assessment_id: id,
                name,
            },
            form,
            submitting: false,
        });
    }

    pub(crate) fn begin_revoke(&mut self) {
        let Some(id) = self.focused_assessment_id() else {
            self.warn("Select an assessment first");
            return;
        };
        let name = self
            .filtered_assessments()
            .get(self.assessments.selected)
            .filter(|_| self.tab == Tab::Assessments)
            .map(|summary| summary.assessment.name.clone())
            .or_else(|| {
                self.selected_summary()
                    .map(|summary| summary.assessment.name.clone())
            })
            .or_else(|| {
                self.detail_for_selected()
                    .filter(|detail| detail.assessment.assessment_id == id)
                    .map(|detail| detail.assessment.name.clone())
            })
            .unwrap_or_else(|| id.clone());
        self.ensure_selected(&id);
        let form = forms::revoke_form(&name);
        self.modal = Some(Modal::Form {
            purpose: FormPurpose::RevokeAssessment {
                assessment_id: id,
                name,
            },
            form,
            submitting: false,
        });
    }

    pub(crate) fn open_scope_edit(&mut self) {
        let Some(detail) = self.detail_for_selected() else {
            self.warn("Assessment detail is not loaded yet; press r to refresh");
            if self.selected_assessment.is_some() && !self.detail.resource.loading {
                self.load_detail();
            }
            return;
        };
        let assessment_id = detail.assessment.assessment_id.clone();
        let form = forms::scope_edit_form(detail);
        self.modal = Some(Modal::Form {
            purpose: FormPurpose::ScopeEdit { assessment_id },
            form,
            submitting: false,
        });
    }

    pub(crate) fn spawn_lifecycle(
        &mut self,
        assessment_id: String,
        action: &'static str,
        reason: Option<String>,
    ) {
        let Some(client) = self.client.clone() else {
            return;
        };
        self.spawn(async move {
            let result = match action {
                "start" => client.start(&assessment_id).await,
                "pause" => client.pause(&assessment_id).await,
                "resume" => client.resume(&assessment_id).await,
                "cancel" => {
                    client
                        .cancel(&assessment_id, reason.as_deref().unwrap_or(""))
                        .await
                }
                "revoke" => {
                    client
                        .revoke(&assessment_id, reason.as_deref().unwrap_or(""))
                        .await
                }
                _ => Err(crate::error::ApiError::Config(
                    "unknown lifecycle action".to_string(),
                )),
            };
            ApiEvent::Action {
                assessment_id,
                action,
                result,
            }
        });
    }

    pub(crate) fn pause_or_resume(&mut self, action: &'static str) {
        let Some(id) = self.focused_assessment_id() else {
            self.warn("Select an assessment first");
            return;
        };
        if self.tab == Tab::Assessments {
            self.ensure_selected(&id);
        }
        self.spawn_lifecycle(id, action, None);
    }

    // ------------------------------------------------------------ forms

    pub(crate) fn open_report_generate(&mut self) {
        let Some(id) = self.selected_assessment.clone() else {
            self.warn("Select an assessment first");
            return;
        };
        self.modal = Some(Modal::Form {
            purpose: FormPurpose::ReportGenerate { assessment_id: id },
            form: forms::report_generate_form(),
            submitting: false,
        });
    }

    pub(crate) fn open_provider_create(&mut self) {
        let presets = self
            .providers
            .resource
            .data
            .as_ref()
            .map(|payload| payload.presets.clone())
            .unwrap_or_default();
        self.modal = Some(Modal::Form {
            purpose: FormPurpose::ProviderCreate,
            form: forms::provider_create_form(&presets),
            submitting: false,
        });
    }

    pub(crate) fn selected_provider(&self) -> Option<ProviderProfile> {
        self.provider_list()
            .get(self.providers.selected)
            .map(|profile| (*profile).clone())
    }

    pub(crate) fn open_provider_edit(&mut self) {
        let Some(profile) = self.selected_provider() else {
            self.warn("Select a provider first");
            return;
        };
        let provider_id = profile.provider_id.clone();
        self.modal = Some(Modal::Form {
            purpose: FormPurpose::ProviderEdit { provider_id },
            form: forms::provider_edit_form(&profile),
            submitting: false,
        });
    }

    pub(crate) fn open_provider_delete_confirm(&mut self) {
        let Some(profile) = self.selected_provider() else {
            self.warn("Select a provider first");
            return;
        };
        let provider_id = profile.provider_id.clone();
        let mut lines = vec![
            format!(
                "Delete AI provider '{}' ({})?",
                profile.display_name, provider_id
            ),
            "Its stored API key reference and task routing entries for this provider will also be deleted."
                .to_string(),
        ];
        if let Some(routing) = self
            .providers
            .resource
            .data
            .as_ref()
            .map(|payload| &payload.routing)
            && routing.default_provider_id.as_deref() == Some(provider_id.as_str())
        {
            lines.push("This provider is currently the default routing provider.".to_string());
        }
        lines.push("This action cannot be undone.".to_string());
        self.modal = Some(Modal::Confirm {
            title: "Delete provider".into(),
            lines,
            action: ConfirmAction::DeleteProvider {
                provider_id: provider_id.clone(),
            },
            error: None,
            submitting: false,
        });
    }

    /// Validate and submit a modal form. On success the request is spawned and
    /// `SubmitOutcome::Sent` is returned; invalid input returns the message.
    pub(crate) fn submit_form(&mut self, purpose: &FormPurpose, form: &mut Form) -> SubmitOutcome {
        form.error = None;
        match purpose {
            FormPurpose::PolicyCheck { assessment_id } => {
                match forms::validate_policy_check(form) {
                    Ok(request) => {
                        let id = assessment_id.clone();
                        if let Some(client) = self.client.clone() {
                            self.spawn(async move {
                                let result = client.policy_check(&id, &request).await;
                                ApiEvent::PolicyCheck {
                                    assessment_id: id,
                                    result,
                                }
                            });
                        }
                        SubmitOutcome::Sent
                    }
                    Err(message) => SubmitOutcome::Invalid(message),
                }
            }
            FormPurpose::ScopeEdit { assessment_id } => match forms::validate_scope_edit(form) {
                Ok(request) => {
                    let id = assessment_id.clone();
                    if let Some(client) = self.client.clone() {
                        let sent_request = request.clone();
                        self.spawn(async move {
                            let result = client.update_scope(&id, &request).await;
                            ApiEvent::ScopeUpdated {
                                assessment_id: id,
                                request: sent_request,
                                result,
                            }
                        });
                    }
                    SubmitOutcome::Sent
                }
                Err(message) => SubmitOutcome::Invalid(message),
            },
            FormPurpose::CancelAssessment { assessment_id, .. } => {
                match forms::validate_reason(form) {
                    Ok(reason) => {
                        self.spawn_lifecycle(assessment_id.clone(), "cancel", Some(reason));
                        SubmitOutcome::Sent
                    }
                    Err(message) => SubmitOutcome::Invalid(message),
                }
            }
            FormPurpose::RevokeAssessment { assessment_id, .. } => {
                match forms::validate_reason(form) {
                    Ok(reason) => {
                        self.spawn_lifecycle(assessment_id.clone(), "revoke", Some(reason));
                        SubmitOutcome::Sent
                    }
                    Err(message) => SubmitOutcome::Invalid(message),
                }
            }
            FormPurpose::ReportGenerate { assessment_id } => {
                match forms::validate_report_generate(form) {
                    Ok(request) => {
                        let id = assessment_id.clone();
                        if let Some(client) = self.client.clone() {
                            self.spawn(async move {
                                let result = client.generate_report(&id, &request).await;
                                ApiEvent::ReportGenerated {
                                    assessment_id: id,
                                    result,
                                }
                            });
                        }
                        SubmitOutcome::Sent
                    }
                    Err(message) => SubmitOutcome::Invalid(message),
                }
            }
            FormPurpose::ProviderCreate => match forms::validate_provider_create(form) {
                Ok(body) => {
                    form.set_value("api_key", "");
                    if let Some(client) = self.client.clone() {
                        self.spawn(async move {
                            let result = client
                                .create_provider(&body)
                                .await
                                .map(|profile| profile.provider_id);
                            ApiEvent::ProviderAction {
                                action: "provider_create",
                                result,
                            }
                        });
                    }
                    SubmitOutcome::Sent
                }
                Err(message) => SubmitOutcome::Invalid(message),
            },
            FormPurpose::ProviderEdit { provider_id } => {
                match forms::validate_provider_edit(form) {
                    Ok(body) => {
                        form.set_value("api_key", "");
                        let id = provider_id.clone();
                        if let Some(client) = self.client.clone() {
                            self.spawn(async move {
                                let result = client
                                    .update_provider(&id, &body)
                                    .await
                                    .map(|profile| profile.provider_id);
                                ApiEvent::ProviderAction {
                                    action: "provider_update",
                                    result,
                                }
                            });
                        }
                        SubmitOutcome::Sent
                    }
                    Err(message) => SubmitOutcome::Invalid(message),
                }
            }
        }
    }

    pub(crate) fn confirm_delete_provider(&mut self, provider_id: String) {
        let Some(client) = self.client.clone() else {
            return;
        };
        self.spawn(async move {
            let result = client
                .delete_provider(&provider_id)
                .await
                .map(|()| provider_id.clone());
            ApiEvent::ProviderAction {
                action: "provider_delete",
                result,
            }
        });
    }

    // ------------------------------------------------------------ providers

    pub(crate) fn spawn_provider_test(&mut self, provider_id: String) {
        let Some(client) = self.client.clone() else {
            return;
        };
        self.spawn(async move {
            let result = client.test_provider(&provider_id).await;
            ApiEvent::ProviderTest {
                provider_id,
                result,
            }
        });
    }

    pub(crate) fn spawn_provider_discover(&mut self, provider_id: String) {
        let Some(client) = self.client.clone() else {
            return;
        };
        let id = provider_id.clone();
        self.spawn(async move {
            let result = client.discover_provider_models(&id).await.map(|found| {
                format!(
                    "Discovered {} model(s) for {}",
                    found.count, found.provider_id
                )
            });
            ApiEvent::ProviderAction {
                action: "discover_provider",
                result,
            }
        });
    }

    pub(crate) fn spawn_provider_toggle(&mut self, profile: ProviderProfile) {
        let Some(client) = self.client.clone() else {
            return;
        };
        let id = profile.provider_id.clone();
        let body = json!({ "enabled": !profile.enabled });
        self.spawn(async move {
            let result = client
                .update_provider(&id, &body)
                .await
                .map(|profile| profile.provider_id);
            ApiEvent::ProviderAction {
                action: "provider_toggle",
                result,
            }
        });
    }

    pub(crate) fn spawn_provider_set_default(
        &mut self,
        profile: ProviderProfile,
        routing: RoutingConfig,
    ) {
        let Some(client) = self.client.clone() else {
            return;
        };
        let provider_id = profile.provider_id.clone();
        let model_id = profile.default_model.trim().to_string();
        if model_id.is_empty() {
            self.warn(
                "Provider has no default model; edit it to set a default model before making it the routing default",
            );
            return;
        }
        let body = json!({
            "default_provider_id": provider_id,
            "default_model_id": model_id,
            "task_models": routing.task_models,
            "explicit_fallbacks": routing.explicit_fallbacks,
        });
        let message = format!("Default routing set to {provider_id}/{model_id}");
        self.spawn(async move {
            let result = client.update_provider_routing(&body).await.map(|_| message);
            ApiEvent::ProviderAction {
                action: "routing_default",
                result,
            }
        });
    }

    // ------------------------------------------------------------ detail fetches

    pub(crate) fn spawn_fetch_evidence(&mut self, evidence_id: String) {
        let Some(client) = self.client.clone() else {
            return;
        };
        self.spawn(async move {
            let result = client.get_evidence(&evidence_id).await;
            ApiEvent::EvidenceView {
                evidence_id,
                result,
            }
        });
    }

    pub(crate) fn spawn_fetch_replay(&mut self, assessment_id: String, finding_id: String) {
        let Some(client) = self.client.clone() else {
            return;
        };
        self.spawn(async move {
            let result = client.get_finding_replay(&assessment_id, &finding_id).await;
            ApiEvent::Replay { finding_id, result }
        });
    }

    pub(crate) fn spawn_fetch_report(&mut self, assessment_id: String, report_id: String) {
        let Some(client) = self.client.clone() else {
            return;
        };
        self.spawn(async move {
            let result = client.get_report(&assessment_id, &report_id).await;
            ApiEvent::ReportContent { report_id, result }
        });
    }

    pub(crate) fn spawn_fetch_proxy_detail(&mut self, exchange_id: String) {
        let Some(client) = self.client.clone() else {
            return;
        };
        self.spawn(async move {
            let result = client.get_proxy_traffic(&exchange_id).await;
            ApiEvent::ProxyDetail {
                exchange_id,
                result,
            }
        });
    }

    pub(crate) fn spawn_verify_audit(&mut self) {
        let Some(client) = self.client.clone() else {
            return;
        };
        self.info("Verifying audit hash chain...");
        self.spawn(async move { ApiEvent::AuditVerify(client.verify_audit().await) });
    }

    pub(crate) fn toggle_live_stream(&mut self) {
        self.events.enabled = !self.events.enabled;
        if self.events.enabled {
            self.info("Live event stream enabled");
            self.start_stream();
        } else {
            self.stop_stream();
            self.info("Live event stream paused");
        }
    }

    pub(crate) fn open_notifications(&mut self) {
        let toasts: Vec<(String, crate::state::ToastLevel)> = self
            .toasts
            .iter()
            .map(|toast| (toast.message.clone(), toast.level))
            .collect();
        let (title, lines) = crate::detail_views::notifications(&self.notifications, &toasts);
        self.open_info(title, lines);
    }
}
