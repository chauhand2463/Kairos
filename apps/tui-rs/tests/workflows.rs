//! End-to-end keyboard/state workflows driven through `App::handle_event`,
//! with no network client (background results are delivered as `ApiEvent`s).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod support;

use crossterm::event::KeyCode;
use crossterm::event::KeyModifiers;
use kairos_tui::app::{
    App, AssessmentGroup, ConfirmAction, EventCategory, Modal, ReportPane, SeverityFilter, Tab,
};
use kairos_tui::error::ApiError;
use kairos_tui::events::{ApiEvent, AppEvent};
use kairos_tui::forms::FormPurpose;
use kairos_tui::models::{
    AssessmentDetail, AssessmentListResponse, FindingListResponse, OutboxMessage,
};
use serde_json::json;

fn api(app: &mut App, event: ApiEvent) {
    app.handle_event(AppEvent::Api(Box::new(event)));
}

fn wizard_pos(app: &App) -> Option<(usize, usize)> {
    match app.modal.as_ref() {
        Some(Modal::CreateWizard { wizard }) => Some((
            wizard.step,
            wizard
                .current_form()
                .map(|form| form.focus)
                .unwrap_or(usize::MAX),
        )),
        _ => None,
    }
}

#[test]
fn tab_shortcuts_cycle_and_wrap() {
    let mut app = support::sample_app();
    assert_eq!(app.tab, Tab::Dashboard);

    support::press(&mut app, KeyCode::Char('2'));
    assert_eq!(app.tab, Tab::Assessments);
    support::press(&mut app, KeyCode::Tab);
    assert_eq!(app.tab, Tab::Detail);
    support::press(&mut app, KeyCode::BackTab);
    assert_eq!(app.tab, Tab::Assessments);
    support::press(&mut app, KeyCode::Right);
    assert_eq!(app.tab, Tab::Detail);
    support::press(&mut app, KeyCode::Left);
    assert_eq!(app.tab, Tab::Assessments);
    support::press(&mut app, KeyCode::BackTab);
    assert_eq!(app.tab, Tab::Dashboard);
    support::press(&mut app, KeyCode::BackTab);
    assert_eq!(app.tab, Tab::Help, "tab order wraps around");

    for (key, tab) in [
        ('1', Tab::Dashboard),
        ('2', Tab::Assessments),
        ('3', Tab::Detail),
        ('4', Tab::Findings),
        ('5', Tab::Evidence),
        ('6', Tab::Events),
        ('7', Tab::Proxy),
        ('8', Tab::Reports),
        ('9', Tab::Audit),
        ('0', Tab::Providers),
        ('g', Tab::Gateway),
        (',', Tab::Settings),
        ('?', Tab::Help),
    ] {
        support::press(&mut app, KeyCode::Char(key));
        assert_eq!(app.tab, tab, "key '{key}' selects {tab:?}");
    }

    support::press(&mut app, KeyCode::F(1));
    assert_eq!(app.tab, Tab::Help);
}

#[test]
fn reports_g_opens_generate_form_and_does_not_jump_to_gateway() {
    let mut app = support::sample_app();
    support::press(&mut app, KeyCode::Char('8'));
    assert_eq!(app.tab, Tab::Reports);
    support::press(&mut app, KeyCode::Char('g'));
    assert_eq!(app.tab, Tab::Reports);
    match app.modal.as_ref() {
        Some(Modal::Form { purpose, .. }) => {
            assert!(matches!(purpose, FormPurpose::ReportGenerate { .. }));
        }
        other => panic!("expected report form, got {other:?}"),
    }
    support::press(&mut app, KeyCode::Esc);
    assert!(app.modal.is_none());

    support::press(&mut app, KeyCode::Char('g'));
    assert!(app.modal.is_some());
    support::press(&mut app, KeyCode::Char('q'));
    assert!(app.modal.is_some(), "q must not close a form modal or quit");
    assert!(!app.quit);

    // Submitting the default form (JSON format) is accepted client-side.
    support::press(&mut app, KeyCode::BackTab);
    support::press(&mut app, KeyCode::Enter);
    match app.modal.as_ref() {
        Some(Modal::Form {
            purpose: FormPurpose::ReportGenerate { .. },
            form,
            submitting,
        }) => {
            assert!(*submitting, "error: {:?}", form.error);
        }
        other => panic!("unexpected modal {other:?}"),
    }
    api(
        &mut app,
        ApiEvent::ReportGenerated {
            assessment_id: "asmt_1".into(),
            result: Err(ApiError::Timeout),
        },
    );
    match app.modal.as_ref() {
        Some(Modal::Form {
            purpose: FormPurpose::ReportGenerate { .. },
            form,
            submitting,
        }) => {
            assert!(!*submitting);
            assert!(
                form.error.as_deref().unwrap_or("").contains("timed out"),
                "{:?}",
                form.error
            );
        }
        other => panic!("unexpected modal {other:?}"),
    }
    support::press(&mut app, KeyCode::Enter);
    let artifact: kairos_tui::models::ReportArtifact = support::from_json(json!({
        "report_id": "report_2",
        "assessment_id": "asmt_1",
        "format": "JSON",
        "object_ref": "obj://reports/report_2.json",
        "sha256": "abc123",
        "version": 2,
        "created_at": "2026-12-31T12:06:00Z"
    }));
    api(
        &mut app,
        ApiEvent::ReportGenerated {
            assessment_id: "asmt_1".into(),
            result: Ok(artifact),
        },
    );
    assert!(app.modal.is_none());
    assert!(
        app.notifications
            .iter()
            .any(|(message, _)| message.contains("Report report_2 generated"))
    );
}

#[test]
fn quit_keys_and_modal_escape_semantics() {
    let mut app = support::sample_app();
    support::press(&mut app, KeyCode::Char('q'));
    assert!(app.quit);

    let mut app = support::sample_app();
    support::press_with(&mut app, KeyCode::Char('c'), KeyModifiers::CONTROL);
    assert!(app.quit);

    let mut app = support::sample_app();
    app.open_info("Test", vec!["line".into()]);
    support::press_with(&mut app, KeyCode::Char('c'), KeyModifiers::CONTROL);
    assert!(app.quit, "Ctrl+C quits even with a modal open");

    let mut app = support::sample_app();
    app.open_info("Test", vec!["line".into()]);
    support::press(&mut app, KeyCode::Char('q'));
    assert!(app.modal.is_none(), "q closes an info modal");
    assert!(!app.quit);
}

#[test]
fn assessments_navigation_selection_and_search() {
    let mut app = support::sample_app();
    support::press(&mut app, KeyCode::Char('2'));
    assert_eq!(app.assessments.selected, 0);

    support::press(&mut app, KeyCode::Down);
    assert_eq!(app.assessments.selected, 1);
    support::press(&mut app, KeyCode::Char('k'));
    assert_eq!(app.assessments.selected, 0);
    support::press(&mut app, KeyCode::End);
    assert_eq!(app.assessments.selected, 1);
    support::press(&mut app, KeyCode::Home);
    assert_eq!(app.assessments.selected, 0);
    support::press(&mut app, KeyCode::PageDown);
    assert_eq!(app.assessments.selected, 1, "selection clamps to the list");
    support::press(&mut app, KeyCode::PageDown);
    assert_eq!(app.assessments.selected, 1);

    // Enter on the second row selects it and opens Detail.
    support::press(&mut app, KeyCode::Enter);
    assert_eq!(app.selected_assessment.as_deref(), Some("asmt_2"));
    assert_eq!(app.tab, Tab::Detail);

    // Search filters the list live and Esc clears it.
    support::press(&mut app, KeyCode::Char('2'));
    support::press(&mut app, KeyCode::Char('/'));
    assert!(app.search.is_some());
    support::type_str(&mut app, "crapi");
    let visible = app.filtered_assessments();
    assert_eq!(visible.len(), 1);
    assert_eq!(visible[0].assessment.assessment_id, "asmt_2");
    support::press(&mut app, KeyCode::Esc);
    assert!(app.search.is_none());
    assert!(app.assessments.search.value().is_empty());
    assert_eq!(app.filtered_assessments().len(), 2);

    // Group filter cycles All -> Active -> Paused -> Done -> Failed.
    assert_eq!(app.assessments.group, AssessmentGroup::All);
    support::press(&mut app, KeyCode::Char('f'));
    assert_eq!(app.assessments.group, AssessmentGroup::Active);
    assert_eq!(app.filtered_assessments().len(), 1);
    support::press(&mut app, KeyCode::Char('f'));
    assert_eq!(app.assessments.group, AssessmentGroup::Paused);
    assert!(app.filtered_assessments().is_empty());
    support::press(&mut app, KeyCode::Char('f'));
    assert_eq!(app.assessments.group, AssessmentGroup::Done);
    assert_eq!(app.filtered_assessments().len(), 1);
}

#[test]
fn empty_dataset_actions_warn_without_panicking() {
    let mut app = App::for_test(true);
    app.assessments
        .resource
        .succeed(support::from_json::<AssessmentListResponse>(json!({
            "items": [],
            "total": 0
        })));
    support::press(&mut app, KeyCode::Char('2'));
    support::press(&mut app, KeyCode::Enter);
    assert_eq!(app.tab, Tab::Assessments);
    support::press(&mut app, KeyCode::Char('s'));
    support::press(&mut app, KeyCode::Char('c'));
    support::press(&mut app, KeyCode::Char('x'));
    let messages: Vec<&str> = app
        .notifications
        .iter()
        .map(|(message, _)| message.as_str())
        .collect();
    assert!(
        messages.contains(&"No assessment highlighted"),
        "{messages:?}"
    );
    assert!(
        messages.contains(&"Select an assessment first"),
        "{messages:?}"
    );
    let text = support::render_text(&mut app, 80, 24, false);
    assert!(text.contains("No assessments"), "{text}");
}

#[test]
fn create_wizard_validates_each_step_and_builds_request() {
    let mut app = support::sample_app();
    support::press(&mut app, KeyCode::Char('2'));
    support::press(&mut app, KeyCode::Char('n'));
    assert_eq!(wizard_pos(&app), Some((0, 0)));

    // Submitting an empty step 0 stays on step 0 with a validation error.
    support::press(&mut app, KeyCode::BackTab);
    assert_eq!(wizard_pos(&app), Some((0, 9)));
    support::press(&mut app, KeyCode::Enter);
    match app.modal.as_ref() {
        Some(Modal::CreateWizard { wizard }) => {
            assert_eq!(wizard.step, 0);
            assert!(
                wizard
                    .error
                    .as_deref()
                    .unwrap_or("")
                    .contains("name is required"),
                "{:?}",
                wizard.error
            );
        }
        other => panic!("unexpected modal {other:?}"),
    }

    // Fill step 0 through the keyboard: name, skip type (LAB), approved_by.
    support::press(&mut app, KeyCode::Tab);
    assert_eq!(wizard_pos(&app), Some((0, 0)));
    support::type_str(&mut app, "Aegis Shop");
    support::press(&mut app, KeyCode::Tab);
    assert_eq!(wizard_pos(&app), Some((0, 1)));
    support::press(&mut app, KeyCode::Tab);
    assert_eq!(wizard_pos(&app), Some((0, 2)));
    support::type_str(&mut app, "security-owner");
    for _ in 0..7 {
        support::press(&mut app, KeyCode::Tab);
    }
    assert_eq!(wizard_pos(&app), Some((0, 9)));
    support::press(&mut app, KeyCode::Enter);
    match app.modal.as_ref() {
        Some(Modal::CreateWizard { wizard }) => {
            assert_eq!(wizard.step, 1, "error: {:?}", wizard.error);
            assert!(wizard.error.is_none());
        }
        other => panic!("unexpected modal {other:?}"),
    }

    // Step 1 requires a concrete origin; empty submission shows the error.
    support::press(&mut app, KeyCode::BackTab);
    assert_eq!(wizard_pos(&app), Some((1, 10)));
    support::press(&mut app, KeyCode::Enter);
    match app.modal.as_ref() {
        Some(Modal::CreateWizard { wizard }) => {
            assert_eq!(wizard.step, 1);
            assert!(
                wizard
                    .error
                    .as_deref()
                    .unwrap_or("")
                    .contains("at least one target origin"),
                "{:?}",
                wizard.error
            );
        }
        other => panic!("unexpected modal {other:?}"),
    }
    support::press(&mut app, KeyCode::Tab);
    assert_eq!(wizard_pos(&app), Some((1, 0)));
    support::type_str(&mut app, "http://aegis-shop:8000");
    for _ in 0..10 {
        support::press(&mut app, KeyCode::Tab);
    }
    assert_eq!(wizard_pos(&app), Some((1, 10)));
    support::press(&mut app, KeyCode::Enter);
    match app.modal.as_ref() {
        Some(Modal::CreateWizard { wizard }) => {
            assert_eq!(wizard.step, 2, "error: {:?}", wizard.error);
            assert!(wizard.error.is_none());
        }
        other => panic!("unexpected modal {other:?}"),
    }

    // Step 2 (optional auth profile) left disabled: tab past all fields to submit.
    for _ in 0..20 {
        support::press(&mut app, KeyCode::Tab);
    }
    assert_eq!(wizard_pos(&app), Some((2, 20)));
    support::press(&mut app, KeyCode::Enter);
    match app.modal.as_ref() {
        Some(Modal::CreateWizard { wizard }) => {
            assert_eq!(wizard.step, 3, "error: {:?}", wizard.error);
            assert!(wizard.error.is_none());
        }
        other => panic!("unexpected modal {other:?}"),
    }

    // Review step: Left goes back to step 2, re-submitting returns to review.
    support::press(&mut app, KeyCode::Left);
    assert_eq!(wizard_pos(&app), Some((2, 20)));
    support::press(&mut app, KeyCode::Enter);
    assert_eq!(wizard_pos(&app).map(|(s, _)| s), Some(3));
    support::press(&mut app, KeyCode::Enter);
    match app.modal.as_ref() {
        Some(Modal::CreateWizard { wizard }) => {
            assert_eq!(wizard.step, 3);
            assert!(wizard.error.is_none(), "{:?}", wizard.error);
            assert!(wizard.submitting, "valid review submits the create request");
        }
        other => panic!("unexpected modal {other:?}"),
    }
    // Rendered review summary mentions the collected values.
    let text = support::render_text(&mut app, 120, 40, false);
    assert!(text.contains("Aegis Shop"));
    assert!(text.contains("aegis-shop:8000"));

    // A failed create keeps the wizard open with the server error and unlocks it.
    api(
        &mut app,
        ApiEvent::Created(Err(ApiError::Http {
            status: 422,
            code: "VALIDATION_ERROR".into(),
            message: "origin outside scope".into(),
        })),
    );
    match app.modal.as_ref() {
        Some(Modal::CreateWizard { wizard }) => {
            assert!(!wizard.submitting);
            assert!(
                wizard
                    .error
                    .as_deref()
                    .unwrap_or("")
                    .contains("origin outside scope")
            );
        }
        other => panic!("unexpected modal {other:?}"),
    }
}

#[test]
fn create_wizard_escape_closes_without_side_effects() {
    let mut app = support::sample_app();
    support::press(&mut app, KeyCode::Char('2'));
    support::press(&mut app, KeyCode::Char('n'));
    assert!(app.modal.is_some());
    support::press(&mut app, KeyCode::Esc);
    assert!(app.modal.is_none());
    assert!(app.notifications.is_empty());
}

#[test]
fn start_requires_typed_hostname_and_lifecycle_keys_open_forms() {
    let mut app = support::sample_app();
    support::press(&mut app, KeyCode::Char('2'));

    support::press(&mut app, KeyCode::Char('s'));
    match app.modal.as_ref() {
        Some(Modal::ConfirmStart {
            expected,
            error,
            submitting,
            lines,
            ..
        }) => {
            assert_eq!(expected, "aegis-shop");
            assert!(error.is_none());
            assert!(!*submitting);
            assert!(lines.iter().any(|line| line.contains("aegis-shop:8000")));
        }
        other => panic!("expected ConfirmStart, got {other:?}"),
    }
    support::type_str(&mut app, "wrong");
    support::press(&mut app, KeyCode::Enter);
    match app.modal.as_ref() {
        Some(Modal::ConfirmStart {
            error, submitting, ..
        }) => {
            assert!(
                error
                    .as_deref()
                    .unwrap_or("")
                    .contains("Type the exact authorized hostname 'aegis-shop'")
            );
            assert!(!*submitting, "wrong hostname must not submit");
        }
        other => panic!("unexpected modal {other:?}"),
    }
    support::press(&mut app, KeyCode::Esc);
    assert!(app.modal.is_none(), "Esc cancels start confirmation");

    // Matching hostname (case-insensitive) submits; failure returns an error.
    support::press(&mut app, KeyCode::Char('s'));
    support::type_str(&mut app, "AEGIS-SHOP");
    support::press(&mut app, KeyCode::Enter);
    match app.modal.as_ref() {
        Some(Modal::ConfirmStart {
            error, submitting, ..
        }) => {
            assert!(error.is_none());
            assert!(*submitting);
        }
        other => panic!("unexpected modal {other:?}"),
    }
    api(
        &mut app,
        ApiEvent::Action {
            assessment_id: "asmt_1".into(),
            action: "start",
            result: Err(ApiError::Http {
                status: 409,
                code: "INVALID_STATE".into(),
                message: "assessment is not authorized".into(),
            }),
        },
    );
    match app.modal.as_ref() {
        Some(Modal::ConfirmStart {
            error, submitting, ..
        }) => {
            assert!(!*submitting);
            assert!(
                error
                    .as_deref()
                    .unwrap_or("")
                    .contains("assessment is not authorized")
            );
        }
        other => panic!("unexpected modal {other:?}"),
    }
    support::press(&mut app, KeyCode::Enter);
    let started: AssessmentDetail = support::detail();
    api(
        &mut app,
        ApiEvent::Action {
            assessment_id: "asmt_1".into(),
            action: "start",
            result: Ok(started),
        },
    );
    assert!(app.modal.is_none());
    assert!(
        app.notifications
            .iter()
            .any(|(message, _)| message == "Assessment started")
    );

    // Cancel has a prefilled reason; server success closes the form.
    support::press(&mut app, KeyCode::Char('c'));
    assert!(matches!(
        app.modal,
        Some(Modal::Form {
            purpose: FormPurpose::CancelAssessment { .. },
            submitting: false,
            ..
        })
    ));
    support::press(&mut app, KeyCode::Enter);
    support::press(&mut app, KeyCode::Enter);
    assert!(matches!(
        app.modal,
        Some(Modal::Form {
            purpose: FormPurpose::CancelAssessment { .. },
            submitting: true,
            ..
        })
    ));
    let cancelled: AssessmentDetail = support::detail();
    api(
        &mut app,
        ApiEvent::Action {
            assessment_id: "asmt_1".into(),
            action: "cancel",
            result: Ok(cancelled),
        },
    );
    assert!(app.modal.is_none());
    assert!(
        app.notifications
            .iter()
            .any(|(message, _)| message == "Assessment cancelled")
    );

    // Revoke requires a non-empty reason.
    support::press(&mut app, KeyCode::Char('x'));
    support::press(&mut app, KeyCode::Enter);
    support::press(&mut app, KeyCode::Enter);
    match app.modal.as_ref() {
        Some(Modal::Form {
            purpose: FormPurpose::RevokeAssessment { .. },
            form,
            submitting: false,
        }) => {
            assert!(
                form.error
                    .as_deref()
                    .unwrap_or("")
                    .contains("reason is required"),
                "{:?}",
                form.error
            );
        }
        other => panic!("unexpected modal {other:?}"),
    }
    support::press(&mut app, KeyCode::BackTab);
    support::type_str(&mut app, "engagement complete");
    support::press(&mut app, KeyCode::Enter);
    support::press(&mut app, KeyCode::Enter);
    assert!(matches!(
        app.modal,
        Some(Modal::Form {
            purpose: FormPurpose::RevokeAssessment { .. },
            submitting: true,
            ..
        })
    ));
    let revoked: AssessmentDetail = support::detail();
    api(
        &mut app,
        ApiEvent::Action {
            assessment_id: "asmt_1".into(),
            action: "revoke",
            result: Ok(revoked),
        },
    );
    assert!(app.modal.is_none());
    assert!(
        app.notifications
            .iter()
            .any(|(message, _)| message == "Authorization revoked")
    );
}

#[test]
fn detail_sections_and_scope_form() {
    let mut app = support::sample_app();
    support::press(&mut app, KeyCode::Char('3'));
    assert_eq!(app.tab, Tab::Detail);

    support::press(&mut app, KeyCode::Char(']'));
    let first = app.detail.section;
    support::press(&mut app, KeyCode::Char('['));
    assert_ne!(app.detail.section, first);

    support::press(&mut app, KeyCode::Char('e'));
    match app.modal.as_ref() {
        Some(Modal::Form {
            purpose: FormPurpose::ScopeEdit { assessment_id },
            form,
            ..
        }) => {
            assert_eq!(assessment_id, "asmt_1");
            assert_eq!(form.value("target_origins"), "http://aegis-shop:8000");
            assert_eq!(form.value("excluded_paths"), "/admin");
        }
        other => panic!("unexpected modal {other:?}"),
    }
    // Clearing the required target origins is rejected client-side.
    if let Some(Modal::Form { form, .. }) = app.modal.as_mut() {
        form.set_value("target_origins", "");
        form.set_focus(form.fields.len());
    }
    support::press(&mut app, KeyCode::Enter);
    match app.modal.as_ref() {
        Some(Modal::Form {
            form, submitting, ..
        }) => {
            assert!(!*submitting);
            assert!(form.error.is_some());
        }
        other => panic!("unexpected modal {other:?}"),
    }
    // Re-entering a valid origin normalizes and submits.
    if let Some(Modal::Form { form, .. }) = app.modal.as_mut() {
        form.error = None;
        form.set_value("target_origins", "http://aegis-shop:8000/");
        form.set_focus(form.fields.len());
    }
    support::press(&mut app, KeyCode::Enter);
    assert!(matches!(
        app.modal,
        Some(Modal::Form {
            purpose: FormPurpose::ScopeEdit { .. },
            submitting: true,
            ..
        })
    ));
    api(
        &mut app,
        ApiEvent::ScopeUpdated {
            assessment_id: "asmt_1".into(),
            request: kairos_tui::models::ScopeUpdateRequest {
                target: kairos_tui::models::EngagementTarget {
                    origins: vec!["http://aegis-shop:8000".into()],
                    allowed_paths: vec!["/".into()],
                    excluded_paths: vec!["/admin".into()],
                },
                allow_wildcard_origins: false,
                allow_private_ranges: true,
                allowed_private_cidrs: vec!["172.18.0.0/16".into()],
            },
            result: Ok(support::detail()),
        },
    );
    assert!(app.modal.is_none());
    assert!(
        app.notifications
            .iter()
            .any(|(message, _)| message == "Scope updated")
    );
}

#[test]
fn findings_and_evidence_filters_and_details() {
    let mut app = support::sample_app();
    support::press(&mut app, KeyCode::Char('4'));
    assert_eq!(app.findings.severity, SeverityFilter::All);
    assert_eq!(app.filtered_findings().len(), 1);
    support::press(&mut app, KeyCode::Char('f'));
    assert_eq!(app.findings.severity, SeverityFilter::Critical);
    assert!(
        app.filtered_findings().is_empty(),
        "HIGH finding does not match Critical"
    );
    support::press(&mut app, KeyCode::Char('f'));
    assert_eq!(app.findings.severity, SeverityFilter::High);
    assert_eq!(app.filtered_findings().len(), 1);
    support::press(&mut app, KeyCode::Char('f'));
    assert_eq!(app.findings.severity, SeverityFilter::Medium);
    assert!(app.filtered_findings().is_empty());

    // Wrap back around to All.
    support::press(&mut app, KeyCode::Char('f'));
    support::press(&mut app, KeyCode::Char('f'));
    assert_eq!(app.findings.severity, SeverityFilter::All);

    // Search is case-insensitive on title.
    support::press(&mut app, KeyCode::Char('/'));
    support::type_str(&mut app, "SQL");
    assert_eq!(app.filtered_findings().len(), 1);
    support::press(&mut app, KeyCode::Esc);
    assert_eq!(app.findings.search.value(), "");

    // Replay success opens an info modal.
    api(
        &mut app,
        ApiEvent::Replay {
            finding_id: "find_1".into(),
            result: Ok(support::from_json(json!({
                "assessment_id": "asmt_1",
                "finding": support::finding_value("find_1", "SQL injection in product search", "HIGH"),
                "assessment_state": "AUTHORIZED"
            }))),
        },
    );
    match app.modal.as_ref() {
        Some(Modal::Info { title, lines, .. }) => {
            assert!(title.contains("SQL injection in product search"), "{title}");
            assert!(lines.iter().any(|line| line.contains("HIGH")));
        }
        other => panic!("unexpected modal {other:?}"),
    }
    support::press(&mut app, KeyCode::Esc);

    // Evidence search by id.
    support::press(&mut app, KeyCode::Char('5'));
    support::press(&mut app, KeyCode::Char('/'));
    support::type_str(&mut app, "missing");
    assert!(app.filtered_evidence().is_empty());
    support::press(&mut app, KeyCode::Esc);
    assert_eq!(app.filtered_evidence().len(), 1);
}

#[test]
fn events_stream_dedupes_filters_and_respects_visibility() {
    let mut app = support::sample_app();
    support::press(&mut app, KeyCode::Char('6'));
    assert_eq!(app.tab, Tab::Events);
    assert!(app.events.enabled);
    assert_eq!(app.events.by_seq.len(), 2);

    let duplicate: OutboxMessage = support::from_json(json!({
        "event_id": "evt_dup",
        "assessment_id": "asmt_1",
        "seq": 2,
        "event_type": "SHOULD_NOT_REPLACE",
        "payload": {},
        "created_at": "2026-12-31T12:00:06Z"
    }));
    let next: OutboxMessage = support::from_json(json!({
        "event_id": "evt_3",
        "assessment_id": "asmt_1",
        "seq": 3,
        "event_type": "FINDING_CREATED",
        "payload": {"finding_id": "find_1"},
        "created_at": "2026-12-31T12:00:07Z"
    }));
    let other_assessment: OutboxMessage = support::from_json(json!({
        "event_id": "evt_other",
        "assessment_id": "asmt_2",
        "seq": 9,
        "event_type": "OTHER",
        "payload": {},
        "created_at": "2026-12-31T12:00:08Z"
    }));

    api(&mut app, ApiEvent::StreamEvent(Box::new(duplicate)));
    assert_eq!(app.events.by_seq.len(), 2, "duplicate seq is ignored");
    assert_eq!(
        app.events.by_seq.get(&2).unwrap().event_type,
        "TASK_UPDATED"
    );
    assert_eq!(app.events.last_seq, 2);

    api(&mut app, ApiEvent::StreamEvent(Box::new(next)));
    assert_eq!(app.events.by_seq.len(), 3);
    assert_eq!(app.events.last_seq, 3);

    api(&mut app, ApiEvent::StreamEvent(Box::new(other_assessment)));
    assert_eq!(app.events.by_seq.len(), 3, "other assessment is ignored");

    api(
        &mut app,
        ApiEvent::StreamConnected {
            assessment_id: "asmt_1".into(),
        },
    );
    assert_eq!(app.events.state, kairos_tui::app::StreamState::Live);

    api(
        &mut app,
        ApiEvent::StreamError {
            assessment_id: "asmt_1".into(),
            message: "connection closed; reconnecting".into(),
        },
    );
    assert_eq!(
        app.events.state,
        kairos_tui::app::StreamState::Error("connection closed; reconnecting".into())
    );

    // Event detail opens an info modal with the payload.
    support::press(&mut app, KeyCode::Home);
    support::press(&mut app, KeyCode::Enter);
    match app.modal.as_ref() {
        Some(Modal::Info { title, lines, .. }) => {
            assert!(title.starts_with("Event #1 "), "{title}");
            assert!(lines.iter().any(|line| line.contains("ASSESSMENT_CREATED")));
        }
        other => panic!("unexpected modal {other:?}"),
    }
    support::press(&mut app, KeyCode::Esc);

    // Category filter cycles and narrows the list.
    assert_eq!(app.events.category, EventCategory::All);
    support::press(&mut app, KeyCode::Char('c'));
    assert_eq!(app.events.category, EventCategory::Assessment);
    let filtered = app.filtered_events().len();
    assert!((1..3).contains(&filtered), "filtered={filtered}");
    for _ in 0..6 {
        support::press(&mut app, KeyCode::Char('c'));
    }
    assert_eq!(app.events.category, EventCategory::All);

    // Leaving the Events tab discards live frames.
    support::press(&mut app, KeyCode::Char('1'));
    let while_away: OutboxMessage = support::from_json(json!({
        "event_id": "evt_4",
        "assessment_id": "asmt_1",
        "seq": 4,
        "event_type": "WHILE_AWAY",
        "payload": {},
        "created_at": "2026-12-31T12:00:09Z"
    }));
    api(
        &mut app,
        ApiEvent::StreamEvent(Box::new(while_away.clone())),
    );
    assert!(!app.events.by_seq.contains_key(&4));

    // Pausing with L stops applying frames; resuming applies them again.
    support::press(&mut app, KeyCode::Char('6'));
    support::press(&mut app, KeyCode::Char('L'));
    assert!(!app.events.enabled);
    api(
        &mut app,
        ApiEvent::StreamEvent(Box::new(while_away.clone())),
    );
    assert!(!app.events.by_seq.contains_key(&4));
    support::press(&mut app, KeyCode::Char('L'));
    assert!(app.events.enabled);
    api(&mut app, ApiEvent::StreamEvent(Box::new(while_away)));
    assert!(app.events.by_seq.contains_key(&4));
    assert_eq!(app.events.last_seq, 4);
}

#[test]
fn proxy_paging_filters_and_search() {
    let mut app = support::sample_app();
    support::press(&mut app, KeyCode::Char('7'));
    assert_eq!(app.tab, Tab::Proxy);
    let generation = app.proxy.generation;

    support::press(&mut app, KeyCode::Char('f'));
    assert_eq!(app.proxy.decision, kairos_tui::app::DecisionFilter::Allow);
    assert!(
        app.proxy.generation > generation,
        "changing the decision filter reloads from the server"
    );
    assert!(app.proxy.resource.loading);

    support::press(&mut app, KeyCode::Char('a'));
    assert!(app.proxy.this_assessment);
    assert!(
        app.notifications
            .iter()
            .any(|(message, _)| message.contains("this assessment"))
    );

    let before_page = app.proxy.generation;
    support::press(&mut app, KeyCode::Char(']'));
    assert_eq!(app.proxy.offset, 0, "single page cannot advance");
    assert_eq!(app.proxy.generation, before_page);
    support::press(&mut app, KeyCode::Char('['));
    assert_eq!(app.proxy.offset, 0);

    support::press(&mut app, KeyCode::Char('/'));
    assert!(app.search.is_some());
    let before_typing = app.proxy.generation;
    support::type_str(&mut app, "products");
    assert_eq!(
        app.proxy.generation, before_typing,
        "proxy search only applies on Enter"
    );
    support::press(&mut app, KeyCode::Enter);
    assert!(app.search.is_none());
    assert_eq!(app.proxy.search.value(), "products");
    assert!(app.proxy.generation > before_typing);
}

#[test]
fn providers_confirm_delete_forms_and_test_actions() {
    let mut app = support::sample_app();
    support::press(&mut app, KeyCode::Char('0'));
    assert_eq!(app.tab, Tab::Providers);

    support::press(&mut app, KeyCode::Char('d'));
    match app.modal.as_ref() {
        Some(Modal::Confirm {
            action: ConfirmAction::DeleteProvider { provider_id },
            submitting: false,
            lines,
            ..
        }) => {
            assert_eq!(provider_id, "local_llm");
            assert!(lines.iter().any(|line| line.contains("local_llm")));
        }
        other => panic!("expected delete confirm, got {other:?}"),
    }
    support::press(&mut app, KeyCode::Char('n'));
    assert!(app.modal.is_none(), "n cancels the delete confirmation");

    support::press(&mut app, KeyCode::Char('d'));
    support::press(&mut app, KeyCode::Char('y'));
    assert!(matches!(
        app.modal,
        Some(Modal::Confirm {
            action: ConfirmAction::DeleteProvider { .. },
            submitting: true,
            ..
        })
    ));
    api(
        &mut app,
        ApiEvent::ProviderAction {
            action: "provider_delete",
            result: Err(ApiError::Unreachable),
        },
    );
    match app.modal.as_ref() {
        Some(Modal::Confirm {
            submitting, error, ..
        }) => {
            assert!(!*submitting);
            assert!(error.as_deref().unwrap_or("").contains("unreachable"));
        }
        other => panic!("unexpected modal {other:?}"),
    }
    support::press(&mut app, KeyCode::Char('y'));
    api(
        &mut app,
        ApiEvent::ProviderAction {
            action: "provider_delete",
            result: Ok("local_llm".into()),
        },
    );
    assert!(app.modal.is_none());
    assert!(
        app.notifications
            .iter()
            .any(|(message, _)| message.contains("Provider deleted: local_llm"))
    );

    support::press(&mut app, KeyCode::Char('e'));
    match app.modal.as_ref() {
        Some(Modal::Form {
            purpose: FormPurpose::ProviderEdit { provider_id },
            form,
            ..
        }) => {
            assert_eq!(provider_id, "local_llm");
            assert_eq!(form.value("default_model"), "qwen2.5");
            assert_eq!(
                form.value("api_key"),
                "",
                "stored key is never loaded into the form"
            );
        }
        other => panic!("unexpected modal {other:?}"),
    }
    support::press(&mut app, KeyCode::Esc);

    support::press(&mut app, KeyCode::Char('n'));
    match app.modal.as_ref() {
        Some(Modal::Form {
            purpose: FormPurpose::ProviderCreate,
            form,
            ..
        }) => {
            assert_eq!(form.value("preset"), "openai_compatible");
        }
        other => panic!("unexpected modal {other:?}"),
    }
    support::press(&mut app, KeyCode::Esc);

    // Test provider result renders an info modal with latency and message.
    api(
        &mut app,
        ApiEvent::ProviderTest {
            provider_id: "local_llm".into(),
            result: Ok(support::from_json(json!({
                "provider_id": "local_llm",
                "ok": true,
                "category": "ok",
                "message": "reachable",
                "latency_ms": 35,
                "model_id": "qwen2.5",
                "models": []
            }))),
        },
    );
    match app.modal.as_ref() {
        Some(Modal::Info { title, lines, .. }) => {
            assert!(title.contains("Provider test: OK"), "{title}");
            assert!(lines.iter().any(|line| line.contains("local_llm")));
            assert!(lines.iter().any(|line| line.contains("reachable")));
        }
        other => panic!("unexpected modal {other:?}"),
    }
}

#[test]
fn reports_panes_audit_gateway_and_settings() {
    let mut app = support::sample_app();
    support::press(&mut app, KeyCode::Char('8'));
    assert_eq!(app.reports.pane, ReportPane::Findings);
    support::press(&mut app, KeyCode::Char(']'));
    assert_eq!(app.reports.pane, ReportPane::Artifacts);
    support::press(&mut app, KeyCode::Char('['));
    assert_eq!(app.reports.pane, ReportPane::Findings);

    // Audit detail modal and hash chain verification results.
    support::press(&mut app, KeyCode::Char('9'));
    support::press(&mut app, KeyCode::Down);
    support::press(&mut app, KeyCode::Enter);
    match app.modal.as_ref() {
        Some(Modal::Info { title, lines, .. }) => {
            assert!(title.contains("aud_1"), "{title}");
            assert!(lines.iter().any(|line| line.contains("assessments.create")));
        }
        other => panic!("unexpected modal {other:?}"),
    }
    support::press(&mut app, KeyCode::Esc);

    api(
        &mut app,
        ApiEvent::AuditVerify(Ok(support::from_json(json!({
            "valid": false,
            "total_events": 2,
            "verified_events": 1,
            "broken_event_id": "aud_2",
            "reason": "hash mismatch"
        })))),
    );
    match app.modal.as_ref() {
        Some(Modal::Info { title, lines, .. }) => {
            assert!(title.contains("INVALID"), "{title}");
            assert!(lines.iter().any(|line| line.contains("hash mismatch")));
        }
        other => panic!("unexpected modal {other:?}"),
    }
    support::press(&mut app, KeyCode::Esc);

    // Gateway derived rows + search.
    support::press(&mut app, KeyCode::Char('g'));
    assert_eq!(app.tab, Tab::Gateway);
    assert_eq!(app.gateway_rows().len(), 1);
    support::press(&mut app, KeyCode::Enter);
    match app.modal.as_ref() {
        Some(Modal::Info { title, .. }) => assert!(title.contains("aud_2"), "{title}"),
        other => panic!("unexpected modal {other:?}"),
    }
    support::press(&mut app, KeyCode::Esc);

    support::press(&mut app, KeyCode::Char('/'));
    support::type_str(&mut app, "nomatch");
    assert!(app.gateway_rows().is_empty());
    support::press(&mut app, KeyCode::Esc);
    assert_eq!(app.gateway_rows().len(), 1);

    // Settings toggles ASCII for the session and reports it.
    support::press(&mut app, KeyCode::Char(','));
    assert_eq!(app.tab, Tab::Settings);
    assert!(!app.ascii);
    support::press(&mut app, KeyCode::Char('a'));
    assert!(app.ascii);
    assert!(
        app.notifications
            .iter()
            .any(|(message, _)| message.contains("ASCII glyphs enabled"))
    );
    support::press(&mut app, KeyCode::Char('a'));
    assert!(!app.ascii);
}

#[test]
fn stale_background_results_are_discarded_and_failures_keep_data() {
    let mut app = support::sample_app();
    assert_eq!(app.selected_assessment.as_deref(), Some("asmt_1"));

    let mut stale_detail = support::detail();
    stale_detail.assessment.assessment_id = "asmt_2".into();
    stale_detail.assessment.name = "Wrong assessment".into();
    api(
        &mut app,
        ApiEvent::Detail {
            assessment_id: "asmt_2".into(),
            result: Ok(stale_detail),
        },
    );
    let detail = app.detail.resource.data.as_ref().unwrap();
    assert_eq!(detail.assessment.name, "Aegis Shop");

    let stale_findings: FindingListResponse = support::from_json(json!({
        "items": [support::finding_value("stale_find", "Stale finding", "LOW")],
        "total": 1
    }));
    api(
        &mut app,
        ApiEvent::Findings {
            assessment_id: "asmt_2".into(),
            result: Ok(stale_findings),
        },
    );
    assert_eq!(
        app.findings.resource.data.as_ref().unwrap().items[0].finding_id,
        "find_1"
    );

    api(
        &mut app,
        ApiEvent::Mapping {
            assessment_id: "asmt_2".into(),
            result: Ok(support::mapping()),
        },
    );
    api(
        &mut app,
        ApiEvent::Assets {
            assessment_id: "asmt_2".into(),
            result: Ok(support::assets()),
        },
    );
    api(
        &mut app,
        ApiEvent::Endpoints {
            assessment_id: "asmt_2".into(),
            result: Ok(support::endpoints()),
        },
    );
    api(
        &mut app,
        ApiEvent::Inventory {
            assessment_id: "asmt_2".into(),
            result: Ok(support::inventory()),
        },
    );
    api(
        &mut app,
        ApiEvent::PossibleCves {
            assessment_id: "asmt_2".into(),
            result: Ok(support::cves()),
        },
    );

    // Proxy results from an older request generation are ignored.
    let generation = app.proxy.generation;
    let old_proxy: kairos_tui::models::ProxyTrafficList = support::from_json(json!({
        "items": [],
        "total": 0,
        "limit": 50,
        "offset": 0
    }));
    api(
        &mut app,
        ApiEvent::ProxyTraffic {
            generation: generation.wrapping_sub(1),
            result: Ok(old_proxy.clone()),
        },
    );
    assert_eq!(app.proxy.resource.data.as_ref().unwrap().total, 1);
    api(
        &mut app,
        ApiEvent::ProxyTraffic {
            generation,
            result: Ok(old_proxy),
        },
    );
    assert_eq!(app.proxy.resource.data.as_ref().unwrap().total, 0);

    // A failed refresh keeps the last good data and records the error.
    api(
        &mut app,
        ApiEvent::Findings {
            assessment_id: "asmt_1".into(),
            result: Err(ApiError::Unreachable),
        },
    );
    let findings = &app.findings.resource;
    assert!(findings.data.is_some(), "stale findings stay visible");
    assert!(!findings.loading);
    assert!(
        findings
            .error
            .as_deref()
            .unwrap_or("")
            .contains("unreachable")
    );

    // Selecting a different assessment clears per-assessment data.
    let mut app = support::sample_app();
    app.select_assessment("asmt_2".into());
    assert_eq!(app.selected_assessment.as_deref(), Some("asmt_2"));
    assert!(app.detail.resource.data.is_none());
    assert!(app.findings.resource.data.is_none());
    assert!(app.reports.resource.data.is_none());
    assert!(app.events.by_seq.is_empty());
}

#[test]
fn large_dataset_filtering_and_rendering_is_bounded() {
    let items: Vec<serde_json::Value> = (0..1000)
        .map(|index| {
            json!({
                "assessment": {
                    "assessment_id": format!("asmt_{index}"),
                    "name": format!("Engagement {index}"),
                    "state": if index % 2 == 0 { "AUTHORIZED" } else { "COMPLETED" },
                    "engagement_id": "eng_1",
                    "created_at": "2026-12-31T12:00:00Z",
                    "updated_at": "2026-12-31T12:00:00Z",
                    "terminal_reason": null
                },
                "origins": [format!("http://host-{index}.example.test:8080")],
                "paused": false,
                "task_count": 0,
                "evidence_count": 0,
                "finding_count": 0,
                "requests_used": 0,
                "max_total_requests": 100
            })
        })
        .collect();
    let list: AssessmentListResponse = support::from_json(json!({
        "items": items,
        "total": 1000
    }));
    let mut app = App::for_test(true);
    app.assessments.resource.succeed(list);
    support::press(&mut app, KeyCode::Char('2'));
    support::press(&mut app, KeyCode::End);
    assert_eq!(app.assessments.selected, 999);
    let text = support::render_text(&mut app, 80, 24, false);
    assert!(text.contains("asmt_999") || text.contains("Engagement 999"));
    support::press(&mut app, KeyCode::Char('/'));
    support::type_str(&mut app, "Engagement 777");
    assert_eq!(app.filtered_assessments().len(), 1);
    assert_eq!(app.assessments.selected, 0);
    // Rendering a huge list must not emit every row.
    let text = support::render_text(&mut app, 120, 40, false);
    assert!(text.matches("Engagement 7").count() <= 4);
}

#[test]
fn reselecting_same_assessment_is_a_noop() {
    let mut app = support::sample_app();
    let detail: AssessmentDetail = app.detail.resource.data.clone().unwrap();
    assert_eq!(detail.assessment.assessment_id, "asmt_1");
    app.select_assessment("asmt_1".into());
    assert!(
        app.detail.resource.data.is_some(),
        "re-selecting is a no-op"
    );
}
