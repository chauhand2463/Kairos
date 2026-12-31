//! Headless rendering tests across every screen, modal, state, and breakpoint.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod support;

use chrono::Utc;
use kairos_tui::app::{App, ConfirmAction, Modal, Tab};
use kairos_tui::config::Config;
use kairos_tui::forms::{self, CreateWizard, FormPurpose};
use kairos_tui::state::ToastLevel;

fn all_modals() -> Vec<Modal> {
    let detail = support::detail();
    let providers = support::providers();
    let provider = providers.providers.first().cloned().unwrap_or_default();
    let form = |purpose, f| Modal::Form {
        purpose,
        form: f,
        submitting: false,
    };
    let mut modals = vec![
        Modal::Info {
            title: "Evidence ev_1".into(),
            lines: (0..80)
                .map(|i| format!("line {i}: preview of a potentially long value"))
                .collect(),
            scroll: 0,
        },
        form(
            FormPurpose::PolicyCheck {
                assessment_id: "asmt_1".into(),
            },
            forms::policy_check_form(&detail),
        ),
        form(
            FormPurpose::ScopeEdit {
                assessment_id: "asmt_1".into(),
            },
            forms::scope_edit_form(&detail),
        ),
        form(
            FormPurpose::CancelAssessment {
                assessment_id: "asmt_1".into(),
                name: "Aegis Shop".into(),
            },
            forms::cancel_form("Aegis Shop"),
        ),
        form(
            FormPurpose::RevokeAssessment {
                assessment_id: "asmt_1".into(),
                name: "Aegis Shop".into(),
            },
            forms::revoke_form("Aegis Shop"),
        ),
        form(FormPurpose::ProviderCreate, {
            let mut f = forms::provider_create_form(&providers.presets);
            f.set_value("display_name", "Local LLM");
            f.set_value("api_key", "sk-super-secret-value");
            f
        }),
        form(
            FormPurpose::ProviderEdit {
                provider_id: provider.provider_id.clone(),
            },
            forms::provider_edit_form(&provider),
        ),
        form(
            FormPurpose::ReportGenerate {
                assessment_id: "asmt_1".into(),
            },
            forms::report_generate_form(),
        ),
        Modal::ConfirmStart {
            assessment_id: "asmt_1".into(),
            name: "Aegis Shop".into(),
            expected: "aegis-shop".into(),
            input: kairos_tui::state::TextInput::new("aegis-shop"),
            lines: vec![
                "Start assessment 'Aegis Shop' (asmt_1)?".into(),
                "Target origins: http://aegis-shop:8000".into(),
                "Type the authorized hostname 'aegis-shop' to confirm.".into(),
            ],
            error: None,
            submitting: false,
        },
        Modal::ConfirmStart {
            assessment_id: "asmt_1".into(),
            name: "Aegis Shop".into(),
            expected: "aegis-shop".into(),
            input: kairos_tui::state::TextInput::new("wrong"),
            lines: vec!["Start assessment 'Aegis Shop' (asmt_1)?".into()],
            error: Some(
                "Type the exact authorized hostname 'aegis-shop' to confirm the start.".into(),
            ),
            submitting: false,
        },
        Modal::Confirm {
            title: "Delete provider".into(),
            lines: vec!["Delete provider 'local_llm' (Local OpenAI-compatible)?".into()],
            action: ConfirmAction::DeleteProvider {
                provider_id: "local_llm".into(),
            },
            error: Some("Request failed".into()),
            submitting: false,
        },
    ];
    for step in 0..4 {
        let mut wizard = CreateWizard::new(Utc::now());
        wizard.step = step;
        if step == 0 {
            wizard.forms[0].set_value("name", "Aegis Shop");
            wizard.forms[0].set_value("approved_by", "security-owner");
        }
        modals.push(Modal::CreateWizard { wizard });
    }
    modals
}

#[test]
fn every_tab_renders_at_every_size_with_data_and_without_data() {
    for (width, height) in support::SIZES {
        for ascii in [false, true] {
            let mut app = support::sample_app();
            app.ascii = ascii;
            for tab in Tab::ALL {
                app.switch_tab(tab);
                let text = support::render_text(&mut app, width, height, false);
                assert!(
                    !text.trim().is_empty(),
                    "empty render for {tab:?} at {width}x{height}"
                );
            }

            let mut offline = App::offline(&Config::for_tests(ascii));
            for tab in Tab::ALL {
                offline.switch_tab(tab);
                let text = support::render_text(&mut offline, width, height, false);
                assert!(
                    !text.trim().is_empty(),
                    "empty offline render for {tab:?} at {width}x{height}"
                );
            }
        }
    }
}

#[test]
fn populated_screens_show_real_api_data() {
    let mut app = support::sample_app();
    let width = 160;
    let height = 50;

    app.switch_tab(Tab::Dashboard);
    let text = support::render_text(&mut app, width, height, false);
    assert!(text.contains("System health"));
    assert!(text.contains("Aegis Shop"));
    assert!(
        text.contains("NOT CHECKED"),
        "null audit health must not be guessed"
    );
    assert!(text.contains("API OK"));

    app.switch_tab(Tab::Assessments);
    let text = support::render_text(&mut app, width, height, false);
    assert!(text.contains("Aegis Shop"));
    assert!(text.contains("Lab crAPI"));
    assert!(text.contains("AUTHORIZED"));

    app.switch_tab(Tab::Detail);
    let text = support::render_text(&mut app, width, height, false);
    assert!(text.contains("Detail - Overview"));
    assert!(text.contains("Aegis Program"));
    assert!(text.contains("Program name"));

    app.switch_tab(Tab::Findings);
    let text = support::render_text(&mut app, width, height, false);
    assert!(text.contains("SQL injection in product search"));

    app.switch_tab(Tab::Evidence);
    let text = support::render_text(&mut app, width, height, false);
    assert!(text.contains("ev_1"));
    assert!(text.contains("HTTP_EXCHANGE"));

    app.switch_tab(Tab::Events);
    app.events.state = kairos_tui::app::StreamState::Live;
    let text = support::render_text(&mut app, width, height, false);
    assert!(text.contains("Live stream: ENABLED"));
    assert!(text.contains("ASSESSMENT_CREATED"));
    assert!(text.contains("LIVE"));

    app.switch_tab(Tab::Proxy);
    let text = support::render_text(&mut app, width, height, false);
    assert!(text.contains("/api/products"));
    assert!(text.contains("ALLOW"));

    app.switch_tab(Tab::Reports);
    let text = support::render_text(&mut app, width, height, false);
    assert!(text.contains("Report artifacts"));
    assert!(text.contains("report_1"));

    app.switch_tab(Tab::Audit);
    let text = support::render_text(&mut app, width, height, false);
    assert!(text.contains("ASSESSMENT_CREATED"));
    assert!(text.contains("GATEWAY_RESULT"));

    app.switch_tab(Tab::Providers);
    let text = support::render_text(&mut app, width, height, false);
    assert!(text.contains("Local OpenAI-compatible"));
    assert!(text.contains("local_llm"));

    app.switch_tab(Tab::Gateway);
    let text = support::render_text(&mut app, width, height, false);
    assert!(text.contains("GATEWAY_RESULT"));
    assert!(text.contains("tool-web"));
    assert!(text.contains("RESULT"));

    app.switch_tab(Tab::Settings);
    let text = support::render_text(&mut app, width, height, false);
    assert!(text.contains("Runtime configuration"));
    assert!(text.contains("not created (headless/offline mode)"));

    app.switch_tab(Tab::Help);
    let text = support::render_text(&mut app, width, height, false);
    assert!(text.contains("Global keys"));
    assert!(text.contains("Assessments (2)"));
}

#[test]
fn offline_state_never_claims_live_or_healthy_data() {
    let mut app = App::offline(&Config::for_tests(true));
    app.switch_tab(Tab::Dashboard);
    let text = support::render_text(&mut app, 120, 40, false);
    assert!(text.contains("API NOT LOADED"));
    assert!(text.contains("headless/offline mode"));
    assert!(!text.contains("Database: OK"));
    assert!(!text.contains("Status: ok"));
}

#[test]
fn unavailable_backend_and_errors_render_clearly_at_all_sizes() {
    for (width, height) in support::SIZES {
        let mut app = support::sample_app();
        app.dashboard
            .health
            .fail("connection refused to http://127.0.0.1:8000");
        app.dashboard.readiness.fail("connection refused");
        app.assessments.resource.fail("connection refused");
        app.findings.resource.fail("401 UNAUTHORIZED");
        app.proxy.resource.fail("500 INTERNAL_ERROR");
        app.audit.resource.fail("timeout");
        app.providers.resource.fail("503 SERVICE_UNAVAILABLE");
        app.error("Request failed: connection refused");
        for tab in Tab::ALL {
            app.switch_tab(tab);
            let text = support::render_text(&mut app, width, height, false);
            assert!(!text.trim().is_empty());
        }
        app.switch_tab(Tab::Dashboard);
        let text = support::render_text(&mut app, width, height, false);
        if width >= 120 {
            assert!(text.contains("Last refresh failed") || text.contains("UNAVAILABLE"));
            assert!(text.contains("Aegis Shop"), "stale data stays visible");
        }
        app.switch_tab(Tab::Assessments);
        let text = support::render_text(&mut app, width, height, false);
        if width >= 120 {
            assert!(text.contains("Last refresh failed: connection refused"));
            assert!(text.contains("Aegis Shop"));
        }
    }
}

#[test]
fn long_and_untrusted_text_is_sanitized_and_truncated() {
    let mut app = support::sample_app();
    let hostile = "Evil\u{1b}[31m\u{202e}name\u{7}\u{2066}with-a-very-long-tail-0123456789-0123456789-0123456789";
    if let Some(data) = app.assessments.resource.data.as_mut()
        && let Some(first) = data.items.first_mut()
    {
        first.assessment.name = hostile.to_string();
        first.origins = vec![format!("http://aegis-shop:8000/{}", "a".repeat(400))];
    }
    if let Some(detail) = app.detail.resource.data.as_mut() {
        detail.assessment.name = hostile.to_string();
    }
    app.proxy.search.set("x".repeat(500));
    for (width, height) in support::SIZES {
        for tab in Tab::ALL {
            app.switch_tab(tab);
            let text = support::render_text(&mut app, width, height, false);
            assert!(!text.contains('\u{1b}'), "escape leaked on {tab:?}");
            assert!(
                !text.contains('\u{202e}'),
                "bidi override leaked on {tab:?}"
            );
            assert!(!text.contains('\u{7}'), "bell leaked on {tab:?}");
        }
    }
    app.switch_tab(Tab::Assessments);
    let text = support::render_text(&mut app, 160, 50, false);
    assert!(text.contains("Evil"), "sanitized text should still appear");
    assert!(
        text.contains("namewith-a-very-long"),
        "control chars removed"
    );
    assert!(!text.contains(&"a".repeat(150)), "long values are clipped");
}

#[test]
fn splash_renders_at_every_size() {
    for (width, height) in support::SIZES {
        let app = App::for_test(false);
        let text = support::render_text(&mut { app }, width, height, true);
        assert!(text.contains("K A I R O S"), "splash at {width}x{height}");
        assert!(text.contains("Operator console"));
        assert!(!text.contains("Database: OK"));
    }
}

#[test]
fn every_modal_renders_at_every_size() {
    for (width, height) in support::SIZES {
        for modal in all_modals() {
            let mut app = support::sample_app();
            app.switch_tab(Tab::Assessments);
            let label = format!("{modal:?}");
            app.modal = Some(modal);
            let text = support::render_text(&mut app, width, height, false);
            assert!(!text.trim().is_empty(), "modal {label} at {width}x{height}");
        }
    }
}

#[test]
fn provider_api_key_is_never_rendered_in_plain_text() {
    let mut app = support::sample_app();
    app.switch_tab(Tab::Providers);
    for modal in all_modals() {
        app.modal = Some(modal);
        for (width, height) in support::SIZES {
            let text = support::render_text(&mut app, width, height, false);
            assert!(!text.contains("sk-super-secret-value"));
        }
    }
}

#[test]
fn modal_content_is_readable_at_standard_size() {
    let mut app = support::sample_app();
    app.switch_tab(Tab::Assessments);

    app.open_info("Evidence ev_1", vec!["Body preview: hello".into()]);
    let text = support::render_text(&mut app, 120, 40, false);
    assert!(text.contains("Evidence ev_1"));
    assert!(text.contains("Body preview: hello"));

    let providers = support::providers();
    app.modal = Some(Modal::Form {
        purpose: FormPurpose::ProviderCreate,
        form: forms::provider_create_form(&providers.presets),
        submitting: false,
    });
    let text = support::render_text(&mut app, 120, 40, false);
    assert!(text.contains("Add AI provider"));
    assert!(text.contains("Display name"));

    let mut wizard = CreateWizard::new(Utc::now());
    wizard.step = 3;
    app.modal = Some(Modal::CreateWizard { wizard });
    let text = support::render_text(&mut app, 120, 40, false);
    assert!(text.contains("Step 4/4"));
    assert!(text.contains("Review and submit"));
    assert!(text.contains("Enter submit"));

    app.modal = Some(Modal::ConfirmStart {
        assessment_id: "asmt_1".into(),
        name: "Aegis Shop".into(),
        expected: "aegis-shop".into(),
        input: kairos_tui::state::TextInput::new("aegis-shop"),
        lines: vec!["Type the authorized hostname 'aegis-shop' to confirm.".into()],
        error: None,
        submitting: false,
    });
    let text = support::render_text(&mut app, 120, 40, false);
    assert!(text.contains("Confirm start - typed hostname"));
    assert!(text.contains("Type hostname:"));
    assert!(text.contains("aegis-shop"));
}

#[test]
fn ascii_mode_renders_only_ascii_characters() {
    for (width, height) in [(80, 24), (160, 50)] {
        let mut app = support::sample_app();
        app.ascii = true;
        for tab in Tab::ALL {
            app.switch_tab(tab);
            let text = support::render_text(&mut app, width, height, false);
            let bad: Vec<char> = text.chars().filter(|ch| !ch.is_ascii()).collect();
            assert!(
                bad.is_empty(),
                "non-ASCII glyphs {bad:?} in ASCII mode on {tab:?} at {width}x{height}"
            );
        }
        for modal in all_modals() {
            app.modal = Some(modal);
            let text = support::render_text(&mut app, width, height, false);
            assert!(
                text.is_ascii(),
                "non-ASCII glyph in ASCII modal at {width}x{height}"
            );
        }
    }
}

#[test]
fn extreme_terminal_sizes_do_not_panic() {
    for (width, height) in [(1, 1), (4, 2), (10, 5), (24, 8), (40, 12), (200, 60)] {
        let mut app = support::sample_app();
        for tab in Tab::ALL {
            app.switch_tab(tab);
            let text = support::render_text(&mut app, width, height, false);
            assert!(!text.trim().is_empty());
        }
        for modal in all_modals() {
            app.modal = Some(modal);
            let _ = support::render_text(&mut app, width, height, false);
        }
        let _ = support::render_text(&mut app, width, height, true);
    }
}

#[test]
fn toasts_and_notifications_render_without_faking_success() {
    let mut app = support::sample_app();
    app.notify(ToastLevel::Error, "Request failed: 401 UNAUTHORIZED");
    app.notify(ToastLevel::Success, "Health refreshed");
    app.switch_tab(Tab::Dashboard);
    let text = support::render_text(&mut app, 120, 40, false);
    assert!(text.contains("401 UNAUTHORIZED"));
}

#[test]
fn resize_sequence_keeps_rendering() {
    let mut app = support::sample_app();
    app.switch_tab(Tab::Assessments);
    for (width, height) in [(160, 50), (40, 12), (120, 40), (60, 20), (80, 24), (40, 12)] {
        let text = support::render_text(&mut app, width, height, false);
        assert!(text.contains("Assess") || text.contains("Assessments"));
    }
}
