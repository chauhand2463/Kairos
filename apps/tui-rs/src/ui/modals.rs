//! Modal dialogs: scrollable info, forms, typed-hostname confirmation, delete
//! confirmation, and the four-step assessment creation wizard.

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Clear, Paragraph};

use super::{Breakpoint, block, modal_rect_for};
use crate::app::Modal;
use crate::forms::{CreateWizard, FormPurpose};
use crate::state::{Form, FormField};
use crate::theme::{BG_SURFACE, Theme};
use crate::widgets::{clamp_scroll, display_width, truncate_to, wrap_text};

const SUBMIT_INDEX: usize = usize::MAX;

struct FormChrome<'a> {
    title: &'a str,
    submitting: bool,
    hint: &'a str,
    error: Option<&'a str>,
    submit_label: &'a str,
}

pub(super) fn render_modal(
    frame: &mut Frame,
    area: Rect,
    app: &crate::app::App,
    modal: Modal,
    theme: &Theme,
    _bp: Breakpoint,
) -> Modal {
    match modal {
        Modal::Info {
            title,
            lines,
            scroll,
        } => {
            let rect = modal_rect_for(area, 88, 24);
            frame.render_widget(Clear, rect);
            let title_text = truncate_to(
                &title,
                usize::from(rect.width).saturating_sub(2).max(1),
                app.ascii,
            );
            let widget = block(theme, &title_text, true);
            let inner = widget.inner(rect);
            let width = usize::from(inner.width).max(1);
            let height = usize::from(inner.height).max(1);

            let mut wrapped: Vec<String> = Vec::new();
            for line in &lines {
                if line.is_empty() {
                    wrapped.push(String::new());
                } else {
                    wrapped.extend(wrap_text(line, width));
                }
            }
            let total = wrapped.len();
            let has_footer = height > 1;
            let available = if has_footer { height - 1 } else { height };
            let clamped = clamp_scroll(scroll, total, available);
            let end = clamped.saturating_add(available).min(total);
            let mut rows: Vec<Line<'static>> = wrapped
                .into_iter()
                .skip(clamped)
                .take(available)
                .map(|text| Line::from(Span::styled(text, theme.panel())))
                .collect();
            if has_footer {
                rows.push(Line::from(Span::styled(
                    truncate_to(
                        &format!(
                            "Lines {}-{} of {} | Esc close | j/k or PgUp/PgDn scroll | Home/End",
                            clamped.saturating_add(1),
                            end.max(clamped.saturating_add(1)),
                            total
                        ),
                        width,
                        app.ascii,
                    ),
                    theme.panel_muted(),
                )));
            }
            rows.truncate(height);
            frame.render_widget(
                Paragraph::new(rows).style(theme.panel()).block(widget),
                rect,
            );
            Modal::Info {
                title,
                lines,
                scroll: clamped,
            }
        }
        Modal::Form {
            purpose,
            mut form,
            submitting,
        } => {
            let title = form_title(&purpose);
            draw_form(
                frame,
                area,
                &mut form,
                theme,
                app.ascii,
                app.tick,
                &FormChrome {
                    title,
                    submitting,
                    hint: "Tab/Shift+Tab or Up/Down move | Enter activate/submit | Space cycle | Esc cancel",
                    error: None,
                    submit_label: "Submit",
                },
            );
            Modal::Form {
                purpose,
                form,
                submitting,
            }
        }
        Modal::ConfirmStart {
            assessment_id,
            name,
            expected,
            input,
            lines,
            error,
            submitting,
        } => {
            let rect = modal_rect_for(area, 82, 22);
            frame.render_widget(Clear, rect);
            let widget = block(theme, "Confirm start - typed hostname", true);
            let inner = widget.inner(rect);
            let width = usize::from(inner.width).max(1);
            let height = usize::from(inner.height).max(1);

            let mut wrapped: Vec<String> = Vec::new();
            for line in &lines {
                if line.is_empty() {
                    wrapped.push(String::new());
                } else {
                    wrapped.extend(wrap_text(line, width));
                }
            }
            let has_error = error.is_some();
            let reserved = 2 + usize::from(has_error) + usize::from(submitting);
            let body_h = height.saturating_sub(reserved).max(1);
            let skip = wrapped.len().saturating_sub(body_h);
            let mut rows: Vec<Line<'static>> = wrapped
                .into_iter()
                .skip(skip)
                .take(body_h)
                .map(|text| Line::from(Span::styled(text, theme.panel())))
                .collect();

            let prompt = truncate_to(
                "> Type hostname: ",
                width.saturating_sub(1).max(1),
                app.ascii,
            );
            let avail = width.saturating_sub(display_width(&prompt)).max(1);
            let (before, cursor, after) = input.visible_parts(avail);
            rows.push(Line::from(vec![
                Span::styled(prompt, theme.accent()),
                Span::styled(before, theme.input()),
                Span::styled(cursor, theme.tab_active()),
                Span::styled(after, theme.input()),
            ]));
            if let Some(err) = error.as_deref() {
                rows.push(Line::from(Span::styled(
                    truncate_to(&format!("ERROR: {err}"), width, app.ascii),
                    theme.danger(),
                )));
            }
            if submitting {
                rows.push(Line::from(Span::styled(
                    format!(
                        "{} Starting assessment; waiting for the API response...",
                        theme.glyphs.spinner((app.tick % 4) as usize)
                    ),
                    theme.accent(),
                )));
            }
            rows.push(Line::from(Span::styled(
                truncate_to(
                    "Enter confirm | Esc cancel | nothing runs until you confirm",
                    width,
                    app.ascii,
                ),
                theme.panel_muted(),
            )));
            rows.truncate(height);
            frame.render_widget(
                Paragraph::new(rows).style(theme.panel()).block(widget),
                rect,
            );
            Modal::ConfirmStart {
                assessment_id,
                name,
                expected,
                input,
                lines,
                error,
                submitting,
            }
        }
        Modal::Confirm {
            title,
            lines,
            action,
            error,
            submitting,
        } => {
            let rect = modal_rect_for(area, 74, 18);
            frame.render_widget(Clear, rect);
            let title_text = truncate_to(
                &title,
                usize::from(rect.width).saturating_sub(2).max(1),
                app.ascii,
            );
            let widget = block(theme, &title_text, true);
            let inner = widget.inner(rect);
            let width = usize::from(inner.width).max(1);
            let height = usize::from(inner.height).max(1);

            let mut wrapped: Vec<String> = Vec::new();
            for line in &lines {
                if line.is_empty() {
                    wrapped.push(String::new());
                } else {
                    wrapped.extend(wrap_text(line, width));
                }
            }
            let has_error = error.is_some();
            let reserved = 2 + usize::from(has_error) + usize::from(submitting);
            let body_h = height.saturating_sub(reserved).max(1);
            let skip = wrapped.len().saturating_sub(body_h);
            let mut rows: Vec<Line<'static>> = wrapped
                .into_iter()
                .skip(skip)
                .take(body_h)
                .map(|text| Line::from(Span::styled(text, theme.panel())))
                .collect();
            if let Some(err) = error.as_deref() {
                rows.push(Line::from(Span::styled(
                    truncate_to(&format!("ERROR: {err}"), width, app.ascii),
                    theme.danger(),
                )));
            }
            if submitting {
                rows.push(Line::from(Span::styled(
                    format!(
                        "{} Submitting...",
                        theme.glyphs.spinner((app.tick % 4) as usize)
                    ),
                    theme.accent(),
                )));
            }
            rows.push(Line::from(Span::styled(
                truncate_to("y or Enter confirm | n or Esc cancel", width, app.ascii),
                theme.panel_muted(),
            )));
            rows.truncate(height);
            frame.render_widget(
                Paragraph::new(rows).style(theme.panel()).block(widget),
                rect,
            );
            Modal::Confirm {
                title,
                lines,
                action,
                error,
                submitting,
            }
        }
        Modal::CreateWizard { mut wizard } => {
            let state = wizard.step.min(3);
            let title = format!(
                "Create assessment - Step {}/4 - {}",
                state + 1,
                wizard_step_title(state)
            );
            if state < 3 {
                let CreateWizard {
                    step,
                    forms,
                    error,
                    submitting,
                } = &mut wizard;
                let hint = match *step {
                    0 => "Enter next | Tab/Shift+Tab or Up/Down focus | Space cycle | Esc cancel",
                    1 => "Enter next | Tab focus | Space toggle/cycle | Esc cancel",
                    _ => "Enter review | Tab focus | Space toggle/cycle | Esc cancel",
                };
                if let Some(form) = forms.get_mut(*step) {
                    draw_form(
                        frame,
                        area,
                        form,
                        theme,
                        app.ascii,
                        app.tick,
                        &FormChrome {
                            title: &title,
                            submitting: *submitting,
                            hint,
                            error: error.as_deref(),
                            submit_label: "Next",
                        },
                    );
                }
            } else {
                draw_wizard_review(frame, area, &wizard, theme, app.ascii, app.tick, &title);
            }
            Modal::CreateWizard { wizard }
        }
    }
}

fn form_title(purpose: &FormPurpose) -> &'static str {
    match purpose {
        FormPurpose::PolicyCheck { .. } => "Policy check (probe request)",
        FormPurpose::ScopeEdit { .. } => "Edit engagement scope",
        FormPurpose::CancelAssessment { .. } => "Cancel assessment (reason required)",
        FormPurpose::RevokeAssessment { .. } => "Revoke authorization (reason required)",
        FormPurpose::ProviderCreate => "Add AI provider",
        FormPurpose::ProviderEdit { .. } => "Edit AI provider",
        FormPurpose::ReportGenerate { .. } => "Generate report",
    }
}

fn wizard_step_title(step: usize) -> &'static str {
    match step {
        0 => "Engagement and authorization",
        1 => "Scope and constraints",
        2 => "Authentication profile",
        _ => "Review and submit",
    }
}

fn private_mode_field(field: &FormField) -> bool {
    field.is_masked() || field.key == "password"
}

fn field_row(
    theme: &Theme,
    field: &FormField,
    focused: bool,
    width: usize,
    ascii: bool,
) -> Line<'static> {
    let marker = if focused { ">" } else { " " };
    let base = if focused {
        theme.selected()
    } else {
        Style::new().fg(crate::theme::TEXT_PRIMARY).bg(BG_SURFACE)
    };
    let required = if field.required { "*" } else { "" };
    let label = truncate_to(
        &format!("{marker} {}{required}: ", field.label),
        width.saturating_sub(2).max(1),
        ascii,
    );
    let prefix_w = display_width(&label);
    let avail = width.saturating_sub(prefix_w).max(1);
    let mut spans: Vec<Span<'static>> = vec![Span::styled(label, base)];
    let editable = field.is_editable_text() && !private_mode_field(field);
    if focused && editable {
        let (before, cursor, after) = field.input.visible_parts(avail);
        spans.push(Span::styled(before, base));
        spans.push(Span::styled(cursor, theme.tab_active()));
        spans.push(Span::styled(after, base));
    } else if field.is_masked() || private_mode_field(field) {
        let value = field.display_value(avail);
        spans.push(Span::styled(truncate_to(&value, avail, ascii), base));
    } else {
        let value = match &field.kind {
            crate::state::FieldKind::Text => truncate_to(field.value(), avail, ascii),
            _ => truncate_to(&field.display_value(avail), avail, ascii),
        };
        spans.push(Span::styled(value, base));
    }
    Line::from(spans)
}

fn form_rows(
    theme: &Theme,
    form: &Form,
    width: usize,
    ascii: bool,
    submitting: bool,
    tick: u64,
    submit_label: &str,
) -> Vec<(Option<usize>, Line<'static>)> {
    let mut rows: Vec<(Option<usize>, Line<'static>)> = Vec::new();
    for desc in &form.description {
        if desc.is_empty() {
            rows.push((None, Line::from("")));
        } else {
            for part in wrap_text(desc, width.max(1)) {
                rows.push((None, Line::from(Span::styled(part, theme.panel_muted()))));
            }
        }
    }
    if !form.description.is_empty() {
        rows.push((None, Line::from("")));
    }
    for (index, field) in form.fields.iter().enumerate() {
        let focused = index == form.focus;
        rows.push((Some(index), field_row(theme, field, focused, width, ascii)));
        if focused && !field.help.is_empty() {
            for part in wrap_text(&format!("    {}", field.help), width.max(1)) {
                rows.push((
                    Some(index),
                    Line::from(Span::styled(part, theme.panel_muted())),
                ));
            }
        }
    }
    let submit_focused = form.focus >= form.fields.len() || form.fields.is_empty();
    let (text, style) = if submitting {
        (
            format!(
                "  {} Submitting...",
                theme.glyphs.spinner((tick % 4) as usize)
            ),
            theme.panel_muted(),
        )
    } else if submit_focused {
        (format!("  [ {submit_label} ]"), theme.tab_active())
    } else {
        (format!("  [ {submit_label} ]"), theme.accent())
    };
    rows.push((Some(SUBMIT_INDEX), Line::from(Span::styled(text, style))));
    rows
}

fn draw_form(
    frame: &mut Frame,
    area: Rect,
    form: &mut Form,
    theme: &Theme,
    ascii: bool,
    tick: u64,
    chrome: &FormChrome<'_>,
) {
    let rect = modal_rect_for(area, 80, 24);
    frame.render_widget(Clear, rect);
    let title_text = truncate_to(
        chrome.title,
        usize::from(rect.width).saturating_sub(2).max(1),
        ascii,
    );
    let widget = block(theme, &title_text, true);
    let inner = widget.inner(rect);
    let width = usize::from(inner.width).max(1);
    let height = usize::from(inner.height).max(1);

    let rows = form_rows(
        theme,
        form,
        width,
        ascii,
        chrome.submitting,
        tick,
        chrome.submit_label,
    );
    let has_footer = height > 1;
    let content_h = if has_footer { height - 1 } else { height };
    let focus_row = rows
        .iter()
        .position(|(owner, _)| match owner {
            Some(SUBMIT_INDEX) => form.focus >= form.fields.len() || form.fields.is_empty(),
            Some(index) => *index == form.focus,
            None => false,
        })
        .unwrap_or(0);
    if focus_row < form.scroll {
        form.scroll = focus_row;
    } else if focus_row >= form.scroll.saturating_add(content_h) {
        form.scroll = focus_row.saturating_add(1).saturating_sub(content_h);
    }
    form.scroll = clamp_scroll(form.scroll, rows.len(), content_h);

    let mut visible: Vec<Line<'static>> = rows
        .into_iter()
        .skip(form.scroll)
        .take(content_h)
        .map(|(_, line)| line)
        .collect();
    if has_footer {
        let error_text = chrome.error.or(form.error.as_deref());
        let footer = if let Some(error) = error_text {
            Line::from(Span::styled(
                truncate_to(&format!("ERROR: {error}"), width, ascii),
                theme.error_banner(),
            ))
        } else if chrome.submitting {
            Line::from(Span::styled(
                truncate_to("Waiting for the API response...", width, ascii),
                theme.panel_muted(),
            ))
        } else {
            Line::from(Span::styled(
                truncate_to(chrome.hint, width, ascii),
                theme.panel_muted(),
            ))
        };
        visible.push(footer);
    }
    visible.truncate(height);
    frame.render_widget(
        Paragraph::new(visible).style(theme.panel()).block(widget),
        rect,
    );
}

fn draw_wizard_review(
    frame: &mut Frame,
    area: Rect,
    wizard: &CreateWizard,
    theme: &Theme,
    ascii: bool,
    tick: u64,
    title: &str,
) {
    let rect = modal_rect_for(area, 80, 24);
    frame.render_widget(Clear, rect);
    let title_text = truncate_to(
        title,
        usize::from(rect.width).saturating_sub(2).max(1),
        ascii,
    );
    let widget = block(theme, &title_text, true);
    let inner = widget.inner(rect);
    let width = usize::from(inner.width).max(1);
    let height = usize::from(inner.height).max(1);

    let mut rows: Vec<Line<'static>> = Vec::new();
    for line in crate::forms::create_summary(wizard) {
        if line.is_empty() {
            rows.push(Line::from(""));
        } else {
            for part in wrap_text(&line, width) {
                rows.push(Line::from(Span::styled(part, theme.panel())));
            }
        }
    }
    rows.push(Line::from(""));

    let has_error = wizard.error.is_some();
    let reserved = 2 + usize::from(has_error);
    let sealed = wizard.submitting;
    let content_h = height.saturating_sub(reserved).max(1);
    let scroll = clamp_scroll(0, rows.len(), content_h);
    let mut visible: Vec<Line<'static>> = rows.into_iter().skip(scroll).take(content_h).collect();
    if let Some(error) = wizard.error.as_deref() {
        visible.push(Line::from(Span::styled(
            truncate_to(&format!("ERROR: {error}"), width, ascii),
            theme.error_banner(),
        )));
    }
    let footer = if sealed {
        format!(
            "{} Submitting; waiting for the API response...",
            theme.glyphs.spinner((tick % 4) as usize)
        )
    } else {
        "Enter submit | Left or Shift+Tab back | Esc cancel | the API validates the whole request"
            .to_string()
    };
    visible.push(Line::from(Span::styled(
        truncate_to(&footer, width, ascii),
        theme.panel_muted(),
    )));
    visible.truncate(height);
    frame.render_widget(
        Paragraph::new(visible).style(theme.panel()).block(widget),
        rect,
    );
}
