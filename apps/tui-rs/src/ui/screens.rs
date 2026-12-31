//! Screen renderers for all thirteen tabs. Every screen is a pure function of
//! `App` state; nothing here performs I/O or invents data the API did not return.

use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};

use super::{
    Breakpoint, inner_size, push_wrapped, render_panel, row_line, safe_line, selected_marker,
};
use crate::app::{App, ReportPane, StreamState, Tab};
use crate::client::MAX_AUDIT_EVENTS;
use crate::models::{
    AssessmentSummary, AuditEvent, Evidence, Finding, OutboxMessage, ProviderProfile,
    ProvidersPayload, ReportArtifact, RoutingConfig,
};
use crate::theme::{
    BG_ELEVATED, BG_SURFACE, Theme, confidence_style, decision_style, severity_style, state_style,
};
use crate::widgets::{
    budget_text, clamp_scroll, clean_line, display_width, progress_bar, ratio, truncate_to,
    window_bounds, wrap_text,
};

pub(super) fn render_screen(
    frame: &mut Frame,
    area: Rect,
    app: &App,
    theme: &Theme,
    bp: Breakpoint,
) {
    match app.tab {
        Tab::Dashboard => render_dashboard(frame, area, app, theme),
        Tab::Assessments => render_assessments(frame, area, app, theme),
        Tab::Detail => super::detail::render_detail(frame, area, app, theme, bp),
        Tab::Findings => render_findings(frame, area, app, theme),
        Tab::Evidence => render_evidence(frame, area, app, theme),
        Tab::Events => render_events(frame, area, app, theme),
        Tab::Proxy => render_proxy(frame, area, app, theme),
        Tab::Reports => render_reports(frame, area, app, theme, bp),
        Tab::Audit => render_audit(frame, area, app, theme),
        Tab::Gateway => render_gateway(frame, area, app, theme),
        Tab::Providers => render_providers(frame, area, app, theme),
        Tab::Settings => render_settings(frame, area, app, theme),
        Tab::Help => render_help(frame, area, app, theme),
    }
}

// ------------------------------------------------------------------ helpers

fn error_lines(theme: &Theme, error: Option<&str>, width: usize) -> Vec<Line<'static>> {
    let Some(error) = error else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for part in wrap_text(
        &format!("Last refresh failed: {error} (showing last loaded data)"),
        width.max(1),
    ) {
        out.push(safe_line(part, theme.error_banner()));
    }
    out
}

fn no_data_lines(
    app: &App,
    theme: &Theme,
    what: &str,
    error: Option<&str>,
    loading: bool,
    width: usize,
) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    if let Some(err) = error {
        for part in wrap_text(&format!("Request failed: {err}"), width.max(1)) {
            lines.push(safe_line(part, theme.error_banner()));
        }
        lines.push(safe_line(
            "Press r to retry. Check Settings for the API URL and token source.",
            theme.panel_muted(),
        ));
        return lines;
    }
    if loading {
        lines.push(safe_line(
            format!(
                "{} Loading {what}...",
                theme.glyphs.spinner((app.tick % 4) as usize)
            ),
            theme.accent(),
        ));
        return lines;
    }
    if app.client.is_none() {
        lines.push(safe_line(
            "Not connected (headless/offline mode): no live API data is loaded.",
            theme.warning(),
        ));
    } else {
        lines.push(safe_line(
            format!("No {what} loaded yet. Press r to refresh."),
            theme.panel_muted(),
        ));
    }
    lines
}

fn section(theme: &Theme, title: &str) -> Line<'static> {
    Line::from(Span::styled(format!("[ {title} ]"), theme.title()))
}

fn yes_no(value: bool) -> &'static str {
    if value { "YES" } else { "NO" }
}

fn opt_text(value: Option<&str>) -> &str {
    match value {
        Some(text) if !text.trim().is_empty() => text,
        _ => "-",
    }
}

fn join_or_none(items: &[String], sep: &str) -> String {
    if items.is_empty() {
        "(none)".to_string()
    } else {
        items.join(sep)
    }
}

fn selected_assessment_missing(theme: &Theme) -> Vec<Line<'static>> {
    vec![
        safe_line("No assessment selected.", theme.warning()),
        safe_line(
            "Open Assessments (2), highlight an assessment and press Enter to select it.",
            theme.panel_muted(),
        ),
    ]
}

fn colored_style(style: Style, bg: ratatui::style::Color, selected: bool) -> Style {
    let style = style.bg(bg);
    if selected {
        style.add_modifier(Modifier::BOLD)
    } else {
        style
    }
}

fn list_footer(start: usize, end: usize, total: usize, extra: &str) -> String {
    let first = if total == 0 { 0 } else { start + 1 };
    if extra.is_empty() {
        format!("Showing {first}-{end} of {total}")
    } else {
        format!("Showing {first}-{end} of {total} | {extra}")
    }
}

// ------------------------------------------------------------------ dashboard

fn render_dashboard(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let (w, _h) = inner_size(area);
    let width = w.max(1);
    let mut lines: Vec<Line<'static>> = Vec::new();

    lines.push(section(theme, "System health"));
    let health = &app.dashboard.health;
    if let Some(data) = health.data.as_ref() {
        lines.extend(error_lines(theme, health.error.as_deref(), width));
        push_wrapped(
            &mut lines,
            theme,
            &format!(
                "Status: {} | Service: {} | Version: {} | Workflow engine: {}",
                data.status, data.service, data.version, data.workflow_engine
            ),
            width,
            state_style(theme, &data.status),
        );
        let ok = |value: bool| if value { "OK" } else { "FAILED" };
        push_wrapped(
            &mut lines,
            theme,
            &format!(
                "Database: {} | Object store: {} | Egress proxy: {}",
                ok(data.database_ok),
                ok(data.object_store_ok),
                ok(data.egress_proxy_ok)
            ),
            width,
            if data.database_ok && data.object_store_ok && data.egress_proxy_ok {
                theme.panel()
            } else {
                theme.danger()
            },
        );
        let audit = match data.audit_chain_valid {
            Some(true) => ("VALID", theme.success()),
            Some(false) => ("INVALID", theme.danger()),
            None => ("NOT CHECKED", theme.warning()),
        };
        push_wrapped(
            &mut lines,
            theme,
            &format!("Audit hash chain: {}", audit.0),
            width,
            audit.1,
        );
        let runner = match data.tool_runner_online {
            Some(true) => ("ONLINE", theme.success()),
            Some(false) => ("OFFLINE", theme.danger()),
            None => ("NOT CHECKED", theme.warning()),
        };
        push_wrapped(
            &mut lines,
            theme,
            &format!("Tool runner: {}", runner.0),
            width,
            runner.1,
        );
        push_wrapped(
            &mut lines,
            theme,
            &format!(
                "Audit events: {} | Active assessments: {} | Loaded: {}",
                data.audit_event_count,
                data.active_assessments,
                loaded_ago(health.loaded_at)
            ),
            width,
            theme.panel(),
        );
    } else {
        lines.extend(no_data_lines(
            app,
            theme,
            "system health",
            health.error.as_deref(),
            health.loading,
            width,
        ));
    }

    lines.push(Line::from(""));
    lines.push(section(theme, "Readiness"));
    let readiness = &app.dashboard.readiness;
    if let Some(data) = readiness.data.as_ref() {
        lines.extend(error_lines(theme, readiness.error.as_deref(), width));
        push_wrapped(
            &mut lines,
            theme,
            &format!(
                "Status: {} | Ready: {} | Version: {} | Loaded: {}",
                data.status,
                yes_no(data.ready),
                data.version,
                loaded_ago(readiness.loaded_at)
            ),
            width,
            if data.ready {
                theme.success()
            } else {
                theme.warning()
            },
        );
        if data.checks.is_empty() {
            push_wrapped(
                &mut lines,
                theme,
                "Checks: (none reported)",
                width,
                theme.panel_muted(),
            );
        } else {
            let parts: Vec<String> = data
                .checks
                .iter()
                .map(|(name, passed)| format!("{name}: {}", if *passed { "PASS" } else { "FAIL" }))
                .collect();
            push_wrapped(
                &mut lines,
                theme,
                &format!("Checks: {}", parts.join(" | ")),
                width,
                theme.panel(),
            );
        }
    } else {
        lines.extend(no_data_lines(
            app,
            theme,
            "readiness report",
            readiness.error.as_deref(),
            readiness.loading,
            width,
        ));
    }

    lines.push(Line::from(""));
    lines.push(section(theme, "Assessments overview"));
    let assessments = &app.assessments.resource;
    if let Some(data) = assessments.data.as_ref() {
        lines.extend(error_lines(theme, assessments.error.as_deref(), width));
        push_wrapped(
            &mut lines,
            theme,
            &format!(
                "Assessments: {} loaded on server ({} in list) | Loaded: {}",
                data.total,
                data.items.len(),
                loaded_ago(assessments.loaded_at)
            ),
            width,
            theme.panel(),
        );
        if let Some(summary) = app.selected_summary() {
            let assessment = &summary.assessment;
            let bar_width = width.saturating_sub(24).clamp(4, 24);
            push_wrapped(
                &mut lines,
                theme,
                &format!(
                    "Selected: {} ({}) [{}] origins={} tasks={} evidence={} findings={} requests={}",
                    assessment.name,
                    assessment.assessment_id,
                    assessment.state,
                    join_or_none(&summary.origins, ","),
                    summary.task_count,
                    summary.evidence_count,
                    summary.finding_count,
                    budget_text(summary.requests_used, summary.max_total_requests)
                ),
                width,
                state_style(theme, &assessment.state),
            );
            let bar = progress_bar(
                ratio(summary.requests_used, summary.max_total_requests),
                bar_width,
                theme.glyphs.ascii,
            );
            push_wrapped(
                &mut lines,
                theme,
                &format!("Request budget: {bar}"),
                width,
                theme.panel_muted(),
            );
        } else if !data.items.is_empty() {
            push_wrapped(
                &mut lines,
                theme,
                "No assessment selected yet. Open Assessments (2) and press Enter on a row.",
                width,
                theme.panel_muted(),
            );
        } else {
            push_wrapped(
                &mut lines,
                theme,
                "No assessments exist yet. Open Assessments (2) and press n to create one.",
                width,
                theme.panel_muted(),
            );
        }
    } else {
        lines.extend(no_data_lines(
            app,
            theme,
            "assessments",
            assessments.error.as_deref(),
            assessments.loading,
            width,
        ));
    }

    render_panel(frame, area, theme, "Dashboard", lines, false);
}

fn loaded_ago(at: Option<std::time::Instant>) -> String {
    match at {
        Some(instant) => format!("{}s ago", instant.elapsed().as_secs()),
        None => "never".to_string(),
    }
}

// ------------------------------------------------------------------ assessments

fn render_assessments(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let (w, h) = inner_size(area);
    let width = w.max(1);
    let max_rows = h.max(1);
    let resource = &app.assessments.resource;
    let mut header: Vec<Line<'static>> = Vec::new();
    header.extend(error_lines(theme, resource.error.as_deref(), width));

    let mut rows: Vec<Line<'static>> = Vec::new();
    let mut footer = String::new();

    if let Some(data) = resource.data.as_ref() {
        let filtered = app.filtered_assessments();
        header.push(safe_line(
            format!(
                "Group: {} | Search: '{}' | Showing {} of {} loaded (server total {}). Server API lists up to 200 per refresh.",
                app.assessments.group.label(),
                clean_line(app.assessments.search.value()),
                filtered.len(),
                data.items.len(),
                data.total
            ),
            theme.panel_muted(),
        ));
        if filtered.is_empty() {
            let message = if data.items.is_empty() {
                "No assessments exist yet. Press n to create one."
            } else {
                "No assessments match the current group/search filter. Press f to change group, or / then Esc to clear search."
            };
            for part in wrap_text(message, width) {
                rows.push(safe_line(part, theme.panel_muted()));
            }
        } else {
            let selected = app.assessments.selected.min(filtered.len() - 1);
            let list_h = max_rows
                .saturating_sub(header.len().saturating_add(1))
                .max(1);
            let (start, end) = window_bounds(selected, 0, list_h, filtered.len());
            for (index, summary) in filtered
                .iter()
                .enumerate()
                .skip(start)
                .take(end.saturating_sub(start))
            {
                rows.push(assessment_row(
                    theme,
                    index == selected,
                    app.ascii,
                    summary,
                    width,
                ));
            }
            footer = list_footer(
                start,
                end,
                filtered.len(),
                "Enter open | n new | s start | p pause | u resume | c cancel | x revoke | k policy",
            );
        }
    } else {
        rows.extend(no_data_lines(
            app,
            theme,
            "assessments",
            resource.error.as_deref(),
            resource.loading,
            width,
        ));
    }

    let mut lines = header;
    lines.extend(rows);
    if !footer.is_empty() {
        if lines.len() >= max_rows {
            lines.pop();
        }
        lines.push(safe_line(footer, theme.panel_muted()));
    }
    let title = truncate_to(
        &format!(
            "Assessments [{}] ('/' search: '{}')",
            app.assessments.group.label(),
            clean_line(app.assessments.search.value())
        ),
        width.saturating_add(2),
        app.ascii,
    );
    render_panel(frame, area, theme, &title, lines, true);
}

fn assessment_row(
    theme: &Theme,
    selected: bool,
    ascii: bool,
    summary: &AssessmentSummary,
    width: usize,
) -> Line<'static> {
    let assessment = &summary.assessment;
    let marker = if selected {
        selected_marker(ascii)
    } else {
        " "
    };
    let bg = if selected { BG_ELEVATED } else { BG_SURFACE };
    let base = if selected {
        theme.selected()
    } else {
        theme.panel()
    };
    let state_text = truncate_to(&clean_line(&assessment.state), 22, ascii);
    let state_w = display_width(&state_text);
    let rest_width = width.saturating_sub(display_width(marker) + 1 + state_w + 1);
    let rest_text = format!(
        "{} ({}) | {} | tasks {}  evidence {}  findings {} | req {}/{}{}",
        assessment.name,
        assessment.assessment_id,
        join_or_none(&summary.origins, ","),
        summary.task_count,
        summary.evidence_count,
        summary.finding_count,
        summary.requests_used,
        summary.max_total_requests,
        if summary.paused { "  PAUSED" } else { "" }
    );
    let rest = truncate_to(&rest_text, rest_width, ascii);
    Line::from(vec![
        Span::styled(format!("{marker} "), base),
        Span::styled(state_text, state_style(theme, &assessment.state).bg(bg)),
        Span::styled(" ", base),
        Span::styled(rest, base),
    ])
}

// ------------------------------------------------------------------ findings

fn finding_row(
    theme: &Theme,
    selected: bool,
    ascii: bool,
    finding: &Finding,
    width: usize,
) -> Line<'static> {
    let marker = if selected {
        selected_marker(ascii)
    } else {
        " "
    };
    let bg = if selected { BG_ELEVATED } else { BG_SURFACE };
    let base = if selected {
        theme.selected()
    } else {
        theme.panel()
    };
    let severity = truncate_to(&clean_line(&finding.severity.rating), 8, ascii);
    let confidence = truncate_to(&clean_line(&finding.confidence.status), 12, ascii);
    let fixed =
        display_width(marker) + 1 + display_width(&severity) + 1 + display_width(&confidence) + 1;
    let rest_width = width.saturating_sub(fixed);
    let rest_text = format!(
        "{} ({}) | {} {} | {} {}{} | evidence {} | proof_verified={}",
        finding.title,
        finding.finding_id,
        finding.classification.cwe,
        finding.classification.owasp_category,
        finding.affected.method,
        finding.affected.url,
        match finding.affected.parameter.as_deref() {
            Some(param) if !param.is_empty() => format!("?{param}"),
            _ => String::new(),
        },
        finding.proof.evidence_refs.len(),
        yes_no(finding.proof.verified)
    );
    let rest = truncate_to(&rest_text, rest_width, ascii);
    Line::from(vec![
        Span::styled(format!("{marker} "), base),
        Span::styled(
            severity,
            colored_style(
                severity_style(theme, &finding.severity.rating),
                bg,
                selected,
            ),
        ),
        Span::styled(" ", base),
        Span::styled(
            confidence,
            colored_style(
                confidence_style(theme, &finding.confidence.status),
                bg,
                selected,
            ),
        ),
        Span::styled(" ", base),
        Span::styled(rest, base),
    ])
}

fn findings_lines(
    app: &App,
    theme: &Theme,
    width: usize,
    max_rows: usize,
    selected_in: usize,
) -> Vec<Line<'static>> {
    if app.selected_assessment.is_none() {
        return selected_assessment_missing(theme);
    }
    let resource = &app.findings.resource;
    if resource.data.is_none() {
        return no_data_lines(
            app,
            theme,
            "findings",
            resource.error.as_deref(),
            resource.loading,
            width,
        );
    }
    let data = match resource.data.as_ref() {
        Some(data) => data,
        None => return Vec::new(),
    };
    let filtered = app.filtered_findings();
    let mut header: Vec<Line<'static>> = error_lines(theme, resource.error.as_deref(), width);
    header.push(safe_line(
        format!(
            "Severity: {} | Search: '{}' | Showing {} of {} loaded (server total {})",
            app.findings.severity.label(),
            clean_line(app.findings.search.value()),
            filtered.len(),
            data.items.len(),
            data.total
        ),
        theme.panel_muted(),
    ));
    if filtered.is_empty() {
        let message = if data.items.is_empty() {
            "No findings recorded for this assessment."
        } else {
            "No findings match the current severity/search filter. Press f to change severity or / then Esc to clear search."
        };
        let mut lines = header;
        for part in wrap_text(message, width) {
            lines.push(safe_line(part, theme.panel_muted()));
        }
        return lines.into_iter().take(max_rows.max(1)).collect();
    }
    let selected = selected_in.min(filtered.len() - 1);
    let budget = max_rows
        .saturating_sub(header.len().saturating_add(1))
        .max(1);
    let (start, end) = window_bounds(selected, 0, budget, filtered.len());
    let mut lines = header;
    for (index, finding) in filtered
        .iter()
        .enumerate()
        .skip(start)
        .take(end.saturating_sub(start))
    {
        lines.push(finding_row(
            theme,
            index == selected,
            app.ascii,
            finding,
            width,
        ));
    }
    lines.push(safe_line(
        list_footer(start, end, filtered.len(), "Enter replay & details"),
        theme.panel_muted(),
    ));
    lines.into_iter().take(max_rows.max(1)).collect()
}

fn render_findings(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let (w, h) = inner_size(area);
    let width = w.max(1);
    let lines = findings_lines(app, theme, width, h.max(1), app.findings.selected);
    let title = truncate_to(
        &format!(
            "Findings - {} - severity {} - search '{}'",
            app.selected_name(),
            app.findings.severity.label(),
            clean_line(app.findings.search.value())
        ),
        width.saturating_add(2),
        app.ascii,
    );
    render_panel(frame, area, theme, &title, lines, true);
}

// ------------------------------------------------------------------ evidence

fn render_evidence(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let (w, h) = inner_size(area);
    let width = w.max(1);
    let max_rows = h.max(1);
    let title = truncate_to(
        &format!(
            "Evidence - {} - search '{}'",
            app.selected_name(),
            clean_line(app.evidence.search.value())
        ),
        width.saturating_add(2),
        app.ascii,
    );
    if app.selected_assessment.is_none() {
        render_panel(
            frame,
            area,
            theme,
            &title,
            selected_assessment_missing(theme),
            true,
        );
        return;
    }
    let resource = &app.evidence.resource;
    if resource.data.is_none() {
        let lines = no_data_lines(
            app,
            theme,
            "evidence",
            resource.error.as_deref(),
            resource.loading,
            width,
        );
        render_panel(frame, area, theme, &title, lines, true);
        return;
    }
    let data = match resource.data.as_ref() {
        Some(data) => data,
        None => return,
    };
    let filtered = app.filtered_evidence();
    let mut header = error_lines(theme, resource.error.as_deref(), width);
    header.push(safe_line(
        format!(
            "Search: '{}' | Showing {} of {} loaded (server total {})",
            clean_line(app.evidence.search.value()),
            filtered.len(),
            data.items.len(),
            data.total
        ),
        theme.panel_muted(),
    ));
    let mut lines = header;
    if filtered.is_empty() {
        let message = if data.items.is_empty() {
            "No evidence recorded for this assessment."
        } else {
            "No evidence matches the current search filter."
        };
        for part in wrap_text(message, width) {
            lines.push(safe_line(part, theme.panel_muted()));
        }
    } else {
        let selected = app.evidence.selected.min(filtered.len() - 1);
        let budget = max_rows
            .saturating_sub(lines.len().saturating_add(1))
            .max(1);
        let (start, end) = window_bounds(selected, 0, budget, filtered.len());
        for (index, evidence) in filtered
            .iter()
            .enumerate()
            .skip(start)
            .take(end.saturating_sub(start))
        {
            lines.push(evidence_row(
                theme,
                index == selected,
                app.ascii,
                evidence,
                width,
            ));
        }
        lines.push(safe_line(
            list_footer(start, end, filtered.len(), "Enter verified evidence view"),
            theme.panel_muted(),
        ));
    }
    lines.truncate(max_rows);
    render_panel(frame, area, theme, &title, lines, true);
}

fn evidence_row(
    theme: &Theme,
    selected: bool,
    ascii: bool,
    evidence: &Evidence,
    width: usize,
) -> Line<'static> {
    let text = format!(
        "{} | {} | {} {} | task {} | profile {} | {} | observed {}",
        evidence.evidence_id,
        evidence.kind,
        evidence.target.method,
        evidence.target.url,
        evidence.task_id,
        evidence.context.auth_profile,
        evidence.integrity.algorithm,
        evidence.observed_at
    );
    row_line(theme, selected, ascii, &text, width)
}

// ------------------------------------------------------------------ events

fn render_events(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let (w, h) = inner_size(area);
    let width = w.max(1);
    let max_rows = h.max(1);
    let title = truncate_to(
        &format!(
            "Events - {} - category {} - search '{}'",
            app.selected_name(),
            app.events.category.label(),
            clean_line(app.events.search.value())
        ),
        width.saturating_add(2),
        app.ascii,
    );
    if app.selected_assessment.is_none() {
        render_panel(
            frame,
            area,
            theme,
            &title,
            selected_assessment_missing(theme),
            true,
        );
        return;
    }
    let (state_label, state_style_value) = match &app.events.state {
        StreamState::Idle => ("IDLE".to_string(), theme.panel_muted()),
        StreamState::Connecting => (
            format!(
                "{} CONNECTING",
                theme.glyphs.spinner((app.tick % 4) as usize)
            ),
            theme.accent(),
        ),
        StreamState::Live => (theme.glyphs.live().to_string(), theme.success()),
        StreamState::Error(message) => (
            format!("RECONNECTING: {}", clean_line(message)),
            theme.warning(),
        ),
    };
    let filtered = app.filtered_events();
    let mut header: Vec<Line<'static>> = Vec::new();
    header.push(Line::from(vec![
        Span::styled(
            if app.events.enabled {
                "Live stream: ENABLED"
            } else {
                "Live stream: PAUSED (L to resume)"
            },
            theme.panel_muted(),
        ),
        Span::styled(" | ", theme.panel_muted()),
        Span::styled(state_label, state_style_value),
        Span::styled(
            format!(
                " | last seq {} | events stored {} | filtered {}",
                app.events.last_seq,
                app.events.by_seq.len(),
                filtered.len()
            ),
            theme.panel_muted(),
        ),
    ]));
    let mut lines = header;
    if filtered.is_empty() {
        let message = if !app.events.enabled {
            "Live stream paused. Press L to resume streaming and replay events from the last sequence."
        } else if matches!(app.events.state, StreamState::Error(_)) {
            "No events loaded yet; the stream will reconnect automatically. Press L to pause or r to refresh."
        } else {
            "No events received yet for this assessment. Events replay from the API and then stream live."
        };
        for part in wrap_text(message, width) {
            lines.push(safe_line(part, theme.panel_muted()));
        }
    } else {
        let selected = app.events.selected.min(filtered.len() - 1);
        let budget = max_rows
            .saturating_sub(lines.len().saturating_add(1))
            .max(1);
        let (start, end) = window_bounds(selected, 0, budget, filtered.len());
        for (index, event) in filtered
            .iter()
            .enumerate()
            .skip(start)
            .take(end.saturating_sub(start))
        {
            lines.push(outbox_row(
                theme,
                index == selected,
                app.ascii,
                event,
                width,
            ));
        }
        lines.push(safe_line(
            list_footer(
                start,
                end,
                filtered.len(),
                "Enter payload | L live toggle | c category",
            ),
            theme.panel_muted(),
        ));
    }
    lines.truncate(max_rows);
    render_panel(frame, area, theme, &title, lines, true);
}

fn outbox_row(
    theme: &Theme,
    selected: bool,
    ascii: bool,
    event: &OutboxMessage,
    width: usize,
) -> Line<'static> {
    let payload = serde_json::to_string(&event.payload).unwrap_or_default();
    let text = format!(
        "#{:<5} {} {:<22} {}",
        event.seq, event.created_at, event.event_type, payload
    );
    row_line(theme, selected, ascii, &text, width)
}

// ------------------------------------------------------------------ proxy

fn render_proxy(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let (w, h) = inner_size(area);
    let width = w.max(1);
    let max_rows = h.max(1);
    let title = truncate_to(
        &format!(
            "Proxy traffic - decision {} - scope {} - search '{}'",
            app.proxy.decision.label(),
            if app.proxy.this_assessment {
                "this assessment"
            } else {
                "all assessments"
            },
            clean_line(app.proxy.search.value())
        ),
        width.saturating_add(2),
        app.ascii,
    );
    let resource = &app.proxy.resource;
    if resource.data.is_none() {
        let lines = no_data_lines(
            app,
            theme,
            "proxy traffic",
            resource.error.as_deref(),
            resource.loading,
            width,
        );
        render_panel(frame, area, theme, &title, lines, true);
        return;
    }
    let data = match resource.data.as_ref() {
        Some(data) => data,
        None => return,
    };
    let mut lines = error_lines(theme, resource.error.as_deref(), width);
    let page_first = if data.items.is_empty() {
        0
    } else {
        data.offset + 1
    };
    let page_last = data.offset + data.items.len();
    lines.push(safe_line(
        format!(
            "Decision: {} | Scope: {} | Search: '{}' | Offset {} | Page rows {}-{} of {} total",
            app.proxy.decision.label(),
            if app.proxy.this_assessment {
                match app.selected_assessment.as_deref() {
                    Some(id) => format!("this assessment ({id})"),
                    None => "no assessment selected".to_string(),
                }
            } else {
                "all assessments".to_string()
            },
            clean_line(app.proxy.search.value()),
            data.offset,
            page_first,
            page_last,
            data.total
        ),
        theme.panel_muted(),
    ));
    if data.items.is_empty() {
        let message = if data.total == 0 {
            "No proxy traffic recorded for this filter."
        } else {
            "No proxy exchanges on this page. Use [ and ] to change page."
        };
        for part in wrap_text(message, width) {
            lines.push(safe_line(part, theme.panel_muted()));
        }
    } else {
        let selected = app.proxy.selected.min(data.items.len() - 1);
        let budget = max_rows
            .saturating_sub(lines.len().saturating_add(1))
            .max(1);
        let (start, end) = window_bounds(selected, 0, budget, data.items.len());
        for (index, exchange) in data
            .items
            .iter()
            .enumerate()
            .skip(start)
            .take(end.saturating_sub(start))
        {
            lines.push(proxy_row(
                theme,
                index == selected,
                app.ascii,
                exchange,
                width,
            ));
        }
        lines.push(safe_line(
            list_footer(
                start,
                end,
                data.items.len(),
                "Enter exchange detail | f decision | a scope | [ ] page | / search (Enter applies)",
            ),
            theme.panel_muted(),
        ));
    }
    lines.truncate(max_rows);
    render_panel(frame, area, theme, &title, lines, true);
}

fn proxy_row(
    theme: &Theme,
    selected: bool,
    ascii: bool,
    exchange: &crate::models::ProxyExchange,
    width: usize,
) -> Line<'static> {
    let marker = if selected {
        selected_marker(ascii)
    } else {
        " "
    };
    let bg = if selected { BG_ELEVATED } else { BG_SURFACE };
    let base = if selected {
        theme.selected()
    } else {
        theme.panel()
    };
    let decision = truncate_to(&clean_line(&exchange.decision), 14, ascii);
    let decision_w = display_width(&decision);
    let rest_width = width.saturating_sub(display_width(marker) + 1 + decision_w + 1);
    let rest_text = format!(
        "{} {} {} -> {} ({} ms) ips=[{}] err={} at {}",
        exchange.created_at,
        exchange.method,
        exchange.url,
        match exchange.status_code {
            Some(code) => code.to_string(),
            None => "-".to_string(),
        },
        match exchange.response_time_ms {
            Some(ms) => ms.to_string(),
            None => "-".to_string(),
        },
        join_or_none(&exchange.resolved_ips, ","),
        opt_text(exchange.error_code.as_deref()),
        exchange.exchange_id
    );
    let rest = truncate_to(&rest_text, rest_width, ascii);
    Line::from(vec![
        Span::styled(format!("{marker} "), base),
        Span::styled(
            decision,
            colored_style(decision_style(theme, &exchange.decision), bg, selected),
        ),
        Span::styled(" ", base),
        Span::styled(rest, base),
    ])
}

// ------------------------------------------------------------------ reports

fn render_reports(frame: &mut Frame, area: Rect, app: &App, theme: &Theme, bp: Breakpoint) {
    if app.selected_assessment.is_none() {
        let title = "Reports";
        render_panel(
            frame,
            area,
            theme,
            title,
            selected_assessment_missing(theme),
            true,
        );
        return;
    }
    let (w, h) = inner_size(area);
    let horizontal = w >= 100 && h >= 12 && !bp.is_tiny();
    let vertical = !horizontal && h >= 14;

    if horizontal {
        let chunks = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(44), Constraint::Percentage(56)])
            .split(area);
        let (Some(left), Some(right)) = (chunks.first(), chunks.get(1)) else {
            return;
        };
        render_findings_pane(frame, *left, app, theme);
        render_artifacts_pane(frame, *right, app, theme);
    } else if vertical {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
            .split(area);
        let (Some(top), Some(bottom)) = (chunks.first(), chunks.get(1)) else {
            return;
        };
        render_findings_pane(frame, *top, app, theme);
        render_artifacts_pane(frame, *bottom, app, theme);
    } else {
        match app.reports.pane {
            ReportPane::Findings => render_findings_pane(frame, area, app, theme),
            ReportPane::Artifacts => render_artifacts_pane(frame, area, app, theme),
        }
    }
}

fn render_findings_pane(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let (w, h) = inner_size(area);
    let width = w.max(1);
    let lines = findings_lines(app, theme, width, h.max(1), app.reports.finding_selected);
    let active = app.reports.pane == ReportPane::Findings;
    let title = format!(
        "Findings{}{}",
        if active { " (active)" } else { "" },
        " [4 / [ ] pane]"
    );
    render_panel(
        frame,
        area,
        theme,
        &truncate_to(&title, width.saturating_add(2), app.ascii),
        lines,
        active,
    );
}

fn render_artifacts_pane(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let (w, h) = inner_size(area);
    let width = w.max(1);
    let max_rows = h.max(1);
    let active = app.reports.pane == ReportPane::Artifacts;
    let title = format!(
        "Report artifacts{}{}",
        if active { " (active)" } else { "" },
        " [8 / g generate / [ ] pane]"
    );
    let resource = &app.reports.resource;
    let mut lines = error_lines(theme, resource.error.as_deref(), width);
    if resource.data.is_none() {
        lines.extend(no_data_lines(
            app,
            theme,
            "report artifacts",
            resource.error.as_deref(),
            resource.loading,
            width,
        ));
    } else if let Some(data) = resource.data.as_ref() {
        lines.push(safe_line(
            format!(
                "Artifacts: {} loaded (server total {}) | Enter preview | g generate",
                data.items.len(),
                data.total
            ),
            theme.panel_muted(),
        ));
        if data.items.is_empty() {
            for part in wrap_text(
                "No reports generated for this assessment yet. Press g to generate one.",
                width,
            ) {
                lines.push(safe_line(part, theme.panel_muted()));
            }
        } else {
            let filtered = app.filtered_reports();
            let selected = app.reports.selected.min(filtered.len().saturating_sub(1));
            let budget = max_rows
                .saturating_sub(lines.len().saturating_add(1))
                .max(1);
            let (start, end) = window_bounds(selected, 0, budget, filtered.len());
            for (index, artifact) in filtered
                .iter()
                .enumerate()
                .skip(start)
                .take(end.saturating_sub(start))
            {
                lines.push(artifact_row(
                    theme,
                    index == selected,
                    app.ascii,
                    artifact,
                    width,
                ));
            }
            lines.push(safe_line(
                list_footer(start, end, filtered.len(), "Enter preview"),
                theme.panel_muted(),
            ));
        }
    }
    lines.truncate(max_rows);
    render_panel(
        frame,
        area,
        theme,
        &truncate_to(&title, width.saturating_add(2), app.ascii),
        lines,
        active,
    );
}

fn artifact_row(
    theme: &Theme,
    selected: bool,
    ascii: bool,
    artifact: &ReportArtifact,
    width: usize,
) -> Line<'static> {
    let sha = if artifact.sha256.is_empty() {
        "-".to_string()
    } else {
        artifact.sha256.chars().take(12).collect()
    };
    let text = format!(
        "{} | {} v{} | {} | {} | sha256 {}",
        artifact.report_id,
        artifact.format,
        artifact.version,
        artifact.created_at,
        artifact.object_ref,
        sha
    );
    row_line(theme, selected, ascii, &text, width)
}

// ------------------------------------------------------------------ audit / gateway

fn audit_verification_line(app: &App, theme: &Theme, width: usize) -> Option<Line<'static>> {
    let result = app.audit.last_verify.as_ref()?;
    let mut text = format!(
        "Last chain verification: {} | verified {}/{} events",
        if result.valid { "VALID" } else { "INVALID" },
        result.verified_events,
        result.total_events
    );
    if let Some(broken) = result.broken_event_id.as_deref() {
        text.push_str(&format!(" | broken event {broken}"));
    }
    if let Some(reason) = result.reason.as_deref() {
        text.push_str(&format!(" | reason: {reason}"));
    }
    Some(safe_line(
        truncate_to(&text, width, app.ascii),
        if result.valid {
            theme.success()
        } else {
            theme.danger()
        },
    ))
}

fn render_audit(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let (w, h) = inner_size(area);
    let width = w.max(1);
    let max_rows = h.max(1);
    let title = truncate_to(
        &format!(
            "Audit log - search '{}' - client cap {} events",
            clean_line(app.audit.search.value()),
            MAX_AUDIT_EVENTS
        ),
        width.saturating_add(2),
        app.ascii,
    );
    let resource = &app.audit.resource;
    if resource.data.is_none() {
        let lines = no_data_lines(
            app,
            theme,
            "audit events",
            resource.error.as_deref(),
            resource.loading,
            width,
        );
        render_panel(frame, area, theme, &title, lines, true);
        return;
    }
    let data = match resource.data.as_ref() {
        Some(data) => data,
        None => return,
    };
    let filtered = app.filtered_audit();
    let mut lines = error_lines(theme, resource.error.as_deref(), width);
    if let Some(line) = audit_verification_line(app, theme, width) {
        lines.push(line);
    }
    lines.push(safe_line(
        format!(
            "Search: '{}' | Loaded {} events (server total {}){} | {} shared with Gateway",
            clean_line(app.audit.search.value()),
            data.items.len(),
            data.total,
            if data.truncated {
                format!(" | TRUNCATED at {MAX_AUDIT_EVENTS} newest events")
            } else {
                String::new()
            },
            app.gateway_rows().len()
        ),
        if data.truncated {
            theme.warning()
        } else {
            theme.panel_muted()
        },
    ));
    if filtered.is_empty() {
        let message = if data.items.is_empty() {
            "No audit events returned by the API."
        } else {
            "No audit events match the current search filter."
        };
        for part in wrap_text(message, width) {
            lines.push(safe_line(part, theme.panel_muted()));
        }
    } else {
        let selected = app.audit.selected.min(filtered.len() - 1);
        let budget = max_rows
            .saturating_sub(lines.len().saturating_add(1))
            .max(1);
        let (start, end) = window_bounds(selected, 0, budget, filtered.len());
        for (index, event) in filtered
            .iter()
            .enumerate()
            .skip(start)
            .take(end.saturating_sub(start))
        {
            lines.push(audit_row(theme, index == selected, app.ascii, event, width));
        }
        lines.push(safe_line(
            list_footer(
                start,
                end,
                filtered.len(),
                "Enter full event | v verify hash chain (server-side)",
            ),
            theme.panel_muted(),
        ));
    }
    lines.truncate(max_rows);
    render_panel(frame, area, theme, &title, lines, true);
}

fn audit_row(
    theme: &Theme,
    selected: bool,
    ascii: bool,
    event: &AuditEvent,
    width: usize,
) -> Line<'static> {
    let hash_short: String = event.hash.chars().take(12).collect();
    let text = format!(
        "{} {:<18} {:<14} {} {} {} [{}]",
        event.timestamp,
        event.event_type,
        event.actor,
        event.action,
        event.decision.as_deref().unwrap_or("-"),
        event.assessment_id.as_deref().unwrap_or("-"),
        hash_short
    );
    row_line(theme, selected, ascii, &text, width)
}

fn render_gateway(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let (w, h) = inner_size(area);
    let width = w.max(1);
    let max_rows = h.max(1);
    let title = truncate_to(
        &format!(
            "Gateway activity - search '{}' - derived from audit events",
            clean_line(app.gateway.search.value())
        ),
        width.saturating_add(2),
        app.ascii,
    );
    let resource = &app.audit.resource;
    if resource.data.is_none() {
        let lines = no_data_lines(
            app,
            theme,
            "gateway activity (audit events)",
            resource.error.as_deref(),
            resource.loading,
            width,
        );
        render_panel(frame, area, theme, &title, lines, true);
        return;
    }
    let rows = app.gateway_rows();
    let mut lines = error_lines(theme, resource.error.as_deref(), width);
    if let Some(line) = audit_verification_line(app, theme, width) {
        lines.push(line);
    }
    lines.push(safe_line(
        format!(
            "Search: '{}' | {} gateway/tool-runner records from {} audit events",
            clean_line(app.gateway.search.value()),
            rows.len(),
            app.filtered_audit().len()
        ),
        theme.panel_muted(),
    ));
    if rows.is_empty() {
        for part in wrap_text(
            "No gateway or tool-runner activity found in the loaded audit events.",
            width,
        ) {
            lines.push(safe_line(part, theme.panel_muted()));
        }
    } else {
        let selected = app.gateway.selected.min(rows.len() - 1);
        let budget = max_rows
            .saturating_sub(lines.len().saturating_add(1))
            .max(1);
        let (start, end) = window_bounds(selected, 0, budget, rows.len());
        for (index, row) in rows
            .iter()
            .enumerate()
            .skip(start)
            .take(end.saturating_sub(start))
        {
            let text = format!(
                "{} {:<9} {:<14} {} | {} | {} | {}",
                row.event.timestamp,
                row.signal,
                row.tool,
                row.target,
                row.verdict,
                row.event.actor,
                row.event.event_type
            );
            lines.push(row_line(theme, index == selected, app.ascii, &text, width));
        }
        lines.push(safe_line(
            list_footer(
                start,
                end,
                rows.len(),
                "Enter event detail | v verify hash chain | 9 Audit",
            ),
            theme.panel_muted(),
        ));
    }
    lines.truncate(max_rows);
    render_panel(frame, area, theme, &title, lines, true);
}

// ------------------------------------------------------------------ providers

fn provider_row(
    theme: &Theme,
    selected: bool,
    ascii: bool,
    profile: &ProviderProfile,
    width: usize,
) -> Line<'static> {
    let marker = if selected {
        selected_marker(ascii)
    } else {
        " "
    };
    let bg = if selected { BG_ELEVATED } else { BG_SURFACE };
    let base = if selected {
        theme.selected()
    } else {
        theme.panel()
    };
    let flag = if profile.enabled { "ON " } else { "OFF" };
    let fixed = display_width(marker) + 1 + 3 + 1;
    let rest_width = width.saturating_sub(fixed);
    let rest_text = format!(
        "{} ({}) | {} | model {} | {} | key {} | check {} | models {}",
        profile.display_name,
        profile.provider_id,
        profile.kind,
        opt_text(Some(profile.default_model.as_str())),
        profile.base_url,
        if profile.api_key_configured {
            "configured"
        } else {
            "missing"
        },
        match profile.last_check_ok {
            Some(true) => "OK",
            Some(false) => "FAIL",
            None => "not checked",
        },
        profile.available_models.len()
    );
    let rest = truncate_to(&rest_text, rest_width, ascii);
    Line::from(vec![
        Span::styled(format!("{marker} "), base),
        Span::styled(
            flag,
            colored_style(
                if profile.enabled {
                    theme.success()
                } else {
                    theme.danger()
                },
                bg,
                selected,
            ),
        ),
        Span::styled(" ", base),
        Span::styled(rest, base),
    ])
}

fn provider_detail_lines(
    profile: &ProviderProfile,
    theme: &Theme,
    width: usize,
) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    push_wrapped(
        &mut lines,
        theme,
        &format!("{} ({})", profile.display_name, profile.provider_id),
        width,
        theme.header(),
    );
    let rows = [
        ("Provider id", profile.provider_id.clone()),
        ("Display name", profile.display_name.clone()),
        ("Kind", profile.kind.clone()),
        ("Base URL", profile.base_url.clone()),
        (
            "Default model",
            opt_text(Some(profile.default_model.as_str())).to_string(),
        ),
        (
            "API key",
            if profile.api_key_configured {
                format!(
                    "configured{}",
                    match profile.api_key_masked.as_deref() {
                        Some(masked) if !masked.is_empty() => format!(" ({masked})"),
                        _ => String::new(),
                    }
                )
            } else {
                "not configured".to_string()
            },
        ),
        ("Enabled", yes_no(profile.enabled).to_string()),
        ("Timeout (s)", format!("{:.1}", profile.timeout_seconds)),
        ("Max retries", profile.max_retries.to_string()),
        ("JSON mode", yes_no(profile.supports_json_mode).to_string()),
        (
            "Last check",
            match profile.last_check_ok {
                Some(true) => "OK".to_string(),
                Some(false) => "FAILED".to_string(),
                None => "not checked".to_string(),
            },
        ),
        (
            "Last check error",
            opt_text(profile.last_check_error.as_deref()).to_string(),
        ),
        (
            "Last checked at",
            opt_text(profile.last_checked_at.as_deref()).to_string(),
        ),
    ];
    for (key, value) in rows {
        push_wrapped(
            &mut lines,
            theme,
            &format!("{key}: {value}"),
            width,
            theme.panel(),
        );
    }
    let models = join_or_none(&profile.available_models, ", ");
    push_wrapped(
        &mut lines,
        theme,
        &format!("Available models: {models}"),
        width,
        theme.panel(),
    );
    lines
}

fn routing_lines(routing: &RoutingConfig, theme: &Theme, width: usize) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    push_wrapped(
        &mut lines,
        theme,
        &format!(
            "Default: {} / {}",
            opt_text(routing.default_provider_id.as_deref()),
            opt_text(routing.default_model_id.as_deref())
        ),
        width,
        theme.panel(),
    );
    if routing.task_models.is_empty() {
        push_wrapped(
            &mut lines,
            theme,
            "Task model overrides: (none)",
            width,
            theme.panel_muted(),
        );
    } else {
        for (task, value) in &routing.task_models {
            push_wrapped(
                &mut lines,
                theme,
                &format!("Task {task}: {value}"),
                width,
                theme.panel_muted(),
            );
        }
    }
    if routing.explicit_fallbacks.is_empty() {
        push_wrapped(
            &mut lines,
            theme,
            "Explicit fallbacks: (none)",
            width,
            theme.panel_muted(),
        );
    } else {
        for fallback in &routing.explicit_fallbacks {
            push_wrapped(
                &mut lines,
                theme,
                &format!("Fallback: {fallback}"),
                width,
                theme.panel_muted(),
            );
        }
    }
    lines
}

fn provider_list_header(
    app: &App,
    data: &ProvidersPayload,
    theme: &Theme,
    width: usize,
) -> Vec<Line<'static>> {
    let mut lines = error_lines(theme, app.providers.resource.error.as_deref(), width);
    lines.push(safe_line(
        format!(
            "Providers: {} | Presets: {} | Default routing: {} / {}",
            data.providers.len(),
            data.presets.len(),
            opt_text(data.routing.default_provider_id.as_deref()),
            opt_text(data.routing.default_model_id.as_deref())
        ),
        theme.panel_muted(),
    ));
    lines
}

fn render_providers(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let resource = &app.providers.resource;
    if resource.data.is_none() {
        let (w, _h) = inner_size(area);
        let width = w.max(1);
        let lines = no_data_lines(
            app,
            theme,
            "AI providers",
            resource.error.as_deref(),
            resource.loading,
            width,
        );
        render_panel(frame, area, theme, "AI providers", lines, true);
        return;
    }
    let data = match resource.data.as_ref() {
        Some(data) => data,
        None => return,
    };
    let (w, h) = inner_size(area);
    if w >= 100 && h >= 10 {
        let chunks = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(46), Constraint::Percentage(54)])
            .split(area);
        let (Some(left), Some(right)) = (chunks.first(), chunks.get(1)) else {
            return;
        };
        let (lw, lh) = inner_size(*left);
        let left_lines = provider_list_lines(app, data, theme, lw.max(1), lh.max(1));
        render_panel(frame, *left, theme, "Providers (0)", left_lines, true);

        let right_chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(62), Constraint::Percentage(38)])
            .split(*right);
        let (Some(top), Some(bottom)) = (right_chunks.first(), right_chunks.get(1)) else {
            return;
        };
        let (tw, _th) = inner_size(*top);
        let detail_lines = match app.selected_provider() {
            Some(profile) => provider_detail_lines(&profile, theme, tw.max(1)),
            None => vec![safe_line("No provider selected.", theme.panel_muted())],
        };
        render_panel(
            frame,
            *top,
            theme,
            "Provider detail (e edit)",
            detail_lines,
            false,
        );
        let (bw, _bh) = inner_size(*bottom);
        let routing = routing_lines(&data.routing, theme, bw.max(1));
        render_panel(
            frame,
            *bottom,
            theme,
            "Default routing (Enter on provider sets default)",
            routing,
            false,
        );
    } else {
        let width = w.max(1);
        let max_rows = h.max(1);
        let mut lines = provider_list_header(app, data, theme, width);
        if data.providers.is_empty() {
            for part in wrap_text(
                "No AI providers configured. Press n to add one, using presets from the API.",
                width,
            ) {
                lines.push(safe_line(part, theme.panel_muted()));
            }
        } else {
            let providers = app.provider_list();
            let selected = app.providers.selected.min(providers.len() - 1);
            let list_h = (max_rows / 3).clamp(2, 6).min(providers.len());
            let (start, end) = window_bounds(selected, 0, list_h, providers.len());
            for (index, profile) in providers
                .iter()
                .enumerate()
                .skip(start)
                .take(end.saturating_sub(start))
            {
                lines.push(provider_row(
                    theme,
                    index == selected,
                    app.ascii,
                    profile,
                    width,
                ));
            }
            lines.push(safe_line(
                list_footer(
                    start,
                    end,
                    providers.len(),
                    "n add | e edit | t test | D discover",
                ),
                theme.panel_muted(),
            ));
            lines.push(Line::from(""));
            let remaining = max_rows.saturating_sub(lines.len());
            if remaining > 2 {
                let detail_budget = remaining.saturating_sub(2).max(1);
                if let Some(profile) = app.selected_provider() {
                    let detail = provider_detail_lines(&profile, theme, width);
                    let detail_len = detail.len();
                    lines.extend(detail.into_iter().take(detail_budget));
                    if detail_len > detail_budget {
                        lines.push(safe_line(
                            format!(
                                "(+{} more detail lines not shown; widen the terminal)",
                                detail_len - detail_budget
                            ),
                            theme.panel_muted(),
                        ));
                    }
                } else {
                    lines.push(safe_line("No provider selected.", theme.panel_muted()));
                }
                let used = lines.len();
                let routing = routing_lines(&data.routing, theme, width);
                lines.extend(routing.into_iter().take(max_rows.saturating_sub(used)));
            }
        }
        lines.truncate(max_rows);
        render_panel(
            frame,
            area,
            theme,
            &format!("AI providers - {} (0)", data.providers.len()),
            lines,
            true,
        );
    }
}

fn provider_list_lines(
    app: &App,
    data: &ProvidersPayload,
    theme: &Theme,
    width: usize,
    max_rows: usize,
) -> Vec<Line<'static>> {
    let mut lines = provider_list_header(app, data, theme, width);
    if data.providers.is_empty() {
        for part in wrap_text(
            "No AI providers configured. Press n to add one, using presets from the API.",
            width,
        ) {
            lines.push(safe_line(part, theme.panel_muted()));
        }
        return lines;
    }
    let providers = app.provider_list();
    let selected = app
        .providers
        .selected
        .min(providers.len().saturating_sub(1));
    let budget = max_rows
        .saturating_sub(lines.len().saturating_add(1))
        .max(1);
    let (start, end) = window_bounds(selected, 0, budget, providers.len());
    for (index, profile) in providers
        .iter()
        .enumerate()
        .skip(start)
        .take(end.saturating_sub(start))
    {
        lines.push(provider_row(
            theme,
            index == selected,
            app.ascii,
            profile,
            width,
        ));
    }
    lines.push(safe_line(
        list_footer(
            start,
            end,
            providers.len(),
            "n add | e edit | d delete | t test | D discover | Space toggle | Enter default",
        ),
        theme.panel_muted(),
    ));
    lines.truncate(max_rows.max(1));
    lines
}

// ------------------------------------------------------------------ settings

fn render_settings(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let (w, h) = inner_size(area);
    let width = w.max(1);
    let max_rows = h.max(1);
    let mut lines: Vec<Line<'static>> = Vec::new();

    lines.push(section(
        theme,
        "Runtime configuration (read-only, secrets never shown)",
    ));
    let config_rows = [
        ("API URL", app.api_url.clone()),
        ("Token source", app.token_source.clone()),
        ("Token file", app.token_file.display().to_string()),
        ("Log file", app.log_file.display().to_string()),
        ("Request timeout", format!("{}s", app.timeout_secs)),
        ("Auto-refresh", format!("{}s", app.refresh_secs)),
        (
            "ASCII glyphs",
            format!(
                "{} (press a to toggle for this session)",
                if app.ascii { "ON" } else { "OFF" }
            ),
        ),
        (
            "API client",
            if app.client.is_some() {
                "connected (requests are sent on demand)".to_string()
            } else {
                "not created (headless/offline mode)".to_string()
            },
        ),
    ];
    for (key, value) in config_rows {
        push_wrapped(
            &mut lines,
            theme,
            &format!("{key}: {value}"),
            width,
            theme.panel(),
        );
    }
    push_wrapped(
        &mut lines,
        theme,
        "Edit .kairos/tui.toml, environment (KAIROS_API_URL, KAIROS_API_TOKEN, KAIROS_API_TOKEN_FILE, KAIROS_TUI_ASCII) or CLI flags to change settings.",
        width,
        theme.panel_muted(),
    );

    lines.push(Line::from(""));
    lines.push(section(theme, "Connection snapshot"));
    match app.dashboard.health.data.as_ref() {
        Some(data) => {
            let audit = match data.audit_chain_valid {
                Some(true) => "VALID",
                Some(false) => "INVALID",
                None => "NOT CHECKED",
            };
            let runner = match data.tool_runner_online {
                Some(true) => "ONLINE",
                Some(false) => "OFFLINE",
                None => "NOT CHECKED",
            };
            push_wrapped(
                &mut lines,
                theme,
                &format!(
                    "Health: {} | audit chain: {} | tool runner: {} | loaded {}",
                    data.status,
                    audit,
                    runner,
                    loaded_ago(app.dashboard.health.loaded_at)
                ),
                width,
                state_style(theme, &data.status),
            );
        }
        None => push_wrapped(
            &mut lines,
            theme,
            &format!(
                "Health: {}",
                match app.dashboard.health.error.as_deref() {
                    Some(error) => format!("unavailable ({error})"),
                    None if app.dashboard.health.loading => "loading...".to_string(),
                    None => "not loaded".to_string(),
                }
            ),
            width,
            theme.panel_muted(),
        ),
    }
    match app.dashboard.readiness.data.as_ref() {
        Some(data) => push_wrapped(
            &mut lines,
            theme,
            &format!(
                "Readiness: {} | ready {} | loaded {}",
                data.status,
                yes_no(data.ready),
                loaded_ago(app.dashboard.readiness.loaded_at)
            ),
            width,
            if data.ready {
                theme.success()
            } else {
                theme.warning()
            },
        ),
        None => push_wrapped(
            &mut lines,
            theme,
            &format!(
                "Readiness: {}",
                match app.dashboard.readiness.error.as_deref() {
                    Some(error) => format!("unavailable ({error})"),
                    None if app.dashboard.readiness.loading => "loading...".to_string(),
                    None => "not loaded".to_string(),
                }
            ),
            width,
            theme.panel_muted(),
        ),
    }
    lines.truncate(max_rows);
    render_panel(
        frame,
        area,
        theme,
        "Settings (,) - a toggle ASCII",
        lines,
        true,
    );
}

// ------------------------------------------------------------------ help

fn help_lines(theme: &Theme, width: usize) -> Vec<Line<'static>> {
    let sections: [(&str, &[&str]); 12] = [
        (
            "Global keys",
            &[
                "1-9, 0  jump to tabs 1-10; g Gateway; , Settings; ? Help; F1 Help",
                "Tab / Shift+Tab / Left / Right  cycle tabs",
                "r  refresh the current screen from the API",
                "/  search/filter the current list (type to filter; Enter keeps; Esc clears)",
                "!  notification history   q or Ctrl+C  quit",
                "Esc  close the open modal, cancel the search, or clear the active filter",
            ],
        ),
        (
            "Lists and scrolling",
            &[
                "Up/Down or k/j  move selection or scroll one line",
                "PgUp/PgDn  move 10 items or 10 lines; Home/End  first/last",
                "Enter  open the highlighted item, replay a finding, or preview an artifact",
            ],
        ),
        (
            "Dashboard (1)",
            &[
                "Read-only: system health, readiness checks, assessment overview and request budget.",
                "Fields the API reports as null render as NOT CHECKED; they are never guessed.",
            ],
        ),
        (
            "Assessments (2)",
            &[
                "Enter  select the highlighted assessment and open Detail",
                "n  create assessment wizard (engagement, scope, auth profile, review)",
                "s  start (requires typing the authorized hostname; scope is shown first)",
                "p  pause   u  resume   c  cancel (reason required)   x  revoke (reason required)",
                "k  policy check (probe request; the API decides ALLOW / DENY / NEEDS_APPROVAL)",
                "f  cycle group filter ALL/ACTIVE/PAUSED/DONE/FAILED",
            ],
        ),
        (
            "Detail (3)",
            &[
                "[ and ]  switch section: Overview, Scope & Rules, Recon, Tasks & Executions, Auth & Preflight",
                "j/k or Up/Down or PgUp/PgDn  scroll the section",
                "e  edit scope paths and flags (client-validated, then API-validated)",
                "s/p/u/c/x  lifecycle actions   k  policy check",
            ],
        ),
        (
            "Findings (4) and Evidence (5)",
            &[
                "Findings: Enter  open full finding replay (proof, evidence previews, validations, limitations)",
                "Findings: f  cycle severity filter ALL/CRITICAL/HIGH/MEDIUM/LOW",
                "Evidence: Enter  open the verified evidence view (redacted previews, integrity flag)",
            ],
        ),
        (
            "Events (6)",
            &[
                "Replays persisted events from the API, then streams live over WebSocket (reconnects).",
                "L  pause/resume live stream   c  cycle category filter   Enter  payload detail",
            ],
        ),
        (
            "Proxy (7)",
            &[
                "Server-side paginated egress proxy traffic.",
                "Enter  exchange detail (redacted headers, decoded safe body previews)",
                "f  decision filter ALL/ALLOW/DENY   a  scope all assessments / this assessment",
                "[ and ]  previous/next page   / then Enter  apply server-side search",
            ],
        ),
        (
            "Reports (8)",
            &[
                "g  generate a report artifact for the selected assessment",
                "[ and ]  switch between Findings (replay) and Report artifacts (preview) panes",
                "Enter  replay highlighted finding or preview highlighted report (PDF is not rendered raw)",
            ],
        ),
        (
            "Audit (9) and Gateway (g)",
            &[
                "v  verify the audit hash chain (server-side verification, shown above the list)",
                "Enter  full audit event including payload   /  search",
                "Gateway rows are derived from audit events: tool grants, egress, results, tool runs.",
            ],
        ),
        (
            "Providers (0)",
            &[
                "n  add provider   e  edit provider   d  delete provider (confirmation required)",
                "t  test provider   D  discover models   Space  toggle enabled",
                "Enter  set default routing to the highlighted provider and its default model",
                "API keys are write-only: the edit form keeps the stored key when left blank.",
            ],
        ),
        (
            "Settings (,) and modals",
            &[
                "Settings: a  toggle ASCII glyphs for this session; r  refresh health/readiness",
                "Forms: Tab/Down and Shift+Tab/Up move focus; Enter edits/submits; Space cycles choices",
                "Confirm start: type the exact authorized hostname and press Enter. Esc cancels.",
                "Confirm delete: y or Enter confirms; n or Esc cancels.",
                "Ctrl+C quits immediately from any screen or modal. Tokens are never displayed.",
            ],
        ),
    ];
    let mut lines = Vec::new();
    lines.push(safe_line(
        format!(
            "Kairos operator console v{} - black-box assessment client for the Application API",
            env!("CARGO_PKG_VERSION")
        ),
        theme.header(),
    ));
    lines.push(Line::from(""));
    for (title, entries) in sections {
        lines.push(section(theme, title));
        for entry in entries {
            for part in wrap_text(entry, width.max(1)) {
                lines.push(safe_line(format!("  {part}"), theme.panel()));
            }
        }
        lines.push(Line::from(""));
    }
    lines
}

fn render_help(frame: &mut Frame, area: Rect, app: &App, theme: &Theme) {
    let (w, h) = inner_size(area);
    let width = w.max(1);
    let max_rows = h.max(1);
    let content = help_lines(theme, width);
    let total = content.len();
    let available = max_rows.saturating_sub(1).max(1);
    let scroll = clamp_scroll(app.help_scroll, total, available);
    let end = scroll.saturating_add(available).min(total);
    let mut lines: Vec<Line<'static>> = content.into_iter().skip(scroll).take(available).collect();
    lines.push(safe_line(
        format!(
            "Lines {}-{} of {} | j/k or PgUp/PgDn scroll | Home/End",
            scroll.saturating_add(1),
            end.max(scroll.saturating_add(1)),
            total
        ),
        theme.panel_muted(),
    ));
    lines.truncate(max_rows);
    render_panel(
        frame,
        area,
        theme,
        "Help (?) - keys and behaviour",
        lines,
        true,
    );
}
