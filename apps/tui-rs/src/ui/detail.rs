//! Assessment detail screen: five read-only sections with scrolling.

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::text::{Line, Span};

use super::{Breakpoint, inner_size, push_wrapped, render_panel, safe_line};
use crate::app::{App, DetailSection};
use crate::models::AssessmentDetail;
use crate::state::Resource;
use crate::theme::{Theme, state_style};
use crate::widgets::{clamp_scroll, clean_line};

pub(super) fn render_detail(
    frame: &mut Frame,
    area: Rect,
    app: &App,
    theme: &Theme,
    bp: Breakpoint,
) {
    let (w, h) = inner_size(area);
    let width = w.max(1);
    let max_rows = h.max(1);
    let title = format!("Detail - {}", app.detail.section.title());

    let Some(selected_id) = app.selected_assessment.as_deref() else {
        let lines = vec![safe_line(
            "No assessment selected. Open Assessments (2), highlight one and press Enter.",
            theme.panel_muted(),
        )];
        render_panel(frame, area, theme, &title, lines, true);
        return;
    };

    let resource = &app.detail.resource;
    if resource.data.is_none() {
        let mut lines = error_lines(theme, resource.error.as_deref(), width);
        if resource.error.is_none() {
            if resource.loading {
                lines.push(safe_line(
                    format!(
                        "{} Loading assessment detail...",
                        theme.glyphs.spinner((app.tick % 4) as usize)
                    ),
                    theme.accent(),
                ));
            } else {
                lines.push(safe_line(
                    "Assessment detail is not loaded yet. Press r to refresh.",
                    theme.panel_muted(),
                ));
            }
        }
        render_panel(frame, area, theme, &title, lines, true);
        return;
    }

    let Some(detail) = app
        .detail_for_selected()
        .filter(|detail| detail.assessment.assessment_id == selected_id)
    else {
        let lines = vec![safe_line(
            "The loaded detail belongs to another assessment; press r to reload.",
            theme.warning(),
        )];
        render_panel(frame, area, theme, &title, lines, true);
        return;
    };

    let mut header: Vec<Line<'static>> = Vec::new();
    let summary = format!(
        "{} ({}) [{}]  engagement {}  paused={}  requests={}",
        detail.assessment.name,
        detail.assessment.assessment_id,
        detail.assessment.state,
        detail.assessment.engagement_id,
        yes_no(detail.paused),
        detail.requests_used
    );
    header.push(safe_line(summary, theme.header()));
    header.extend(error_lines(theme, resource.error.as_deref(), width));
    header.push(section_bar(theme, app.detail.section, width, bp));

    let body = match app.detail.section {
        DetailSection::Overview => overview_lines(detail, theme, width),
        DetailSection::Scope => scope_lines(detail, theme, width),
        DetailSection::Recon => recon_lines(app, theme, width),
        DetailSection::Tasks => tasks_lines(detail, theme, width),
        DetailSection::Auth => auth_lines(detail, theme, width),
    };

    // Header + body window + one footer row.
    let available = max_rows
        .saturating_sub(header.len().saturating_add(1))
        .max(1);
    let scroll = clamp_scroll(app.detail.scroll, body.len(), available);
    let end = scroll.saturating_add(available).min(body.len());
    let footer = if body.is_empty() {
        "No content. Press ] for the next section.".to_string()
    } else {
        format!(
            "Lines {}-{} of {} | [ ] section | e edit scope | k policy | j/k scroll",
            scroll.saturating_add(1),
            end.max(scroll.saturating_add(1)).min(body.len().max(1)),
            body.len()
        )
    };

    let mut lines = header;
    lines.extend(body.into_iter().skip(scroll).take(available));
    lines.push(safe_line(footer, theme.panel_muted()));
    lines.truncate(max_rows);
    render_panel(frame, area, theme, &title, lines, true);
}

fn section_bar(
    theme: &Theme,
    active: DetailSection,
    width: usize,
    bp: Breakpoint,
) -> Line<'static> {
    let compact = width < 60 || bp.is_tiny();
    if compact {
        let index = DetailSection::ALL
            .iter()
            .position(|section| *section == active)
            .unwrap_or(0)
            + 1;
        return Line::from(Span::styled(
            format!(
                "Section {index}/{}: {}  ([ / ] to switch)",
                DetailSection::ALL.len(),
                active.title()
            ),
            theme.accent(),
        ));
    }
    let mut spans: Vec<Span<'static>> = Vec::new();
    for section in DetailSection::ALL {
        let style = if section == active {
            theme.tab_active()
        } else {
            theme.tab_inactive()
        };
        spans.push(Span::styled(format!(" {} ", section.title()), style));
        spans.push(Span::raw(" "));
    }
    Line::from(spans)
}

fn error_lines(theme: &Theme, error: Option<&str>, width: usize) -> Vec<Line<'static>> {
    let Some(error) = error else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for part in crate::widgets::wrap_text(&format!("Last refresh failed: {error}"), width) {
        out.push(safe_line(part, theme.error_banner()));
    }
    out
}

fn push_kv(lines: &mut Vec<Line<'static>>, theme: &Theme, key: &str, value: &str, width: usize) {
    push_wrapped(
        lines,
        theme,
        &format!("{key}: {value}"),
        width,
        theme.panel(),
    );
}

fn push_flag(lines: &mut Vec<Line<'static>>, theme: &Theme, key: &str, value: bool, width: usize) {
    let style = if value {
        theme.success()
    } else {
        theme.danger()
    };
    push_wrapped(
        lines,
        theme,
        &format!("{key}: {}", yes_no(value)),
        width,
        style,
    );
}

fn push_section(lines: &mut Vec<Line<'static>>, theme: &Theme, title: &str) {
    lines.push(Line::from(Span::styled(
        format!("[ {title} ]"),
        theme.title(),
    )));
}

fn push_more(
    lines: &mut Vec<Line<'static>>,
    theme: &Theme,
    shown: usize,
    total: usize,
    kind: &str,
) {
    if total > shown {
        lines.push(safe_line(
            format!("(+{} more {kind} not shown)", total - shown),
            theme.panel_muted(),
        ));
    }
}

fn yes_no(value: bool) -> &'static str {
    if value { "YES" } else { "NO" }
}

fn join_or_none(items: &[String], sep: &str) -> String {
    if items.is_empty() {
        "(none)".to_string()
    } else {
        items.join(sep)
    }
}

fn opt_text(value: Option<&str>) -> &str {
    match value {
        Some(text) if !text.trim().is_empty() => text,
        _ => "-",
    }
}

fn opt_num<T: std::fmt::Display>(value: Option<T>) -> String {
    match value {
        Some(inner) => inner.to_string(),
        None => "-".to_string(),
    }
}

fn resource_inline<T>(
    lines: &mut Vec<Line<'static>>,
    theme: &Theme,
    label: &str,
    resource: &Resource<T>,
    width: usize,
    tick: u64,
) {
    if let Some(error) = resource.error.as_deref() {
        push_wrapped(
            lines,
            theme,
            &format!("{label}: refresh failed: {error}"),
            width,
            theme.error_banner(),
        );
    }
    if resource.data.is_some() {
        return;
    }
    if resource.loading {
        lines.push(safe_line(
            format!(
                "{label}: {} loading...",
                theme.glyphs.spinner((tick % 4) as usize)
            ),
            theme.accent(),
        ));
    } else if resource.error.is_none() {
        lines.push(safe_line(
            format!("{label}: not loaded (press r to refresh)."),
            theme.panel_muted(),
        ));
    }
}

fn overview_lines(detail: &AssessmentDetail, theme: &Theme, width: usize) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    let assessment = &detail.assessment;
    let rules = &detail.rules;

    push_section(&mut lines, theme, "Assessment");
    push_kv(
        &mut lines,
        theme,
        "Assessment id",
        &assessment.assessment_id,
        width,
    );
    push_kv(&mut lines, theme, "Name", &assessment.name, width);
    push_wrapped(
        &mut lines,
        theme,
        &format!("State: {}", clean_line(&assessment.state)),
        width,
        state_style(theme, &assessment.state),
    );
    push_kv(
        &mut lines,
        theme,
        "Engagement id",
        &assessment.engagement_id,
        width,
    );
    push_kv(
        &mut lines,
        theme,
        "Created at",
        &assessment.created_at,
        width,
    );
    push_kv(
        &mut lines,
        theme,
        "Updated at",
        &assessment.updated_at,
        width,
    );
    push_kv(
        &mut lines,
        theme,
        "Terminal reason",
        opt_text(assessment.terminal_reason.as_deref()),
        width,
    );
    push_flag(&mut lines, theme, "Paused", detail.paused, width);
    push_kv(
        &mut lines,
        theme,
        "Requests used",
        &detail.requests_used.to_string(),
        width,
    );

    push_section(&mut lines, theme, "Authorization");
    push_flag(
        &mut lines,
        theme,
        "Authorization approved",
        rules.authorization.approved,
        width,
    );
    push_kv(
        &mut lines,
        theme,
        "Approved by",
        &rules.authorization.approved_by,
        width,
    );
    push_kv(
        &mut lines,
        theme,
        "Expires at",
        &rules.authorization.expires_at,
        width,
    );

    push_section(&mut lines, theme, "Engagement and rules");
    push_kv(
        &mut lines,
        theme,
        "Engagement type",
        &rules.engagement_type,
        width,
    );
    push_kv(
        &mut lines,
        theme,
        "Scan profile",
        &rules.scan_profile,
        width,
    );
    if !rules.program_name.trim().is_empty() {
        push_kv(
            &mut lines,
            theme,
            "Program name",
            &rules.program_name,
            width,
        );
    }
    if !rules.authorization_source.trim().is_empty() {
        push_kv(
            &mut lines,
            theme,
            "Permission from",
            &rules.authorization_source,
            width,
        );
    }
    if let Some(value) = rules.program_policy_reference.as_deref() {
        push_kv(&mut lines, theme, "Program policy reference", value, width);
    }
    if let Some(value) = rules.evidence_of_authorization.as_deref() {
        push_kv(&mut lines, theme, "Proof of authorization", value, width);
    }
    push_kv(
        &mut lines,
        theme,
        "Target origins",
        &join_or_none(&rules.target.origins, ", "),
        width,
    );
    push_kv(
        &mut lines,
        theme,
        "Allowed paths",
        &join_or_none(&rules.target.allowed_paths, ", "),
        width,
    );
    push_kv(
        &mut lines,
        theme,
        "Excluded paths",
        &join_or_none(&rules.target.excluded_paths, ", "),
        width,
    );
    push_flag(
        &mut lines,
        theme,
        "Allow wildcard origins",
        rules.allow_wildcard_origins,
        width,
    );
    push_flag(
        &mut lines,
        theme,
        "Allow private ranges",
        rules.allow_private_ranges,
        width,
    );
    push_kv(
        &mut lines,
        theme,
        "Allowed private CIDRs",
        &join_or_none(&rules.allowed_private_cidrs, ", "),
        width,
    );
    push_flag(
        &mut lines,
        theme,
        "Allow weaponized profile",
        rules.allow_weaponized,
        width,
    );
    push_kv(
        &mut lines,
        theme,
        "Permitted profiles",
        &join_or_none(&rules.permitted_profiles, ", "),
        width,
    );
    push_kv(
        &mut lines,
        theme,
        "Allowed action types",
        &join_or_none(&rules.allowed_action_types, ", "),
        width,
    );
    match &rules.discovery {
        Some(discovery) => {
            push_kv(
                &mut lines,
                theme,
                "Discovery root domains",
                &join_or_none(&discovery.root_domains, ", "),
                width,
            );
            push_kv(
                &mut lines,
                theme,
                "Discovery excluded hosts",
                &join_or_none(&discovery.excluded_hosts, ", "),
                width,
            );
        }
        None => push_kv(&mut lines, theme, "Discovery scope", "(none)", width),
    }
    if let Some(notes) = rules.notes.as_deref()
        && !notes.trim().is_empty()
    {
        push_kv(&mut lines, theme, "Notes", notes, width);
    }

    push_section(&mut lines, theme, "Constraints");
    let constraints = &rules.constraints;
    push_kv(
        &mut lines,
        theme,
        "Max requests/second",
        &constraints.max_requests_per_second.to_string(),
        width,
    );
    push_kv(
        &mut lines,
        theme,
        "Max concurrent requests",
        &constraints.max_concurrent_requests.to_string(),
        width,
    );
    push_kv(
        &mut lines,
        theme,
        "Max total requests",
        &constraints.max_total_requests.to_string(),
        width,
    );
    push_kv(
        &mut lines,
        theme,
        "Max total duration (s)",
        &constraints.max_total_duration_seconds.to_string(),
        width,
    );
    push_flag(
        &mut lines,
        theme,
        "Destructive testing",
        constraints.destructive_testing,
        width,
    );
    push_flag(
        &mut lines,
        theme,
        "State modification",
        constraints.state_modification,
        width,
    );
    push_kv(
        &mut lines,
        theme,
        "Allowed categories",
        &join_or_none(&constraints.allowed_categories, ", "),
        width,
    );
    push_kv(
        &mut lines,
        theme,
        "Prohibited categories",
        &join_or_none(&constraints.prohibited_categories, ", "),
        width,
    );

    push_section(&mut lines, theme, "Preflight");
    match &detail.preflight {
        Some(preflight) => {
            push_flag(
                &mut lines,
                theme,
                "Preflight passed",
                preflight.passed,
                width,
            );
            push_kv(
                &mut lines,
                theme,
                "Checked at",
                &preflight.checked_at,
                width,
            );
            let failed: Vec<String> = preflight
                .checks
                .iter()
                .filter(|check| !check.passed)
                .map(|check| format!("{} ({})", check.name, check.detail))
                .collect();
            push_kv(
                &mut lines,
                theme,
                "Failed checks",
                &join_or_none(&failed, "; "),
                width,
            );
        }
        None => push_kv(&mut lines, theme, "Preflight", "not run", width),
    }

    push_section(&mut lines, theme, "Loaded records");
    push_kv(
        &mut lines,
        theme,
        "Scope entries",
        &detail.scope_entries.len().to_string(),
        width,
    );
    push_kv(
        &mut lines,
        theme,
        "Auth profiles",
        &detail.auth_profiles.len().to_string(),
        width,
    );
    push_kv(
        &mut lines,
        theme,
        "Auth sessions",
        &detail.auth_sessions.len().to_string(),
        width,
    );
    push_kv(
        &mut lines,
        theme,
        "Tasks",
        &detail.tasks.len().to_string(),
        width,
    );
    push_kv(
        &mut lines,
        theme,
        "Executions",
        &detail.executions.len().to_string(),
        width,
    );
    push_kv(
        &mut lines,
        theme,
        "Evidence items",
        &detail.evidence.len().to_string(),
        width,
    );
    lines
}

fn scope_lines(detail: &AssessmentDetail, theme: &Theme, width: usize) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    let rules = &detail.rules;
    push_section(&mut lines, theme, "Scope rules");
    push_kv(
        &mut lines,
        theme,
        "Target origins",
        &join_or_none(&rules.target.origins, ", "),
        width,
    );
    push_kv(
        &mut lines,
        theme,
        "Allowed paths",
        &join_or_none(&rules.target.allowed_paths, ", "),
        width,
    );
    push_kv(
        &mut lines,
        theme,
        "Excluded paths",
        &join_or_none(&rules.target.excluded_paths, ", "),
        width,
    );
    push_flag(
        &mut lines,
        theme,
        "Allow wildcard origins",
        rules.allow_wildcard_origins,
        width,
    );
    push_flag(
        &mut lines,
        theme,
        "Allow private ranges",
        rules.allow_private_ranges,
        width,
    );
    push_kv(
        &mut lines,
        theme,
        "Allowed private CIDRs",
        &join_or_none(&rules.allowed_private_cidrs, ", "),
        width,
    );
    if let Some(discovery) = &rules.discovery {
        push_kv(
            &mut lines,
            theme,
            "Discovery roots",
            &join_or_none(&discovery.root_domains, ", "),
            width,
        );
        push_kv(
            &mut lines,
            theme,
            "Discovery exclusions",
            &join_or_none(&discovery.excluded_hosts, ", "),
            width,
        );
    }

    push_section(&mut lines, theme, "Scope entries");
    if detail.scope_entries.is_empty() {
        push_kv(&mut lines, theme, "Entries", "(none)", width);
    } else {
        let shown = 100usize.min(detail.scope_entries.len());
        for entry in detail.scope_entries.iter().take(shown) {
            let notes = entry.notes.as_deref().unwrap_or("-");
            push_kv(
                &mut lines,
                theme,
                &format!("- {}", entry.scope_id),
                &format!(
                    "{}{} methods=[{}] excluded={} notes={}",
                    entry.origin,
                    entry.path,
                    entry.methods.join(","),
                    yes_no(entry.excluded),
                    notes
                ),
                width,
            );
        }
        push_more(
            &mut lines,
            theme,
            shown,
            detail.scope_entries.len(),
            "scope entries",
        );
    }
    lines.push(safe_line(
        "Press e to edit allowed/excluded paths and scope flags; the API re-validates.",
        theme.panel_muted(),
    ));
    lines
}

fn recon_lines(app: &App, theme: &Theme, width: usize) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    let tick = app.tick;

    push_section(&mut lines, theme, "Mapping");
    if let Some(mapping) = app.detail.mapping.data.as_ref() {
        push_kv(&mut lines, theme, "Status", &mapping.status, width);
        if mapping.stages.is_empty() {
            push_kv(&mut lines, theme, "Stages", "(none)", width);
        }
        let stage_shown = 30usize.min(mapping.stages.len());
        for stage in mapping.stages.iter().take(stage_shown) {
            push_kv(
                &mut lines,
                theme,
                &format!("- Stage {}", stage.tool_id),
                &format!(
                    "status={} objective={} limitation={} runs={}",
                    stage.status,
                    opt_text(stage.objective.as_deref()),
                    opt_text(stage.limitation.as_deref()),
                    stage.runs.len()
                ),
                width,
            );
            for run in stage.runs.iter().rev().take(3) {
                push_kv(
                    &mut lines,
                    theme,
                    "  run",
                    &format!(
                        "{} [{}] inputs={} requested={} claimed={}",
                        run.tool_run_id,
                        run.status,
                        run.input_count,
                        run.requested_at,
                        opt_text(run.claimed_at.as_deref())
                    ),
                    width,
                );
            }
            push_more(&mut lines, theme, 3, stage.runs.len(), "runs");
        }
        push_more(
            &mut lines,
            theme,
            stage_shown,
            mapping.stages.len(),
            "stages",
        );
        let counts: Vec<String> = mapping
            .assets
            .iter()
            .map(|count| {
                format!(
                    "{} {} {} = {}",
                    count.kind, count.state, count.scope_status, count.count
                )
            })
            .collect();
        push_kv(
            &mut lines,
            theme,
            "Asset counts",
            &join_or_none(&counts, ", "),
            width,
        );
    }
    resource_inline(
        &mut lines,
        theme,
        "Mapping",
        &app.detail.mapping,
        width,
        tick,
    );

    push_section(&mut lines, theme, "Assets");
    if let Some(assets) = app.detail.assets.data.as_ref() {
        push_kv(&mut lines, theme, "Total", &assets.total.to_string(), width);
        let shown = 50usize.min(assets.items.len());
        for asset in assets.items.iter().take(shown) {
            push_kv(
                &mut lines,
                theme,
                &format!("- {}", asset.kind),
                &format!(
                    "{} state={} scope={} id={} first={} last={}",
                    asset.canonical_key,
                    asset.state,
                    asset.scope_status,
                    asset.asset_id,
                    asset.first_seen_at,
                    asset.last_seen_at
                ),
                width,
            );
        }
        push_more(&mut lines, theme, shown, assets.items.len(), "assets");
    }
    resource_inline(&mut lines, theme, "Assets", &app.detail.assets, width, tick);

    push_section(&mut lines, theme, "Web endpoints");
    if let Some(endpoints) = app.detail.endpoints.data.as_ref() {
        push_kv(
            &mut lines,
            theme,
            "Total",
            &endpoints.total.to_string(),
            width,
        );
        let shown = 50usize.min(endpoints.items.len());
        for endpoint in endpoints.items.iter().take(shown) {
            push_kv(
                &mut lines,
                theme,
                &format!("- {}", endpoint.method),
                &format!(
                    "{}{} status={} scope={} params=[{}] source={}",
                    endpoint.origin,
                    endpoint.path,
                    opt_num(endpoint.status_code),
                    endpoint.scope_status,
                    endpoint.parameters.join(","),
                    endpoint.source
                ),
                width,
            );
        }
        push_more(&mut lines, theme, shown, endpoints.items.len(), "endpoints");
    }
    resource_inline(
        &mut lines,
        theme,
        "Endpoints",
        &app.detail.endpoints,
        width,
        tick,
    );

    push_section(&mut lines, theme, "Inventory snapshot");
    if let Some(inventory) = app.detail.inventory.data.as_ref() {
        push_kv(
            &mut lines,
            theme,
            "Counts",
            &format!(
                "routes={} parameters={} forms={} objects={}",
                inventory.routes.len(),
                inventory.parameters.len(),
                inventory.forms.len(),
                inventory.objects.len()
            ),
            width,
        );
        let shown_routes = 30usize.min(inventory.routes.len());
        for route in inventory.routes.iter().take(shown_routes) {
            push_kv(
                &mut lines,
                theme,
                &format!("- {}", route.method),
                &format!(
                    "{} observed={} evidence={}",
                    route.path_template,
                    route.observed_url,
                    opt_text(route.evidence_ref.as_deref())
                ),
                width,
            );
        }
        push_more(
            &mut lines,
            theme,
            shown_routes,
            inventory.routes.len(),
            "routes",
        );
        let shown_params = 30usize.min(inventory.parameters.len());
        for parameter in inventory.parameters.iter().take(shown_params) {
            push_kv(
                &mut lines,
                theme,
                &format!("- param {}", parameter.name),
                &format!(
                    "{} on {} {} type={} source={} profile={} evidence={}",
                    parameter.location,
                    parameter.route_method,
                    parameter.route_path_template,
                    parameter.observed_type,
                    parameter.source,
                    parameter.owning_profile,
                    opt_text(parameter.evidence_ref.as_deref())
                ),
                width,
            );
        }
        push_more(
            &mut lines,
            theme,
            shown_params,
            inventory.parameters.len(),
            "parameters",
        );
        let shown_forms = 20usize.min(inventory.forms.len());
        for form in inventory.forms.iter().take(shown_forms) {
            push_kv(
                &mut lines,
                theme,
                &format!("- {} {}", form.method, form.path_template),
                &format!(
                    "action={} fields=[{}] profile={} evidence={}",
                    form.action_url,
                    form.field_names.join(","),
                    form.owning_profile,
                    opt_text(form.evidence_ref.as_deref())
                ),
                width,
            );
        }
        push_more(
            &mut lines,
            theme,
            shown_forms,
            inventory.forms.len(),
            "forms",
        );
        let shown_objects = 30usize.min(inventory.objects.len());
        for object in inventory.objects.iter().take(shown_objects) {
            push_kv(
                &mut lines,
                theme,
                &format!("- object {}", object.object_type),
                &format!(
                    "{} profile={} evidence={} created={}",
                    object.object_value,
                    object.owning_profile,
                    opt_text(object.evidence_ref.as_deref()),
                    object.created_at
                ),
                width,
            );
        }
        push_more(
            &mut lines,
            theme,
            shown_objects,
            inventory.objects.len(),
            "objects",
        );
    }
    resource_inline(
        &mut lines,
        theme,
        "Inventory",
        &app.detail.inventory,
        width,
        tick,
    );

    push_section(&mut lines, theme, "Possible CVEs (informational)");
    if let Some(cves) = app.detail.cves.data.as_ref() {
        if cves.items.is_empty() {
            push_kv(&mut lines, theme, "Technologies", "(none matched)", width);
        }
        let tech_shown = 20usize.min(cves.items.len());
        for tech in cves.items.iter().take(tech_shown) {
            push_kv(
                &mut lines,
                theme,
                &format!("- {}", tech.technology),
                &format!(
                    "version={} status={} partial_version={} cves={} without_versions={} list_old={} list_updated={} origins=[{}]",
                    opt_text(tech.version.as_deref()),
                    tech.status,
                    yes_no(tech.version_is_partial),
                    tech.total,
                    tech.without_versions,
                    yes_no(tech.list_is_old),
                    opt_text(tech.list_updated_at.as_deref()),
                    tech.origins.join(",")
                ),
                width,
            );
            let cve_shown = 10usize.min(tech.cves.len());
            for possible in tech.cves.iter().take(cve_shown) {
                let facts = &possible.facts;
                push_kv(
                    &mut lines,
                    theme,
                    &format!("  - {}", facts.cve_id),
                    &format!(
                        "severity={} score={} cvss={} verification={} known_exploited_since={} disputed={} requires=[{}]",
                        opt_text(facts.severity.as_deref()),
                        opt_num(facts.cvss_score),
                        opt_text(facts.cvss_version.as_deref()),
                        facts.verification_level,
                        opt_text(facts.known_exploited_since.as_deref()),
                        yes_no(facts.disputed),
                        possible.requires.join(",")
                    ),
                    width,
                );
                push_wrapped(
                    &mut lines,
                    theme,
                    &facts.description,
                    width,
                    theme.panel_muted(),
                );
            }
            push_more(&mut lines, theme, cve_shown, tech.cves.len(), "CVEs");
        }
        push_more(
            &mut lines,
            theme,
            tech_shown,
            cves.items.len(),
            "technologies",
        );
    }
    resource_inline(
        &mut lines,
        theme,
        "Possible CVEs",
        &app.detail.cves,
        width,
        tick,
    );
    lines
}

fn tasks_lines(detail: &AssessmentDetail, theme: &Theme, width: usize) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    push_section(&mut lines, theme, "Tasks");
    if detail.tasks.is_empty() {
        push_kv(&mut lines, theme, "Tasks", "(none yet)", width);
    } else {
        push_kv(
            &mut lines,
            theme,
            "Count",
            &detail.tasks.len().to_string(),
            width,
        );
        let shown = 100usize.min(detail.tasks.len());
        for task in detail.tasks.iter().take(shown) {
            push_kv(
                &mut lines,
                theme,
                &format!("- [{}] {}", task.status, task.task_id),
                &format!(
                    "risk={} skill={} profile={} deps=[{}] max_iterations={} max_runtime={}s error={} limitation={}",
                    task.risk_level,
                    opt_text(task.skill_ref.as_deref()),
                    task.auth_profile_id,
                    task.dependencies.join(","),
                    task.max_iterations,
                    task.max_runtime_seconds,
                    opt_text(task.error_code.as_deref()),
                    opt_text(task.limitation.as_deref())
                ),
                width,
            );
            push_kv(&mut lines, theme, "  objective", &task.objective, width);
            push_kv(
                &mut lines,
                theme,
                "  expected evidence",
                &join_or_none(&task.expected_evidence, ", "),
                width,
            );
        }
        push_more(&mut lines, theme, shown, detail.tasks.len(), "tasks");
    }

    push_section(&mut lines, theme, "Executions");
    if detail.executions.is_empty() {
        push_kv(&mut lines, theme, "Executions", "(none yet)", width);
    } else {
        push_kv(
            &mut lines,
            theme,
            "Count",
            &detail.executions.len().to_string(),
            width,
        );
        let shown = 100usize.min(detail.executions.len());
        for execution in detail.executions.iter().take(shown) {
            push_kv(
                &mut lines,
                theme,
                &format!("- [{}] {}", execution.status, execution.execution_id),
                &format!(
                    "task={} action={} worker={} http={} error={} started={} finished={}",
                    execution.task_id,
                    execution.action_id,
                    execution.worker_id,
                    opt_num(execution.http_status),
                    opt_text(execution.error_code.as_deref()),
                    execution.started_at,
                    execution.finished_at
                ),
                width,
            );
            push_kv(
                &mut lines,
                theme,
                "  refs",
                &format!(
                    "evidence=[{}] request_ref={} response_ref={}",
                    execution.evidence_refs.join(","),
                    opt_text(execution.request_ref.as_deref()),
                    opt_text(execution.response_ref.as_deref())
                ),
                width,
            );
        }
        push_more(
            &mut lines,
            theme,
            shown,
            detail.executions.len(),
            "executions",
        );
    }
    lines
}

fn auth_lines(detail: &AssessmentDetail, theme: &Theme, width: usize) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    push_section(&mut lines, theme, "Auth profiles");
    if detail.auth_profiles.is_empty() {
        push_kv(
            &mut lines,
            theme,
            "Profiles",
            "(none; anonymous only)",
            width,
        );
    } else {
        let shown = 100usize.min(detail.auth_profiles.len());
        for profile in detail.auth_profiles.iter().take(shown) {
            push_kv(
                &mut lines,
                theme,
                &format!("- {} ({})", profile.profile_id, profile.name),
                &format!(
                    "role={} login_type={} login_url={} login_method={} fields={}/{} success=[{}] token_source={} token_name={} header={} template={} session_ref={} probe={} probe_path={} probe_expected=[{}] identity_path={} identity_ref={}",
                    profile.role,
                    profile.login_type,
                    opt_text(profile.login_url.as_deref()),
                    profile.login_method,
                    opt_text(profile.username_field.as_deref()),
                    opt_text(profile.password_field.as_deref()),
                    profile
                        .success_statuses
                        .iter()
                        .map(u16::to_string)
                        .collect::<Vec<_>>()
                        .join(","),
                    profile.session_token_source,
                    opt_text(profile.session_token_name.as_deref()),
                    opt_text(profile.session_header.as_deref()),
                    opt_text(profile.session_header_template.as_deref()),
                    opt_text(profile.session_secret_ref.as_deref()),
                    profile.probe_method,
                    profile.session_probe_path.as_deref().unwrap_or("-"),
                    opt_text(profile.identity_json_path.as_deref()),
                    opt_text(profile.identity_secret_ref.as_deref()),
                    profile
                        .probe_expected_statuses
                        .iter()
                        .map(u16::to_string)
                        .collect::<Vec<_>>()
                        .join(",")
                ),
                width,
            );
            push_kv(
                &mut lines,
                theme,
                "  secret refs",
                &format!(
                    "username_ref={} password_ref={} (references only, never values)",
                    opt_text(profile.username_secret_ref.as_deref()),
                    opt_text(profile.password_secret_ref.as_deref())
                ),
                width,
            );
        }
        push_more(
            &mut lines,
            theme,
            shown,
            detail.auth_profiles.len(),
            "profiles",
        );
    }

    push_section(&mut lines, theme, "Auth sessions");
    if detail.auth_sessions.is_empty() {
        push_kv(&mut lines, theme, "Sessions", "(none yet)", width);
    } else {
        let shown = 100usize.min(detail.auth_sessions.len());
        for session in detail.auth_sessions.iter().take(shown) {
            push_wrapped(
                &mut lines,
                theme,
                &format!(
                    "- [{}] profile={} probe={} error={} session_ref={} evidence=[{}] observed_at={}",
                    session.status,
                    session.profile_id,
                    opt_num(session.probe_status),
                    opt_text(session.error_code.as_deref()),
                    opt_text(session.session_secret_ref.as_deref()),
                    session.evidence_ids.join(","),
                    session.observed_at
                ),
                width,
                state_style(theme, &session.status),
            );
        }
        push_more(
            &mut lines,
            theme,
            shown,
            detail.auth_sessions.len(),
            "sessions",
        );
    }

    push_section(&mut lines, theme, "Preflight");
    match &detail.preflight {
        Some(preflight) => {
            push_flag(&mut lines, theme, "Passed", preflight.passed, width);
            push_kv(
                &mut lines,
                theme,
                "Checked at",
                &preflight.checked_at,
                width,
            );
            if preflight.checks.is_empty() {
                push_kv(&mut lines, theme, "Checks", "(none reported)", width);
            }
            let shown = 100usize.min(preflight.checks.len());
            for check in preflight.checks.iter().take(shown) {
                let (mark, style) = if check.passed {
                    ("PASS", theme.success())
                } else {
                    ("FAIL", theme.danger())
                };
                push_wrapped(
                    &mut lines,
                    theme,
                    &format!(
                        "- [{mark}] {}: {} error={}",
                        check.name,
                        check.detail,
                        opt_text(check.error_code.as_deref())
                    ),
                    width,
                    style,
                );
            }
            push_more(&mut lines, theme, shown, preflight.checks.len(), "checks");
        }
        None => push_kv(&mut lines, theme, "Preflight report", "not run", width),
    }
    lines
}
