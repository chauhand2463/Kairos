//! Responsive rendering shell: header, tab bar, footer, toasts, splash, and
//! dispatch to screen and modal renderers.

mod detail;
mod modals;
mod screens;

use ratatui::Frame;
use ratatui::layout::{Alignment, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph};

use crate::app::{App, SearchTarget, Tab};
use crate::state::ToastLevel;
use crate::theme::{BG_ELEVATED, Theme, state_style};
use crate::widgets::{clean_line, display_width, modal_rect, truncate_to, wrap_text};

pub const TAB_COUNT: usize = Tab::ALL.len();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Breakpoint {
    Tiny,
    Compact,
    Standard,
    Wide,
}

impl Breakpoint {
    pub fn from_area(area: Rect) -> Self {
        if area.width < 60 || area.height < 16 {
            Self::Tiny
        } else if area.width < 90 {
            Self::Compact
        } else if area.width < 130 {
            Self::Standard
        } else {
            Self::Wide
        }
    }

    pub const fn is_tiny(self) -> bool {
        matches!(self, Self::Tiny)
    }
}

pub fn breakpoint(area: Rect) -> Breakpoint {
    Breakpoint::from_area(area)
}

/// Render the whole console UI into `frame`.
pub fn render(frame: &mut Frame, app: &mut App) {
    let area = frame.area();
    if area.width == 0 || area.height == 0 {
        return;
    }
    let theme = Theme::new(app.ascii);
    let bp = Breakpoint::from_area(area);
    render_shell(frame, area, app, &theme, bp);
    if let Some(modal) = app.modal.take() {
        app.modal = Some(modals::render_modal(frame, area, app, modal, &theme, bp));
    }
}

/// Startup splash. Shows only the configured API URL; never fabricates health.
pub fn render_splash(frame: &mut Frame, app: &App) {
    let area = frame.area();
    if area.width == 0 || area.height == 0 {
        return;
    }
    let theme = Theme::new(app.ascii);
    frame.render_widget(Block::default().style(theme.base()), area);
    let width = if area.width < 50 { area.width } else { 64 };
    let height = if area.height < 10 { area.height } else { 11 };
    let rect = modal_rect(area, width, height);
    frame.render_widget(Clear, rect);
    let inner_w = usize::from(rect.width.saturating_sub(4)).max(1);
    let lines = vec![
        Line::from(Span::styled(
            "K A I R O S",
            Style::new()
                .fg(crate::theme::ACCENT_CYAN)
                .add_modifier(ratatui::style::Modifier::BOLD),
        )),
        Line::from(Span::styled("Operator console", theme.secondary())),
        Line::from(""),
        Line::from(Span::styled(
            truncate_to(&format!("API: {}", app.api_url), inner_w, app.ascii),
            theme.panel_muted(),
        )),
        Line::from(Span::styled(
            "Connecting; live state is loaded from the API",
            theme.panel_muted(),
        )),
        Line::from(""),
        Line::from(Span::styled("Press any key to skip", theme.accent())),
    ];
    let block = Block::default()
        .borders(Borders::ALL)
        .border_set(theme.glyphs.border())
        .border_style(theme.border_focused())
        .style(theme.panel());
    frame.render_widget(
        Paragraph::new(lines)
            .style(theme.panel())
            .alignment(Alignment::Center)
            .block(block),
        rect,
    );
}

// ------------------------------------------------------------------ shell

fn render_shell(frame: &mut Frame, area: Rect, app: &mut App, theme: &Theme, bp: Breakpoint) {
    frame.render_widget(Block::default().style(theme.base()), area);

    let header_h = if matches!(bp, Breakpoint::Tiny | Breakpoint::Compact) {
        1
    } else {
        2
    }
    .min(area.height);
    let footer_h = if bp.is_tiny() { 1 } else { 2 }.min(area.height.saturating_sub(header_h));
    let tabs_h = 1u16.min(
        area.height
            .saturating_sub(header_h)
            .saturating_sub(footer_h),
    );
    let content_h = area
        .height
        .saturating_sub(header_h)
        .saturating_sub(tabs_h)
        .saturating_sub(footer_h);

    let header_rect = Rect::new(area.x, area.y, area.width, header_h);
    let tabs_rect = Rect::new(area.x, area.y.saturating_add(header_h), area.width, tabs_h);
    let content_rect = Rect::new(
        area.x,
        area.y.saturating_add(header_h).saturating_add(tabs_h),
        area.width,
        content_h,
    );
    let footer_rect = Rect::new(
        area.x,
        content_rect.y.saturating_add(content_h),
        area.width,
        footer_h,
    );

    if header_rect.height > 0 {
        render_header(frame, header_rect, app, theme, bp);
    }
    if tabs_rect.height > 0 {
        render_tabs(frame, tabs_rect, app, theme, bp);
    }
    if content_rect.height > 0 && content_rect.width > 0 {
        screens::render_screen(frame, content_rect, app, theme, bp);
        render_toasts(frame, content_rect, app, theme);
    }
    if footer_rect.height > 0 {
        render_footer(frame, footer_rect, app, theme, bp);
    }
}

fn render_header(frame: &mut Frame, rect: Rect, app: &App, theme: &Theme, bp: Breakpoint) {
    let (status_text, status_style) = api_status(app, theme);
    let mut lines: Vec<Line<'static>> = Vec::new();
    if bp.is_tiny() {
        let text = format!("KAIROS | {} | {}", app.tab.title(), status_text);
        lines.push(Line::from(vec![Span::styled(
            truncate_to(&text, usize::from(rect.width), app.ascii),
            Style::new().fg(crate::theme::TEXT_PRIMARY).bg(BG_ELEVATED),
        )]));
    } else {
        let mut header_spans = vec![
            Span::styled(
                " KAIROS",
                Style::new()
                    .fg(crate::theme::ACCENT_CYAN)
                    .add_modifier(ratatui::style::Modifier::BOLD),
            ),
            Span::styled(" // operator console  ", theme.panel_muted()),
        ];
        if !matches!(bp, Breakpoint::Compact) {
            header_spans.push(Span::styled(
                format!("{}  ", app.tab.title()),
                theme.header(),
            ));
        }
        header_spans.push(Span::styled(format!("{}  ", status_text), status_style));
        lines.push(Line::from(header_spans));
        if rect.height >= 2 {
            let selected = match app.selected_assessment.as_deref() {
                Some(id) => {
                    let name = app.selected_name();
                    let state = app
                        .selected_summary()
                        .map(|summary| summary.assessment.state.clone())
                        .or_else(|| {
                            app.detail_for_selected()
                                .map(|detail| detail.assessment.state.clone())
                        })
                        .unwrap_or_default();
                    if state.is_empty() {
                        format!("Selected: {name} ({id})")
                    } else {
                        format!("Selected: {name} ({id}) [{state}]")
                    }
                }
                None => "Selected: none".to_string(),
            };
            let media = format!("API {}{}", truncate_to(&app.api_url, 44, app.ascii), "  ");
            let text = format!(" {media}| {selected}");
            lines.push(Line::from(Span::styled(
                truncate_to(&clean_line(&text), usize::from(rect.width), app.ascii),
                theme.secondary().bg(BG_ELEVATED),
            )));
        }
    }
    frame.render_widget(
        Paragraph::new(lines).style(Style::new().bg(BG_ELEVATED)),
        rect,
    );
}

fn api_status(app: &App, theme: &Theme) -> (String, Style) {
    let health = &app.dashboard.health;
    if let Some(data) = &health.data {
        let status = clean_line(&data.status).to_ascii_uppercase();
        if health.error.is_some() {
            (format!("API {status} (refresh failed)"), theme.warning())
        } else {
            let text = format!("API {status}");
            let style = state_style(theme, &data.status);
            (text, style)
        }
    } else if let Some(error) = &health.error {
        (
            format!("API UNAVAILABLE: {}", truncate_to(error, 48, app.ascii)),
            theme.danger(),
        )
    } else if health.loading {
        let spinner = theme.glyphs.spinner((app.tick % 4) as usize);
        (format!("{spinner} CONNECTING"), theme.accent())
    } else {
        ("API NOT LOADED".to_string(), theme.muted())
    }
}

fn tab_short(tab: Tab) -> &'static str {
    match tab {
        Tab::Dashboard => "Dash",
        Tab::Assessments => "Assess",
        Tab::Detail => "Detail",
        Tab::Findings => "Find",
        Tab::Evidence => "Evid",
        Tab::Events => "Events",
        Tab::Proxy => "Proxy",
        Tab::Reports => "Reports",
        Tab::Audit => "Audit",
        Tab::Providers => "Prov",
        Tab::Gateway => "GW",
        Tab::Settings => "Config",
        Tab::Help => "Help",
    }
}

fn render_tabs(frame: &mut Frame, rect: Rect, app: &App, theme: &Theme, bp: Breakpoint) {
    let width = usize::from(rect.width);
    let active = app.tab;
    let line = if bp.is_tiny() {
        let text = format!(
            " [{}] {}  ({}/{}) ",
            active.key_hint(),
            active.title(),
            active.index() + 1,
            TAB_COUNT
        );
        Line::from(Span::styled(
            truncate_to(&text, width, app.ascii),
            theme.tab_active(),
        ))
    } else {
        let full = matches!(bp, Breakpoint::Wide);
        let items: Vec<(String, Style)> = Tab::ALL
            .iter()
            .map(|tab| {
                let label = if full { tab.title() } else { tab_short(*tab) };
                let text = format!("{}:{}", tab.key_hint(), label);
                let style = if *tab == active {
                    theme.tab_active()
                } else {
                    theme.tab_inactive()
                };
                (text, style)
            })
            .collect();
        let widths: Vec<usize> = items
            .iter()
            .map(|(text, _)| display_width(text) + 2)
            .collect();
        let total: usize = widths.iter().sum::<usize>() + items.len();
        let spans: Vec<Span<'static>> = if total <= width {
            items
                .iter()
                .map(|(text, style)| Span::styled(format!(" {text} "), *style))
                .collect()
        } else {
            let active_idx = active.index();
            let active_w = widths.get(active_idx).copied().unwrap_or(0);
            let mut start = active_idx;
            let mut end = active_idx;
            let mut used = active_w;
            let budget = width.saturating_sub(4);
            loop {
                let can_left = start > 0
                    && used
                        .saturating_add(widths.get(start - 1).copied().unwrap_or(0))
                        .saturating_add(1)
                        <= budget;
                let can_right = end + 1 < items.len()
                    && used
                        .saturating_add(widths.get(end + 1).copied().unwrap_or(0))
                        .saturating_add(1)
                        <= budget;
                if can_left {
                    start -= 1;
                    used = used
                        .saturating_add(widths.get(start).copied().unwrap_or(0))
                        .saturating_add(1);
                }
                if can_right {
                    end += 1;
                    used = used
                        .saturating_add(widths.get(end).copied().unwrap_or(0))
                        .saturating_add(1);
                }
                if !can_left && !can_right {
                    break;
                }
            }
            let mut out = Vec::new();
            if start > 0 {
                out.push(Span::styled("<", theme.muted()));
            }
            for (index, (text, style)) in items.iter().enumerate() {
                if index >= start && index <= end {
                    out.push(Span::styled(format!(" {text} "), *style));
                }
            }
            if end + 1 < items.len() {
                out.push(Span::styled(">", theme.muted()));
            }
            out
        };
        Line::from(spans)
    };
    frame.render_widget(
        Paragraph::new(line).style(Style::new().bg(BG_ELEVATED)),
        rect,
    );
}

fn tab_hints(tab: Tab, tiny: bool) -> &'static str {
    match (tab, tiny) {
        (Tab::Dashboard, true) => "2 assessments  r refresh  ? help",
        (Tab::Dashboard, false) => {
            "Dashboard: read-only health/readiness/summary   r refresh   ? help"
        }
        (Tab::Assessments, true) => "Enter open  n new  / search  ? help",
        (Tab::Assessments, false) => {
            "Enter open   n new   s start   p pause   u resume   c cancel   x revoke   k policy   f filter   / search"
        }
        (Tab::Detail, true) => "[ ] section  e scope  k policy  ? help",
        (Tab::Detail, false) => {
            "[/] section   e edit scope   k policy check   s start   p pause   u resume   c cancel   x revoke   j/k scroll"
        }
        (Tab::Findings, true) => "Enter replay  f severity  / search  ? help",
        (Tab::Findings, false) => {
            "Enter replay & details   f severity filter   / search   j/k select"
        }
        (Tab::Evidence, true) => "Enter evidence  / search  ? help",
        (Tab::Evidence, false) => "Enter verified evidence view   / search   j/k select",
        (Tab::Events, true) => "L live  c category  Enter  ? help",
        (Tab::Events, false) => {
            "L toggle live stream   c category filter   Enter payload   / search   j/k select"
        }
        (Tab::Proxy, true) => "Enter detail  f decision  [ ] page  ? help",
        (Tab::Proxy, false) => {
            "Enter exchange detail   f decision filter   a scope this/all   [/] page   / search (Enter applies)"
        }
        (Tab::Reports, true) => "g generate  [ ] pane  Enter  ? help",
        (Tab::Reports, false) => {
            "g generate report   [/] switch findings/artifacts pane   Enter replay/preview   j/k select"
        }
        (Tab::Audit, true) => "v verify  Enter detail  / search  ? help",
        (Tab::Audit, false) => {
            "v verify hash chain   Enter full audit event   / search   j/k select"
        }
        (Tab::Gateway, true) => "v verify  Enter event  / search  ? help",
        (Tab::Gateway, false) => {
            "v verify hash chain   Enter full audit event   / search   j/k select"
        }
        (Tab::Providers, true) => "n add  e edit  t test  ? help",
        (Tab::Providers, false) => {
            "n add   e edit   d delete   t test   D discover models   Space toggle enabled   Enter set default"
        }
        (Tab::Settings, true) => "a ascii  r refresh  ? help",
        (Tab::Settings, false) => {
            "a toggle ASCII glyphs for this session   r refresh health/readiness   config is read-only here"
        }
        (Tab::Help, true) => "j/k scroll  Esc close  q quit",
        (Tab::Help, false) => "j/k/PgUp/PgDn scroll   ? opens this page   q quit",
    }
}

fn render_footer(frame: &mut Frame, rect: Rect, app: &App, theme: &Theme, bp: Breakpoint) {
    let width = usize::from(rect.width);
    let mut lines: Vec<Line<'static>> = Vec::new();
    if let Some(target) = app.search {
        let input = app.search_input(target);
        let prompt = if target == SearchTarget::Proxy {
            format!("/{} (Enter applies): ", target.label())
        } else {
            format!("/{}: ", target.label())
        };
        let hint = if bp.is_tiny() {
            ""
        } else if target == SearchTarget::Proxy {
            "  Enter apply   Esc clear   type to edit"
        } else {
            "  Enter keep filter   Esc clear filter"
        };
        let available = width.saturating_sub(display_width(&prompt) + display_width(hint));
        let (before, cursor, after) = input.visible_parts(available);
        let mut spans = vec![Span::styled(
            truncate_to(&prompt, width, app.ascii),
            Style::new().fg(crate::theme::ACCENT_CYAN).bg(BG_ELEVATED),
        )];
        spans.push(Span::styled(
            before,
            Style::new().fg(crate::theme::TEXT_PRIMARY).bg(BG_ELEVATED),
        ));
        spans.push(Span::styled(cursor, theme.tab_active()));
        spans.push(Span::styled(
            after,
            Style::new().fg(crate::theme::TEXT_PRIMARY).bg(BG_ELEVATED),
        ));
        spans.push(Span::styled(hint, theme.footer()));
        lines.push(Line::from(spans));
        if rect.height >= 2 {
            lines.push(Line::from(Span::styled(
                truncate_to(
                    " Esc: clear and close search   Enter: close search (proxy applies server-side)",
                    width,
                    app.ascii,
                ),
                theme.footer(),
            )));
        }
    } else {
        let context = tab_hints(app.tab, bp.is_tiny());
        lines.push(Line::from(Span::styled(
            truncate_to(&format!(" {context}"), width, app.ascii),
            theme.footer(),
        )));
        if rect.height >= 2 {
            let global = truncate_to(
                "1-9,0 tabs  g gateway  , settings  ? help  Tab/Left/Right switch  / search  r refresh  ! notifications  q quit",
                width.saturating_sub(1),
                app.ascii,
            );
            lines.push(Line::from(Span::styled(
                format!(" {global}"),
                theme.footer(),
            )));
        }
    }
    frame.render_widget(
        Paragraph::new(lines).style(Style::new().bg(BG_ELEVATED)),
        rect,
    );
}

fn render_toasts(frame: &mut Frame, content: Rect, app: &App, _theme: &Theme) {
    if app.toasts.is_empty() || content.width == 0 || content.height == 0 {
        return;
    }
    let max_rows = usize::from(content.height);
    let count = app.toasts.len().min(5).min(max_rows);
    if count == 0 {
        return;
    }
    let width = content.width.clamp(1, 76);
    let height = count as u16;
    let x = content
        .x
        .saturating_add(content.width.saturating_sub(width));
    let y = content
        .y
        .saturating_add(content.height.saturating_sub(height));
    let rect = Rect::new(x, y, width, height);
    frame.render_widget(Clear, rect);
    let start = app.toasts.len().saturating_sub(count);
    for (row, toast) in app.toasts.iter().skip(start).take(count).enumerate() {
        let (label, style) = match toast.level {
            ToastLevel::Info => ("INFO", Style::new().fg(crate::theme::ACCENT_CYAN)),
            ToastLevel::Success => ("OK", Style::new().fg(crate::theme::COLOR_SUCCESS)),
            ToastLevel::Warning => ("WARN", Style::new().fg(crate::theme::COLOR_WARNING)),
            ToastLevel::Error => ("ERROR", Style::new().fg(crate::theme::COLOR_DANGER)),
        };
        let text = truncate_to(
            &format!(" {label}: {}", toast.message),
            usize::from(width),
            app.ascii,
        );
        let line = Line::from(Span::styled(
            format!("{:<width$}", text, width = usize::from(width)),
            style.bg(BG_ELEVATED),
        ));
        let row_y = y.saturating_add(row as u16);
        if row_y < content.y.saturating_add(content.height) {
            frame.render_widget(
                Paragraph::new(line).style(style.bg(BG_ELEVATED)),
                Rect::new(x, row_y, width, 1),
            );
        }
    }
}

// ------------------------------------------------------------------ shared helpers

/// Modal rect with screen-edge margins when the terminal is large enough.
pub(super) fn modal_rect_for(area: Rect, desired_width: u16, desired_height: u16) -> Rect {
    let margin_w = if area.width >= 50 { 6 } else { 0 };
    let margin_h = if area.height >= 20 { 4 } else { 0 };
    let max_w = area
        .width
        .saturating_sub(margin_w)
        .max(1)
        .min(area.width.max(1));
    let max_h = area
        .height
        .saturating_sub(margin_h)
        .max(1)
        .min(area.height.max(1));
    modal_rect(area, desired_width.min(max_w), desired_height.min(max_h))
}

pub(super) fn block(theme: &Theme, title: &str, focused: bool) -> Block<'static> {
    let border_style = if focused {
        theme.border_focused()
    } else {
        theme.border()
    };
    Block::default()
        .borders(Borders::ALL)
        .border_set(theme.glyphs.border())
        .border_style(border_style)
        .style(theme.panel())
        .title(Span::styled(format!(" {title} "), theme.title()))
}

pub(super) fn render_panel(
    frame: &mut Frame,
    area: Rect,
    theme: &Theme,
    title: &str,
    lines: Vec<Line<'static>>,
    focused: bool,
) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let block = block(theme, title, focused);
    frame.render_widget(
        Paragraph::new(lines).style(theme.panel()).block(block),
        area,
    );
}

pub(super) fn inner_size(area: Rect) -> (usize, usize) {
    (
        usize::from(area.width.saturating_sub(2)),
        usize::from(area.height.saturating_sub(2)),
    )
}

pub(super) fn safe_line(text: impl Into<String>, style: Style) -> Line<'static> {
    Line::from(Span::styled(clean_line(&text.into()), style))
}

pub(super) fn push_wrapped(
    lines: &mut Vec<Line<'static>>,
    _theme: &Theme,
    text: &str,
    width: usize,
    style: Style,
) {
    for part in wrap_text(text, width.max(1)) {
        lines.push(Line::from(Span::styled(clean_line(&part), style)));
    }
}

pub(super) fn row_line(
    theme: &Theme,
    selected: bool,
    ascii: bool,
    text: &str,
    width: usize,
) -> Line<'static> {
    let marker = if selected {
        if ascii { ">" } else { "▸" }
    } else {
        " "
    };
    let marker_w = display_width(marker);
    let body_width = width.saturating_sub(marker_w.saturating_add(1));
    let body = truncate_to(&clean_line(text), body_width, ascii);
    let style = if selected {
        theme.selected()
    } else {
        theme.panel()
    };
    Line::from(Span::styled(format!("{marker} {body}"), style))
}

pub(super) fn selected_marker(ascii: bool) -> &'static str {
    if ascii { ">" } else { "▸" }
}
