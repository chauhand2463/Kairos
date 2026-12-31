//! Centralized "Kairos Obsidian" theme, semantic styles, and Unicode/ASCII glyphs.

use ratatui::style::{Color, Modifier, Style};
use ratatui::symbols::border::{self, Set};

pub const BG_CANVAS: Color = Color::Rgb(10, 14, 20);
pub const BG_SURFACE: Color = Color::Rgb(17, 23, 34);
pub const BG_ELEVATED: Color = Color::Rgb(22, 30, 46);
pub const BORDER_SUBTLE: Color = Color::Rgb(37, 48, 70);
pub const ACCENT_CYAN: Color = Color::Rgb(56, 189, 248);
pub const ACCENT_INDIGO: Color = Color::Rgb(129, 140, 248);
pub const ACCENT_TEAL: Color = Color::Rgb(45, 212, 191);
pub const COLOR_SUCCESS: Color = Color::Rgb(52, 211, 153);
pub const COLOR_WARNING: Color = Color::Rgb(251, 191, 36);
pub const COLOR_DANGER: Color = Color::Rgb(251, 113, 133);
pub const TEXT_PRIMARY: Color = Color::Rgb(238, 242, 246);
pub const TEXT_SECONDARY: Color = Color::Rgb(148, 163, 184);
pub const TEXT_MUTED: Color = Color::Rgb(100, 116, 139);

/// Pure-ASCII border set (ratatui's "plain" border is still box-drawing Unicode).
pub const ASCII_BORDER: Set = Set {
    top_left: "+",
    top_right: "+",
    bottom_left: "+",
    bottom_right: "+",
    vertical_left: "|",
    vertical_right: "|",
    horizontal_top: "-",
    horizontal_bottom: "-",
};

/// Glyphs used across widgets. Every symbol has an ASCII fallback.
#[derive(Debug, Clone, Copy)]
pub struct Glyphs {
    pub ascii: bool,
}

impl Glyphs {
    pub const fn new(ascii: bool) -> Self {
        Self { ascii }
    }

    pub const fn bullet(self) -> &'static str {
        if self.ascii { "*" } else { "●" }
    }

    pub const fn ok(self) -> &'static str {
        if self.ascii { "OK" } else { "✓" }
    }

    pub const fn fail(self) -> &'static str {
        if self.ascii { "X" } else { "✗" }
    }

    pub const fn warn(self) -> &'static str {
        if self.ascii { "!" } else { "▲" }
    }

    pub const fn arrow(self) -> &'static str {
        if self.ascii { "->" } else { "→" }
    }

    pub const fn sep(self) -> &'static str {
        if self.ascii { "|" } else { "│" }
    }

    pub const fn live(self) -> &'static str {
        if self.ascii { "LIVE" } else { "● LIVE" }
    }

    pub const fn border(self) -> Set {
        if self.ascii {
            ASCII_BORDER
        } else {
            border::ROUNDED
        }
    }

    pub const fn spinner(self, frame: usize) -> &'static str {
        let index = frame % 4;
        if self.ascii {
            match index {
                0 => "|",
                1 => "/",
                2 => "-",
                _ => "\\",
            }
        } else {
            match index {
                0 => "◐",
                1 => "◓",
                2 => "◑",
                _ => "◒",
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Theme {
    pub glyphs: Glyphs,
}

impl Theme {
    pub const fn new(ascii: bool) -> Self {
        Self {
            glyphs: Glyphs::new(ascii),
        }
    }

    pub const fn base(&self) -> Style {
        Style::new().fg(TEXT_PRIMARY).bg(BG_CANVAS)
    }

    pub const fn surface(&self) -> Style {
        Style::new().fg(TEXT_PRIMARY).bg(BG_SURFACE)
    }

    pub const fn elevated(&self) -> Style {
        Style::new().fg(TEXT_PRIMARY).bg(BG_ELEVATED)
    }

    pub const fn text(&self) -> Style {
        Style::new().fg(TEXT_PRIMARY).bg(BG_CANVAS)
    }

    pub const fn secondary(&self) -> Style {
        Style::new().fg(TEXT_SECONDARY).bg(BG_CANVAS)
    }

    pub const fn muted(&self) -> Style {
        Style::new().fg(TEXT_MUTED).bg(BG_CANVAS)
    }

    pub const fn accent(&self) -> Style {
        Style::new().fg(ACCENT_CYAN)
    }

    pub const fn teal(&self) -> Style {
        Style::new().fg(ACCENT_TEAL)
    }

    pub const fn indigo(&self) -> Style {
        Style::new().fg(ACCENT_INDIGO)
    }

    pub const fn success(&self) -> Style {
        Style::new().fg(COLOR_SUCCESS)
    }

    pub const fn warning(&self) -> Style {
        Style::new().fg(COLOR_WARNING)
    }

    pub const fn danger(&self) -> Style {
        Style::new().fg(COLOR_DANGER)
    }

    pub const fn border(&self) -> Style {
        Style::new().fg(BORDER_SUBTLE).bg(BG_SURFACE)
    }

    pub const fn border_focused(&self) -> Style {
        Style::new().fg(ACCENT_CYAN).bg(BG_SURFACE)
    }

    pub const fn panel(&self) -> Style {
        Style::new().fg(TEXT_PRIMARY).bg(BG_SURFACE)
    }

    pub const fn panel_muted(&self) -> Style {
        Style::new().fg(TEXT_SECONDARY).bg(BG_SURFACE)
    }

    pub const fn header(&self) -> Style {
        Style::new()
            .fg(TEXT_PRIMARY)
            .bg(BG_ELEVATED)
            .add_modifier(Modifier::BOLD)
    }

    pub const fn title(&self) -> Style {
        Style::new()
            .fg(ACCENT_CYAN)
            .bg(BG_SURFACE)
            .add_modifier(Modifier::BOLD)
    }

    pub const fn tab_active(&self) -> Style {
        Style::new()
            .fg(BG_CANVAS)
            .bg(ACCENT_CYAN)
            .add_modifier(Modifier::BOLD)
    }

    pub const fn tab_inactive(&self) -> Style {
        Style::new().fg(TEXT_SECONDARY).bg(BG_ELEVATED)
    }

    pub const fn selected(&self) -> Style {
        Style::new()
            .fg(TEXT_PRIMARY)
            .bg(BG_ELEVATED)
            .add_modifier(Modifier::BOLD)
    }

    pub const fn table_header(&self) -> Style {
        Style::new()
            .fg(ACCENT_INDIGO)
            .bg(BG_ELEVATED)
            .add_modifier(Modifier::BOLD)
    }

    pub const fn footer(&self) -> Style {
        Style::new().fg(TEXT_SECONDARY).bg(BG_ELEVATED)
    }

    pub const fn key(&self) -> Style {
        Style::new()
            .fg(ACCENT_CYAN)
            .bg(BG_ELEVATED)
            .add_modifier(Modifier::BOLD)
    }

    pub const fn overlay(&self) -> Style {
        Style::new().fg(TEXT_PRIMARY).bg(BG_ELEVATED)
    }

    pub const fn input(&self) -> Style {
        Style::new().fg(TEXT_PRIMARY).bg(BG_CANVAS)
    }

    pub const fn input_focused(&self) -> Style {
        Style::new()
            .fg(TEXT_PRIMARY)
            .bg(BG_CANVAS)
            .add_modifier(Modifier::BOLD)
    }

    pub const fn error_banner(&self) -> Style {
        Style::new()
            .fg(COLOR_DANGER)
            .bg(BG_SURFACE)
            .add_modifier(Modifier::BOLD)
    }

    pub const fn success_banner(&self) -> Style {
        Style::new()
            .fg(COLOR_SUCCESS)
            .bg(BG_SURFACE)
            .add_modifier(Modifier::BOLD)
    }

    pub const fn warning_banner(&self) -> Style {
        Style::new()
            .fg(COLOR_WARNING)
            .bg(BG_SURFACE)
            .add_modifier(Modifier::BOLD)
    }
}

/// Style for an assessment, task, execution, auth or mapping state string.
pub fn state_style(theme: &Theme, state: &str) -> Style {
    let upper = state.to_ascii_uppercase();
    let has = |needle: &str| upper.contains(needle);
    if has("LIMITATION") || has("PARTIAL") || has("BLOCKED") || has("PAUSED") || has("PAUSING") {
        theme.warning()
    } else if has("FAIL") || has("CANCEL") || has("REVOK") || has("ERROR") || has("DENY") {
        theme.danger()
    } else if has("COMPLETE") || has("SUCCEED") || has("ALLOW") || has("READY") || has("PASS") {
        theme.success()
    } else if has("RUNNING")
        || has("ACTIVE")
        || has("START")
        || has("EXECUTING")
        || has("CLAIMED")
        || has("QUEUED")
        || has("PENDING")
        || has("CREATED")
        || has("AUTH")
    {
        theme.accent()
    } else {
        theme.muted()
    }
}

pub fn decision_style(theme: &Theme, decision: &str) -> Style {
    match decision.to_ascii_uppercase().as_str() {
        "ALLOW" => theme.success(),
        "DENY" | "BLOCK" | "BLOCKED" => theme.danger(),
        "NEEDS_APPROVAL" => theme.warning(),
        _ => theme.muted(),
    }
}

pub fn severity_style(theme: &Theme, rating: &str) -> Style {
    match rating.to_ascii_uppercase().as_str() {
        "CRITICAL" | "HIGH" => theme.danger(),
        "MEDIUM" => theme.warning(),
        "LOW" => theme.accent(),
        _ => theme.muted(),
    }
}

pub fn confidence_style(theme: &Theme, status: &str) -> Style {
    match status.to_ascii_uppercase().as_str() {
        "CONFIRMED" => theme.success(),
        "PROBABLE" => theme.accent(),
        "SUSPECTED" => theme.warning(),
        _ => theme.muted(),
    }
}

pub fn bool_style(theme: &Theme, value: bool) -> Style {
    if value {
        theme.success()
    } else {
        theme.danger()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glyphs_have_ascii_fallbacks() {
        let unicode = Glyphs::new(false);
        let ascii = Glyphs::new(true);
        assert_eq!(unicode.border(), border::ROUNDED);
        assert_eq!(ascii.border(), ASCII_BORDER);
        assert!(ASCII_BORDER.top_left.is_ascii() && ASCII_BORDER.horizontal_top.is_ascii());
        for glyph in [
            unicode.bullet(),
            unicode.ok(),
            unicode.fail(),
            unicode.warn(),
            unicode.arrow(),
            unicode.sep(),
        ] {
            assert!(!glyph.is_empty());
            assert!(glyph.is_ascii() || !glyph.is_empty());
        }
        for frame in 0..4 {
            assert!(ascii.spinner(frame).is_ascii());
            assert!(!unicode.spinner(frame).is_empty());
        }
        assert!(ascii.ok().is_ascii() && ascii.fail().is_ascii() && ascii.warn().is_ascii());
    }

    #[test]
    fn state_styles_distinguish_incomplete_from_clean() {
        let theme = Theme::new(false);
        assert_eq!(state_style(&theme, "COMPLETED").fg, Some(COLOR_SUCCESS));
        assert_eq!(
            state_style(&theme, "COMPLETED_WITH_LIMITATIONS").fg,
            Some(COLOR_WARNING)
        );
        assert_eq!(
            state_style(&theme, "PARTIAL_FAILURE").fg,
            Some(COLOR_WARNING)
        );
        assert_eq!(state_style(&theme, "FAILED").fg, Some(COLOR_DANGER));
        assert_eq!(state_style(&theme, "CANCELLED").fg, Some(COLOR_DANGER));
        assert_eq!(state_style(&theme, "REVOKED").fg, Some(COLOR_DANGER));
        assert_eq!(state_style(&theme, "RUNNING").fg, Some(ACCENT_CYAN));
        assert_eq!(state_style(&theme, "PAUSED").fg, Some(COLOR_WARNING));
    }

    #[test]
    fn semantic_mappings_are_consistent() {
        let theme = Theme::new(true);
        assert_eq!(decision_style(&theme, "ALLOW").fg, Some(COLOR_SUCCESS));
        assert_eq!(decision_style(&theme, "DENY").fg, Some(COLOR_DANGER));
        assert_eq!(
            decision_style(&theme, "NEEDS_APPROVAL").fg,
            Some(COLOR_WARNING)
        );
        assert_eq!(severity_style(&theme, "HIGH").fg, Some(COLOR_DANGER));
        assert_eq!(severity_style(&theme, "MEDIUM").fg, Some(COLOR_WARNING));
        assert_eq!(severity_style(&theme, "LOW").fg, Some(ACCENT_CYAN));
        assert_eq!(
            confidence_style(&theme, "CONFIRMED").fg,
            Some(COLOR_SUCCESS)
        );
        assert_eq!(
            confidence_style(&theme, "INCONCLUSIVE").fg,
            Some(TEXT_MUTED)
        );
    }
}
