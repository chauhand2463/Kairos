//! Safe text handling and small render helpers shared by every screen.

use ratatui::layout::Rect;
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

/// Remove terminal control characters and bidi overrides from untrusted text.
pub fn clean_line(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\t' => out.push(' '),
            '\n' | '\r' => out.push(' '),
            c if c.is_control() => {}
            '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}' => {}
            c => out.push(c),
        }
    }
    out
}

/// Sanitize a multi-line untrusted text block into displayable lines.
pub fn sanitize_block(input: &str) -> Vec<String> {
    let mut lines = Vec::new();
    for raw in input.replace("\r\n", "\n").replace('\r', "\n").split('\n') {
        lines.push(clean_line(raw));
    }
    lines
}

pub fn display_width(text: &str) -> usize {
    UnicodeWidthStr::width(text)
}

/// Take a prefix that fits `max_width` display columns. Returns (prefix, width).
pub fn take_width(text: &str, max_width: usize) -> (String, usize) {
    let mut out = String::new();
    let mut used = 0usize;
    for ch in text.chars() {
        let cw = UnicodeWidthChar::width(ch).unwrap_or(0);
        if used + cw > max_width {
            break;
        }
        out.push(ch);
        used += cw;
    }
    (out, used)
}

/// Truncate cleaned text to `max_width` columns, appending the theme ellipsis.
pub fn truncate_to(text: &str, max_width: usize, ascii: bool) -> String {
    let cleaned = clean_line(text);
    if max_width == 0 {
        return String::new();
    }
    if display_width(&cleaned) <= max_width {
        return cleaned;
    }
    let ellipsis = if ascii { "..." } else { "…" };
    let ellipsis_width = display_width(ellipsis);
    if max_width <= ellipsis_width {
        let (prefix, _) = take_width(&cleaned, max_width);
        return prefix;
    }
    let (mut prefix, _) = take_width(&cleaned, max_width - ellipsis_width);
    // Avoid trailing whitespace before the ellipsis.
    while prefix.ends_with(' ') {
        prefix.pop();
    }
    prefix.push_str(ellipsis);
    prefix
}

/// Pad/truncate a cell to exactly `width` columns.
pub fn fit_cell(text: &str, width: usize, ascii: bool) -> String {
    let mut cell = truncate_to(text, width, ascii);
    let used = display_width(&cell);
    if used < width {
        cell.push_str(&" ".repeat(width - used));
    }
    cell
}

/// Wrap text to `width` columns. Long words are hard-split; `\n` starts a new line.
pub fn wrap_text(text: &str, width: usize) -> Vec<String> {
    if width == 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    for raw in text.replace("\r\n", "\n").replace('\r', "\n").split('\n') {
        let line = clean_line(raw);
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            out.push(String::new());
            continue;
        }
        let mut current = String::new();
        let mut current_w = 0usize;
        for word in trimmed.split(' ') {
            if word.is_empty() {
                continue;
            }
            let mut parts: Vec<(String, usize)> = Vec::new();
            let mut chunk = String::new();
            let mut chunk_w = 0usize;
            for ch in word.chars() {
                let cw = UnicodeWidthChar::width(ch).unwrap_or(0);
                if chunk_w + cw > width && !chunk.is_empty() {
                    parts.push((std::mem::take(&mut chunk), chunk_w));
                    chunk_w = 0;
                }
                chunk.push(ch);
                chunk_w += cw;
            }
            if !chunk.is_empty() {
                parts.push((chunk, chunk_w));
            }
            for (part, part_w) in parts {
                if current.is_empty() {
                    current = part;
                    current_w = part_w;
                } else if current_w + 1 + part_w <= width {
                    current.push(' ');
                    current.push_str(&part);
                    current_w += 1 + part_w;
                } else {
                    out.push(std::mem::take(&mut current));
                    current = part;
                    current_w = part_w;
                }
                if current_w > width {
                    out.push(std::mem::take(&mut current));
                    current_w = 0;
                }
            }
        }
        if !current.is_empty() {
            out.push(current);
        }
    }
    out
}

/// Adjust a list window start so `selected` stays visible in `height` rows.
pub fn window_start(selected: usize, current_start: usize, height: usize, len: usize) -> usize {
    if height == 0 || len == 0 {
        return 0;
    }
    let max_start = len.saturating_sub(height);
    let mut start = current_start.min(max_start);
    if selected < start {
        start = selected;
    } else if selected >= start.saturating_add(height) {
        start = selected.saturating_add(1).saturating_sub(height);
    }
    start.min(max_start)
}

/// The visible slice bounds `[start, end)` for a virtualized list.
pub fn window_bounds(
    selected: usize,
    current_start: usize,
    height: usize,
    len: usize,
) -> (usize, usize) {
    let start = window_start(selected, current_start, height, len);
    let end = start.saturating_add(height).min(len);
    (start, end)
}

/// Single-line scroll offset ensuring `selected` line is within `height`.
pub fn scroll_for(selected: usize, height: usize, len: usize) -> usize {
    if height == 0 || selected < height {
        0
    } else {
        selected
            .saturating_add(1)
            .saturating_sub(height)
            .min(len.saturating_sub(height))
    }
}

/// Text progress bar, e.g. `█████░░░░░ 50%`.
pub fn progress_bar(ratio: f64, width: usize, ascii: bool) -> String {
    if width == 0 {
        return String::new();
    }
    let clamped = if ratio.is_finite() {
        ratio.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let filled = ((clamped * width as f64).round() as usize).min(width);
    let full = if ascii { '#' } else { '█' };
    let empty = if ascii { '-' } else { '░' };
    let mut bar = String::with_capacity(width);
    for index in 0..width {
        bar.push(if index < filled { full } else { empty });
    }
    bar
}

/// Center a modal of desired size inside `area`, clamped to at least 1x1.
pub fn modal_rect(area: Rect, desired_width: u16, desired_height: u16) -> Rect {
    let width = desired_width.min(area.width).max(1).min(area.width.max(1));
    let height = desired_height
        .min(area.height)
        .max(1)
        .min(area.height.max(1));
    let x = area.x + area.width.saturating_sub(width) / 2;
    let y = area.y + area.height.saturating_sub(height) / 2;
    Rect {
        x,
        y,
        width: width.min(area.width),
        height: height.min(area.height),
    }
}

/// Format a ratio as `used/max (NN%)` using safe division.
pub fn budget_text(used: u64, max: u64) -> String {
    let ratio = if max == 0 {
        0.0
    } else {
        used as f64 / max as f64
    };
    format!("{used}/{max} ({:.0}%)", (ratio * 100.0).clamp(0.0, 999.0))
}

/// Safe ratio helper; returns 0 for zero/negative limits.
pub fn ratio(used: u64, max: u64) -> f64 {
    if max == 0 {
        0.0
    } else {
        used as f64 / max as f64
    }
}

/// Clamp a scroll offset so a block of `len` wrapped lines fills `height`.
pub fn clamp_scroll(scroll: usize, len: usize, height: usize) -> usize {
    scroll.min(len.saturating_sub(height))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_line_strips_escape_and_bidi() {
        let dirty = "hello\u{1b}[31mred\u{202e}evil\u{7}\tend";
        let clean = clean_line(dirty);
        assert!(!clean.contains('\u{1b}'));
        assert!(!clean.contains('\u{202e}'));
        assert!(!clean.contains('\u{7}'));
        assert!(clean.contains("hello"));
        assert!(clean.contains("end"));
    }

    #[test]
    fn truncate_respects_display_width_and_ascii_fallback() {
        assert_eq!(truncate_to("short", 10, false), "short");
        assert_eq!(truncate_to("abcdef", 4, false), "abc…");
        assert_eq!(truncate_to("abcdef", 4, true), "a...");
        assert_eq!(truncate_to("abcdef", 0, false), "");
        assert_eq!(truncate_to("abcdef", 2, false), "a…");
        assert_eq!(truncate_to("abcdef", 2, true), "ab");
        // Wide characters count as two columns.
        assert_eq!(display_width("世界"), 4);
        assert_eq!(truncate_to("世界人", 5, false), "世界…");
        assert_eq!(fit_cell("ab", 5, false), "ab   ");
    }

    #[test]
    fn truncate_handles_long_text() {
        let long = "x".repeat(10_000);
        let short = truncate_to(&long, 40, false);
        assert_eq!(display_width(&short), 40);
    }

    #[test]
    fn sanitize_block_preserves_lines_and_cleans_each() {
        let lines = sanitize_block("one\u{1b}[0m\r\ntwo\tthree\n");
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0], "one[0m");
        assert_eq!(lines[1], "two three");
        assert_eq!(lines[2], "");
    }

    #[test]
    fn wrap_text_wraps_and_hard_splits() {
        let lines = wrap_text("the quick brown fox", 10);
        assert_eq!(lines, vec!["the quick", "brown fox"]);
        let long = wrap_text("abcdefghijklmnop", 6);
        assert_eq!(long, vec!["abcdef", "ghijkl", "mnop"]);
        let paragraphs = wrap_text("a\n\nb", 5);
        assert_eq!(paragraphs, vec!["a", "", "b"]);
        assert!(wrap_text("x", 0).is_empty());
        let wide = wrap_text("你好世界", 5);
        assert_eq!(wide, vec!["你好", "世界"]);
    }

    #[test]
    fn window_start_keeps_selection_visible() {
        assert_eq!(window_start(0, 0, 10, 100), 0);
        assert_eq!(window_start(15, 0, 10, 100), 6);
        assert_eq!(window_start(5, 20, 10, 100), 5);
        assert_eq!(window_start(99, 0, 10, 100), 90);
        assert_eq!(window_start(50, 0, 10, 5), 0);
        assert_eq!(window_start(0, 0, 0, 100), 0);
        let (start, end) = window_bounds(12, 0, 10, 30);
        assert_eq!((start, end), (3, 13));
    }

    #[test]
    fn scroll_and_clamp_are_bounds_safe() {
        assert_eq!(scroll_for(3, 10, 100), 0);
        assert_eq!(scroll_for(15, 10, 100), 6);
        assert_eq!(scroll_for(15, 0, 10), 0);
        assert_eq!(clamp_scroll(500, 3, 10), 0);
        assert_eq!(clamp_scroll(5, 100, 10), 5);
    }

    #[test]
    fn progress_bar_and_budget() {
        assert_eq!(progress_bar(0.5, 4, false), "██░░");
        assert_eq!(progress_bar(0.5, 4, true), "##--");
        assert_eq!(progress_bar(f64::NAN, 3, true), "---");
        assert_eq!(progress_bar(2.0, 2, true), "##");
        assert_eq!(budget_text(5, 10), "5/10 (50%)");
        assert_eq!(budget_text(5, 0), "5/0 (0%)");
        assert_eq!(ratio(1, 0), 0.0);
    }

    #[test]
    fn modal_rect_clamps_to_tiny_areas() {
        let area = Rect::new(0, 0, 40, 12);
        let rect = modal_rect(area, 70, 30);
        assert_eq!(rect, Rect::new(0, 0, 40, 12));
        let rect = modal_rect(area, 20, 8);
        assert_eq!(rect.width, 20);
        assert_eq!(rect.height, 8);
        assert_eq!(rect.x, 10);
        assert_eq!(rect.y, 2);
        let empty = Rect::new(0, 0, 0, 0);
        assert_eq!(modal_rect(empty, 10, 10).width, 0);
    }
}
