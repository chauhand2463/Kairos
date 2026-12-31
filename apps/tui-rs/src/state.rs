//! UI-independent state primitives: resources, text inputs, forms, toasts.

use std::time::{Duration, Instant};

use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

/// One loaded API resource. Failed refreshes keep the previous data visible.
#[derive(Debug, Clone)]
pub struct Resource<T> {
    pub data: Option<T>,
    pub loading: bool,
    pub error: Option<String>,
    pub loaded_at: Option<Instant>,
    pub last_attempt: Option<Instant>,
}

impl<T> Default for Resource<T> {
    fn default() -> Self {
        Self {
            data: None,
            loading: false,
            error: None,
            loaded_at: None,
            last_attempt: None,
        }
    }
}

impl<T> Resource<T> {
    pub fn begin(&mut self) {
        self.loading = true;
        self.error = None;
        self.last_attempt = Some(Instant::now());
    }

    pub fn succeed(&mut self, data: T) {
        self.data = Some(data);
        self.loading = false;
        self.error = None;
        self.loaded_at = Some(Instant::now());
    }

    pub fn fail(&mut self, error: impl Into<String>) {
        self.loading = false;
        self.error = Some(error.into());
    }

    /// Clear data and error (used when the selected assessment changes).
    pub fn reset(&mut self) {
        self.data = None;
        self.loading = false;
        self.error = None;
        self.loaded_at = None;
        self.last_attempt = None;
    }

    /// True when the last attempt is older than `refresh` (failed attempts count).
    pub fn is_stale(&self, refresh: Duration) -> bool {
        if self.loading {
            return false;
        }
        let last = match (self.loaded_at, self.last_attempt) {
            (Some(loaded), Some(attempt)) => Some(loaded.max(attempt)),
            (loaded, attempt) => loaded.or(attempt),
        };
        match last {
            Some(at) => at.elapsed() >= refresh,
            None => true,
        }
    }

    pub fn error_banner(&self) -> Option<&str> {
        self.error.as_deref()
    }
}

/// Single-line text editing buffer addressed by character index.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TextInput {
    value: String,
    cursor: usize,
}

impl TextInput {
    pub fn new(value: &str) -> Self {
        let value = value.to_string();
        let cursor = value.chars().count();
        Self { value, cursor }
    }

    pub fn value(&self) -> &str {
        &self.value
    }

    pub fn set(&mut self, value: impl Into<String>) {
        self.value = value.into();
        self.cursor = self.value.chars().count();
    }

    pub fn clear(&mut self) {
        self.value.clear();
        self.cursor = 0;
    }

    pub fn cursor(&self) -> usize {
        self.cursor
    }

    fn byte_index(&self) -> usize {
        self.value
            .char_indices()
            .nth(self.cursor)
            .map(|(index, _)| index)
            .unwrap_or(self.value.len())
    }

    pub fn insert_char(&mut self, ch: char) {
        if ch.is_control() {
            return;
        }
        let index = self.byte_index();
        self.value.insert(index, ch);
        self.cursor += 1;
    }

    pub fn insert_str(&mut self, text: &str) {
        for ch in text.chars() {
            self.insert_char(ch);
        }
    }

    pub fn backspace(&mut self) {
        if self.cursor == 0 {
            return;
        }
        if let Some((start, ch)) = self.value.char_indices().nth(self.cursor - 1) {
            self.value.replace_range(start..start + ch.len_utf8(), "");
            self.cursor -= 1;
        }
    }

    pub fn delete(&mut self) {
        if let Some((start, ch)) = self.value.char_indices().nth(self.cursor) {
            self.value.replace_range(start..start + ch.len_utf8(), "");
        }
    }

    pub fn left(&mut self) {
        self.cursor = self.cursor.saturating_sub(1);
    }

    pub fn right(&mut self) {
        let len = self.value.chars().count();
        if self.cursor < len {
            self.cursor += 1;
        }
    }

    pub fn home(&mut self) {
        self.cursor = 0;
    }

    pub fn end(&mut self) {
        self.cursor = self.value.chars().count();
    }

    /// Display slices (before cursor, cursor char, after cursor) fitting `width`
    /// columns, keeping the cursor visible when the value is wider than the field.
    pub fn visible_parts(&self, width: usize) -> (String, String, String) {
        let chars: Vec<char> = self.value.chars().collect();
        let cursor_char = chars.get(self.cursor).copied().unwrap_or(' ');
        let cursor_w = UnicodeWidthChar::width(cursor_char).unwrap_or(1).max(1);
        if width == 0 {
            return (String::new(), String::new(), String::new());
        }
        if width <= cursor_w {
            let shown: String = if cursor_char == ' ' {
                " ".into()
            } else {
                cursor_char.to_string()
            };
            let (clipped, _) = crate::widgets::take_width(&shown, width);
            return (String::new(), clipped, String::new());
        }
        let budget_before = width - cursor_w;
        // Keep the tail of the text before the cursor so the cursor stays visible.
        let mut before_rev: Vec<char> = Vec::new();
        let mut used = 0usize;
        for ch in chars.iter().take(self.cursor).rev() {
            let cw = UnicodeWidthChar::width(*ch).unwrap_or(0);
            if used + cw > budget_before {
                break;
            }
            before_rev.push(*ch);
            used += cw;
        }
        let before: String = before_rev.into_iter().rev().collect();
        let mut after = String::new();
        let mut after_w = 0usize;
        for ch in chars.iter().skip(self.cursor.saturating_add(1)) {
            let cw = UnicodeWidthChar::width(*ch).unwrap_or(0);
            if after_w + cw > width.saturating_sub(used + cursor_w) {
                break;
            }
            after.push(*ch);
            after_w += cw;
        }
        let cursor = if cursor_char == ' ' {
            " ".to_string()
        } else {
            cursor_char.to_string()
        };
        (before, cursor, after)
    }

    pub fn display_width(&self) -> usize {
        UnicodeWidthStr::width(self.value.as_str())
    }
}

#[derive(Debug, Clone)]
pub enum FieldKind {
    Text,
    Masked,
    Toggle,
    Choice(Vec<String>),
}

#[derive(Debug, Clone)]
pub struct FormField {
    pub key: &'static str,
    pub label: &'static str,
    pub kind: FieldKind,
    pub input: TextInput,
    pub required: bool,
    pub help: &'static str,
}

impl FormField {
    pub fn text(key: &'static str, label: &'static str, value: &str) -> Self {
        Self {
            key,
            label,
            kind: FieldKind::Text,
            input: TextInput::new(value),
            required: false,
            help: "",
        }
    }

    pub fn masked(key: &'static str, label: &'static str) -> Self {
        Self {
            key,
            label,
            kind: FieldKind::Masked,
            input: TextInput::default(),
            required: false,
            help: "",
        }
    }

    pub fn toggle(key: &'static str, label: &'static str, value: bool) -> Self {
        Self {
            key,
            label,
            kind: FieldKind::Toggle,
            input: TextInput::new(if value { "true" } else { "false" }),
            required: false,
            help: "",
        }
    }

    pub fn choice(
        key: &'static str,
        label: &'static str,
        options: &[&str],
        selected: &str,
    ) -> Self {
        let options: Vec<String> = options.iter().map(|o| (*o).to_string()).collect();
        let selected = if options.iter().any(|o| o == selected) {
            selected.to_string()
        } else {
            options.first().cloned().unwrap_or_default()
        };
        Self {
            key,
            label,
            kind: FieldKind::Choice(options),
            input: TextInput::new(&selected),
            required: false,
            help: "",
        }
    }

    pub fn with_help(mut self, help: &'static str) -> Self {
        self.help = help;
        self
    }

    pub fn with_required(mut self) -> Self {
        self.required = true;
        self
    }

    pub fn value(&self) -> &str {
        self.input.value()
    }

    pub fn is_on(&self) -> bool {
        self.input.value() == "true"
    }

    pub fn is_editable_text(&self) -> bool {
        matches!(self.kind, FieldKind::Text | FieldKind::Masked)
    }

    pub fn is_masked(&self) -> bool {
        matches!(self.kind, FieldKind::Masked)
    }

    pub fn options(&self) -> &[String] {
        match &self.kind {
            FieldKind::Choice(options) => options,
            _ => &[],
        }
    }

    /// Cycle a toggle or choice value. Returns true when the field changed.
    pub fn toggle_or_cycle(&mut self, forward: bool) -> bool {
        match &self.kind {
            FieldKind::Toggle => {
                self.input.set(if self.is_on() { "false" } else { "true" });
                true
            }
            FieldKind::Choice(options) if !options.is_empty() => {
                let current = options.iter().position(|o| o == self.value()).unwrap_or(0);
                let next = if forward {
                    (current + 1) % options.len()
                } else {
                    (current + options.len() - 1) % options.len()
                };
                if let Some(value) = options.get(next) {
                    self.input.set(value.clone());
                }
                true
            }
            _ => false,
        }
    }

    pub fn display_value(&self, width: usize) -> String {
        match &self.kind {
            FieldKind::Masked => {
                let count = self.value().chars().count().min(width.max(1));
                "*".repeat(count)
            }
            FieldKind::Toggle => {
                if self.is_on() {
                    "[x] enabled".into()
                } else {
                    "[ ] disabled".into()
                }
            }
            FieldKind::Choice(_) => format!("< {} >", self.value()),
            FieldKind::Text => self.value().to_string(),
        }
    }
}

/// A generic modal form. `focus == fields.len()` means the submit button.
#[derive(Debug, Clone)]
pub struct Form {
    pub fields: Vec<FormField>,
    pub focus: usize,
    pub error: Option<String>,
    pub scroll: usize,
    pub description: Vec<String>,
}

impl Form {
    pub fn new(fields: Vec<FormField>) -> Self {
        Self {
            fields,
            focus: 0,
            error: None,
            scroll: 0,
            description: Vec::new(),
        }
    }

    pub fn with_description(mut self, lines: Vec<String>) -> Self {
        self.description = lines;
        self
    }

    pub fn focus_next(&mut self, forward: bool) {
        let total = self.fields.len() + 1;
        if total == 0 {
            return;
        }
        self.focus = if forward {
            (self.focus + 1) % total
        } else {
            (self.focus + total - 1) % total
        };
    }

    pub fn set_focus(&mut self, index: usize) {
        self.focus = index.min(self.fields.len());
    }

    pub fn on_submit(&self) -> bool {
        self.focus >= self.fields.len()
    }

    pub fn focused_field(&self) -> Option<&FormField> {
        self.fields.get(self.focus)
    }

    pub fn focused_field_mut(&mut self) -> Option<&mut FormField> {
        let index = self.focus;
        self.fields.get_mut(index)
    }

    pub fn field(&self, key: &str) -> Option<&FormField> {
        self.fields.iter().find(|field| field.key == key)
    }

    pub fn field_mut(&mut self, key: &str) -> Option<&mut FormField> {
        self.fields.iter_mut().find(|field| field.key == key)
    }

    pub fn value(&self, key: &str) -> &str {
        self.field(key).map(FormField::value).unwrap_or("")
    }

    pub fn is_on(&self, key: &str) -> bool {
        self.field(key).map(FormField::is_on).unwrap_or(false)
    }

    pub fn set_value(&mut self, key: &str, value: &str) {
        if let Some(field) = self.field_mut(key) {
            field.input.set(value);
        }
    }

    pub fn set_error(&mut self, message: impl Into<String>) {
        self.error = Some(message.into());
    }

    pub fn cycle_focused(&mut self, forward: bool) -> bool {
        match self.focused_field_mut() {
            Some(field) => field.toggle_or_cycle(forward),
            None => false,
        }
    }

    pub fn insert_into_focused(&mut self, ch: char) -> bool {
        match self.focused_field_mut() {
            Some(field) if field.is_editable_text() => {
                field.input.insert_char(ch);
                true
            }
            _ => false,
        }
    }

    pub fn edit_focused(&mut self, key: crossterm::event::KeyCode, shift: bool) -> bool {
        use crossterm::event::KeyCode;
        let Some(field) = self.focused_field_mut() else {
            return false;
        };
        if !field.is_editable_text() {
            return false;
        }
        match key {
            KeyCode::Backspace => field.input.backspace(),
            KeyCode::Delete => field.input.delete(),
            KeyCode::Left => field.input.left(),
            KeyCode::Right => field.input.right(),
            KeyCode::Home => field.input.home(),
            KeyCode::End => field.input.end(),
            KeyCode::Char(ch) => {
                field
                    .input
                    .insert_char(if shift { ch.to_ascii_uppercase() } else { ch })
            }
            _ => return false,
        }
        true
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToastLevel {
    Info,
    Success,
    Warning,
    Error,
}

#[derive(Debug, Clone)]
pub struct Toast {
    pub message: String,
    pub level: ToastLevel,
    pub created: Instant,
}

impl Toast {
    pub fn new(message: impl Into<String>, level: ToastLevel) -> Self {
        Self {
            message: message.into(),
            level,
            created: Instant::now(),
        }
    }
}

/// Cycle through a fixed option list, returning the next option.
pub fn cycle_option(current: &str, options: &[&str], forward: bool) -> String {
    if options.is_empty() {
        return current.to_string();
    }
    let index = options.iter().position(|o| *o == current).unwrap_or(0);
    let next = if forward {
        (index + 1) % options.len()
    } else {
        (index + options.len() - 1) % options.len()
    };
    options
        .get(next)
        .map(|o| (*o).to_string())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::KeyCode;

    #[test]
    fn resource_keeps_data_on_failure_and_clears_on_success() {
        let mut resource: Resource<u32> = Resource::default();
        resource.begin();
        assert!(resource.loading);
        resource.succeed(7);
        assert_eq!(resource.data, Some(7));
        assert!(!resource.loading);
        assert!(!resource.is_stale(Duration::from_secs(3600)));
        resource.begin();
        assert!(!resource.is_stale(Duration::from_secs(3600)));
        resource.fail("boom");
        assert_eq!(resource.data, Some(7));
        assert_eq!(resource.error.as_deref(), Some("boom"));
        resource.reset();
        assert!(resource.data.is_none());
        assert!(resource.error.is_none());
        assert!(resource.is_stale(Duration::from_secs(0)));
    }

    #[test]
    fn text_input_edits_multibyte_text() {
        let mut input = TextInput::new("héllo");
        assert_eq!(input.cursor(), 5);
        input.backspace();
        assert_eq!(input.value(), "héll");
        input.home();
        input.insert_char('¿');
        assert_eq!(input.value(), "¿héll");
        input.right();
        input.delete();
        assert_eq!(input.value(), "¿hll");
        input.end();
        input.insert_str(" 世界");
        assert_eq!(input.value(), "¿hll 世界");
        assert_eq!(input.cursor(), 7);
        input.left();
        input.insert_char('!');
        assert_eq!(input.value(), "¿hll 世!界");
        assert_eq!(input.cursor(), 7);
        input.delete();
        assert_eq!(input.value(), "¿hll 世!");
        assert_eq!(input.cursor(), 7);
        input.backspace();
        assert_eq!(input.value(), "¿hll 世");
        input.clear();
        assert_eq!(input.value(), "");
        assert_eq!(input.cursor(), 0);
        input.backspace();
        input.delete();
        input.left();
        input.right();
        assert_eq!(input.value(), "");
    }

    #[test]
    fn text_input_ignores_control_characters() {
        let mut input = TextInput::new("");
        input.insert_char('\u{1b}');
        input.insert_char('\n');
        input.insert_char('a');
        assert_eq!(input.value(), "a");
    }

    #[test]
    fn visible_parts_keeps_cursor_in_window() {
        let mut input = TextInput::new("abcdefghijklmnopqrstuvwxyz");
        input.home();
        let (before, cursor, after) = input.visible_parts(5);
        assert_eq!(before, "");
        assert_eq!(cursor, "a");
        assert_eq!(after, "bcde");
        input.end();
        let (before, cursor, after) = input.visible_parts(5);
        assert_eq!(before, "wxyz");
        assert_eq!(cursor, " ");
        assert_eq!(after, "");
        assert_eq!(
            input.visible_parts(0),
            (String::new(), String::new(), String::new())
        );
        let mut wide = TextInput::new("世界");
        let (before, cursor, after) = wide.visible_parts(4);
        assert_eq!(
            (before.as_str(), cursor.as_str(), after.as_str()),
            ("界", " ", "")
        );
        wide.home();
        let (before, cursor, after) = wide.visible_parts(5);
        assert_eq!(
            (before.as_str(), cursor.as_str(), after.as_str()),
            ("", "世", "界")
        );
    }

    #[test]
    fn form_focus_wraps_through_submit() {
        let mut form = Form::new(vec![
            FormField::text("name", "Name", ""),
            FormField::toggle("flag", "Flag", false),
            FormField::choice("mode", "Mode", &["A", "B"], "A"),
        ]);
        assert_eq!(form.focus, 0);
        form.focus_next(false);
        assert!(form.on_submit());
        form.focus_next(true);
        assert_eq!(form.focus, 0);
        assert_eq!(form.value("mode"), "A");
        form.set_focus(1);
        assert!(form.cycle_focused(true));
        assert!(form.is_on("flag"));
        form.set_focus(2);
        assert!(form.cycle_focused(true));
        assert_eq!(form.value("mode"), "B");
        assert!(form.cycle_focused(true));
        assert_eq!(form.value("mode"), "A");
        assert!(form.cycle_focused(false));
        assert_eq!(form.value("mode"), "B");
        // Toggles/choices do not accept text edits.
        assert!(!form.insert_into_focused('x'));
        form.set_focus(0);
        assert!(form.insert_into_focused('h'));
        assert!(form.insert_into_focused('i'));
        assert!(form.edit_focused(KeyCode::Left, false));
        assert!(form.edit_focused(KeyCode::Char('X'), false));
        assert_eq!(form.value("name"), "hXi");
        assert!(form.edit_focused(KeyCode::Backspace, false));
        assert_eq!(form.value("name"), "hi");
        assert!(!form.edit_focused(KeyCode::Enter, false));
    }

    #[test]
    fn masked_field_never_exposes_value_in_display() {
        let mut field = FormField::masked("key", "API key");
        field.input.set("sk-secret-value");
        let display = field.display_value(40);
        assert!(!display.contains("secret"));
        assert_eq!(display, "***************");
    }

    #[test]
    fn cycle_option_wraps_both_ways() {
        let opts = ["ALL", "ACTIVE", "DONE"];
        assert_eq!(cycle_option("ALL", &opts, true), "ACTIVE");
        assert_eq!(cycle_option("ALL", &opts, false), "DONE");
        assert_eq!(cycle_option("UNKNOWN", &opts, true), "ACTIVE");
        assert_eq!(cycle_option("X", &[], true), "X");
    }
}
