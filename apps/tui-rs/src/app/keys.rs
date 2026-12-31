//! Keyboard and paste handling for the shell, search mode, and modals.

use chrono::Utc;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::app::actions::SubmitOutcome;
use crate::app::{App, ConfirmAction, Modal, ReportPane, SearchTarget, Tab};
use crate::detail_views::{audit_event, outbox_event};
use crate::events::ApiEvent;
use crate::forms::{self, CreateWizard};
use crate::state::{FormField, TextInput};

fn edit_input(input: &mut TextInput, key: &KeyEvent) -> bool {
    if key
        .modifiers
        .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
    {
        return false;
    }
    match key.code {
        KeyCode::Backspace => input.backspace(),
        KeyCode::Delete => input.delete(),
        KeyCode::Left => input.left(),
        KeyCode::Right => input.right(),
        KeyCode::Home => input.home(),
        KeyCode::End => input.end(),
        KeyCode::Char(ch) => input.insert_char(ch),
        _ => return false,
    }
    true
}

fn step_index(current: usize, delta: isize, len: usize) -> usize {
    if len == 0 {
        return 0;
    }
    let max = (len - 1) as isize;
    let current = current.min(len - 1) as isize;
    (current + delta).clamp(0, max) as usize
}

fn step_scroll(current: usize, delta: isize) -> usize {
    if delta >= 0 {
        current.saturating_add(delta as usize)
    } else {
        current.saturating_sub(delta.unsigned_abs())
    }
}

const BIG_SCROLL: usize = 1_000_000;

impl App {
    pub(crate) fn handle_key(&mut self, key: KeyEvent) {
        if key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C'))
        {
            self.quit = true;
            return;
        }
        if let Some(modal) = self.modal.take() {
            self.handle_modal_key(key, modal);
            return;
        }
        if let Some(target) = self.search {
            self.handle_search_key(key, target);
            return;
        }
        self.handle_global_key(key);
    }

    pub(crate) fn handle_paste(&mut self, text: &str) {
        let single_line: String = text
            .chars()
            .map(|ch| if ch == '\n' || ch == '\r' { ' ' } else { ch })
            .collect();
        match &mut self.modal {
            Some(Modal::ConfirmStart {
                input,
                submitting: false,
                ..
            }) => input.insert_str(&single_line),
            Some(Modal::Form {
                form,
                submitting: false,
                ..
            }) => {
                if let Some(field) = form.focused_field_mut()
                    && field.is_editable_text()
                {
                    field.input.insert_str(&single_line);
                }
            }
            Some(Modal::CreateWizard { wizard }) if !wizard.submitting => {
                if let Some(form) = wizard.current_form_mut()
                    && let Some(field) = form.focused_field_mut()
                    && field.is_editable_text()
                {
                    field.input.insert_str(&single_line);
                }
            }
            _ => {
                if self.modal.is_none()
                    && let Some(target) = self.search
                {
                    let changed = {
                        let input = self.search_input_mut(target);
                        let before = input.value().to_string();
                        input.insert_str(&single_line);
                        input.value() != before
                    };
                    if changed {
                        self.on_search_edited(target);
                    }
                }
            }
        }
    }

    fn on_search_edited(&mut self, target: SearchTarget) {
        if target == SearchTarget::Proxy {
            self.proxy.selected = 0;
            self.proxy.offset = 0;
        } else {
            self.after_filter_change(target);
        }
    }

    fn handle_search_key(&mut self, key: KeyEvent, target: SearchTarget) {
        match key.code {
            KeyCode::Esc => {
                self.search = None;
                self.search_input_mut(target).clear();
                self.after_filter_change(target);
            }
            KeyCode::Enter => {
                self.search = None;
                if target == SearchTarget::Proxy {
                    self.proxy.offset = 0;
                    self.proxy.selected = 0;
                    self.reload_proxy();
                    self.info("Applied proxy search filter");
                }
            }
            _ => {
                let changed = {
                    let input = self.search_input_mut(target);
                    edit_input(input, &key)
                };
                if changed {
                    self.on_search_edited(target);
                }
            }
        }
    }

    // ------------------------------------------------------------- modals

    fn handle_modal_key(&mut self, key: KeyEvent, modal: Modal) {
        match modal {
            Modal::Info {
                title,
                lines,
                mut scroll,
            } => {
                match key.code {
                    KeyCode::Esc | KeyCode::Char('q') | KeyCode::Enter => return,
                    KeyCode::Up | KeyCode::Char('k') => scroll = scroll.saturating_sub(1),
                    KeyCode::Down | KeyCode::Char('j') => scroll = scroll.saturating_add(1),
                    KeyCode::PageUp => scroll = scroll.saturating_sub(10),
                    KeyCode::PageDown => scroll = scroll.saturating_add(10),
                    KeyCode::Home => scroll = 0,
                    KeyCode::End => scroll = BIG_SCROLL,
                    _ => {}
                }
                self.modal = Some(Modal::Info {
                    title,
                    lines,
                    scroll,
                });
            }
            Modal::Confirm {
                title,
                lines,
                action,
                error,
                submitting,
            } => {
                if submitting {
                    self.modal = Some(Modal::Confirm {
                        title,
                        lines,
                        action,
                        error,
                        submitting,
                    });
                    return;
                }
                match key.code {
                    KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') => {}
                    KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                        match &action {
                            ConfirmAction::DeleteProvider { provider_id } => {
                                self.confirm_delete_provider(provider_id.clone());
                            }
                        }
                        self.modal = Some(Modal::Confirm {
                            title,
                            lines,
                            action,
                            error: None,
                            submitting: true,
                        });
                    }
                    _ => {
                        self.modal = Some(Modal::Confirm {
                            title,
                            lines,
                            action,
                            error,
                            submitting,
                        });
                    }
                }
            }
            Modal::ConfirmStart {
                assessment_id,
                name,
                expected,
                mut input,
                lines,
                mut error,
                submitting,
            } => {
                if submitting {
                    self.modal = Some(Modal::ConfirmStart {
                        assessment_id,
                        name,
                        expected,
                        input,
                        lines,
                        error,
                        submitting,
                    });
                    return;
                }
                match key.code {
                    KeyCode::Esc => return,
                    KeyCode::Enter => {
                        if expected.is_empty() {
                            error = Some(
                                "No concrete authorized hostname is available for confirmation."
                                    .into(),
                            );
                        } else if input.value().trim().eq_ignore_ascii_case(&expected) {
                            self.spawn_lifecycle(assessment_id.clone(), "start", None);
                            error = None;
                            self.modal = Some(Modal::ConfirmStart {
                                assessment_id,
                                name,
                                expected,
                                input,
                                lines,
                                error,
                                submitting: true,
                            });
                            return;
                        } else {
                            error = Some(format!(
                                "Type the exact authorized hostname '{expected}' to confirm."
                            ));
                        }
                    }
                    _ => {
                        edit_input(&mut input, &key);
                    }
                }
                self.modal = Some(Modal::ConfirmStart {
                    assessment_id,
                    name,
                    expected,
                    input,
                    lines,
                    error,
                    submitting,
                });
            }
            Modal::Form {
                purpose,
                mut form,
                mut submitting,
            } => {
                if submitting {
                    self.modal = Some(Modal::Form {
                        purpose,
                        form,
                        submitting,
                    });
                    return;
                }
                match key.code {
                    KeyCode::Esc => return,
                    KeyCode::Tab | KeyCode::Down => form.focus_next(true),
                    KeyCode::BackTab | KeyCode::Up => form.focus_next(false),
                    KeyCode::Enter => {
                        if form.on_submit() {
                            match self.submit_form(&purpose, &mut form) {
                                SubmitOutcome::Sent => submitting = true,
                                SubmitOutcome::Invalid(message) => form.set_error(message),
                            }
                        } else {
                            let editable = form
                                .focused_field()
                                .map(FormField::is_editable_text)
                                .unwrap_or(false);
                            if editable {
                                form.focus_next(true);
                            } else {
                                form.cycle_focused(true);
                            }
                        }
                    }
                    _ => {
                        if !form.on_submit() {
                            let editable = form
                                .focused_field()
                                .map(FormField::is_editable_text)
                                .unwrap_or(false);
                            if editable {
                                let shift = key.modifiers.contains(KeyModifiers::SHIFT);
                                let _ = form.edit_focused(key.code, shift);
                            } else if key.code == KeyCode::Char(' ') || key.code == KeyCode::Right {
                                form.cycle_focused(true);
                            } else if key.code == KeyCode::Left {
                                form.cycle_focused(false);
                            }
                        }
                    }
                }
                self.modal = Some(Modal::Form {
                    purpose,
                    form,
                    submitting,
                });
            }
            Modal::CreateWizard { mut wizard } => {
                if wizard.submitting {
                    self.modal = Some(Modal::CreateWizard { wizard });
                    return;
                }
                let review = wizard.step >= 3 || wizard.current_form().is_none();
                if review {
                    match key.code {
                        KeyCode::Esc => return,
                        KeyCode::Enter => self.submit_create_wizard(&mut wizard),
                        KeyCode::BackTab | KeyCode::Left | KeyCode::Up => {
                            wizard.step = wizard.step.saturating_sub(1);
                            wizard.error = None;
                        }
                        _ => {}
                    }
                    self.modal = Some(Modal::CreateWizard { wizard });
                    return;
                }
                let on_submit = wizard
                    .current_form()
                    .map(|form| form.on_submit())
                    .unwrap_or(false);
                let editable = wizard
                    .current_form()
                    .and_then(|form| form.focused_field())
                    .map(FormField::is_editable_text)
                    .unwrap_or(false);
                match key.code {
                    KeyCode::Esc => return,
                    KeyCode::Tab | KeyCode::Down => {
                        if let Some(form) = wizard.current_form_mut() {
                            form.focus_next(true);
                        }
                    }
                    KeyCode::BackTab | KeyCode::Up => {
                        if let Some(form) = wizard.current_form_mut() {
                            form.focus_next(false);
                        }
                    }
                    KeyCode::Enter => {
                        if on_submit {
                            match forms::validate_create_step(&wizard, Utc::now()) {
                                Ok(()) => {
                                    wizard.step += 1;
                                    wizard.error = None;
                                }
                                Err(message) => wizard.error = Some(message),
                            }
                        } else if editable {
                            if let Some(form) = wizard.current_form_mut() {
                                form.focus_next(true);
                            }
                        } else if let Some(form) = wizard.current_form_mut() {
                            form.cycle_focused(true);
                        }
                    }
                    _ => {
                        if !on_submit {
                            if editable {
                                if let Some(form) = wizard.current_form_mut() {
                                    let shift = key.modifiers.contains(KeyModifiers::SHIFT);
                                    let _ = form.edit_focused(key.code, shift);
                                }
                            } else if let Some(form) = wizard.current_form_mut() {
                                if key.code == KeyCode::Char(' ') || key.code == KeyCode::Right {
                                    form.cycle_focused(true);
                                } else if key.code == KeyCode::Left {
                                    form.cycle_focused(false);
                                }
                            }
                        }
                    }
                }
                self.modal = Some(Modal::CreateWizard { wizard });
            }
        }
    }

    fn submit_create_wizard(&mut self, wizard: &mut CreateWizard) {
        match forms::build_create_request(wizard, Utc::now()) {
            Ok(request) => {
                if let Some(form) = wizard.forms.get_mut(2) {
                    form.set_value("password", "");
                }
                wizard.error = None;
                wizard.submitting = true;
                if let Some(client) = self.client.clone() {
                    self.spawn(async move {
                        ApiEvent::Created(client.create_assessment(&request).await)
                    });
                }
            }
            Err(message) => {
                wizard.submitting = false;
                wizard.error = Some(message);
            }
        }
    }

    // ------------------------------------------------------------- shell

    fn handle_global_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::F(1) => {
                self.switch_tab(Tab::Help);
                return;
            }
            KeyCode::Tab => {
                self.switch_tab(self.tab.step(true));
                return;
            }
            KeyCode::BackTab => {
                self.switch_tab(self.tab.step(false));
                return;
            }
            KeyCode::Left => {
                self.switch_tab(self.tab.step(false));
                return;
            }
            KeyCode::Right => {
                self.switch_tab(self.tab.step(true));
                return;
            }
            _ => {}
        }

        let tab_by_key = match key.code {
            KeyCode::Char(ch @ '1'..='9') => {
                let index = (ch as u8 - b'1') as usize;
                Tab::ALL.get(index).copied()
            }
            KeyCode::Char('0') => Tab::ALL.get(9).copied(),
            _ => None,
        };
        if let Some(tab) = tab_by_key {
            self.switch_tab(tab);
            return;
        }

        match key.code {
            KeyCode::Char('?') => {
                self.switch_tab(Tab::Help);
                return;
            }
            KeyCode::Char(',') => {
                self.switch_tab(Tab::Settings);
                return;
            }
            KeyCode::Char('g') if self.tab != Tab::Reports => {
                self.switch_tab(Tab::Gateway);
                return;
            }
            KeyCode::Char('q') => {
                self.quit = true;
                return;
            }
            KeyCode::Char('!') => {
                self.open_notifications();
                return;
            }
            KeyCode::Char('r') => {
                self.refresh_current_tab();
                return;
            }
            KeyCode::Char('/') => {
                if let Some(target) = SearchTarget::from_tab(self.tab) {
                    self.search = Some(target);
                }
                return;
            }
            _ => {}
        }

        match self.tab {
            Tab::Dashboard => {}
            Tab::Assessments => self.handle_assessments_key(key),
            Tab::Detail => self.handle_detail_key(key),
            Tab::Findings => self.handle_findings_key(key),
            Tab::Evidence => self.handle_evidence_key(key),
            Tab::Events => self.handle_events_key(key),
            Tab::Proxy => self.handle_proxy_key(key),
            Tab::Reports => self.handle_reports_key(key),
            Tab::Audit => self.handle_audit_key(key, false),
            Tab::Gateway => self.handle_audit_key(key, true),
            Tab::Providers => self.handle_providers_key(key),
            Tab::Settings => self.handle_settings_key(key),
            Tab::Help => self.handle_help_key(key),
        }
    }

    // ------------------------------------------------------------- list nav

    fn move_selection(&mut self, delta: isize) {
        match self.tab {
            Tab::Assessments => {
                let len = self.filtered_assessments().len();
                self.assessments.selected = step_index(self.assessments.selected, delta, len);
            }
            Tab::Findings => {
                let len = self.filtered_findings().len();
                self.findings.selected = step_index(self.findings.selected, delta, len);
            }
            Tab::Evidence => {
                let len = self.filtered_evidence().len();
                self.evidence.selected = step_index(self.evidence.selected, delta, len);
            }
            Tab::Events => {
                let len = self.filtered_events().len();
                self.events.selected = step_index(self.events.selected, delta, len);
            }
            Tab::Proxy => {
                let len = self.filtered_proxy().len();
                self.proxy.selected = step_index(self.proxy.selected, delta, len);
            }
            Tab::Reports => match self.reports.pane {
                ReportPane::Findings => {
                    let len = self.filtered_findings().len();
                    self.reports.finding_selected =
                        step_index(self.reports.finding_selected, delta, len);
                }
                ReportPane::Artifacts => {
                    let len = self.filtered_reports().len();
                    self.reports.selected = step_index(self.reports.selected, delta, len);
                }
            },
            Tab::Audit => {
                let len = self.filtered_audit().len();
                self.audit.selected = step_index(self.audit.selected, delta, len);
            }
            Tab::Gateway => {
                let len = self.gateway_rows().len();
                self.gateway.selected = step_index(self.gateway.selected, delta, len);
            }
            Tab::Providers => {
                let len = self.provider_list().len();
                self.providers.selected = step_index(self.providers.selected, delta, len);
            }
            Tab::Detail => {
                self.detail.scroll = step_scroll(self.detail.scroll, delta);
            }
            Tab::Help => {
                self.help_scroll = step_scroll(self.help_scroll, delta);
            }
            Tab::Dashboard | Tab::Settings => {}
        }
    }

    fn jump_selection(&mut self, end: bool) {
        match self.tab {
            Tab::Assessments => {
                let len = self.filtered_assessments().len();
                self.assessments.selected = if end { len.saturating_sub(1) } else { 0 };
            }
            Tab::Findings => {
                let len = self.filtered_findings().len();
                self.findings.selected = if end { len.saturating_sub(1) } else { 0 };
            }
            Tab::Evidence => {
                let len = self.filtered_evidence().len();
                self.evidence.selected = if end { len.saturating_sub(1) } else { 0 };
            }
            Tab::Events => {
                let len = self.filtered_events().len();
                self.events.selected = if end { len.saturating_sub(1) } else { 0 };
            }
            Tab::Proxy => {
                let len = self.filtered_proxy().len();
                self.proxy.selected = if end { len.saturating_sub(1) } else { 0 };
            }
            Tab::Reports => match self.reports.pane {
                ReportPane::Findings => {
                    let len = self.filtered_findings().len();
                    self.reports.finding_selected = if end { len.saturating_sub(1) } else { 0 };
                }
                ReportPane::Artifacts => {
                    let len = self.filtered_reports().len();
                    self.reports.selected = if end { len.saturating_sub(1) } else { 0 };
                }
            },
            Tab::Audit => {
                let len = self.filtered_audit().len();
                self.audit.selected = if end { len.saturating_sub(1) } else { 0 };
            }
            Tab::Gateway => {
                let len = self.gateway_rows().len();
                self.gateway.selected = if end { len.saturating_sub(1) } else { 0 };
            }
            Tab::Providers => {
                let len = self.provider_list().len();
                self.providers.selected = if end { len.saturating_sub(1) } else { 0 };
            }
            Tab::Detail => self.detail.scroll = if end { BIG_SCROLL } else { 0 },
            Tab::Help => self.help_scroll = if end { BIG_SCROLL } else { 0 },
            Tab::Dashboard | Tab::Settings => {}
        }
    }

    fn handle_nav_key(&mut self, key: &KeyEvent) -> bool {
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => {
                self.move_selection(-1);
                true
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.move_selection(1);
                true
            }
            KeyCode::PageUp => {
                self.move_selection(-10);
                true
            }
            KeyCode::PageDown => {
                self.move_selection(10);
                true
            }
            KeyCode::Home => {
                self.jump_selection(false);
                true
            }
            KeyCode::End => {
                self.jump_selection(true);
                true
            }
            _ => false,
        }
    }

    // ------------------------------------------------------------- tabs

    fn handle_assessments_key(&mut self, key: KeyEvent) {
        if self.handle_nav_key(&key) {
            return;
        }
        match key.code {
            KeyCode::Enter => {
                let id = self
                    .filtered_assessments()
                    .get(self.assessments.selected)
                    .map(|summary| summary.assessment.assessment_id.clone());
                match id {
                    Some(id) => {
                        self.select_assessment(id);
                        self.switch_tab(Tab::Detail);
                    }
                    None => self.warn("No assessment highlighted"),
                }
            }
            KeyCode::Char('n') => {
                self.modal = Some(Modal::CreateWizard {
                    wizard: CreateWizard::new(Utc::now()),
                });
            }
            KeyCode::Char('s') => self.begin_start(),
            KeyCode::Char('p') => self.pause_or_resume("pause"),
            KeyCode::Char('u') => self.pause_or_resume("resume"),
            KeyCode::Char('c') => self.begin_cancel(),
            KeyCode::Char('x') => self.begin_revoke(),
            KeyCode::Char('k') => self.begin_policy_check(),
            KeyCode::Char('f') => {
                self.assessments.group = self.assessments.group.next();
                self.assessments.selected = 0;
                let len = self.filtered_assessments().len();
                self.assessments.selected = step_index(0, 0, len);
            }
            _ => {}
        }
    }

    fn handle_detail_key(&mut self, key: KeyEvent) {
        if self.handle_nav_key(&key) {
            return;
        }
        match key.code {
            KeyCode::Char('[') => {
                self.detail.section = self.detail.section.step(false);
                self.detail.scroll = 0;
            }
            KeyCode::Char(']') => {
                self.detail.section = self.detail.section.step(true);
                self.detail.scroll = 0;
            }
            KeyCode::Char('e') => self.open_scope_edit(),
            KeyCode::Char('s') => self.begin_start(),
            KeyCode::Char('p') => self.pause_or_resume("pause"),
            KeyCode::Char('u') => self.pause_or_resume("resume"),
            KeyCode::Char('c') => self.begin_cancel(),
            KeyCode::Char('x') => self.begin_revoke(),
            KeyCode::Char('k') => self.begin_policy_check(),
            _ => {}
        }
    }

    fn handle_findings_key(&mut self, key: KeyEvent) {
        if self.handle_nav_key(&key) {
            return;
        }
        match key.code {
            KeyCode::Enter => {
                let finding = self
                    .filtered_findings()
                    .get(self.findings.selected)
                    .map(|finding| (finding.assessment_id.clone(), finding.finding_id.clone()));
                match finding {
                    Some((assessment_id, finding_id)) => {
                        self.spawn_fetch_replay(assessment_id, finding_id);
                    }
                    None => self.warn("No finding highlighted"),
                }
            }
            KeyCode::Char('f') => {
                self.findings.severity = self.findings.severity.next();
                self.findings.selected = 0;
            }
            _ => {}
        }
    }

    fn handle_evidence_key(&mut self, key: KeyEvent) {
        if self.handle_nav_key(&key) {
            return;
        }
        if key.code == KeyCode::Enter {
            let id = self
                .filtered_evidence()
                .get(self.evidence.selected)
                .map(|evidence| evidence.evidence_id.clone());
            match id {
                Some(id) => self.spawn_fetch_evidence(id),
                None => self.warn("No evidence highlighted"),
            }
        }
    }

    fn handle_events_key(&mut self, key: KeyEvent) {
        if self.handle_nav_key(&key) {
            return;
        }
        match key.code {
            KeyCode::Enter => {
                let event = self
                    .filtered_events()
                    .get(self.events.selected)
                    .cloned()
                    .cloned();
                match event {
                    Some(event) => {
                        let (title, lines) = outbox_event(&event);
                        self.open_info(title, lines);
                    }
                    None => self.warn("No event highlighted"),
                }
            }
            KeyCode::Char('L') => self.toggle_live_stream(),
            KeyCode::Char('c') => {
                self.events.category = self.events.category.next();
                self.events.selected = 0;
            }
            _ => {}
        }
    }

    fn handle_proxy_key(&mut self, key: KeyEvent) {
        if self.handle_nav_key(&key) {
            return;
        }
        match key.code {
            KeyCode::Enter => {
                let id = self
                    .filtered_proxy()
                    .get(self.proxy.selected)
                    .map(|exchange| exchange.exchange_id.clone());
                match id {
                    Some(id) => self.spawn_fetch_proxy_detail(id),
                    None => self.warn("No proxy exchange highlighted"),
                }
            }
            KeyCode::Char('f') => {
                self.proxy.decision = self.proxy.decision.next();
                self.proxy.selected = 0;
                self.proxy.offset = 0;
                self.reload_proxy();
            }
            KeyCode::Char('a') => {
                self.proxy.this_assessment = !self.proxy.this_assessment;
                self.proxy.selected = 0;
                self.proxy.offset = 0;
                let scope = if self.proxy.this_assessment {
                    "this assessment"
                } else {
                    "all assessments"
                };
                self.info(format!("Proxy traffic scope: {scope}"));
                self.reload_proxy();
            }
            KeyCode::Char('[') => {
                if self.proxy.offset >= self.proxy.limit {
                    self.proxy.offset -= self.proxy.limit;
                    self.proxy.selected = 0;
                    self.reload_proxy();
                } else {
                    self.info("Already on the first page");
                }
            }
            KeyCode::Char(']') => {
                let total = self
                    .proxy
                    .resource
                    .data
                    .as_ref()
                    .map(|data| data.total)
                    .unwrap_or(0) as usize;
                if self.proxy.offset.saturating_add(self.proxy.limit) < total {
                    self.proxy.offset += self.proxy.limit;
                    self.proxy.selected = 0;
                    self.reload_proxy();
                } else {
                    self.info("Already on the last page");
                }
            }
            _ => {}
        }
    }

    fn handle_reports_key(&mut self, key: KeyEvent) {
        if self.handle_nav_key(&key) {
            return;
        }
        match key.code {
            KeyCode::Char('g') => self.open_report_generate(),
            KeyCode::Char('[') | KeyCode::Char(']') => {
                self.reports.pane = self.reports.pane.next();
            }
            KeyCode::Enter => match self.reports.pane {
                ReportPane::Findings => {
                    let finding = self
                        .filtered_findings()
                        .get(self.reports.finding_selected)
                        .map(|finding| (finding.assessment_id.clone(), finding.finding_id.clone()));
                    match finding {
                        Some((assessment_id, finding_id)) => {
                            self.spawn_fetch_replay(assessment_id, finding_id);
                        }
                        None => self.warn("No finding highlighted"),
                    }
                }
                ReportPane::Artifacts => {
                    let report = self
                        .filtered_reports()
                        .get(self.reports.selected)
                        .map(|artifact| artifact.report_id.clone());
                    match (self.selected_assessment.clone(), report) {
                        (Some(assessment_id), Some(report_id)) => {
                            self.spawn_fetch_report(assessment_id, report_id);
                        }
                        _ => self.warn("No report artifact highlighted"),
                    }
                }
            },
            _ => {}
        }
    }

    fn handle_audit_key(&mut self, key: KeyEvent, gateway: bool) {
        if self.handle_nav_key(&key) {
            return;
        }
        match key.code {
            KeyCode::Enter => {
                let event = if gateway {
                    self.gateway_rows()
                        .get(self.gateway.selected)
                        .map(|row| row.event.clone())
                } else {
                    self.filtered_audit()
                        .get(self.audit.selected)
                        .map(|event| (*event).clone())
                };
                match event {
                    Some(event) => {
                        let (title, lines) = audit_event(&event);
                        self.open_info(title, lines);
                    }
                    None => self.warn("No audit event highlighted"),
                }
            }
            KeyCode::Char('v') => self.spawn_verify_audit(),
            _ => {}
        }
    }

    fn handle_providers_key(&mut self, key: KeyEvent) {
        if self.handle_nav_key(&key) {
            return;
        }
        match key.code {
            KeyCode::Char('n') => self.open_provider_create(),
            KeyCode::Char('e') => self.open_provider_edit(),
            KeyCode::Char('d') => self.open_provider_delete_confirm(),
            KeyCode::Char('t') => match self.selected_provider() {
                Some(profile) => self.spawn_provider_test(profile.provider_id),
                None => self.warn("Select a provider first"),
            },
            KeyCode::Char('D') => match self.selected_provider() {
                Some(profile) => self.spawn_provider_discover(profile.provider_id),
                None => self.warn("Select a provider first"),
            },
            KeyCode::Char(' ') => {
                if let Some(profile) = self.selected_provider() {
                    self.spawn_provider_toggle(profile);
                } else {
                    self.warn("Select a provider first");
                }
            }
            KeyCode::Enter => {
                let Some(profile) = self.selected_provider() else {
                    self.warn("Select a provider first");
                    return;
                };
                let routing = self
                    .providers
                    .resource
                    .data
                    .as_ref()
                    .map(|payload| payload.routing.clone())
                    .unwrap_or_default();
                self.spawn_provider_set_default(profile, routing);
            }
            _ => {}
        }
    }

    fn handle_settings_key(&mut self, key: KeyEvent) {
        if key.code == KeyCode::Char('a') || key.code == KeyCode::Char('A') {
            self.ascii = !self.ascii;
            let state = if self.ascii { "enabled" } else { "disabled" };
            self.info(format!("ASCII glyphs {state} for this session"));
        }
    }

    fn handle_help_key(&mut self, key: KeyEvent) {
        self.handle_nav_key(&key);
    }
}
