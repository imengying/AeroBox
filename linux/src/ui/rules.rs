use super::{
    AppController, CodeEditorState, CodeEditorTarget, DialogState, EditorContext, RuleEditorState,
    RuleItem, format,
};
use aerobox_for_linux::{
    engine::Service,
    model::{self, RuleSet},
};
use anyhow::{Context, ensure};
use std::{rc::Rc, time::Duration};

impl EditorContext {
    fn begin_rule_edit(&mut self, rule: RuleSet) -> u64 {
        // A cancelled SRS load may finish after the same rule has been reopened.
        self.rule_editor_generation = self.rule_editor_generation.wrapping_add(1);
        self.code_target = Some(CodeEditorTarget::RuleContent(rule));
        self.rule_editor_generation
    }

    fn accepts_rule_load(&self, id: &str, generation: u64) -> bool {
        self.rule_editor_generation == generation
            && matches!(&self.code_target, Some(CodeEditorTarget::RuleContent(target)) if target.id == id)
    }
}

impl AppController {
    pub fn refresh_rules(self: &Rc<Self>) {
        let state = self.service.snapshot();
        let busy_id = self.busy_rule.borrow().clone();

        let items: Vec<RuleItem> = state
            .rulesets
            .into_iter()
            .map(|r| {
                let is_local = !r.is_remote();
                let action_lbl = format::action_label(&r.action);
                let subtitle = if is_local {
                    format!("{action_lbl} · 本地")
                } else {
                    action_lbl.to_owned()
                };
                RuleItem {
                    busy: busy_id.as_deref() == Some(r.id.as_str()),
                    is_local,
                    has_local_file: is_local && !r.source.trim().is_empty(),
                    action_kind: format::action_to_index(&r.action),
                    action_label: action_lbl.into(),
                    subtitle: subtitle.into(),
                    enabled: r.enabled,
                    id: r.id.into(),
                    name: r.name.into(),
                }
            })
            .collect();

        self.rules_model.set_vec(items);
    }

    pub fn toggle_rule(self: &Rc<Self>, id: String, enabled: bool) {
        if self.jobs.get() > 0 {
            self.refresh_rules();
            return;
        }
        *self.busy_rule.borrow_mut() = Some(id.clone());
        self.refresh_rules();

        let service = self.service.clone();
        self.spawn_job(
            move || service.apply_ruleset_enabled(&id, enabled),
            move |ctrl, result| {
                *ctrl.busy_rule.borrow_mut() = None;
                if let Err(err) = result {
                    ctrl.show_error("设置规则失败", &err);
                }
                ctrl.refresh_rules();
            },
        );
    }

    pub fn reload_rule(self: &Rc<Self>, id: String) {
        if self.jobs.get() > 0 {
            return;
        }
        *self.busy_rule.borrow_mut() = Some(id.clone());
        self.refresh_rules();

        let service = self.service.clone();
        self.spawn_job(
            move || service.update_ruleset(&id),
            move |ctrl, result| {
                *ctrl.busy_rule.borrow_mut() = None;
                match result {
                    Ok(()) => ctrl.show_toast("规则已更新"),
                    Err(err) => ctrl.show_error("更新规则失败", &err),
                }
                ctrl.refresh_rules();
            },
        );
    }

    pub fn delete_rule(self: &Rc<Self>, id: String) {
        let Some(rule) = self
            .service
            .snapshot()
            .rulesets
            .into_iter()
            .find(|r| r.id == id)
        else {
            return;
        };
        let state = DialogState {
            open: true,
            kind: "confirm".into(),
            title: format!("删除「{}」？", rule.name).into(),
            body: "此操作无法撤销。".into(),
            cancel_label: "取消".into(),
            secondary_label: "".into(),
            primary_label: "删除".into(),
            primary_destructive: true,
            secondary_destructive: false,
        };
        let id_del = rule.id;
        self.show_dialog(
            state,
            Some(Box::new(move |ctrl| {
                let service = ctrl.service.clone();
                let id_inner = id_del.clone();
                ctrl.spawn_job(
                    move || service.delete_resource("rulesets", &id_inner),
                    move |ctrl, result| {
                        match result {
                            Ok(()) => ctrl.show_toast("已删除"),
                            Err(err) => ctrl.show_error("删除失败", &err),
                        }
                        ctrl.refresh_rules();
                    },
                );
            })),
            None,
            None,
        );
    }

    pub fn open_rule_editor(self: &Rc<Self>, existing_id: Option<String>) {
        let Some(win) = self.window() else { return };
        let (is_new, rule) = match existing_id {
            Some(id) => match self
                .service
                .snapshot()
                .rulesets
                .into_iter()
                .find(|r| r.id == id)
            {
                Some(r) => (false, r),
                None => return,
            },
            None => (true, RuleSet::default()),
        };

        let content_json = model::pretty(&rule.content);
        let show_content = rule.source.trim().is_empty() && !rule.binary;
        let show_interval = model::is_online_source(rule.source.trim());
        self.clear_editor_feedback();
        self.editors.borrow_mut().rule_original = Some((rule.clone(), content_json.clone()));

        win.set_rule_editor(RuleEditorState {
            open: true,
            is_new,
            id: rule.id.into(),
            active_tab: 0,
            name: rule.name.into(),
            source: rule.source.into(),
            format_index: i32::from(rule.binary),
            interval_minutes: rule.update_interval_minutes.to_string().into(),
            action_index: format::action_to_index(&rule.action),
            enabled: rule.enabled,
            content_json: content_json.into(),
            quick_kind_index: 0,
            quick_value: "".into(),
            error: "".into(),
            busy: false,
            save_feedback: 0,
        });
        win.set_rule_editor_show_content_tab(show_content);
        win.set_rule_editor_show_interval(show_interval);
    }

    pub fn rule_editor_meta_changed(self: &Rc<Self>) {
        let Some(win) = self.window() else { return };
        let mut st = win.get_rule_editor();
        let show_content = st.source.trim().is_empty() && st.format_index == 0;
        let show_interval = model::is_online_source(st.source.trim());
        if !show_content && st.active_tab != 0 {
            st.active_tab = 0;
            win.set_rule_editor(st);
        }
        win.set_rule_editor_show_content_tab(show_content);
        win.set_rule_editor_show_interval(show_interval);
    }

    pub fn rule_editor_quick_add(self: &Rc<Self>) {
        let Some(win) = self.window() else { return };
        let mut st = win.get_rule_editor();
        match format::append_quick_rule(&st.content_json, st.quick_kind_index, &st.quick_value) {
            Ok(updated) => {
                st.content_json = updated.into();
                st.quick_value = "".into();
                st.error = "".into();
            }
            Err(err) => {
                st.error = format!("{err:#}").into();
            }
        }
        win.set_rule_editor(st);
    }

    pub fn submit_rule_editor(self: &Rc<Self>) {
        let Some(win) = self.window() else { return };
        let mut st = win.get_rule_editor();
        if st.busy {
            return;
        }
        let Some((original, original_json)) = self.editors.borrow().rule_original.clone() else {
            return;
        };

        let validated = (|| -> anyhow::Result<RuleSet> {
            let name = st.name.trim();
            ensure!(!name.is_empty(), "请填写规则名称");
            let source = st.source.trim();
            let binary = st.format_index == 1;
            let mut next = original.clone();
            next.name = name.to_owned();
            next.source = source.to_owned();
            next.binary = binary;
            next.action = format::index_to_action(st.action_index).to_owned();
            next.enabled = st.enabled;

            if model::is_online_source(source) {
                let mins: u32 = st
                    .interval_minutes
                    .trim()
                    .parse()
                    .context("更新间隔须为整数分钟")?;
                ensure!(
                    (1..=model::UPDATE_INTERVAL_MAX_MINUTES).contains(&mins),
                    "更新间隔须在 1 到 {} 分钟之间",
                    model::UPDATE_INTERVAL_MAX_MINUTES
                );
                next.update_interval_minutes = mins;
            }

            if source.is_empty() && !binary && st.content_json.as_str() != original_json {
                next.content = format::validate_rules_json(&st.content_json)?;
            }
            Ok(next)
        })();

        let next = match validated {
            Ok(next) => next,
            Err(err) => {
                self.service.log_error(format!("保存规则失败: {err:#}"));
                st.error = format!("{err:#}").into();
                st.save_feedback = 2;
                win.set_rule_editor(st);
                self.schedule_editor_feedback(Duration::from_millis(1500), |ctrl| {
                    if let Some(win) = ctrl.window() {
                        let mut st = win.get_rule_editor();
                        if st.open && st.save_feedback == 2 {
                            st.save_feedback = 0;
                            win.set_rule_editor(st);
                        }
                    }
                });
                return;
            }
        };

        self.clear_editor_feedback();
        let expected = (!st.is_new).then_some(original);
        st.busy = true;
        st.error = "".into();
        st.save_feedback = 0;
        win.set_rule_editor(st);

        let service = self.service.clone();
        self.spawn_job(
            move || service.save_ruleset(expected.as_ref(), next),
            move |ctrl, result| {
                if let Some(win) = ctrl.window() {
                    let mut st = win.get_rule_editor();
                    match result {
                        Ok(()) => {
                            st.busy = true;
                            st.save_feedback = 1;
                            win.set_rule_editor(st);
                            ctrl.refresh_rules();
                            ctrl.schedule_editor_feedback(Duration::from_millis(650), |ctrl| {
                                if let Some(win) = ctrl.window() {
                                    let mut st = win.get_rule_editor();
                                    st.open = false;
                                    st.busy = false;
                                    st.save_feedback = 0;
                                    win.set_rule_editor(st);
                                }
                                ctrl.editors.borrow_mut().rule_original = None;
                            });
                        }
                        Err(err) => {
                            ctrl.service.log_error(format!("保存规则失败: {err:#}"));
                            st.busy = false;
                            st.error = format!("{err:#}").into();
                            st.save_feedback = 2;
                            win.set_rule_editor(st);
                            ctrl.schedule_editor_feedback(Duration::from_millis(1500), |ctrl| {
                                if let Some(win) = ctrl.window() {
                                    let mut st = win.get_rule_editor();
                                    if st.open && st.save_feedback == 2 {
                                        st.save_feedback = 0;
                                        win.set_rule_editor(st);
                                    }
                                }
                            });
                        }
                    }
                }
            },
        );
    }

    pub fn open_rule_content_editor(self: &Rc<Self>, id: String) {
        let Some(win) = self.window() else { return };
        let Some(rule) = self
            .service
            .snapshot()
            .rulesets
            .into_iter()
            .find(|r| r.id == id)
        else {
            return;
        };

        self.clear_editor_feedback();
        let title = format!("{} · 规则", rule.name);
        let generation = self.editors.borrow_mut().begin_rule_edit(rule.clone());

        if !rule.binary {
            let text = model::pretty(&rule.content);
            win.set_code_editor(CodeEditorState {
                open: true,
                title: title.into(),
                subtitle: "编辑内容".into(),
                hint: "".into(),
                text: text.into(),
                loading: false,
                read_only: false,
                error: "".into(),
                busy: false,
                save_feedback: 0,
            });
        } else {
            win.set_code_editor(CodeEditorState {
                open: true,
                title: title.into(),
                subtitle: "编辑内容".into(),
                hint: "修改后保存为 JSON 规则。".into(),
                text: "".into(),
                loading: true,
                read_only: false,
                error: "".into(),
                busy: false,
                save_feedback: 0,
            });
            let service = self.service.clone();
            let id = rule.id;
            Service::executor().spawn_blocking(move || {
                let res = service.rule_source(&id);
                Self::invoke_on_ui(move |ctrl| {
                    let Some(win) = ctrl.window() else { return };
                    let mut st = win.get_code_editor();
                    if !st.open
                        || !st.loading
                        || !ctrl.editors.borrow().accepts_rule_load(&id, generation)
                    {
                        return;
                    }
                    st.loading = false;
                    match res {
                        Ok(text) => st.text = text.into(),
                        Err(err) => st.error = format!("读取规则失败：{err:#}").into(),
                    }
                    win.set_code_editor(st);
                });
            });
        }
    }

    pub fn submit_code_editor(self: &Rc<Self>) {
        let Some(win) = self.window() else { return };
        let mut st = win.get_code_editor();
        if st.busy || st.loading || st.read_only {
            return;
        }
        let Some(target) = self.editors.borrow().code_target.clone() else {
            return;
        };
        self.clear_editor_feedback();
        let text = st.text.to_string();
        st.busy = true;
        st.error = "".into();
        st.save_feedback = 0;
        win.set_code_editor(st);

        let service = self.service.clone();
        match target {
            CodeEditorTarget::SubscriptionNodes(sub) => {
                self.spawn_job(
                    move || {
                        let nodes = aerobox_for_linux::subscription::parse(&text)?;
                        service.save_subscription_nodes(&sub, nodes)
                    },
                    move |ctrl, result| {
                        if let Some(win) = ctrl.window() {
                            let mut st = win.get_code_editor();
                            match result {
                                Ok(()) => {
                                    st.busy = true;
                                    st.save_feedback = 1;
                                    win.set_code_editor(st);
                                    ctrl.refresh_subscriptions();
                                    ctrl.refresh_home();
                                    ctrl.schedule_editor_feedback(
                                        Duration::from_millis(650),
                                        |ctrl| {
                                            if let Some(win) = ctrl.window() {
                                                let mut st = win.get_code_editor();
                                                st.open = false;
                                                st.busy = false;
                                                st.save_feedback = 0;
                                                win.set_code_editor(st);
                                            }
                                            ctrl.editors.borrow_mut().code_target = None;
                                        },
                                    );
                                }
                                Err(err) => {
                                    ctrl.service.log_error(format!("保存节点数据失败: {err:#}"));
                                    st.busy = false;
                                    st.error = format!("{err:#}").into();
                                    st.save_feedback = 2;
                                    win.set_code_editor(st);
                                    ctrl.schedule_editor_feedback(
                                        Duration::from_millis(1500),
                                        |ctrl| {
                                            if let Some(win) = ctrl.window() {
                                                let mut st = win.get_code_editor();
                                                if st.open && st.save_feedback == 2 {
                                                    st.save_feedback = 0;
                                                    win.set_code_editor(st);
                                                }
                                            }
                                        },
                                    );
                                }
                            }
                        }
                    },
                );
            }
            CodeEditorTarget::RuleContent(original) => {
                self.spawn_job(
                    move || {
                        format::validate_rules_json(&text)?;
                        service.save_rule_source(&original, &text)
                    },
                    move |ctrl, result| {
                        if let Some(win) = ctrl.window() {
                            let mut st = win.get_code_editor();
                            match result {
                                Ok(()) => {
                                    st.busy = true;
                                    st.save_feedback = 1;
                                    win.set_code_editor(st);
                                    ctrl.refresh_rules();
                                    ctrl.schedule_editor_feedback(
                                        Duration::from_millis(650),
                                        |ctrl| {
                                            if let Some(win) = ctrl.window() {
                                                let mut st = win.get_code_editor();
                                                st.open = false;
                                                st.busy = false;
                                                st.save_feedback = 0;
                                                win.set_code_editor(st);
                                            }
                                            ctrl.editors.borrow_mut().code_target = None;
                                        },
                                    );
                                }
                                Err(err) => {
                                    ctrl.service.log_error(format!("保存规则内容失败: {err:#}"));
                                    st.busy = false;
                                    st.error = format!("{err:#}").into();
                                    st.save_feedback = 2;
                                    win.set_code_editor(st);
                                    ctrl.schedule_editor_feedback(
                                        Duration::from_millis(1500),
                                        |ctrl| {
                                            if let Some(win) = ctrl.window() {
                                                let mut st = win.get_code_editor();
                                                if st.open && st.save_feedback == 2 {
                                                    st.save_feedback = 0;
                                                    win.set_code_editor(st);
                                                }
                                            }
                                        },
                                    );
                                }
                            }
                        }
                    },
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{EditorContext, RuleSet};

    #[test]
    fn only_current_rule_editor_accepts_a_completed_load() {
        let mut editor = EditorContext::default();
        let a = RuleSet {
            id: "a".into(),
            ..Default::default()
        };
        let first = editor.begin_rule_edit(a.clone());
        assert!(editor.accepts_rule_load("a", first));
        editor.code_target = None;
        assert!(!editor.accepts_rule_load("a", first));

        let second = editor.begin_rule_edit(RuleSet {
            id: "b".into(),
            ..Default::default()
        });
        assert!(!editor.accepts_rule_load("a", first));
        assert!(!editor.accepts_rule_load("a", second));
        let reopened = editor.begin_rule_edit(a);
        assert!(!editor.accepts_rule_load("a", first));
        assert!(editor.accepts_rule_load("a", reopened));
    }
}
