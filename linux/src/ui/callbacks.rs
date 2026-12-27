//! Slint window callback wiring and desktop keyboard shortcuts for [`AppController`].

use super::{AppController, AppWindow, Theme, format, install_titlebar_drag_hook};
use aerobox_for_linux::model;
use slint::ComponentHandle;
use std::rc::Rc;

impl AppController {
    pub fn wire_callbacks(self: &Rc<Self>, window: &AppWindow) {
        use i_slint_backend_winit::WinitWindowAccessor;

        // Intercept titlebar drag & double-click in winit BEFORE Slint sets `pressed = true`,
        // avoiding Wayland's missing release event from locking Slint's mouse grabber.
        {
            let weak_hdr = window.as_weak();
            let weak_ctrl = window.as_weak();
            let weak_modal = window.as_weak();
            let weak_max = window.as_weak();
            install_titlebar_drag_hook(
                window.window(),
                move || {
                    weak_hdr
                        .upgrade()
                        .map_or(40.0, |w| w.global::<Theme>().get_header_h())
                },
                move || {
                    let s = weak_ctrl
                        .upgrade()
                        .map_or(1.0, |w| w.global::<Theme>().get_scale());
                    124.0 * s
                },
                move || weak_modal.upgrade().is_some_and(|w| !w.get_has_modal()),
                move || {
                    if let Some(w) = weak_max.upgrade() {
                        let next = !w.window().is_maximized();
                        let _ = w.window().with_winit_window(|ww| {
                            ww.set_maximized(next);
                        });
                        w.set_is_maximized(next);
                    }
                },
            );
        }

        // Frameless window control buttons
        {
            let weak = window.as_weak();
            window.on_window_minimize(move || {
                if let Some(w) = weak.upgrade() {
                    let _ = w.window().with_winit_window(|ww| {
                        ww.set_minimized(true);
                    });
                }
            });
        }
        {
            let weak = window.as_weak();
            window.on_window_toggle_maximize(move || {
                if let Some(w) = weak.upgrade() {
                    let next = !w.window().is_maximized();
                    let _ = w.window().with_winit_window(|ww| {
                        ww.set_maximized(next);
                    });
                    w.set_is_maximized(next);
                }
            });
        }
        {
            let ctrl = self.clone();
            window.on_window_close(move || {
                ctrl.update_density();
                if ctrl.active_page() == 6 && ctrl.settings_dirty() {
                    ctrl.confirm_unsaved_settings(
                        None,
                        Box::new(|ctrl| {
                            if let Some(win) = ctrl.window() {
                                let _ = win.hide();
                            }
                        }),
                    );
                } else if let Some(win) = ctrl.window() {
                    let _ = win.hide();
                }
            });
        }

        // Navigation & desktop keyboard shortcuts
        {
            let ctrl = self.clone();
            window.on_navigate(move |page| ctrl.navigate(page));
        }
        {
            let ctrl = self.clone();
            window.on_shortcut_escape(move || ctrl.handle_shortcut_escape());
        }
        {
            let ctrl = self.clone();
            window.on_shortcut_save(move || ctrl.handle_shortcut_save());
        }
        {
            let ctrl = self.clone();
            window.on_shortcut_refresh(move || ctrl.handle_shortcut_refresh());
        }

        // Home
        {
            let ctrl = self.clone();
            window.on_home_probe_ip(move || ctrl.start_ip_probe());
        }
        {
            let ctrl = self.clone();
            window.on_home_set_routing_mode(move |idx| ctrl.home_set_routing_mode(idx));
        }
        {
            let ctrl = self.clone();
            window.on_home_toggle_system_proxy(move |v| ctrl.home_toggle_system_proxy(v));
        }
        {
            let ctrl = self.clone();
            window.on_home_toggle_tun(move |v| ctrl.home_toggle_tun(v));
        }
        {
            let ctrl = self.clone();
            window.on_home_toggle_start(move || ctrl.home_toggle_start());
        }

        // Nodes
        {
            let ctrl = self.clone();
            window.on_nodes_select(move |tag| ctrl.select_node(tag.into()));
        }
        {
            let ctrl = self.clone();
            window.on_nodes_test_one(move |tag| ctrl.test_single_node(tag.into()));
        }
        {
            let ctrl = self.clone();
            window.on_nodes_test_all(move || ctrl.test_all_nodes());
        }

        // Subscriptions
        {
            let ctrl = self.clone();
            window.on_subs_open_import(move || ctrl.open_import_subscription());
        }
        {
            let ctrl = self.clone();
            window.on_subs_update_all(move || ctrl.update_all_subscriptions());
        }
        {
            let ctrl = self.clone();
            window.on_subs_select(move |id| ctrl.select_subscription(id.into()));
        }
        {
            let ctrl = self.clone();
            window.on_subs_edit(move |id| ctrl.open_sub_editor(id.into()));
        }
        {
            let ctrl = self.clone();
            window.on_subs_update(move |id| ctrl.update_subscription(id.into()));
        }
        {
            let ctrl = self.clone();
            window.on_subs_delete(move |id| ctrl.delete_subscription(id.into()));
        }

        // Rules
        {
            let ctrl = self.clone();
            window.on_rules_open_import(move || ctrl.open_rule_editor(None));
        }
        {
            let ctrl = self.clone();
            window.on_rules_toggle(move |id, v| ctrl.toggle_rule(id.into(), v));
        }
        {
            let ctrl = self.clone();
            window.on_rules_edit_content(move |id| ctrl.open_rule_content_editor(id.into()));
        }
        {
            let ctrl = self.clone();
            window.on_rules_reload(move |id| ctrl.reload_rule(id.into()));
        }
        {
            let ctrl = self.clone();
            window.on_rules_edit_settings(move |id| ctrl.open_rule_editor(Some(id.into())));
        }
        {
            let ctrl = self.clone();
            window.on_rules_delete(move |id| ctrl.delete_rule(id.into()));
        }

        // Connections
        {
            let ctrl = self.clone();
            window.on_conns_refresh(move || ctrl.refresh_connections(true));
        }
        {
            let ctrl = self.clone();
            window.on_conns_close_all(move || ctrl.close_all_connections());
        }
        {
            let ctrl = self.clone();
            window.on_conns_close_one(move |id| ctrl.close_connection(id.into()));
        }
        {
            let ctrl = self.clone();
            window.on_conns_search_changed(move |_| ctrl.apply_connections_filter());
        }

        // Logs
        {
            let ctrl = self.clone();
            window.on_logs_copy(move || ctrl.copy_logs());
        }
        {
            let ctrl = self.clone();
            window.on_logs_export(move || ctrl.export_logs());
        }
        {
            let ctrl = self.clone();
            window.on_logs_clear(move || ctrl.clear_logs());
        }

        // Settings
        {
            let ctrl = self.clone();
            window.on_settings_theme_changed(move |idx| {
                let pt = ctrl.window().map_or(0, |w| {
                    format::index_to_font_pt(w.get_settings_form().font_size_index)
                });
                ctrl.apply_theme_and_font(format::index_to_theme(idx), pt);
            });
        }
        {
            let ctrl = self.clone();
            window.on_settings_font_size_changed(move |idx| {
                let theme = ctrl.window().map_or(model::ThemeMode::System, |w| {
                    format::index_to_theme(w.get_settings_form().theme_index)
                });
                ctrl.apply_theme_and_font(theme, format::index_to_font_pt(idx));
            });
        }
        {
            let ctrl = self.clone();
            window.on_settings_form_edited(move || ctrl.update_settings_dirty_flag());
        }
        {
            let ctrl = self.clone();
            window.on_settings_save(move || ctrl.save_settings(None));
        }
        {
            let ctrl = self.clone();
            window.on_settings_diagnostics(move || ctrl.run_diagnostics());
        }
        {
            let ctrl = self.clone();
            window.on_settings_open_dir(move || ctrl.open_config_dir());
        }
        {
            let ctrl = self.clone();
            window.on_settings_export_backup(move || ctrl.export_backup());
        }
        {
            let ctrl = self.clone();
            window.on_settings_restore_backup(move || ctrl.restore_backup());
        }
        {
            let ctrl = self.clone();
            window.on_settings_reset(move || ctrl.reset_settings());
        }

        // Import Subscription Overlay
        {
            let ctrl = self.clone();
            window
                .on_import_sub_source_edited(move |raw| ctrl.import_sub_source_edited(raw.into()));
        }
        {
            let ctrl = self.clone();
            window.on_import_sub_paste(move || ctrl.import_sub_paste());
        }
        {
            let ctrl = self.clone();
            window.on_import_sub_cancel(move || {
                if let Some(win) = ctrl.window() {
                    let mut st = win.get_import_sub();
                    if !st.busy {
                        ctrl.clear_editor_feedback();
                        st.open = false;
                        st.save_feedback = 0;
                        win.set_import_sub(st);
                    }
                }
            });
        }
        {
            let ctrl = self.clone();
            window.on_import_sub_submit(move || ctrl.submit_import_subscription());
        }

        // Edit Subscription Overlay
        {
            let ctrl = self.clone();
            window.on_sub_editor_pick_file(move || ctrl.sub_editor_pick_file());
        }
        {
            let ctrl = self.clone();
            window.on_sub_editor_open_nodes(move || ctrl.sub_editor_open_nodes());
        }
        {
            let ctrl = self.clone();
            window.on_sub_editor_cancel(move || {
                if let Some(win) = ctrl.window() {
                    let mut st = win.get_sub_editor();
                    if !st.busy {
                        ctrl.clear_editor_feedback();
                        st.open = false;
                        st.save_feedback = 0;
                        win.set_sub_editor(st);
                        ctrl.editors.borrow_mut().sub_original = None;
                    }
                }
            });
        }
        {
            let ctrl = self.clone();
            window.on_sub_editor_submit(move || ctrl.submit_sub_editor());
        }

        // Rule Editor Overlay
        {
            let ctrl = self.clone();
            window.on_rule_editor_meta_changed(move || ctrl.rule_editor_meta_changed());
        }
        {
            let ctrl = self.clone();
            window.on_rule_editor_quick_add(move || ctrl.rule_editor_quick_add());
        }
        {
            let ctrl = self.clone();
            window.on_rule_editor_cancel(move || {
                if let Some(win) = ctrl.window() {
                    let mut st = win.get_rule_editor();
                    if !st.busy {
                        ctrl.clear_editor_feedback();
                        st.open = false;
                        st.save_feedback = 0;
                        win.set_rule_editor(st);
                        ctrl.editors.borrow_mut().rule_original = None;
                    }
                }
            });
        }
        {
            let ctrl = self.clone();
            window.on_rule_editor_submit(move || ctrl.submit_rule_editor());
        }

        // Code Editor Overlay
        {
            let ctrl = self.clone();
            window.on_code_editor_cancel(move || {
                if let Some(win) = ctrl.window() {
                    let mut st = win.get_code_editor();
                    if !st.busy {
                        ctrl.clear_editor_feedback();
                        st.open = false;
                        st.save_feedback = 0;
                        win.set_code_editor(st);
                        ctrl.editors.borrow_mut().code_target = None;
                    }
                }
            });
        }
        {
            let ctrl = self.clone();
            window.on_code_editor_submit(move || ctrl.submit_code_editor());
        }

        // Alert / Confirm / Unsaved Dialog Overlay
        {
            let ctrl = self.clone();
            window.on_dialog_cancel(move || {
                let cbs = ctrl.dismiss_dialog();
                if let Some(cb) = cbs.on_cancel {
                    cb(ctrl.clone());
                }
            });
        }
        {
            let ctrl = self.clone();
            window.on_dialog_secondary(move || {
                let cbs = ctrl.dismiss_dialog();
                if let Some(cb) = cbs.on_secondary {
                    cb(ctrl.clone());
                }
            });
        }
        {
            let ctrl = self.clone();
            window.on_dialog_primary(move || {
                let cbs = ctrl.dismiss_dialog();
                if let Some(cb) = cbs.on_primary {
                    cb(ctrl.clone());
                }
            });
        }
    }

    fn handle_shortcut_escape(self: &Rc<Self>) {
        let Some(win) = self.window() else { return };
        if win.get_dialog().open {
            let cbs = self.dismiss_dialog();
            if let Some(cb) = cbs.on_cancel {
                cb(self.clone());
            }
            return;
        }
        let mut code = win.get_code_editor();
        if code.open {
            if !code.busy {
                self.clear_editor_feedback();
                code.open = false;
                code.save_feedback = 0;
                win.set_code_editor(code);
                self.editors.borrow_mut().code_target = None;
            }
            return;
        }
        let mut rule = win.get_rule_editor();
        if rule.open {
            if !rule.busy {
                self.clear_editor_feedback();
                rule.open = false;
                rule.save_feedback = 0;
                win.set_rule_editor(rule);
                self.editors.borrow_mut().rule_original = None;
            }
            return;
        }
        let mut sub_ed = win.get_sub_editor();
        if sub_ed.open {
            if !sub_ed.busy {
                self.clear_editor_feedback();
                sub_ed.open = false;
                sub_ed.save_feedback = 0;
                win.set_sub_editor(sub_ed);
                self.editors.borrow_mut().sub_original = None;
            }
            return;
        }
        let mut imp = win.get_import_sub();
        if imp.open && !imp.busy {
            self.clear_editor_feedback();
            imp.open = false;
            imp.save_feedback = 0;
            win.set_import_sub(imp);
        }
    }

    fn handle_shortcut_save(self: &Rc<Self>) {
        let Some(win) = self.window() else { return };
        if win.get_has_modal() {
            return;
        }
        if self.active_page() == 6 && self.settings_dirty() {
            self.save_settings(None);
        }
    }

    fn handle_shortcut_refresh(self: &Rc<Self>) {
        let Some(win) = self.window() else { return };
        if win.get_has_modal() {
            return;
        }
        match self.active_page() {
            0 if win.get_home_ip_can_probe() => self.start_ip_probe(),
            4 => self.refresh_connections(true),
            5 => self.refresh_logs(true),
            _ => {}
        }
    }
}
