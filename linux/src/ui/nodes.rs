use super::{AppController, NodeItem};
use aerobox_for_linux::{model::NodeSelection, net::session::CancellationToken};
use slint::{Model, ModelRc, VecModel};
use std::{
    collections::{HashMap, HashSet},
    rc::Rc,
};

#[derive(Default)]
pub struct NodesState {
    pub subscription_id: String,
    pub selecting_tag: Option<String>,
    pub batch_testing: bool,
    pub testing_tags: HashSet<String>,
    pub delays: HashMap<String, Result<u64, String>>,
    pub tokens: Vec<CancellationToken>,
}

impl NodesState {
    pub fn cancel_probes(&mut self) {
        for token in self.tokens.drain(..) {
            token.cancel();
        }
        self.batch_testing = false;
        self.testing_tags.clear();
    }
}

impl AppController {
    pub fn cancel_node_probes(&self) {
        self.nodes.borrow_mut().cancel_probes();
    }

    pub fn refresh_nodes(self: &Rc<Self>) {
        let Some(win) = self.window() else { return };
        let sub_id = self.service.settings().active_subscription;
        if sub_id.is_empty() {
            self.nodes.borrow_mut().cancel_probes();
            self.nodes.borrow_mut().subscription_id.clear();
            win.set_nodes_has_subscription(false);
            win.set_nodes_list(ModelRc::new(VecModel::<NodeItem>::default()));
            win.set_nodes_batch_testing(false);
            win.set_nodes_any_busy(false);
            return;
        }

        let switched_sub = self.nodes.borrow().subscription_id != sub_id;
        if switched_sub {
            let mut ns = self.nodes.borrow_mut();
            ns.cancel_probes();
            ns.delays.clear();
            ns.selecting_tag = None;
            ns.subscription_id = sub_id.clone();
        }

        let nodes = self.service.subscription_nodes(&sub_id).unwrap_or_default();
        win.set_nodes_has_subscription(true);

        let ns = self.nodes.borrow();
        let items: Vec<NodeItem> = nodes
            .into_iter()
            .map(|n| {
                let cached = ns.delays.get(&n.node_tag);
                let (delay_text, delay_level, tooltip) = match (n.delay_ms, cached) {
                    (Some(ms), _) => format_delay(Ok(ms)),
                    (None, Some(res)) => format_delay(res.clone()),
                    (None, None) => (String::new(), 0, n.node_tag.clone()),
                };
                NodeItem {
                    selecting: ns.selecting_tag.as_deref() == Some(n.node_tag.as_str()),
                    testing: ns.testing_tags.contains(&n.node_tag),
                    tag: n.node_tag.into(),
                    protocol: n.protocol.into(),
                    selected: n.selected,
                    delay_text: delay_text.into(),
                    delay_level,
                    tooltip: tooltip.into(),
                }
            })
            .collect();

        win.set_nodes_list(ModelRc::new(VecModel::from(items)));
        win.set_nodes_batch_testing(ns.batch_testing);
        win.set_nodes_any_busy(ns.selecting_tag.is_some() || self.jobs.get() > 0);
    }

    pub fn select_node(self: &Rc<Self>, tag: String) {
        let sub_id = self.nodes.borrow().subscription_id.clone();
        if sub_id.is_empty() || self.jobs.get() > 0 || self.nodes.borrow().selecting_tag.is_some() {
            return;
        }
        {
            let mut ns = self.nodes.borrow_mut();
            ns.cancel_probes();
            ns.selecting_tag = Some(tag.clone());
        }
        self.refresh_nodes();

        let service = self.service.clone();
        self.spawn_job(
            move || service.select_subscription_node(&sub_id, &tag),
            move |ctrl, result| {
                ctrl.nodes.borrow_mut().selecting_tag = None;
                if let Err(err) = result {
                    ctrl.show_error("选择节点失败", &err);
                }
                ctrl.refresh_nodes();
                ctrl.refresh_home();
            },
        );
    }

    pub fn test_single_node(self: &Rc<Self>, tag: String) {
        let sub_id = self.nodes.borrow().subscription_id.clone();
        if sub_id.is_empty() {
            return;
        }
        {
            let ns = self.nodes.borrow();
            if ns.selecting_tag.is_some() || ns.batch_testing || ns.testing_tags.contains(&tag) {
                return;
            }
        }
        self.start_node_probes(sub_id, vec![tag], false);
    }

    pub fn test_all_nodes(self: &Rc<Self>) {
        let sub_id = self.nodes.borrow().subscription_id.clone();
        if sub_id.is_empty() {
            return;
        }
        {
            let ns = self.nodes.borrow();
            if ns.selecting_tag.is_some() || ns.batch_testing || !ns.testing_tags.is_empty() {
                return;
            }
        }
        let tags: Vec<String> = self
            .service
            .subscription_nodes(&sub_id)
            .unwrap_or_default()
            .into_iter()
            .map(|n| n.node_tag)
            .collect();
        if tags.is_empty() {
            return;
        }
        self.start_node_probes(sub_id, tags, true);
    }

    fn start_node_probes(self: &Rc<Self>, sub_id: String, tags: Vec<String>, batch_mode: bool) {
        let selections: Vec<NodeSelection> = tags
            .iter()
            .map(|t| NodeSelection {
                subscription_id: sub_id.clone(),
                node_tag: t.clone(),
            })
            .collect();
        let mut batch = self.service.test_subscription_nodes(selections);
        let token = batch.cancellation();
        {
            let mut ns = self.nodes.borrow_mut();
            if batch_mode {
                ns.batch_testing = true;
            }
            for t in &tags {
                ns.testing_tags.insert(t.clone());
            }
            ns.tokens.push(token.clone());
        }
        self.refresh_nodes();

        let sub_expected = sub_id;
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("probe consumer runtime");
            rt.block_on(async {
                while let Some(res) = batch.next().await {
                    let tag = res.node.node_tag;
                    let delay = res.delay.map_err(|e| format!("{e:#}"));
                    let sub_expected = sub_expected.clone();
                    Self::invoke_on_ui(move |ctrl| {
                        {
                            let mut ns = ctrl.nodes.borrow_mut();
                            if ns.subscription_id != sub_expected {
                                return;
                            }
                            ns.testing_tags.remove(&tag);
                            ns.delays.insert(tag.clone(), delay.clone());
                        }
                        if let Some(win) = ctrl.window() {
                            let model = win.get_nodes_list();
                            if let Some(vec_model) =
                                model.as_any().downcast_ref::<VecModel<NodeItem>>()
                            {
                                for i in 0..vec_model.row_count() {
                                    if let Some(mut row) = vec_model.row_data(i)
                                        && row.tag.as_str() == tag
                                    {
                                        let (text, level, tip) = format_delay(delay.clone());
                                        row.testing = false;
                                        row.delay_text = text.into();
                                        row.delay_level = level;
                                        row.tooltip = tip.into();
                                        vec_model.set_row_data(i, row);
                                        break;
                                    }
                                }
                            }
                        }
                    });
                }
            });
            Self::invoke_on_ui(move |ctrl| {
                {
                    let mut ns = ctrl.nodes.borrow_mut();
                    if batch_mode {
                        ns.batch_testing = false;
                    }
                    for t in &tags {
                        ns.testing_tags.remove(t);
                    }
                    ns.tokens.retain(|t| !t.is_cancelled());
                }
                if ctrl.active_page() == 1 {
                    ctrl.refresh_nodes();
                }
            });
        });
    }
}

fn format_delay(res: Result<u64, String>) -> (String, i32, String) {
    match res {
        Ok(0) => ("超时".into(), 3, "超时".into()),
        Ok(ms) if ms <= 300 => (format!("{ms} ms"), 1, format!("{ms} ms")),
        Ok(ms) if ms <= 600 => (format!("{ms} ms"), 2, format!("{ms} ms")),
        Ok(ms) => (format!("{ms} ms"), 3, format!("{ms} ms")),
        Err(err) => ("失败".into(), 3, err),
    }
}
