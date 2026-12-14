use super::{AppController, NodeItem};
use aerobox_for_linux::{engine::Service, model::NodeSelection, net::session::CancellationToken};
use slint::Model;
use std::{
    collections::{HashMap, HashSet},
    rc::Rc,
};

#[derive(Default)]
pub struct NodesState {
    pub subscription_id: String,
    source: (u64, Option<u64>),
    epoch: u64,
    pub selecting_tag: Option<String>,
    pub batch_testing: bool,
    pub testing_tags: HashSet<String>,
    pub delays: HashMap<String, Result<u64, ()>>,
    pub tokens: Vec<CancellationToken>,
}

impl NodesState {
    fn latest_delay(&self, tag: &str, previous: Option<u64>) -> Option<Result<u64, ()>> {
        self.delays.get(tag).copied().or_else(|| previous.map(Ok))
    }

    pub fn cancel_probes(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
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
            self.nodes_model.set_vec(Vec::new());
            win.set_nodes_batch_testing(false);
            return;
        }

        let source = (
            self.service.subscription_revision(),
            self.service.status().generation,
        );
        {
            let mut ns = self.nodes.borrow_mut();
            if ns.subscription_id != sub_id || ns.source != source {
                ns.cancel_probes();
                ns.delays.clear();
                ns.selecting_tag = None;
                ns.subscription_id = sub_id.clone();
                ns.source = source;
            }
        }

        let nodes = self.service.subscription_nodes(&sub_id).unwrap_or_default();
        win.set_nodes_has_subscription(true);

        let ns = self.nodes.borrow();
        let items: Vec<NodeItem> = nodes
            .into_iter()
            .map(|n| {
                let (delay_text, delay_level) = ns
                    .latest_delay(&n.node_tag, n.delay_ms)
                    .map(format_delay)
                    .unwrap_or_default();
                NodeItem {
                    selecting: ns.selecting_tag.as_deref() == Some(n.node_tag.as_str()),
                    testing: ns.testing_tags.contains(&n.node_tag),
                    tag: n.node_tag.into(),
                    protocol: n.protocol.into(),
                    selected: n.selected,
                    delay_text: delay_text.into(),
                    delay_level,
                }
            })
            .collect();

        self.nodes_model.set_vec(items);
        win.set_nodes_batch_testing(ns.batch_testing);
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
        let epoch = {
            let mut ns = self.nodes.borrow_mut();
            if batch_mode {
                ns.batch_testing = true;
            }
            for t in &tags {
                ns.testing_tags.insert(t.clone());
            }
            ns.tokens.push(batch.cancellation());
            ns.epoch
        };
        self.refresh_nodes();

        Service::executor().spawn(async move {
            while let Some(res) = batch.next().await {
                let tag = res.node.node_tag;
                let delay = res.delay.map_err(|_| ());
                Self::invoke_on_ui(move |ctrl| {
                    {
                        let mut ns = ctrl.nodes.borrow_mut();
                        if ns.epoch != epoch {
                            return;
                        }
                        ns.testing_tags.remove(&tag);
                        ns.delays.insert(tag.clone(), delay);
                    }
                    for i in 0..ctrl.nodes_model.row_count() {
                        if let Some(mut row) = ctrl.nodes_model.row_data(i)
                            && row.tag.as_str() == tag
                        {
                            let (text, level) = format_delay(delay);
                            row.testing = false;
                            row.delay_text = text.into();
                            row.delay_level = level;
                            ctrl.nodes_model.set_row_data(i, row);
                            break;
                        }
                    }
                });
            }
            drop(batch);
            Self::invoke_on_ui(move |ctrl| {
                {
                    let mut ns = ctrl.nodes.borrow_mut();
                    if ns.epoch != epoch {
                        return;
                    }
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

fn format_delay(res: Result<u64, ()>) -> (String, i32) {
    match res {
        Ok(0) => ("超时".into(), 3),
        Ok(ms) if ms <= 300 => (format!("{ms} ms"), 1),
        Ok(ms) if ms <= 600 => (format!("{ms} ms"), 2),
        Ok(ms) => (format!("{ms} ms"), 3),
        Err(()) => ("失败".into(), 3),
    }
}

#[cfg(test)]
mod tests {
    use super::NodesState;

    #[test]
    fn latest_failure_overrides_an_older_success() {
        let mut state = NodesState::default();
        assert_eq!(state.latest_delay("a", Some(42)), Some(Ok(42)));
        state.delays.insert("a".into(), Err(()));
        assert_eq!(state.latest_delay("a", Some(42)), Some(Err(())));
    }
}
