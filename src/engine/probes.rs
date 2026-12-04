use super::*;
use crate::net::session::CancellationToken;
use futures::{StreamExt, stream};

const CONCURRENCY: usize = 4;

pub(super) struct ProbeRegistry {
    cancelled: CancellationToken,
    next_id: u64,
    latest: HashMap<NodeSelection, u64>,
}

impl Default for ProbeRegistry {
    fn default() -> Self {
        Self {
            cancelled: CancellationToken::new(),
            next_id: 1,
            latest: HashMap::new(),
        }
    }
}

impl ProbeRegistry {
    pub(super) fn cancel(&mut self) {
        self.cancelled.cancel();
        self.cancelled = CancellationToken::new();
        self.latest.clear();
    }
}

pub struct NodeTestResult {
    pub node: NodeSelection,
    pub delay: Result<u64>,
}

/// Owns one batch. Dropping it cancels queued and in-flight measurements.
pub struct NodeTestBatch {
    cancelled: CancellationToken,
    results: tokio::sync::mpsc::Receiver<NodeTestResult>,
}

impl NodeTestBatch {
    pub fn cancellation(&self) -> CancellationToken {
        self.cancelled.clone()
    }

    pub async fn next(&mut self) -> Option<NodeTestResult> {
        tokio::select! {
            biased;
            _ = self.cancelled.cancelled() => None,
            result = self.results.recv() => result,
        }
    }
}

impl Drop for NodeTestBatch {
    fn drop(&mut self) {
        self.cancelled.cancel();
    }
}

struct ProbeNode {
    key: NodeSelection,
    source: Value,
    active: Option<(Arc<Session>, String)>,
}

struct ProbeContext {
    settings: Settings,
    generation: Option<u64>,
    revision: u64,
}

impl Service {
    pub(super) fn cancel_node_tests(&self) {
        self.probes.lock().unwrap().cancel();
    }

    /// All nodes share one snapshot. Preparation runs on the existing blocking
    /// executor; probes use four asynchronous slots and deliver each result as
    /// soon as it completes, independent of slower nodes in the same batch.
    pub fn test_subscription_nodes(&self, nodes: Vec<NodeSelection>) -> NodeTestBatch {
        let (id, cancelled) = {
            let mut probes = self.probes.lock().unwrap();
            let id = probes.next_id;
            probes.next_id = probes.next_id.wrapping_add(1);
            for node in &nodes {
                probes.latest.insert(node.clone(), id);
            }
            (id, probes.cancelled.child_token())
        };
        let (results, received) = tokio::sync::mpsc::channel(CONCURRENCY);
        let batch = NodeTestBatch {
            cancelled: cancelled.clone(),
            results: received,
        };
        let service = self.this.clone();
        let registry = self.probes.clone();
        runtime::executor().spawn(async move {
            let work = async {
                let source = service.clone();
                let token = cancelled.clone();
                let requested = nodes.clone();
                let prepared = tokio::task::spawn_blocking(move || {
                    source
                        .upgrade()
                        .context("应用正在退出")?
                        .prepare_node_tests(requested, &token)
                })
                .await
                .context("测速准备任务意外结束")
                .and_then(|result| result);
                let (context, nodes) = match prepared {
                    Ok(prepared) => prepared,
                    Err(error) => {
                        for node in nodes {
                            if results
                                .send(NodeTestResult {
                                    node,
                                    delay: Err(anyhow::anyhow!("{error:#}")),
                                })
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        return;
                    }
                };
                let context = Arc::new(context);
                let measurements = stream::iter(nodes).map(|node| {
                    let context = context.clone();
                    let service = &service;
                    let cancelled = &cancelled;
                    async move {
                        let delay = measure(&node, &context.settings).await;
                        let key = node.key.clone();
                        let delay = match delay {
                            Ok(delay) => {
                                let service = service.clone();
                                let cancelled = cancelled.clone();
                                tokio::task::spawn_blocking(move || {
                                    service
                                        .upgrade()
                                        .context("应用正在退出")?
                                        .save_node_delay(id, &cancelled, &node, &context, delay)
                                })
                                .await
                                .context("保存测速结果的任务意外结束")
                                .and_then(|result| result)
                            }
                            Err(error) => Err(error),
                        };
                        NodeTestResult { node: key, delay }
                    }
                });
                let measurements = measurements.buffer_unordered(CONCURRENCY);
                tokio::pin!(measurements);
                while let Some(result) = measurements.next().await {
                    if results.send(result).await.is_err() {
                        break;
                    }
                }
            };
            tokio::select! {
                biased;
                _ = cancelled.cancelled() => {},
                _ = results.closed() => {},
                _ = work => {},
            }
            registry
                .lock()
                .unwrap()
                .latest
                .retain(|_, batch| *batch != id);
        });
        batch
    }

    pub fn test_subscription_node(&self, id: &str, tag: &str) -> Result<u64> {
        let mut batch = self.test_subscription_nodes(vec![NodeSelection {
            subscription_id: id.into(),
            node_tag: tag.into(),
        }]);
        runtime::executor().block_on(async { batch.next().await.context("测速已取消")?.delay })
    }

    fn prepare_node_tests(
        &self,
        requested: Vec<NodeSelection>,
        cancelled: &CancellationToken,
    ) -> Result<(ProbeContext, Vec<ProbeNode>)> {
        let _op = self.operation.lock().unwrap();
        ensure!(
            !cancelled.is_cancelled() && !self.closing.load(Ordering::SeqCst),
            "测速已取消"
        );
        let state = self.snapshot();
        let context = ProbeContext {
            settings: state.settings,
            generation: self.status().generation,
            revision: self.subscription_revision(),
        };
        // Move node values out of the single snapshot; discard unrelated rule
        // data before waiting for network responses.
        let mut sources: HashMap<_, _> = state
            .subscriptions
            .into_iter()
            .flat_map(|subscription| {
                subscription.nodes.into_iter().map(move |source| {
                    (
                        NodeSelection {
                            subscription_id: subscription.id.clone(),
                            node_tag: source["tag"].as_str().unwrap_or_default().into(),
                        },
                        source,
                    )
                })
            })
            .collect();
        let run = self.running.lock().unwrap();
        let mut nodes = Vec::with_capacity(requested.len());
        for key in requested {
            let source = sources.remove(&key).context("节点不存在或重复测速")?;
            ensure!(
                model::has_selectable_node(std::slice::from_ref(&source)),
                "节点不可测速"
            );
            let active = run
                .session
                .as_ref()
                .filter(|session| session.is_running())
                .and_then(|session| {
                    run.prepared
                        .as_ref()?
                        .nodes
                        .get(&key)
                        .filter(|node| node.source == source)
                        .map(|node| (session.clone(), node.tag.clone()))
                });
            nodes.push(ProbeNode {
                key,
                source,
                active,
            });
        }
        Ok((context, nodes))
    }

    fn save_node_delay(
        &self,
        id: u64,
        cancelled: &CancellationToken,
        node: &ProbeNode,
        context: &ProbeContext,
        delay: u64,
    ) -> Result<u64> {
        let _op = self.operation.lock().unwrap();
        let probes = self.probes.lock().unwrap();
        ensure!(
            !cancelled.is_cancelled()
                && probes.latest.get(&node.key) == Some(&id)
                && self.status().generation == context.generation
                && self.subscription_revision() == context.revision,
            "测速已取消或连接已变化"
        );
        let store = self.store.lock().unwrap();
        ensure!(
            store.state.settings == context.settings
                && store.state.subscriptions.iter().any(|subscription| {
                    subscription.id == node.key.subscription_id
                        && subscription
                            .nodes
                            .iter()
                            .any(|source| source == &node.source)
                }),
            "测速配置已变化"
        );
        self.running
            .lock()
            .unwrap()
            .delays
            .insert(node.key.clone(), delay);
        Ok(delay)
    }
}

async fn measure(node: &ProbeNode, settings: &Settings) -> Result<u64> {
    let delay = if let Some((session, name)) = &node.active {
        session
            .urltest(
                name.clone(),
                settings.test_url.clone(),
                u64::from(settings.test_timeout),
            )
            .await?
    } else {
        let configs = runtime::prepare_probe(&node.source, settings)?;
        crate::net::session::probe_outbound(
            configs,
            "probe-node",
            &settings.test_url,
            u64::from(settings.test_timeout),
        )
        .await?
    };
    Ok(u64::from(delay))
}
