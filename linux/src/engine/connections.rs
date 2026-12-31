use super::*;

impl Service {
    pub fn connections(&self) -> Result<Vec<ConnectionSnapshot>> {
        let _op = self.operation.lock().unwrap();
        let mut connections = runtime::executor()
            .block_on(self.session()?.connections())?
            .connections;
        if connections.is_empty() {
            return Ok(connections);
        }
        let run = self.running.lock().unwrap();
        let prepared = run.prepared.as_ref().context("请先启动连接")?;
        let names: HashMap<_, _> = prepared
            .nodes
            .iter()
            .map(|(selection, node)| (node.tag.as_str(), selection.node_tag.as_str()))
            .collect();
        for connection in &mut connections {
            for chain in &mut connection.chains {
                let name = match chain.as_str() {
                    "proxy" => "代理",
                    "direct" | "DIRECT" => "直连",
                    key => match names
                        .get(key)
                        .or_else(|| names.get(key.strip_suffix("-transport")?))
                    {
                        Some(name) => name,
                        None => continue,
                    },
                };
                name.clone_into(chain);
            }
        }
        Ok(connections)
    }
    pub fn close_connection(&self, id: &str) -> Result<()> {
        runtime::executor().block_on(self.session()?.close_connection(id.into()))?;
        Ok(())
    }
    pub fn close_all_connections(&self, generation: u64) -> Result<()> {
        let session = {
            let run = self.running.lock().unwrap();
            ensure!(run.generation == Some(generation), "连接会话已变更");
            run.session.clone().context("请先启动连接")?
        };
        runtime::executor().block_on(session.close_all())?;
        Ok(())
    }
    pub fn traffic(&self) -> Result<crate::traffic::Counters> {
        let stats = runtime::executor().block_on(self.session()?.stats())?;
        Ok(crate::traffic::Counters {
            download: stats.download_total,
            upload: stats.upload_total,
            connections: stats.active_connections,
        })
    }
}
