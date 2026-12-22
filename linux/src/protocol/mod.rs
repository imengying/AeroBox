//! Thin Linux adapter over the shared `aerobox-config` protocol converter and
//! `shoes` offline client validator.
#![forbid(unsafe_code)]

pub use aerobox_config::{Error, Result, convert_outbound, server_port};

use anyhow::Context;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{HashSet, VecDeque},
    sync::{Mutex, OnceLock},
};

/// Validate external subscription fields before they can become stored nodes.
pub fn validate(node: &Value) -> anyhow::Result<()> {
    anyhow::ensure!(
        node.get("domain_resolver").is_none(),
        "节点域名解析由设置中的直连 DNS 控制，不支持单节点 domain_resolver"
    );
    let kind = node["type"].as_str().unwrap_or_default();
    anyhow::ensure!(
        [
            "shadowsocks",
            "vmess",
            "vless",
            "trojan",
            "anytls",
            "hysteria2",
            "tuic",
            "tsubasa",
            "naive",
            "socks",
            "http"
        ]
        .contains(&kind),
        "不支持的节点协议：{kind}"
    );
    // State validation runs on ordinary settings saves too. Cache only pure
    // static successes, keyed by every source field; never retain credential
    // copies or let cached results replace startup's file/connection checks.
    let key: [u8; 32] = Sha256::digest(serde_json::to_vec(node)?).into();
    static CACHE: OnceLock<Mutex<ValidationCache>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(ValidationCache::default()));
    if cache
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .known
        .contains(&key)
    {
        return Ok(());
    }
    let name = node["tag"].as_str().unwrap_or("未命名节点");
    let value = convert_outbound(node.clone(), &format!("节点「{name}」"))?;
    let config: crate::net::config::Config =
        serde_json::from_value(value).with_context(|| format!("节点「{name}」参数无效"))?;
    let crate::net::config::Config::ClientConfigGroup(group) = config else {
        anyhow::bail!("节点「{name}」未转换成客户端配置");
    };
    let mut members = group.client_chains.into_vec().into_iter();
    let Some(crate::net::config::ClientGroupMember::Client(
        crate::net::config::ConfigSelection::Config(client),
    )) = members.next()
    else {
        anyhow::bail!("节点「{name}」必须转换成一个独立客户端");
    };
    anyhow::ensure!(members.next().is_none(), "节点「{name}」包含多个客户端");
    crate::net::config::validate_client_config(client)
        .with_context(|| format!("节点「{name}」参数无效"))?;
    cache
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(key);
    Ok(())
}

#[derive(Default)]
struct ValidationCache {
    known: HashSet<[u8; 32]>,
    order: VecDeque<[u8; 32]>,
}

impl ValidationCache {
    fn insert(&mut self, key: [u8; 32]) {
        if self.known.insert(key) {
            self.order.push_back(key);
            if self.order.len() > 2048 {
                self.known.remove(&self.order.pop_front().unwrap());
            }
        }
    }
}
