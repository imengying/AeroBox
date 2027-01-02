//! Thin Linux adapter over `aerobox-subscription` and `crate::protocol::validate`.
use anyhow::{Context, Result, ensure};
use serde_json::Value;
use url::Url;

pub use aerobox_subscription::{USER_AGENT, skipped_summary, uri};

pub fn parse(body: &str) -> Result<Vec<Value>> {
    aerobox_subscription::parse(body, crate::protocol::validate)
}

/// Subscription downloads and scheduled refreshes keep every usable node and
/// report the rest. This mirrors the Android app: one exotic proxy should not
/// discard an otherwise usable subscription.
pub fn parse_with_skips(body: &str) -> Result<(Vec<Value>, Vec<String>)> {
    aerobox_subscription::parse_with_skips(body, crate::protocol::validate)
}

/// User-triggered URL, app share link or node content; never a clipboard path.
pub fn import_input(input: &str) -> Result<crate::model::Subscription> {
    let input = input.trim_start_matches('\u{feff}').trim();
    ensure!(!input.is_empty(), "请粘贴订阅链接或节点内容");
    let (source, mut name) = match aerobox_subscription::metadata::unwrap_import_link(input)? {
        Some(unwrapped) => (unwrapped.url, unwrapped.name),
        None => (input.to_owned(), None),
    };
    if source.starts_with("http://") || source.starts_with("https://") {
        let mut url = Url::parse(&source).context("订阅地址无效")?;
        ensure!(
            url.host().is_some() && !source.contains(['\n', '\r']),
            "订阅地址无效"
        );
        if name.is_none() {
            name = url.fragment().map(aerobox_subscription::unescape);
        }
        url.set_fragment(None);
        Ok(crate::model::Subscription {
            name: name
                .filter(|n| !n.trim().is_empty())
                .unwrap_or_else(|| "新订阅".into()),
            source: url.to_string(),
            ..Default::default()
        })
    } else {
        let (nodes, import_issues) = parse_with_skips(input)?;
        let updated = crate::model::now();
        let filtered = aerobox_subscription::info::filter_informational_nodes(
            nodes,
            (updated as i64).saturating_mul(1000),
            0,
        );
        let name = if filtered.nodes.len() == 1 {
            filtered.nodes[0]["tag"]
                .as_str()
                .unwrap_or("本地订阅")
                .to_owned()
        } else {
            "本地订阅".into()
        };
        Ok(crate::model::Subscription {
            name,
            nodes: filtered.nodes,
            import_issues,
            total: filtered.traffic_bytes.unwrap_or(0),
            expires: filtered
                .expire_timestamp_millis
                .filter(|&ms| ms > 0)
                .map_or(0, |ms| (ms / 1000) as u64),
            auto_update: false,
            updated,
            ..Default::default()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tsubasa_import_uses_the_shared_node_rules() {
        let nodes = parse(
            "tsubasa://secret@example.com:443?paths=2&also=192.0.2.1,[2001:db8::1]:8443&ports=443,8443#test",
        )
        .unwrap();
        assert!(crate::model::is_connection_node(&nodes[0]));
        assert_eq!(nodes[0]["ports"], "443,8443");
        let converted = crate::protocol::convert_outbound(nodes[0].clone(), "fixture").unwrap();
        assert_eq!(
            converted["client_chains"][0]["chain"][0]["protocol"]["ports"],
            serde_json::json!([443, 8443])
        );
        let mut invalid = nodes[0].clone();
        invalid["domain_resolver"] = serde_json::json!("custom");
        assert!(crate::protocol::validate(&invalid).is_err());
        assert!(parse("tsubasa://secret@example.com:443?also=192.0.2.1:0").is_err());
        assert!(parse("tsubasa://secret@example.com:443?ports=443,443").is_err());
    }

    #[test]
    fn import_links_and_local_content_keep_their_meaning() {
        for input in [
            "https://example.com/sub?token=x%2Fy#%E8%AE%A2%E9%98%85",
            "hiddify://import/https://example.com/sub?token=x%2Fy#%E8%AE%A2%E9%98%85",
            "hiddify://import/https%3A%2F%2Fexample.com%2Fsub%3Ftoken%3Dx%252Fy%23%E8%AE%A2%E9%98%85",
            "sing-box://import-remote-profile?url=https%3A%2F%2Fexample.com%2Fsub%3Ftoken%3Dx%252Fy&name=%E8%AE%A2%E9%98%85",
        ] {
            let sub = import_input(input).unwrap();
            assert_eq!(sub.name, "订阅");
            assert_eq!(sub.source, "https://example.com/sub?token=x%2Fy");
            assert!(sub.auto_update);
        }
        let local = import_input("\u{feff}{\"outbounds\":[{\"type\":\"socks\",\"tag\":\"本地\",\"server\":\"127.0.0.1\",\"server_port\":1080}]}").unwrap();
        assert!(local.source.is_empty() && !local.auto_update);
        assert_eq!(local.nodes.len(), 1);
        let with_banners = import_input(
            "{\"outbounds\":[\
                {\"type\":\"socks\",\"tag\":\"剩余流量：120 GB\",\"server\":\"127.0.0.1\",\"server_port\":1080},\
                {\"type\":\"socks\",\"tag\":\"套餐到期：2027-01-01\",\"server\":\"127.0.0.1\",\"server_port\":1080},\
                {\"type\":\"socks\",\"tag\":\"官网：https://example.com\",\"server\":\"127.0.0.1\",\"server_port\":1080},\
                {\"type\":\"socks\",\"tag\":\"东京 01\",\"server\":\"127.0.0.1\",\"server_port\":1081}\
            ]}",
        )
        .unwrap();
        assert_eq!(with_banners.name, "东京 01");
        assert_eq!(with_banners.nodes.len(), 1);
        assert_eq!(with_banners.total, 120 * 1024 * 1024 * 1024);
        assert_eq!(with_banners.expires, 1_798_761_600);
        for invalid in [
            "",
            "[]",
            "/etc/passwd",
            "hiddify://import/file:///etc/passwd",
            "sing-box://import-remote-profile?url=file%3A%2F%2F%2Fetc%2Fpasswd",
            "https://example.com/a\nhttps://example.com/b",
        ] {
            assert!(import_input(invalid).is_err(), "accepted {invalid}");
        }
    }

    #[test]
    fn reality_uses_default_firefox_without_changing_authentication() {
        let node = uri("vless://00000000-0000-4000-8000-000000000001@example.com:443?security=reality&pbk=CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk&sid=ab#R").unwrap();
        assert_eq!(
            node["tls"]["reality"]["public_key"],
            "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk"
        );
        crate::protocol::validate(&node).unwrap();
        let converted = crate::protocol::convert_outbound(node, "fixture").unwrap();
        let reality = &converted["client_chains"][0]["chain"][0]["protocol"];
        assert_eq!(reality["fingerprint"], "firefox");
        assert_eq!(reality["short_id"], "ab");

        let pqv = "A".repeat(2603);
        let pq_node = uri(&format!(
            "vless://00000000-0000-4000-8000-000000000001@example.com:443?security=reality&pbk=CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk&sid=ab&pqv={pqv}#RPQ"
        ))
        .unwrap();
        assert_eq!(pq_node["tls"]["reality"]["mldsa65_verify"], pqv);
        let pq_converted = crate::protocol::convert_outbound(pq_node, "fixture").unwrap();
        assert_eq!(
            pq_converted["client_chains"][0]["chain"][0]["protocol"]["mldsa65_verify"],
            pqv
        );
    }
}
