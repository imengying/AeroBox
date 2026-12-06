use serde::Serialize;
use shoes::embedding::ConnectionSnapshot;

/// The connection fields consumed by the App, independent of the Clash API schema.
#[derive(Debug, Serialize)]
pub struct TrackedConnection {
    pub id: String,
    pub network: String,
    pub source: String,
    pub destination: String,
    pub domain: String,
    pub process: String,
    pub outbound: String,
    pub rule: String,
    pub upload: u64,
    pub download: u64,
}

impl From<ConnectionSnapshot> for TrackedConnection {
    fn from(mut connection: ConnectionSnapshot) -> Self {
        let metadata = connection.metadata;
        let source = endpoint(&metadata.source_ip, &metadata.source_port);
        let destination = if metadata.remote_destination.trim().is_empty() {
            endpoint(&metadata.destination_ip, &metadata.destination_port)
        } else {
            metadata.remote_destination
        };
        let domain = if metadata.host.trim().is_empty() {
            metadata.sniff_host
        } else {
            metadata.host
        };
        // The last chain element is the selected outbound; intermediate client
        // identities and the direct group's internal name are not App fields.
        let outbound = connection.chains.pop().unwrap_or_default();
        let outbound = match outbound.as_str() {
            "__aerobox_direct" | "DIRECT" => "direct".into(),
            _ => outbound,
        };
        Self {
            id: connection.id,
            network: metadata.network,
            source,
            destination,
            domain,
            process: metadata.process,
            outbound,
            rule: connection.rule_payload,
            // Kotlin consumes signed Long counters. Never wrap a large total
            // into a negative byte count while crossing the language boundary.
            upload: connection.upload.min(i64::MAX as u64),
            download: connection.download.min(i64::MAX as u64),
        }
    }
}

fn endpoint(ip: &str, port: &str) -> String {
    if ip.is_empty() {
        String::new()
    } else if ip.contains(':') {
        format!("[{ip}]:{port}")
    } else {
        format!("{ip}:{port}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn native_row() -> ConnectionSnapshot {
        let mut row = ConnectionSnapshot {
            id: "flow-1".into(),
            start: "unused start time".into(),
            metadata: Default::default(),
            chains: vec!["internal-client".into(), "proxy".into()],
            provider_chains: vec![],
            rule: "Shoes",
            rule_payload: "destination_port=443".into(),
            upload: 123,
            download: 456,
            shoes_generation: 7,
            notes: None,
        };
        row.metadata.network = "tcp".into();
        row.metadata.source_ip = "fd00::1".into();
        row.metadata.source_port = "12345".into();
        row.metadata.destination_ip = "2001:db8::1".into();
        row.metadata.destination_port = "443".into();
        row.metadata.sniff_host = "sniff.example".into();
        row.metadata.process = "com.example.browser".into();
        row
    }

    #[test]
    fn app_rows_preserve_endpoints_owner_rules_and_routed_outbound() {
        for (chain, expected) in [
            (vec!["internal-client", "proxy"], "proxy"),
            (vec!["direct", "__aerobox_direct"], "direct"),
            (vec!["DIRECT"], "direct"),
            (vec![], ""),
        ] {
            let mut native = native_row();
            native.chains = chain.into_iter().map(String::from).collect();
            let row = TrackedConnection::from(native);
            assert_eq!(row.id, "flow-1");
            assert_eq!(row.network, "tcp");
            assert_eq!(row.source, "[fd00::1]:12345");
            assert_eq!(row.destination, "[2001:db8::1]:443");
            assert_eq!(row.domain, "sniff.example");
            assert_eq!(row.process, "com.example.browser");
            assert_eq!(row.outbound, expected);
            assert_eq!(row.rule, "destination_port=443");
            assert_eq!((row.upload, row.download), (123, 456));
            let encoded = serde_json::to_value(row).unwrap();
            assert_eq!(encoded.as_object().unwrap().len(), 10);
            assert!(encoded.get("metadata").is_none() && encoded.get("chains").is_none());
        }
    }

    #[test]
    fn app_rows_prefer_remote_destination_and_host_and_bound_long_counters() {
        let mut native = native_row();
        native.metadata.remote_destination = "resolved.example:8443".into();
        native.metadata.host = "original.example".into();
        native.upload = u64::MAX;
        native.download = u64::MAX;
        let row = TrackedConnection::from(native);
        assert_eq!(row.destination, "resolved.example:8443");
        assert_eq!(row.domain, "original.example");
        assert_eq!(row.upload, i64::MAX as u64);
        assert_eq!(row.download, i64::MAX as u64);
        let mut native = native_row();
        native.metadata.source_ip.clear();
        native.metadata.destination_ip = "192.0.2.1".into();
        native.metadata.remote_destination = " \t".into();
        native.metadata.host = " \t".into();
        let row = TrackedConnection::from(native);
        assert_eq!(row.source, "");
        assert_eq!(row.destination, "192.0.2.1:443");
        assert_eq!(row.domain, "sniff.example");
    }
}
