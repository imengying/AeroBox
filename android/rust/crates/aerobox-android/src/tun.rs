//! Android's interface settings, validated before asking VpnService to establish it.

use ipnetwork::IpNetwork;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{io, net::IpAddr};

#[derive(Deserialize)]
struct Input {
    address: Vec<IpNetwork>,
    #[serde(default = "default_mtu")]
    mtu: u16,
    #[serde(default = "default_auto_route")]
    auto_route: bool,
}

fn default_mtu() -> u16 {
    9000
}

fn default_auto_route() -> bool {
    true
}

#[derive(Debug, Serialize)]
pub struct Prefix {
    pub bytes: Vec<u8>,
    pub length: u8,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TunOptions {
    pub mtu: u16,
    pub addresses: Vec<Prefix>,
    pub routes: Vec<Prefix>,
    pub dns_servers: Vec<Vec<u8>>,
}

fn bytes(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    }
}

/// Probes have no TUN. VPN documents must describe exactly one interface.
pub fn options(document: &Value) -> io::Result<Option<TunOptions>> {
    let inbounds = document["inbounds"]
        .as_array()
        .ok_or_else(|| invalid("$.inbounds: expected array"))?;
    let mut tunnels = inbounds.iter().filter(|inbound| inbound["type"] == "tun");
    let Some(tun) = tunnels.next() else {
        return Ok(None);
    };
    if tunnels.next().is_some() {
        return Err(invalid("exactly one Android TUN inbound is required"));
    }
    let input: Input = serde_json::from_value(tun.clone())
        .map_err(|error| invalid(format!("TUN configuration: {error}")))?;
    if input.address.is_empty() || !(576..=65535).contains(&input.mtu) {
        return Err(invalid(
            "TUN requires IP prefixes and an MTU in 576..=65535",
        ));
    }
    let mut options = TunOptions {
        mtu: input.mtu,
        addresses: input
            .address
            .iter()
            .map(|network| Prefix {
                bytes: bytes(network.ip()),
                length: network.prefix(),
            })
            .collect(),
        routes: Vec::new(),
        dns_servers: Vec::new(),
    };
    if input.auto_route {
        for ipv4 in [true, false] {
            let Some(network) = input
                .address
                .iter()
                .find(|network| network.is_ipv4() == ipv4)
            else {
                continue;
            };
            let next = match network.ip() {
                IpAddr::V4(ip) => u32::from(ip).checked_add(1).map(|ip| IpAddr::V4(ip.into())),
                IpAddr::V6(ip) => u128::from(ip)
                    .checked_add(1)
                    .map(|ip| IpAddr::V6(ip.into())),
            }
            .filter(|ip| network.contains(*ip))
            .filter(|ip| !ipv4 || network.prefix() >= 31 || *ip != network.broadcast())
            .filter(|ip| {
                !input
                    .address
                    .iter()
                    .any(|configured| configured.ip() == *ip)
            })
            .ok_or_else(|| {
                invalid(format!(
                    "TUN prefix has no free next address for DNS: {network}"
                ))
            })?;
            // The interface's own address is routed locally by Android and
            // never reaches the core's DNS interception. Reserve the next IP.
            options.dns_servers.push(bytes(next));
            options.routes.push(Prefix {
                bytes: vec![0; if ipv4 { 4 } else { 16 }],
                length: 0,
            });
        }
    }
    Ok(Some(options))
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn document(addresses: Value) -> Value {
        json!({"inbounds":[{"type":"tun","address":addresses,"mtu":9000,"auto_route":true}]})
    }

    #[test]
    fn dual_stack_uses_unassigned_dns_addresses_and_default_routes() {
        let plan = options(&document(json!(["172.19.0.1/28", "fdfe:dcba:9876::1/126"])))
            .unwrap()
            .unwrap();
        assert_eq!(plan.addresses[0].bytes, [172, 19, 0, 1]);
        assert_eq!(plan.addresses[0].length, 28);
        assert_eq!(plan.addresses[1].length, 126);
        assert_eq!(
            plan.dns_servers,
            [
                vec![172, 19, 0, 2],
                bytes("fdfe:dcba:9876::2".parse().unwrap())
            ]
        );
        assert_eq!(plan.routes[0].bytes, [0; 4]);
        assert_eq!(plan.routes[1].bytes, [0; 16]);
        assert!(plan.routes.iter().all(|route| route.length == 0));
    }

    #[test]
    fn dns_rejects_exhausted_broadcast_and_assigned_addresses() {
        for addresses in [
            json!(["10.0.0.1/32"]),
            json!(["fd00::1/128"]),
            json!(["10.0.0.2/30"]),
            json!(["10.0.0.3/30"]),
            json!(["255.255.255.255/32"]),
            json!(["ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"]),
            json!(["10.0.0.1/30", "10.0.0.2/30"]),
            json!(["fd00::1/126", "fd00::2/126"]),
        ] {
            assert!(
                options(&document(addresses.clone())).is_err(),
                "{addresses}"
            );
        }
        let plan = options(&document(json!(["10.0.0.0/31"]))).unwrap().unwrap();
        assert_eq!(plan.dns_servers, [vec![10, 0, 0, 1]]);
    }

    #[test]
    fn disabled_routes_do_not_require_a_dns_address() {
        let mut doc = document(json!(["10.0.0.1/32", "fd00::1/128"]));
        doc["inbounds"][0]["auto_route"] = false.into();
        let plan = options(&doc).unwrap().unwrap();
        assert!(plan.routes.is_empty() && plan.dns_servers.is_empty());
    }

    #[test]
    fn invalid_interface_fields_fail_without_resolving_names() {
        for addresses in [
            json!([]),
            json!(["localhost/24"]),
            json!(["10.0.0.1/33"]),
            json!(["fd00::1/129"]),
        ] {
            assert!(options(&document(addresses)).is_err());
        }
        for mtu in [0, 575, 65536] {
            let mut doc = document(json!(["10.0.0.1/30"]));
            doc["inbounds"][0]["mtu"] = mtu.into();
            assert!(options(&doc).is_err());
        }
        let mut doc = document(json!(["10.0.0.1/30"]));
        let duplicate = doc["inbounds"][0].clone();
        doc["inbounds"].as_array_mut().unwrap().push(duplicate);
        assert!(options(&doc).is_err());
        assert!(options(&json!({"inbounds":[]})).unwrap().is_none());
    }
}
