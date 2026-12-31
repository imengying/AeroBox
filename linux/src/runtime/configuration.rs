//! Construct application-owned configuration directly from runtime types.
//! JSON is decoded only at the external subscription boundary.
use super::*;
use crate::net::{
    config::{self, *},
    network::dns::IpStrategy,
    network::rules::Expression,
    option_util::{NoneOrSome, OneOrSome},
};

pub(super) fn chain(name: &str) -> ClientChain {
    ClientChain {
        hops: OneOrSome::One(ClientChainHop::Single(ConfigSelection::GroupName(
            name.into(),
        ))),
    }
}

pub(super) fn selector(name: &str, members: impl IntoIterator<Item = String>) -> Config {
    Config::ClientConfigGroup(ClientConfigGroup {
        client_group: name.into(),
        group_type: GroupType::Selector,
        default: None,
        client_chains: OneOrSome::Some(
            members
                .into_iter()
                .map(|member| ClientGroupMember::Client(ConfigSelection::GroupName(member)))
                .collect(),
        ),
    })
}

pub(super) fn node(source: &Value, tag: &str, settings: &Settings) -> Result<Config> {
    let mut node = source.clone();
    let name = source["tag"].as_str().unwrap_or(tag);
    node["tag"] = tag.into();
    node["domain_resolver"] = json!({"server":"dns-direct", "ip_strategy":strategy(settings)});
    serde_json::from_value(protocol::convert_outbound(
        node,
        &format!("节点「{name}」"),
    )?)
    .context("节点转换结果无效")
}

pub(super) fn strategy(settings: &Settings) -> IpStrategy {
    if settings.ipv6 {
        IpStrategy::Ipv4ThenIpv6
    } else {
        IpStrategy::Ipv4Only
    }
}

pub(super) fn dns_group(
    name: &str,
    servers: Vec<DnsServerSpec>,
    routing: Option<config::dns::DnsRoutingConfig>,
) -> Config {
    Config::DnsConfigGroup(DnsConfigGroup {
        dns_group: name.into(),
        routing,
        hosts: Default::default(),
        fake_ip: None,
        dns_servers: NoneOrSome::Some(servers),
    })
}

pub(super) fn upstream(
    url: String,
    route: Option<&str>,
    bootstrap: Option<&str>,
    settings: &Settings,
) -> DnsServerSpec {
    DnsServerSpec::WithOptions {
        url,
        client_chain: route.map_or(NoneOrSome::Unspecified, |name| NoneOrSome::One(chain(name))),
        bootstrap_url: bootstrap.map(str::to_owned),
        server_name: None,
        ip_strategy: strategy(settings),
        timeout_secs: 5,
        connect_timeout_secs: 5,
        attempts: 1,
        native_cache_secs: None,
    }
}

pub(super) fn route(
    expression: Expression,
    target: Option<&str>,
    no_resolve: bool,
) -> ConfigSelection<RuleConfig> {
    ConfigSelection::Config(RuleConfig {
        criteria: config::rules::RuleCriteria {
            expression,
            no_resolve,
            description: None,
            compiled: None,
        },
        action: target.map_or(RuleActionConfig::Block, |name| RuleActionConfig::Allow {
            override_address: None,
            client_chains: NoneOrSome::One(chain(name)),
        }),
    })
}

pub(super) fn dns_rule(
    conditions: Expression,
    target: Option<&str>,
    domain_only: bool,
    query_types: Vec<u16>,
    rcode: Option<u16>,
) -> config::dns::DnsRoutingRule {
    config::dns::DnsRoutingRule {
        conditions,
        domain_only,
        query_types,
        server: target.map(str::to_owned),
        rcode,
        fake_ip: false,
        compiled: None,
    }
}

pub(super) fn global(dir: &Path) -> Config {
    Config::GlobalSettings(GlobalSettings {
        limits: GlobalLimits {
            max_connections: Some(4096),
            max_streams: Some(8192),
            quic_memory_bytes: Some(134217728),
            quic_socket_buffer: 1048576,
            reload_grace_secs: 0,
            ..Default::default()
        },
        rule_cache_dir: Some(dir.join("rules/cache")),
        default_dns: Some(DnsConfig {
            hosts: Default::default(),
            fake_ip: None,
            servers: NoneOrSome::One(DnsServerSpec::Simple("dns-policy".into())),
        }),
        ntp: None,
    })
}

pub(super) fn mixed(
    settings: &Settings,
    port: std::num::NonZeroU16,
    rules: Vec<ConfigSelection<RuleConfig>>,
) -> Config {
    Config::Server(ServerConfig {
        name: Some("mixed-in".into()),
        sniff: settings.sniff,
        dns_hijack: settings.dns_hijack,
        bind_location: BindLocation::Address(OneOrSome::One(
            NetLocation::from_ip_addr(std::net::Ipv4Addr::LOCALHOST.into(), port.get()).into(),
        )),
        protocol: ServerProxyConfig::Mixed {
            username: None,
            password: None,
            udp_enabled: true,
        },
        transport: Transport::Tcp,
        tcp_settings: None,
        quic_settings: None,
        rules: NoneOrSome::Some(rules),
        dns: None,
    })
}

pub(super) fn tun(settings: &Settings, rules: Vec<ConfigSelection<RuleConfig>>) -> Config {
    let mut addresses = vec!["172.19.0.1/30".parse().unwrap()];
    let mut route_address = vec!["0.0.0.0/0".parse().unwrap()];
    if settings.ipv6 {
        addresses.push("fdfe:dcba:9876::1/126".parse().unwrap());
        route_address.push("::/0".parse().unwrap());
    }
    Config::TunServer(TunConfig {
        name: Some("tun-in".into()),
        device_name: Some("aerobox0".into()),
        auto_route: true,
        auto_redirect: false,
        auto_dns: Some(false),
        addresses,
        route_address,
        route_exclude_address: vec![],
        bootstrap_dns: vec![
            "223.5.5.5:53".parse().unwrap(),
            "1.1.1.1:53".parse().unwrap(),
        ],
        linux: None,
        dns_hijack: Some(settings.dns_hijack),
        sniff: settings.sniff,
        segmentation_offload: None,
        resource_limits: Default::default(),
        packet_information: None,
        device_fd: None,
        address: None,
        netmask: None,
        destination: None,
        mtu: settings.tun_mtu.try_into().expect("validated TUN MTU"),
        tcp_enabled: true,
        udp_enabled: true,
        icmp_enabled: true,
        rules: NoneOrSome::Some(rules),
        dns: None,
    })
}
