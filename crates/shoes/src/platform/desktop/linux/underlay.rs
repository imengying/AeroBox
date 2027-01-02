use std::collections::BTreeSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use futures::{StreamExt, TryStreamExt};
use parking_lot::Mutex;
use rtnetlink::packet_route::{
    RouteNetlinkMessage,
    address::{AddressAttribute, AddressFlags, AddressHeaderFlags, AddressMessage},
    link::{LinkAttribute, LinkFlags},
    route::{RouteAddress, RouteAttribute, RouteFlags, RouteMessage, RouteVia},
};
use rtnetlink::{Handle, MulticastGroup, RouteMessageBuilder};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio_util::task::AbortOnDropHandle;

use super::routes;

const EVENT_QUIET_PERIOD: Duration = Duration::from_millis(600);
const EVENT_MAX_DEBOUNCE: Duration = Duration::from_millis(2000);
const ROUTE_REPLACE_WINDOW: Duration = Duration::from_millis(50);

/// Read-only route/link observation shared by managed TUN and ordinary proxy sessions.
/// The socket and multicast membership never require a privileged network mutation.
pub(crate) struct NetworkMonitor {
    pub(super) handle: Handle,
    _connection: AbortOnDropHandle<()>,
    _events: AbortOnDropHandle<()>,
    changes: tokio::sync::mpsc::Receiver<()>,
    state: Arc<Monitor>,
    owned_index: u32,
    mark: u32,
    observed_route: bool,
    reconcile_after: tokio::time::Instant,
    poll_at: tokio::time::Instant,
    quiet_until: Option<tokio::time::Instant>,
    debounce_deadline: Option<tokio::time::Instant>,
}

impl NetworkMonitor {
    pub(crate) async fn new(mark: u32) -> io::Result<Self> {
        let (connection, handle, mut events) = rtnetlink::new_multicast_connection(&[
            MulticastGroup::Link,
            MulticastGroup::Ipv4Ifaddr,
            MulticastGroup::Ipv6Ifaddr,
            MulticastGroup::Ipv4Route,
            MulticastGroup::Ipv6Route,
            MulticastGroup::Ipv4Rule,
            MulticastGroup::Ipv6Rule,
        ])
        .map_err(io::Error::other)?;
        let connection = AbortOnDropHandle::new(tokio::spawn(connection));
        let (changed, changes) = tokio::sync::mpsc::channel(1);
        let state = Arc::new(Monitor::default());
        let monitor = state.clone();
        let events = AbortOnDropHandle::new(tokio::spawn(async move {
            while let Some((message, _)) = events.next().await {
                if let rtnetlink::packet_core::NetlinkPayload::InnerMessage(message) =
                    message.payload
                {
                    monitor.event(&message);
                }
                let _ = changed.try_send(());
            }
        }));
        let mut monitor = Self {
            handle,
            _connection: connection,
            _events: events,
            changes,
            state,
            owned_index: 0,
            mark,
            observed_route: false,
            reconcile_after: tokio::time::Instant::now(),
            poll_at: tokio::time::Instant::now() + Duration::from_secs(10),
            quiet_until: None,
            debounce_deadline: None,
        };
        monitor.initialize(0).await?;
        Ok(monitor)
    }

    pub(super) async fn initialize(&mut self, owned_index: u32) -> io::Result<()> {
        self.owned_index = owned_index;
        while self.changes.try_recv().is_ok() {}
        let snapshot = snapshot(&self.handle, owned_index, self.mark).await?;
        self.observed_route |= snapshot.available();
        self.state.initialize(snapshot);
        self.reconcile_after = tokio::time::Instant::now() + Duration::from_secs(1);
        self.poll_at = tokio::time::Instant::now() + Duration::from_secs(10);
        self.quiet_until = None;
        self.debounce_deadline = None;
        Ok(())
    }

    pub(crate) async fn changed(&mut self) {
        tokio::time::sleep_until(self.reconcile_after).await;
        wait_for_change(
            &mut self.changes,
            self.poll_at,
            &mut self.quiet_until,
            &mut self.debounce_deadline,
        )
        .await;
    }

    pub(super) fn physical_route_available(&self) -> bool {
        self.state.available()
    }

    pub(crate) fn available(&self) -> bool {
        // A namespace or LAN-only host may intentionally have no default route.
        // Keep local proxy listeners usable until an observed physical route is lost.
        !self.observed_route || self.physical_route_available()
    }

    pub(crate) async fn reconcile(&mut self) -> io::Result<bool> {
        while self.changes.try_recv().is_ok() {}
        let snapshot = snapshot(&self.handle, self.owned_index, self.mark).await?;
        self.observed_route |= snapshot.available();
        self.reconcile_after = tokio::time::Instant::now() + Duration::from_secs(1);
        self.poll_at = tokio::time::Instant::now() + Duration::from_secs(10);
        self.quiet_until = None;
        self.debounce_deadline = None;
        Ok(self.state.update(snapshot))
    }
}

/// Cancel-safe trailing debounce over netlink notifications so multi-step
/// DHCPv6 / IPv6 RA / DAD bursts collapse into one reconcile without starving
/// recovery under continuous unrelated churn.
async fn wait_for_change(
    changes: &mut tokio::sync::mpsc::Receiver<()>,
    poll_at: tokio::time::Instant,
    quiet_until: &mut Option<tokio::time::Instant>,
    debounce_deadline: &mut Option<tokio::time::Instant>,
) {
    loop {
        if let (Some(quiet), Some(deadline)) = (*quiet_until, *debounce_deadline) {
            let wake_at = quiet.min(deadline);
            tokio::select! {
                biased;
                event = changes.recv() => {
                    let now = tokio::time::Instant::now();
                    if event.is_none() || now >= deadline {
                        *quiet_until = None;
                        *debounce_deadline = None;
                        return;
                    }
                    *quiet_until = Some(now + EVENT_QUIET_PERIOD);
                }
                _ = tokio::time::sleep_until(wake_at) => {
                    *quiet_until = None;
                    *debounce_deadline = None;
                    return;
                }
            }
        } else {
            tokio::select! {
                event = changes.recv() => {
                    if event.is_none() {
                        return;
                    }
                    let now = tokio::time::Instant::now();
                    *quiet_until = Some(now + EVENT_QUIET_PERIOD);
                    *debounce_deadline = Some(now + EVENT_MAX_DEBOUNCE);
                }
                _ = tokio::time::sleep_until(poll_at) => return,
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Path {
    index: u32,
    name: String,
    gateway: Option<IpAddr>,
    source: Option<IpAddr>,
    preferred_source: Option<IpAddr>,
    nexthop: Option<u32>,
    metric: u32,
    addresses: BTreeSet<IpAddr>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Snapshot([Option<Path>; 2]);

impl Snapshot {
    pub fn available(&self) -> bool {
        self.0.iter().any(Option::is_some)
    }

    fn changed_from(&self, previous: &Self) -> bool {
        self.0
            .iter()
            .zip(&previous.0)
            .any(|(new, old)| match (new, old) {
                (Some(new), Some(old)) => {
                    new.index != old.index
                        || new.name != old.name
                        || new.gateway != old.gateway
                        || new.preferred_source != old.preferred_source
                        // A new privacy address can become preferred while the old source is valid.
                        || old
                            .source
                            .is_some_and(|source| !new.addresses.contains(&source))
                }
                (None, None) => false,
                _ => true,
            })
    }
}

#[derive(Default)]
struct State {
    snapshot: Snapshot,
    disrupted: [u8; 2],
    route_deleted_at: [Option<Instant>; 2],
}

#[derive(Default)]
pub(super) struct Monitor(Mutex<State>);

impl Monitor {
    pub fn initialize(&self, snapshot: Snapshot) {
        *self.0.lock() = State {
            snapshot,
            disrupted: [0; 2],
            route_deleted_at: [None; 2],
        };
    }

    pub fn update(&self, snapshot: Snapshot) -> bool {
        let mut state = self.0.lock();
        let changed = snapshot.changed_from(&state.snapshot)
            || state.disrupted.iter().any(|reason| *reason != 0);
        if changed {
            for (family, (new, old)) in snapshot.0.iter().zip(&state.snapshot.0).enumerate() {
                let mut reasons = Vec::new();
                match (new, old) {
                    (Some(new), Some(old)) => {
                        if new.index != old.index || new.name != old.name {
                            reasons.push("interface-changed");
                        }
                        if new.gateway != old.gateway {
                            reasons.push("gateway-changed");
                        }
                        if new.preferred_source != old.preferred_source {
                            reasons.push("preferred-source-changed");
                        }
                        if old
                            .source
                            .is_some_and(|source| !new.addresses.contains(&source))
                        {
                            reasons.push("source-removed");
                        }
                    }
                    (Some(_), None) => reasons.push("route-available"),
                    (None, Some(_)) => reasons.push("route-unavailable"),
                    (None, None) => {}
                }
                for (bit, reason) in [
                    (1, "link-interrupted"),
                    (2, "source-interrupted"),
                    (4, "route-interrupted"),
                ] {
                    if state.disrupted[family] & bit != 0 {
                        reasons.push(reason);
                    }
                }
                if !reasons.is_empty() {
                    log::info!(target: "aerobox::network", "Physical network changed family=IPv{} reason={} available={}",
                        if family == 0 { 4 } else { 6 }, reasons.join(","), new.is_some());
                }
            }
        }
        state.snapshot = snapshot;
        state.disrupted = [0; 2];
        state.route_deleted_at = [None; 2];
        changed
    }

    pub fn available(&self) -> bool {
        self.0.lock().snapshot.available()
    }

    // Retains losses even when a down/up burst finishes before the next dump.
    pub fn event(&self, message: &RouteNetlinkMessage) {
        self.event_at(message, Instant::now());
    }

    fn event_at(&self, message: &RouteNetlinkMessage, now: Instant) {
        let mut state = self.0.lock();
        for family in 0..2 {
            let Some(path) = &state.snapshot.0[family] else {
                continue;
            };
            match message {
                RouteNetlinkMessage::DelLink(link) if link.header.index == path.index => {
                    state.disrupted[family] |= 1;
                    state.route_deleted_at[family] = None;
                }
                RouteNetlinkMessage::NewLink(link)
                    if link.header.index == path.index
                        && !link
                            .header
                            .flags
                            .contains(LinkFlags::Up | LinkFlags::LowerUp) =>
                {
                    state.disrupted[family] |= 1;
                    state.route_deleted_at[family] = None;
                }
                RouteNetlinkMessage::DelAddress(address)
                    if address.header.index == path.index
                        && address.attributes.iter().any(|attribute| {
                            matches!(
                                attribute,
                                AddressAttribute::Local(ip) | AddressAttribute::Address(ip)
                                    if Some(*ip) == path.source
                            )
                        }) =>
                {
                    state.disrupted[family] |= 2;
                    state.route_deleted_at[family] = None;
                }
                RouteNetlinkMessage::DelRoute(route)
                    if routes::native_default(route)
                        && matches_path(route, path.index, path.gateway, path.nexthop)
                        && metric(route) == path.metric =>
                {
                    if state.disrupted[family] & 4 == 0 {
                        state.route_deleted_at[family] = Some(now);
                    }
                    state.disrupted[family] |= 4;
                }
                RouteNetlinkMessage::NewRoute(route)
                    if routes::native_default(route)
                        && matches_path(route, path.index, path.gateway, path.nexthop)
                        && metric(route) == path.metric =>
                {
                    if let Some(deleted_at) = state.route_deleted_at[family].take()
                        && (state.disrupted[family] & (1 | 2)) == 0
                        && now.saturating_duration_since(deleted_at) <= ROUTE_REPLACE_WINDOW
                    {
                        state.disrupted[family] &= !4;
                    }
                }
                _ => {}
            }
        }
    }
}

fn metric(route: &RouteMessage) -> u32 {
    route
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            RouteAttribute::Priority(priority) => Some(*priority),
            _ => None,
        })
        .unwrap_or(0)
}

fn preferred_source(route: &RouteMessage) -> Option<IpAddr> {
    route
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            RouteAttribute::PrefSource(RouteAddress::Inet(ip)) => Some(IpAddr::V4(*ip)),
            RouteAttribute::PrefSource(RouteAddress::Inet6(ip)) => Some(IpAddr::V6(*ip)),
            _ => None,
        })
}

fn route_gateway(attributes: &[RouteAttribute]) -> Option<IpAddr> {
    attributes.iter().find_map(|attribute| match attribute {
        RouteAttribute::Gateway(RouteAddress::Inet(ip))
        | RouteAttribute::Via(RouteVia::Inet(ip)) => Some(IpAddr::V4(*ip)),
        RouteAttribute::Gateway(RouteAddress::Inet6(ip))
        | RouteAttribute::Via(RouteVia::Inet6(ip)) => Some(IpAddr::V6(*ip)),
        _ => None,
    })
}

fn nexthop(route: &RouteMessage) -> Option<u32> {
    route
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            RouteAttribute::NhId(id) => Some(*id),
            _ => None,
        })
}

fn matches_path(
    route: &RouteMessage,
    index: u32,
    gateway: Option<IpAddr>,
    nh: Option<u32>,
) -> bool {
    (route.attributes.contains(&RouteAttribute::Oif(index))
        && route_gateway(&route.attributes) == gateway)
        || nh.is_some_and(|id| nexthop(route) == Some(id))
        || route.attributes.iter().any(|attribute| match attribute {
            RouteAttribute::MultiPath(hops) => hops.iter().any(|hop| {
                hop.interface_index == index && route_gateway(&hop.attributes) == gateway
            }),
            _ => false,
        })
}

fn usable_addresses(addresses: &[AddressMessage], index: u32, ipv6: bool) -> BTreeSet<IpAddr> {
    let mut usable = BTreeSet::new();
    for address in addresses {
        if address.header.index != index
            || address
                .header
                .flags
                .intersects(AddressHeaderFlags::Tentative | AddressHeaderFlags::Dadfailed)
        {
            continue;
        }
        if address.attributes.iter().any(|attribute| {
            matches!(attribute, AddressAttribute::Flags(flags)
                if flags.intersects(AddressFlags::Tentative | AddressFlags::Dadfailed))
        }) {
            continue;
        }
        let local = address
            .attributes
            .iter()
            .find_map(|attribute| match attribute {
                AddressAttribute::Local(ip) => Some(*ip),
                _ => None,
            });
        let ip = local.or_else(|| {
            address
                .attributes
                .iter()
                .find_map(|attribute| match attribute {
                    AddressAttribute::Address(ip) => Some(*ip),
                    _ => None,
                })
        });
        if let Some(ip) = ip
            && ip.is_ipv6() == ipv6
            && !ip.is_loopback()
            && !ip.is_unspecified()
            && !matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local())
        {
            usable.insert(ip);
        }
    }
    usable
}

pub(super) async fn snapshot(handle: &Handle, owned_index: u32, mark: u32) -> io::Result<Snapshot> {
    let links = routes::request(handle.link().get().execute().try_collect::<Vec<_>>()).await?;
    let addresses =
        routes::request(handle.address().get().execute().try_collect::<Vec<_>>()).await?;
    let mut snapshot = Snapshot::default();
    for ipv6 in [false, true] {
        let defaults = routes::dump(handle, ipv6).await?;
        if !defaults.iter().any(routes::native_default) {
            continue;
        }
        // Read-only lookups select the kernel's actual next hop and source. No probe is sent.
        let mut query = if ipv6 {
            RouteMessageBuilder::<Ipv6Addr>::new()
                .destination_prefix("2606:4700:4700::1111".parse().unwrap(), 128)
                .mark(mark)
                .build()
        } else {
            RouteMessageBuilder::<Ipv4Addr>::new()
                .destination_prefix(Ipv4Addr::new(1, 1, 1, 1), 32)
                .mark(mark)
                .build()
        };
        // IPv4 otherwise reports table 254 even when policy routing selects another table.
        query.header.flags.insert(RouteFlags::LookupTable);
        let mut response = handle.route().get(query).execute();
        let lookup = response.try_next();
        let route = match tokio::time::timeout(std::time::Duration::from_secs(10), lookup).await {
            Ok(Ok(Some(route))) => route,
            Ok(Ok(None)) => continue,
            Ok(Err(rtnetlink::Error::NetlinkError(_))) => continue,
            Ok(Err(error)) => return Err(io::Error::other(error)),
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "underlay lookup timed out",
                ));
            }
        };
        let Some(index) = route
            .attributes
            .iter()
            .find_map(|attribute| match attribute {
                RouteAttribute::Oif(index) => Some(*index),
                _ => None,
            })
        else {
            continue;
        };
        if index == owned_index || routes::table(&route) != 254 {
            continue;
        }
        let gateway = route_gateway(&route.attributes);
        let nexthop = nexthop(&route);
        let Some(default) = defaults
            .iter()
            .filter(|route| {
                routes::native_default(route) && matches_path(route, index, gateway, nexthop)
            })
            .min_by_key(|route| metric(route))
        else {
            continue;
        };
        let Some(link) = links.iter().find(|link| link.header.index == index) else {
            continue;
        };
        if !link
            .header
            .flags
            .contains(LinkFlags::Up | LinkFlags::LowerUp)
        {
            continue;
        }
        let Some(name) = link
            .attributes
            .iter()
            .find_map(|attribute| match attribute {
                LinkAttribute::IfName(name) => Some(name.clone()),
                _ => None,
            })
        else {
            continue;
        };
        let addresses = usable_addresses(&addresses, index, ipv6);
        if addresses.is_empty() {
            continue;
        }
        snapshot.0[usize::from(ipv6)] = Some(Path {
            index,
            name,
            gateway,
            source: preferred_source(&route),
            preferred_source: preferred_source(default),
            nexthop,
            metric: metric(default),
            addresses,
        });
    }
    Ok(snapshot)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_addresses_use_the_first_supported_attribute_of_each_kind() {
        for (source, gateway, via) in [
            (
                "192.0.2.1",
                "192.0.2.2",
                RouteVia::Inet("192.0.2.3".parse().unwrap()),
            ),
            (
                "2001:db8::1",
                "2001:db8::2",
                RouteVia::Inet6("2001:db8::3".parse().unwrap()),
            ),
        ] {
            let source: IpAddr = source.parse().unwrap();
            let gateway: IpAddr = gateway.parse().unwrap();
            let via_ip = match via {
                RouteVia::Inet(ip) => IpAddr::V4(ip),
                RouteVia::Inet6(ip) => IpAddr::V6(ip),
                _ => unreachable!(),
            };
            let mut route = RouteMessage::default();
            assert_eq!(preferred_source(&route), None);
            assert_eq!(route_gateway(&route.attributes), None);
            route.attributes = vec![
                RouteAttribute::PrefSource(RouteAddress::Other(vec![])),
                RouteAttribute::Gateway(RouteAddress::Other(vec![])),
                RouteAttribute::PrefSource(source.into()),
                RouteAttribute::Gateway(gateway.into()),
                RouteAttribute::Via(via),
                RouteAttribute::PrefSource(gateway.into()),
            ];
            assert_eq!(preferred_source(&route), Some(source));
            assert_eq!(route_gateway(&route.attributes), Some(gateway));
            route.attributes.reverse();
            assert_eq!(preferred_source(&route), Some(gateway));
            assert_eq!(route_gateway(&route.attributes), Some(via_ip));
        }
    }

    fn sample(ipv6: bool) -> Snapshot {
        let mut snapshot = Snapshot::default();
        let source: IpAddr = if ipv6 { "2001:db8::1" } else { "192.0.2.1" }
            .parse()
            .unwrap();
        snapshot.0[usize::from(ipv6)] = Some(Path {
            index: 2,
            name: "native0".into(),
            gateway: Some(
                if ipv6 { "2001:db8::2" } else { "192.0.2.2" }
                    .parse()
                    .unwrap(),
            ),
            source: Some(source),
            preferred_source: None,
            nexthop: None,
            metric: 100,
            addresses: [source].into(),
        });
        snapshot
    }

    #[test]
    fn identity_source_gateway_and_availability_changes_reset() {
        for ipv6 in [false, true] {
            let initial = sample(ipv6);
            let monitor = Monitor::default();
            monitor.initialize(initial.clone());
            assert!(!monitor.update(initial.clone()));
            for mutation in 0..4 {
                let mut changed = initial.clone();
                let path = changed.0[usize::from(ipv6)].as_mut().unwrap();
                match mutation {
                    0 => path.index += 1,
                    1 => path.name = "native1".into(),
                    2 => {
                        path.gateway = Some(
                            if ipv6 { "2001:db8::3" } else { "192.0.2.3" }
                                .parse()
                                .unwrap(),
                        )
                    }
                    _ => {
                        path.source = Some(
                            if ipv6 { "2001:db8::4" } else { "192.0.2.4" }
                                .parse()
                                .unwrap(),
                        );
                        path.addresses = [path.source.unwrap()].into();
                    }
                }
                monitor.initialize(initial.clone());
                assert!(monitor.update(changed.clone()));
                assert!(!monitor.update(changed));
            }
            monitor.initialize(initial.clone());
            assert!(monitor.update(Snapshot::default()));
            assert!(!monitor.available());
            assert!(!monitor.update(Snapshot::default()));
            assert!(monitor.update(initial));
            assert!(monitor.available());
        }
    }

    #[test]
    fn metadata_and_unused_addresses_do_not_reset_but_source_removal_does() {
        let monitor = Monitor::default();
        let initial = sample(false);
        monitor.initialize(initial.clone());
        let mut changed = initial;
        let path = changed.0[0].as_mut().unwrap();
        path.metric = 200;
        path.addresses.insert("192.0.2.4".parse().unwrap());
        assert!(!monitor.update(changed.clone()));
        changed.0[0]
            .as_mut()
            .unwrap()
            .addresses
            .remove(&"192.0.2.1".parse().unwrap());
        assert!(monitor.update(changed));
    }

    #[test]
    fn privacy_rotation_keeps_old_flows_but_explicit_source_changes_reset() {
        let monitor = Monitor::default();
        let initial = sample(true);
        monitor.initialize(initial.clone());
        let mut rotated = initial.clone();
        let path = rotated.0[1].as_mut().unwrap();
        path.source = Some("2001:db8::9".parse().unwrap());
        path.addresses.insert(path.source.unwrap());
        assert!(!monitor.update(rotated.clone()));
        rotated.0[1]
            .as_mut()
            .unwrap()
            .addresses
            .remove(&"2001:db8::1".parse().unwrap());
        assert!(!monitor.update(rotated.clone()));
        rotated.0[1].as_mut().unwrap().preferred_source = Some("2001:db8::9".parse().unwrap());
        assert!(monitor.update(rotated));
    }

    #[test]
    fn multipath_defaults_match_the_selected_hop_and_preserve_loss_events() {
        use rtnetlink::packet_route::route::{RouteNextHop, RouteType};
        let initial = sample(false);
        let path = initial.0[0].as_ref().unwrap();
        let mut route = RouteMessage::default();
        route.header.table = 254;
        route.header.kind = RouteType::Unicast;
        let mut hop = RouteNextHop::default();
        hop.interface_index = path.index;
        hop.attributes
            .push(RouteAttribute::Gateway(RouteAddress::Inet(
                "192.0.2.2".parse().unwrap(),
            )));
        route.attributes = vec![
            RouteAttribute::MultiPath(vec![hop]),
            RouteAttribute::Priority(100),
        ];
        assert!(matches_path(&route, path.index, path.gateway, None));
        assert!(!matches_path(&route, 99, path.gateway, None));
        let monitor = Monitor::default();
        monitor.initialize(initial.clone());
        monitor.event(&RouteNetlinkMessage::DelRoute(route));
        assert!(monitor.update(initial));
    }

    #[test]
    fn short_outages_survive_event_coalescing_without_tracking_unrelated_links() {
        let monitor = Monitor::default();
        let initial = sample(false);
        monitor.initialize(initial.clone());
        let mut link = rtnetlink::packet_route::link::LinkMessage::default();
        link.header.index = 3;
        monitor.event(&RouteNetlinkMessage::DelLink(link.clone()));
        assert!(!monitor.update(initial.clone()));
        link.header.index = 2;
        monitor.event(&RouteNetlinkMessage::NewLink(link.clone()));
        link.header.flags = LinkFlags::Up | LinkFlags::LowerUp;
        monitor.event(&RouteNetlinkMessage::NewLink(link));
        assert!(monitor.update(initial.clone()));
        assert!(!monitor.update(initial));
    }

    #[test]
    fn unusable_addresses_and_lifetime_countdowns_are_ignored() {
        let mut address = AddressMessage::default();
        address.header.index = 2;
        address
            .attributes
            .push(AddressAttribute::Address("2001:db8::1".parse().unwrap()));
        assert_eq!(usable_addresses(&[address.clone()], 2, true).len(), 1);
        assert!(usable_addresses(&[address.clone()], 3, true).is_empty());
        address.header.flags = AddressHeaderFlags::Tentative;
        assert!(usable_addresses(&[address.clone()], 2, true).is_empty());
        address.header.flags = AddressHeaderFlags::empty();
        address
            .attributes
            .push(AddressAttribute::Flags(AddressFlags::Dadfailed));
        assert!(usable_addresses(&[address], 2, true).is_empty());
    }

    #[test]
    fn local_address_takes_precedence_even_when_unusable() {
        let local = "192.0.2.1".parse().unwrap();
        let mut address = AddressMessage::default();
        address.header.index = 2;
        address.attributes = vec![
            AddressAttribute::Address("192.0.2.2".parse().unwrap()),
            AddressAttribute::Local(local),
        ];
        assert_eq!(
            usable_addresses(&[address.clone()], 2, false),
            [local].into()
        );
        assert!(usable_addresses(&[address.clone()], 2, true).is_empty());
        address.attributes.reverse();
        assert_eq!(
            usable_addresses(&[address.clone()], 2, false),
            [local].into()
        );
        for ip in ["0.0.0.0", "127.0.0.1", "::", "::1", "2001:db8::1"] {
            address.attributes[0] = AddressAttribute::Local(ip.parse().unwrap());
            assert!(
                usable_addresses(&[address.clone()], 2, false).is_empty(),
                "{ip}"
            );
        }
    }

    #[test]
    fn ipv6_link_local_addresses_are_not_usable_global_sources() {
        let mut link_local = AddressMessage::default();
        link_local.header.index = 2;
        link_local
            .attributes
            .push(AddressAttribute::Address("fe80::1".parse().unwrap()));
        assert!(usable_addresses(&[link_local], 2, true).is_empty());
    }

    #[test]
    fn atomic_route_refresh_does_not_reset_but_outage_or_link_flap_does() {
        use rtnetlink::packet_route::route::RouteType;
        let initial = sample(true);
        let path = initial.0[1].as_ref().unwrap();
        let mut route = RouteMessage::default();
        route.header.table = 254;
        route.header.kind = RouteType::Unicast;
        route.attributes = vec![
            RouteAttribute::Oif(path.index),
            RouteAttribute::Gateway(RouteAddress::Inet6("2001:db8::2".parse().unwrap())),
            RouteAttribute::Priority(path.metric),
        ];
        let base = Instant::now();

        // Back-to-back DelRoute + identical NewRoute within ROUTE_REPLACE_WINDOW is a harmless RA/DHCPv6 refresh.
        let monitor = Monitor::default();
        monitor.initialize(initial.clone());
        monitor.event_at(&RouteNetlinkMessage::DelRoute(route.clone()), base);
        monitor.event_at(
            &RouteNetlinkMessage::NewRoute(route.clone()),
            base + Duration::from_millis(10),
        );
        assert!(!monitor.update(initial.clone()));

        // A longer gap between DelRoute and NewRoute still triggers recovery.
        monitor.initialize(initial.clone());
        monitor.event_at(&RouteNetlinkMessage::DelRoute(route.clone()), base);
        monitor.event_at(
            &RouteNetlinkMessage::NewRoute(route.clone()),
            base + ROUTE_REPLACE_WINDOW + Duration::from_millis(10),
        );
        assert!(monitor.update(initial.clone()));

        // A link flap combined with quick route replacement still triggers recovery.
        monitor.initialize(initial.clone());
        let mut link = rtnetlink::packet_route::link::LinkMessage::default();
        link.header.index = path.index;
        monitor.event_at(&RouteNetlinkMessage::NewLink(link), base);
        monitor.event_at(&RouteNetlinkMessage::DelRoute(route.clone()), base);
        monitor.event_at(
            &RouteNetlinkMessage::NewRoute(route),
            base + Duration::from_millis(5),
        );
        assert!(monitor.update(initial));
    }

    #[tokio::test(start_paused = true)]
    async fn trailing_debounce_coalesces_burst_bounds_churn_and_survives_cancellation() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let poll_at = tokio::time::Instant::now() + Duration::from_secs(10);
        let mut quiet = None;
        let mut deadline = None;

        // Burst of events resets the quiet period; cancellation mid-wait preserves deadlines.
        tx.try_send(()).unwrap();
        let start = tokio::time::Instant::now();
        {
            let fut = wait_for_change(&mut rx, poll_at, &mut quiet, &mut deadline);
            tokio::pin!(fut);
            assert!(
                tokio::time::timeout(Duration::from_millis(300), &mut fut)
                    .await
                    .is_err()
            );
        }
        assert!(quiet.is_some() && deadline.is_some());
        tx.try_send(()).unwrap();
        wait_for_change(&mut rx, poll_at, &mut quiet, &mut deadline).await;
        assert_eq!(
            start.elapsed(),
            Duration::from_millis(300) + EVENT_QUIET_PERIOD
        );
        assert!(quiet.is_none() && deadline.is_none());

        // Continuous churn still exits at EVENT_MAX_DEBOUNCE.
        let start = tokio::time::Instant::now();
        tx.try_send(()).unwrap();
        let feeder = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(200)).await;
                if tx.try_send(()).is_err() && tx.is_closed() {
                    break;
                }
            }
        });
        wait_for_change(&mut rx, poll_at, &mut quiet, &mut deadline).await;
        feeder.abort();
        assert_eq!(start.elapsed(), EVENT_MAX_DEBOUNCE);
    }
}
