//! Privileged helper process (`serve`), request dispatch, and route/nftables policy validators.

use std::{
    io,
    os::{
        fd::{AsFd, FromRawFd, OwnedFd},
        unix::net::UnixStream,
    },
    time::Duration,
};

use rtnetlink::{
    packet_core::{NetlinkMessage, NetlinkPayload},
    packet_route::{
        RouteNetlinkMessage,
        route::{RouteAttribute, RouteProtocol},
        rule::RuleAttribute,
    },
};

use super::{
    Caps, NETWORK, Request, Response, capabilities, channel, execute_route, route_flags,
    set_capabilities,
};

const AEROBOX_ROUTE_PROTOCOL: RouteProtocol = RouteProtocol::Other(233);
const MAX_NFT_INPUT_BYTES: usize = 2 * 1024 * 1024;

fn is_aerobox_interface(name: &str) -> bool {
    name.starts_with("aerobox")
        && name.len() < libc::IFNAMSIZ
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn is_aerobox_table(name: &str) -> bool {
    let Some(suffix) = name.strip_prefix("aerobox_") else {
        return false;
    };
    !suffix.is_empty()
        && suffix.len() <= 64
        && suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn interface_name_by_index(index: u32) -> io::Result<String> {
    if index == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "missing network interface index",
        ));
    }
    let mut buffer = [0u8; libc::IF_NAMESIZE];
    let ptr = unsafe { libc::if_indextoname(index, buffer.as_mut_ptr().cast()) };
    if ptr.is_null() {
        return Err(io::Error::last_os_error());
    }
    let len = buffer.iter().position(|&b| b == 0).unwrap_or(buffer.len());
    std::str::from_utf8(&buffer[..len])
        .map(str::to_owned)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 interface name"))
}

fn is_custom_routing_table(table: u32) -> bool {
    !matches!(table, 0 | 253 | 254 | 255)
}

fn validate_route_packet(packet: &NetlinkMessage<RouteNetlinkMessage>) -> io::Result<()> {
    let invalid = |msg| io::Error::new(io::ErrorKind::PermissionDenied, msg);
    match &packet.payload {
        NetlinkPayload::InnerMessage(RouteNetlinkMessage::SetLink(msg))
        | NetlinkPayload::InnerMessage(RouteNetlinkMessage::DelLink(msg)) => {
            let name = interface_name_by_index(msg.header.index)?;
            if !is_aerobox_interface(&name) {
                return Err(invalid(
                    "link mutations are restricted to AeroBox TUN interfaces",
                ));
            }
        }
        NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewAddress(msg)) => {
            let name = interface_name_by_index(msg.header.index)?;
            if !is_aerobox_interface(&name) {
                return Err(invalid(
                    "address mutations are restricted to AeroBox TUN interfaces",
                ));
            }
        }
        NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRoute(msg)) => {
            if msg.header.protocol != AEROBOX_ROUTE_PROTOCOL {
                return Err(invalid(
                    "route mutations require the AeroBox route protocol tag",
                ));
            }
            let table = msg
                .attributes
                .iter()
                .find_map(|attr| match attr {
                    RouteAttribute::Table(table) => Some(*table),
                    _ => None,
                })
                .unwrap_or(u32::from(msg.header.table));
            if !is_custom_routing_table(table) {
                return Err(invalid(
                    "route mutations cannot target system routing tables",
                ));
            }
            let oif = msg.attributes.iter().find_map(|attr| match attr {
                RouteAttribute::Oif(index) => Some(*index),
                _ => None,
            });
            let Some(oif) = oif else {
                return Err(invalid(
                    "route mutations require an AeroBox output interface",
                ));
            };
            let name = interface_name_by_index(oif)?;
            if !is_aerobox_interface(&name) {
                return Err(invalid(
                    "route output interface must be an AeroBox TUN device",
                ));
            }
        }
        NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRule(msg))
        | NetlinkPayload::InnerMessage(RouteNetlinkMessage::DelRule(msg)) => {
            if !msg
                .attributes
                .contains(&RuleAttribute::Protocol(AEROBOX_ROUTE_PROTOCOL))
            {
                return Err(invalid("policy rules require the AeroBox protocol tag"));
            }
            let table = msg
                .attributes
                .iter()
                .find_map(|attr| match attr {
                    RuleAttribute::Table(table) => Some(*table),
                    _ => None,
                })
                .unwrap_or(u32::from(msg.header.table));
            if !is_custom_routing_table(table) {
                return Err(invalid("policy rules cannot target system routing tables"));
            }
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsupported network mutation",
            ));
        }
    }
    Ok(())
}

fn validate_nft_request(args: &[&str], input: &[u8]) -> io::Result<()> {
    let denied = |msg| io::Error::new(io::ErrorKind::PermissionDenied, msg);
    match args {
        ["-j", "list", "tables"] => {
            if !input.is_empty() {
                return Err(denied("list tables must not include stdin payload"));
            }
            return Ok(());
        }
        ["-j", "list", "table", "inet", table] => {
            if !input.is_empty() || !is_aerobox_table(table) {
                return Err(denied(
                    "nft table inspection is restricted to aerobox_* tables",
                ));
            }
            return Ok(());
        }
        ["-j", "-f", "-"] | ["--check", "-j", "-f", "-"] => {}
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsupported firewall operation",
            ));
        }
    }
    if input.is_empty() || input.len() > MAX_NFT_INPUT_BYTES {
        return Err(denied("invalid nftables payload size"));
    }
    let document: serde_json::Value =
        serde_json::from_slice(input).map_err(|_| denied("nftables input must be valid JSON"))?;
    let Some(root) = document.as_object() else {
        return Err(denied("nftables JSON root must be an object"));
    };
    if root.len() != 1 {
        return Err(denied("nftables JSON root must contain only 'nftables'"));
    }
    let Some(commands) = root.get("nftables").and_then(serde_json::Value::as_array) else {
        return Err(denied("nftables JSON must contain a command array"));
    };
    for command in commands {
        let Some(entry) = command.as_object() else {
            return Err(denied("nftables command must be an object"));
        };
        if entry.len() != 1 {
            return Err(denied("nftables command must have a single action"));
        }
        let (action, body) = entry.iter().next().unwrap();
        if !matches!(action.as_str(), "create" | "add" | "flush" | "delete") {
            return Err(denied("unsupported nftables action"));
        }
        let Some(target) = body.as_object() else {
            return Err(denied("nftables action target must be an object"));
        };
        if target.len() != 1 {
            return Err(denied(
                "nftables action target must specify one object kind",
            ));
        }
        let (kind, spec) = target.iter().next().unwrap();
        let Some(spec) = spec.as_object() else {
            return Err(denied("nftables target specification must be an object"));
        };
        if spec.get("family").and_then(serde_json::Value::as_str) != Some("inet") {
            return Err(denied("nftables rules are restricted to family inet"));
        }
        let table_name = match kind.as_str() {
            "table" => spec.get("name").and_then(serde_json::Value::as_str),
            "chain" | "set" | "rule" | "element" => {
                spec.get("table").and_then(serde_json::Value::as_str)
            }
            _ => return Err(denied("unsupported nftables object kind")),
        };
        if !table_name.is_some_and(is_aerobox_table) {
            return Err(denied(
                "nftables mutations are restricted to aerobox_* tables",
            ));
        }
    }
    Ok(())
}

pub(super) fn apply_sysctl(interface: &str, ipv6: bool) -> io::Result<()> {
    if !is_aerobox_interface(interface) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "sysctl mutations are restricted to AeroBox TUN interfaces",
        ));
    }
    let (family, setting, value) = if ipv6 {
        ("ipv6", "disable_ipv6", "0")
    } else {
        ("ipv4", "rp_filter", "2")
    };
    let path = format!("/proc/sys/net/{family}/conf/{interface}/{setting}");
    if std::fs::read_to_string(&path)?.trim() != value {
        std::fs::write(path, value)?;
    }
    Ok(())
}

/// Internal entry point, reached before GUI initialization. The only channel
/// is an inherited socketpair: no port, socket pathname or public controller.
fn inherited_socket(descriptor: i32) -> io::Result<UnixStream> {
    if descriptor < 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid helper descriptor",
        ));
    }
    let socket = unsafe { UnixStream::from_raw_fd(descriptor) };
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of_val(&credentials) as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            descriptor,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut length,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    if credentials.pid != unsafe { libc::getppid() } || credentials.uid != unsafe { libc::getuid() }
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "permission helper requires its parent's private socket",
        ));
    }
    if unsafe { libc::fcntl(descriptor, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    socket.set_write_timeout(Some(Duration::from_secs(20)))?;
    Ok(socket)
}

pub fn serve(descriptor: i32, sockets: i32) -> io::Result<()> {
    if descriptor == sockets {
        return Err(io::Error::other("duplicate helper descriptors"));
    }
    let socket = inherited_socket(descriptor)?;
    let fast = inherited_socket(sockets)?;
    if capabilities()?[0].permitted & NETWORK != NETWORK {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "network capabilities are missing",
        ));
    }
    set_capabilities([
        Caps {
            effective: NETWORK,
            permitted: NETWORK,
            inheritable: 0,
        },
        Caps::default(),
    ])?;
    let stop_management = socket.try_clone()?;
    let stop_sockets = fast.try_clone()?;
    std::thread::scope(|scope| {
        let worker = scope.spawn(move || {
            let result = serve_lane(fast, true);
            let _ = stop_management.shutdown(std::net::Shutdown::Both);
            result
        });
        let result = serve_lane(socket, false);
        let _ = stop_sockets.shutdown(std::net::Shutdown::Both);
        let fast_result = worker
            .join()
            .map_err(|_| io::Error::other("socket permission worker panicked"))?;
        result.and(fast_result)
    })
}

fn serve_lane(mut socket: UnixStream, fast: bool) -> io::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    loop {
        let (operation, fd): (Request, _) = match channel::receive(&mut socket) {
            Ok(request) => request,
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(error) => return Err(error),
        };
        let socket_operation = matches!(operation, Request::Mark(_) | Request::DnsAdmission { .. });
        let result = if !matches!(operation, Request::Ping) && socket_operation != fast {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "operation on wrong permission channel",
            ))
        } else {
            runtime.block_on(dispatch(operation, fd))
        };
        let (response, fd) = match result {
            Ok((data, fd)) => (Response { data, error: None }, fd),
            Err(error) => (
                Response {
                    data: vec![],
                    error: Some((error.raw_os_error(), error.to_string())),
                },
                None,
            ),
        };
        channel::send(&mut socket, &response, fd.as_ref().map(AsFd::as_fd))?;
    }
}

async fn dispatch(
    operation: Request,
    fd: Option<OwnedFd>,
) -> io::Result<(Vec<u8>, Option<OwnedFd>)> {
    if matches!(
        operation,
        Request::Mark(_) | Request::DnsAdmission { .. } | Request::Nft { .. }
    ) != fd.is_some()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unexpected descriptor count",
        ));
    }
    match operation {
        Request::Ping => {}
        Request::Memory => {
            let value = crate::network::process_memory_values();
            return Ok((serde_json::to_vec(&value).map_err(io::Error::other)?, None));
        }
        Request::ClearDns { mark, mask } => {
            crate::net::platform::desktop::linux::conntrack::clear_dns(mark, mask).await?;
        }
        Request::Tun { name, offload } => {
            if !is_aerobox_interface(&name) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "TUN creation is restricted to AeroBox interface names",
                ));
            }
            let device = crate::net::platform::tun::RetainedDevice::create(&name, offload)?;
            return Ok((vec![u8::from(device.offload)], Some(device.duplicate()?)));
        }
        Request::Mark(value) => {
            let socket = fd.unwrap();
            socket2::SockRef::from(&socket).set_mark(value)?;
        }
        Request::DnsAdmission { blocked } => {
            let socket = fd.unwrap();
            shoes::platform::privileges::apply_dns_admission(
                socket2::SockRef::from(&socket),
                blocked,
            )?;
        }
        Request::Route(bytes) => {
            let mut packet = NetlinkMessage::<RouteNetlinkMessage>::deserialize(&bytes)
                .map_err(io::Error::other)?;
            if packet.header.length as usize != bytes.len() {
                return Err(io::Error::other("invalid network packet size"));
            }
            validate_route_packet(&packet)?;
            packet.header.flags = route_flags(&packet)?;
            packet.header.sequence_number = 0;
            packet.header.port_number = 0;
            let (connection, handle, _) = rtnetlink::new_connection().map_err(io::Error::other)?;
            let connection = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(connection));
            execute_route(handle, packet).await?;
            drop(connection);
        }
        Request::Nft { args, input } => {
            let args: Vec<_> = args.iter().map(String::as_str).collect();
            validate_nft_request(&args, &input)?;
            let lease = fd.unwrap();
            let output = crate::net::platform::desktop::linux::command::run(
                lease.as_fd(),
                &crate::net::platform::desktop::linux::command::executable("nft")?,
                &args,
                &input,
            )
            .await?;
            return Ok((output, None));
        }
        Request::Sysctl { interface, ipv6 } => apply_sysctl(&interface, ipv6)?,
    }
    Ok((vec![], None))
}

#[cfg(test)]
mod policy_tests {
    use super::*;
    use rtnetlink::packet_route::{
        AddressFamily,
        rule::{RuleAction, RuleMessage},
    };

    #[test]
    fn nft_policy_rejects_arbitrary_tables_and_actions() {
        assert!(
            validate_nft_request(
                &["-j", "-f", "-"],
                br#"{"nftables":[{"create":{"table":{"family":"inet","name":"aerobox_abc123"}}}]}"#,
            )
            .is_ok()
        );
        assert!(
            validate_nft_request(&["-j", "list", "table", "inet", "aerobox_abc123"], b"").is_ok()
        );
        assert!(validate_nft_request(&["-j", "list", "tables"], b"").is_ok());

        // Arbitrary host firewall flush or foreign table mutation must be denied.
        assert!(
            validate_nft_request(
                &["-j", "-f", "-"],
                br#"{"nftables":[{"flush":{"ruleset":null}}]}"#
            )
            .is_err()
        );
        assert!(
            validate_nft_request(
                &["-j", "-f", "-"],
                br#"{"nftables":[{"delete":{"table":{"family":"inet","name":"filter"}}}]}"#,
            )
            .is_err()
        );
        assert!(validate_nft_request(&["-j", "list", "table", "inet", "filter"], b"").is_err());
        assert!(
            validate_nft_request(
                &["-j", "-f", "-"],
                br#"{"nftables":[{"create":{"table":{"family":"ip","name":"aerobox_abc"}}}]}"#,
            )
            .is_err()
        );
    }

    #[test]
    fn interface_and_rule_policy_reject_non_aerobox_targets() {
        assert!(is_aerobox_interface("aerobox0"));
        assert!(!is_aerobox_interface("eth0"));
        assert!(!is_aerobox_interface("all"));
        assert!(!is_aerobox_interface("default"));
        assert!(!is_aerobox_interface("../aerobox0"));

        let mut foreign_rule = RuleMessage::default();
        foreign_rule.header.family = AddressFamily::Inet;
        foreign_rule.header.action = RuleAction::ToTable;
        foreign_rule.attributes = vec![RuleAttribute::Table(254)];
        let packet = NetlinkMessage::from(RouteNetlinkMessage::NewRule(foreign_rule));
        assert!(validate_route_packet(&packet).is_err());

        let mut aerobox_rule = RuleMessage::default();
        aerobox_rule.header.family = AddressFamily::Inet;
        aerobox_rule.header.action = RuleAction::ToTable;
        aerobox_rule.attributes = vec![
            RuleAttribute::Table(2022),
            RuleAttribute::Protocol(AEROBOX_ROUTE_PROTOCOL),
        ];
        let packet = NetlinkMessage::from(RouteNetlinkMessage::NewRule(aerobox_rule));
        assert!(validate_route_packet(&packet).is_ok());
    }
}
