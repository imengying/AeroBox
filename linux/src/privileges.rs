//! Network privileges belong to a private child of the same executable. The
//! desktop and protocol runtime remain in the ordinary user's process.
mod channel;
mod client;

use futures::StreamExt;
use rtnetlink::{
    packet_core::{
        NLM_F_ACK, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload,
    },
    packet_route::{
        RouteNetlinkMessage,
        route::{RouteAttribute, RouteProtocol},
        rule::RuleAttribute,
    },
};
use serde::{Deserialize, Serialize};
use std::{
    io,
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd},
        unix::{net::UnixStream, process::CommandExt},
    },
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

const NETWORK: u32 = (1 << 12) | (1 << 13);
static CLIENT: OnceLock<Mutex<Option<Arc<Client>>>> = OnceLock::new();
static SHUTTING_DOWN: AtomicBool = AtomicBool::new(false);
static ATTACH: Mutex<()> = Mutex::new(());

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Request {
    Ping,
    Memory,
    ClearDns { mark: u32, mask: u32 },
    Tun { name: String, offload: Option<bool> },
    Mark(u32),
    DnsAdmission { blocked: bool },
    Route(Vec<u8>),
    Nft { args: Vec<String>, input: Vec<u8> },
    Sysctl { interface: String, ipv6: bool },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Response {
    data: Vec<u8>,
    error: Option<(Option<i32>, String)>,
}

struct Client {
    management: client::Lane,
    sockets: client::Lane,
    child: Mutex<Child>,
}

impl Drop for Client {
    fn drop(&mut self) {
        self.management.close();
        self.sockets.close();
        // A broken helper must not leave an unreaped process behind. Normal
        // app shutdown has already completed all network cleanup at this point.
        let child = self.child.get_mut().unwrap();
        let _ = child.kill();
        let _ = child.wait();
    }
}

fn client() -> &'static Mutex<Option<Arc<Client>>> {
    CLIENT.get_or_init(|| Mutex::new(None))
}

#[repr(C)]
struct Header {
    version: u32,
    pid: i32,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Caps {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

fn capabilities() -> io::Result<[Caps; 2]> {
    let mut header = Header {
        version: 0x20080522,
        pid: 0,
    };
    let mut caps = [Caps::default(); 2];
    if unsafe { libc::syscall(libc::SYS_capget, &mut header, caps.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(caps)
}

fn set_capabilities(caps: [Caps; 2]) -> io::Result<()> {
    let header = Header {
        version: 0x20080522,
        pid: 0,
    };
    if unsafe { libc::syscall(libc::SYS_capset, &header, caps.as_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe {
        libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL,
            0,
            0,
            0,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn available() -> io::Result<bool> {
    Ok(client()
        .lock()
        .unwrap()
        .as_ref()
        .is_some_and(|client| client.management.available() && client.sockets.available())
        || capabilities()?[0].effective & NETWORK == NETWORK)
}

struct LinuxPrivileges;

#[async_trait::async_trait]
impl shoes::privileges::Privileges for LinuxPrivileges {
    fn delegated(&self) -> bool {
        delegated()
    }
    fn mark(&self, socket: socket2::SockRef<'_>, value: u32) -> io::Result<()> {
        mark(socket, value)
    }
    async fn mark_async(&self, socket: socket2::SockRef<'_>, value: u32) -> io::Result<()> {
        mark_async(socket, value).await
    }
    fn dns_admission(&self, socket: socket2::SockRef<'_>, blocked: bool) -> io::Result<()> {
        dns_admission(socket, blocked)
    }
    fn tun(&self, name: &str, offload: Option<bool>) -> io::Result<(OwnedFd, bool)> {
        tun(name, offload)
    }
    async fn route(
        &self,
        handle: &rtnetlink::Handle,
        message: RouteNetlinkMessage,
    ) -> io::Result<()> {
        route(handle, message).await
    }
    async fn nft(&self, lease: BorrowedFd<'_>, args: &[&str], input: &[u8]) -> io::Result<Vec<u8>> {
        nft(lease, args, input).await
    }
    async fn clear_dns(&self, mark: u32, mask: u32) -> io::Result<()> {
        clear_dns(mark, mask).await
    }
    fn sysctl(&self, interface: &str, ipv6: bool) -> io::Result<()> {
        sysctl(interface, ipv6)
    }
}

pub(crate) fn install_shoes_privileges() {
    static INSTALLED: OnceLock<()> = OnceLock::new();
    INSTALLED.get_or_init(|| {
        shoes::privileges::install(Arc::new(LinuxPrivileges));
    });
}

/// Called before the GUI event loop or any worker thread is created. Keeping
/// permitted caps in the GUI would still fail the portal's /proc/PID/root check.
pub fn initialize_desktop() -> io::Result<()> {
    install_shoes_privileges();
    initialize(&std::env::current_exe()?)
}

#[cfg(any(test, feature = "network-fixtures"))]
pub fn initialize_test_desktop() -> io::Result<()> {
    install_shoes_privileges();
    // The namespace fixture starts privileged to prepare its disposable network,
    // then exercises attaching a helper after the GUI/runtime already exists.
    clear_desktop_capabilities()
}

fn initialize(executable: &std::path::Path) -> io::Result<()> {
    if std::fs::read_dir("/proc/self/task")?.count() != 1 {
        return Err(io::Error::other(
            "desktop privileges must be isolated before creating threads",
        ));
    }
    let pending = if capabilities()?[0].effective & NETWORK == NETWORK {
        Some(spawn_helper(executable)?)
    } else {
        None
    };
    clear_desktop_capabilities()?;
    // All dispatcher threads inherit the already-cleared GUI capabilities.
    if let Some(pending) = pending {
        install_helper(pending)?;
    }
    Ok(())
}

fn clear_desktop_capabilities() -> io::Result<()> {
    set_capabilities([Caps::default(); 2])?;
    // exec of a file with capabilities resets dumpability. Restore the normal
    // user process setting only after all GUI capabilities have been removed.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

struct PendingHelper {
    management: UnixStream,
    sockets: UnixStream,
    child: Option<Child>,
}

impl Drop for PendingHelper {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn spawn_helper(executable: &std::path::Path) -> io::Result<PendingHelper> {
    let (parent, child_socket) = UnixStream::pair()?;
    let (fast, child_fast) = UnixStream::pair()?;
    let descriptor = child_socket.as_raw_fd();
    let fast_descriptor = child_fast.as_raw_fd();
    let mut command = Command::new(executable);
    command
        .arg("--network-privileges-fd")
        .arg(descriptor.to_string())
        .arg(fast_descriptor.to_string())
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(descriptor, libc::F_SETFD, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::fcntl(fast_descriptor, libc::F_SETFD, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = command.spawn()?;
    drop(child_socket);
    drop(child_fast);
    Ok(PendingHelper {
        management: parent,
        sockets: fast,
        child: Some(child),
    })
}

fn install_helper(mut pending: PendingHelper) -> io::Result<()> {
    let management = client::Lane::new(pending.management.try_clone()?, "network-management")?;
    let sockets = client::Lane::new(pending.sockets.try_clone()?, "network-sockets")?;
    management.call(Request::Ping, None)?;
    sockets.call(Request::Ping, None)?;
    let replacement = Arc::new(Client {
        management,
        sockets,
        child: Mutex::new(pending.child.take().unwrap()),
    });
    let previous = {
        let mut client = client().lock().unwrap();
        if SHUTTING_DOWN.load(Ordering::Acquire) {
            return Err(io::Error::other("desktop is closing"));
        }
        client.replace(replacement)
    };
    drop(previous);
    Ok(())
}

/// File capabilities apply to a newly executed helper. The existing GUI and its
/// worker threads keep their empty capability sets and their current window.
pub fn activate_desktop() -> io::Result<()> {
    install_shoes_privileges();
    activate(&std::env::current_exe()?)
}

#[cfg(feature = "network-fixtures")]
pub fn activate_test_desktop(executable: &std::path::Path) -> io::Result<()> {
    install_shoes_privileges();
    activate(executable)
}

fn activate(executable: &std::path::Path) -> io::Result<()> {
    let _attach = ATTACH.lock().unwrap();
    if SHUTTING_DOWN.load(Ordering::Acquire) {
        return Err(io::Error::other("desktop is closing"));
    }
    if available()? {
        return Ok(());
    }
    install_helper(spawn_helper(executable)?)
}

pub fn shutdown() {
    let client = {
        let mut client = client().lock().unwrap();
        SHUTTING_DOWN.store(true, Ordering::Release);
        client.take()
    };
    if let Some(client) = client {
        client.management.close();
        client.sockets.close();
    }
}

fn request(
    operation: Request,
    fd: Option<BorrowedFd<'_>>,
) -> io::Result<(Vec<u8>, Option<OwnedFd>)> {
    let helper = get_client()?;
    lane(&helper, &operation).call(operation, fd)
}

async fn request_async(
    operation: Request,
    fd: Option<BorrowedFd<'_>>,
) -> io::Result<(Vec<u8>, Option<OwnedFd>)> {
    let helper = get_client()?;
    lane(&helper, &operation).call_async(operation, fd).await
}

fn get_client() -> io::Result<Arc<Client>> {
    client().lock().unwrap().clone().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotConnected,
            "network permission helper unavailable",
        )
    })
}

fn lane<'a>(client: &'a Client, operation: &Request) -> &'a client::Lane {
    if matches!(operation, Request::Mark(_) | Request::DnsAdmission { .. }) {
        &client.sockets
    } else {
        &client.management
    }
}

pub(crate) fn delegated() -> bool {
    client().lock().unwrap().is_some()
}

pub(crate) fn memory() -> Option<(Option<u64>, Option<u64>)> {
    if !delegated() {
        return None;
    }
    let (bytes, _) = request(Request::Memory, None).ok()?;
    serde_json::from_slice(&bytes).ok()
}

pub(crate) fn mark(socket: socket2::SockRef<'_>, value: u32) -> io::Result<()> {
    if delegated() {
        request(Request::Mark(value), Some(socket.as_fd()))?;
        Ok(())
    } else {
        socket.set_mark(value)
    }
}

pub(crate) async fn mark_async(socket: socket2::SockRef<'_>, value: u32) -> io::Result<()> {
    if delegated() {
        request_async(Request::Mark(value), Some(socket.as_fd())).await?;
        Ok(())
    } else {
        socket.set_mark(value)
    }
}

pub(crate) fn dns_admission(socket: socket2::SockRef<'_>, blocked: bool) -> io::Result<()> {
    if delegated() {
        request(Request::DnsAdmission { blocked }, Some(socket.as_fd()))?;
        Ok(())
    } else {
        apply_dns_admission(socket, blocked)
    }
}

fn apply_dns_admission(socket: socket2::SockRef<'_>, blocked: bool) -> io::Result<()> {
    use socket2::{Domain, Protocol, SockFilter, Type};
    if socket.domain()? != Domain::IPV6
        || !matches!(
            (socket.r#type()?, socket.protocol()?),
            (Type::STREAM, Some(Protocol::TCP)) | (Type::DGRAM, Some(Protocol::UDP))
        )
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "DNS admission requires an IPv6 TCP or UDP socket",
        ));
    }
    if blocked {
        // Install only this fixed drop-all program, never caller-supplied BPF.
        // Some kernels require network capabilities even for classic BPF.
        socket.attach_filter(&[SockFilter::new(
            (libc::BPF_RET | libc::BPF_K) as u16,
            0,
            0,
            0,
        )])
    } else {
        socket.detach_filter()
    }
}

pub(crate) fn tun(name: &str, offload: Option<bool>) -> io::Result<(OwnedFd, bool)> {
    let (data, fd) = request(
        Request::Tun {
            name: name.into(),
            offload,
        },
        None,
    )?;
    match (data.as_slice(), fd) {
        ([offload @ 0..=1], Some(fd)) => Ok((fd, *offload == 1)),
        _ => Err(io::Error::other("invalid TUN descriptor response")),
    }
}

pub(crate) async fn route(
    handle: &rtnetlink::Handle,
    message: RouteNetlinkMessage,
) -> io::Result<()> {
    let mut packet = NetlinkMessage::from(message);
    packet.header.flags = route_flags(&packet)?;
    packet.finalize();
    if delegated() {
        let mut bytes = vec![0; packet.buffer_len()];
        packet.serialize(&mut bytes);
        request_async(Request::Route(bytes), None).await?;
        Ok(())
    } else {
        execute_route(handle.clone(), packet).await
    }
}

fn route_flags(packet: &NetlinkMessage<RouteNetlinkMessage>) -> io::Result<u16> {
    let create = match &packet.payload {
        NetlinkPayload::InnerMessage(
            RouteNetlinkMessage::SetLink(_)
            | RouteNetlinkMessage::NewAddress(_)
            | RouteNetlinkMessage::NewRoute(_)
            | RouteNetlinkMessage::NewRule(_),
        ) => true,
        NetlinkPayload::InnerMessage(
            RouteNetlinkMessage::DelLink(_) | RouteNetlinkMessage::DelRule(_),
        ) => false,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsupported network mutation",
            ));
        }
    };
    Ok(NLM_F_REQUEST | NLM_F_ACK | if create { NLM_F_CREATE | NLM_F_EXCL } else { 0 })
}

async fn execute_route(
    mut handle: rtnetlink::Handle,
    packet: NetlinkMessage<RouteNetlinkMessage>,
) -> io::Result<()> {
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut responses = handle.request(packet).map_err(io::Error::other)?;
        while let Some(response) = responses.next().await {
            if let NetlinkPayload::Error(error) = response.payload
                && let Some(code) = error.code
            {
                return Err(io::Error::from_raw_os_error(-code.get()));
            }
        }
        Ok(())
    })
    .await
    .map_err(io::Error::other)?
}

pub(crate) async fn nft(lease: BorrowedFd<'_>, args: &[&str], input: &[u8]) -> io::Result<Vec<u8>> {
    let operation = Request::Nft {
        args: args.iter().map(|arg| (*arg).into()).collect(),
        input: input.into(),
    };
    request_async(operation, Some(lease))
        .await
        .map(|(data, _)| data)
}

pub(crate) async fn clear_dns(mark: u32, mask: u32) -> io::Result<()> {
    if delegated() {
        request_async(Request::ClearDns { mark, mask }, None).await?;
        Ok(())
    } else {
        crate::net::desktop::linux::conntrack::clear_dns(mark, mask).await
    }
}

pub(crate) fn sysctl(interface: &str, ipv6: bool) -> io::Result<()> {
    if delegated() {
        request(
            Request::Sysctl {
                interface: interface.into(),
                ipv6,
            },
            None,
        )?;
        Ok(())
    } else {
        apply_sysctl(interface, ipv6)
    }
}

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

fn apply_sysctl(interface: &str, ipv6: bool) -> io::Result<()> {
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
            crate::net::desktop::linux::conntrack::clear_dns(mark, mask).await?;
        }
        Request::Tun { name, offload } => {
            if !is_aerobox_interface(&name) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "TUN creation is restricted to AeroBox interface names",
                ));
            }
            let device = crate::net::tun::RetainedDevice::create(&name, offload)?;
            return Ok((vec![u8::from(device.offload)], Some(device.duplicate()?)));
        }
        Request::Mark(value) => {
            let socket = fd.unwrap();
            socket2::SockRef::from(&socket).set_mark(value)?;
        }
        Request::DnsAdmission { blocked } => {
            let socket = fd.unwrap();
            apply_dns_admission(socket2::SockRef::from(&socket), blocked)?;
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
            let output = crate::net::desktop::linux::command::run(
                lease.as_fd(),
                &crate::net::desktop::linux::command::executable("nft")?,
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
