//! Network privileges belong to a private child of the same executable. The
//! desktop and protocol runtime remain in the ordinary user's process.
mod channel;
mod client;
mod server;

use server::apply_sysctl;
pub use server::serve;

use futures::StreamExt;
use rtnetlink::{
    packet_core::{
        NLM_F_ACK, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload,
    },
    packet_route::RouteNetlinkMessage,
};
use serde::{Deserialize, Serialize};
use std::{
    io,
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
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
