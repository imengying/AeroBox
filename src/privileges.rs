//! Network privileges belong to a private child of the same executable. The
//! desktop and protocol runtime remain in the ordinary user's process.
mod channel;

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
        fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd},
        unix::{net::UnixStream, process::CommandExt},
    },
    process::{Child, Command, Stdio},
    sync::{Mutex, OnceLock},
    time::Duration,
};

const NETWORK: u32 = (1 << 12) | (1 << 13);
static CLIENT: OnceLock<Mutex<Option<Client>>> = OnceLock::new();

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
    socket: UnixStream,
    child: Child,
}

impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.socket.shutdown(std::net::Shutdown::Both);
        // A broken helper must not leave an unreaped process behind. Normal
        // app shutdown has already completed all network cleanup at this point.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn client() -> &'static Mutex<Option<Client>> {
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
    Ok(client().lock().unwrap().is_some() || capabilities()?[0].effective & NETWORK == NETWORK)
}

/// Called before GTK or any worker thread is created. Keeping permitted caps
/// in the GUI would still fail the portal's /proc/PID/root identity check.
pub fn initialize_desktop() -> io::Result<()> {
    initialize(&std::env::current_exe()?)
}

#[cfg(feature = "network-fixtures")]
pub fn initialize_test_desktop(executable: &std::path::Path) -> io::Result<()> {
    initialize(executable)
}

fn initialize(executable: &std::path::Path) -> io::Result<()> {
    if std::fs::read_dir("/proc/self/task")?.count() != 1 {
        return Err(io::Error::other(
            "desktop privileges must be isolated before creating threads",
        ));
    }
    if capabilities()?[0].effective & NETWORK == NETWORK {
        let (parent, child_socket) = UnixStream::pair()?;
        parent.set_read_timeout(Some(Duration::from_secs(20)))?;
        parent.set_write_timeout(Some(Duration::from_secs(20)))?;
        let descriptor = child_socket.as_raw_fd();
        let mut command = Command::new(executable);
        command
            .arg("--network-privileges-fd")
            .arg(descriptor.to_string())
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(descriptor, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = command.spawn()?;
        drop(child_socket);
        *client().lock().unwrap() = Some(Client {
            socket: parent,
            child,
        });
        request(Request::Ping, None)?;
    }
    set_capabilities([Caps::default(); 2])?;
    // exec of a file with capabilities resets dumpability. Restore the normal
    // user process setting only after all GUI capabilities have been removed.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn shutdown() {
    client().lock().unwrap().take();
}

fn request(
    operation: Request,
    fd: Option<BorrowedFd<'_>>,
) -> io::Result<(Vec<u8>, Option<OwnedFd>)> {
    let mut client = client().lock().unwrap();
    let helper = client.as_mut().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotConnected,
            "network permission helper unavailable",
        )
    })?;
    let exchange = (|| {
        channel::send(&mut helper.socket, &operation, fd)?;
        channel::receive::<Response>(&mut helper.socket)
    })();
    let (response, fd) = match exchange {
        Ok(response) => response,
        Err(error) => {
            client.take();
            return Err(error);
        }
    };
    if let Some((code, message)) = response.error {
        return Err(match code {
            Some(code) => io::Error::new(io::Error::from_raw_os_error(code).kind(), message),
            None => io::Error::other(message),
        });
    }
    Ok((response.data, fd))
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
        tokio::task::spawn_blocking(move || request(Request::Route(bytes), None))
            .await
            .map_err(io::Error::other)??;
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
    let lease = lease.try_clone_to_owned()?;
    let operation = Request::Nft {
        args: args.iter().map(|arg| (*arg).into()).collect(),
        input: input.into(),
    };
    tokio::task::spawn_blocking(move || {
        request(operation, Some(lease.as_fd())).map(|(data, _)| data)
    })
    .await
    .map_err(io::Error::other)?
}

pub(crate) async fn clear_dns(mark: u32, mask: u32) -> io::Result<()> {
    if delegated() {
        tokio::task::spawn_blocking(move || request(Request::ClearDns { mark, mask }, None))
            .await
            .map_err(io::Error::other)??;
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

fn apply_sysctl(interface: &str, ipv6: bool) -> io::Result<()> {
    if interface.is_empty()
        || matches!(interface, "." | "..")
        || interface.len() >= libc::IFNAMSIZ
        || !interface
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid network interface name",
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

/// Internal entry point, reached before GTK initialization. The only channel
/// is an inherited socketpair: no port, socket pathname or public controller.
pub fn serve(descriptor: i32) -> io::Result<()> {
    if descriptor < 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid helper descriptor",
        ));
    }
    let mut socket = unsafe { UnixStream::from_raw_fd(descriptor) };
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
    if unsafe { libc::fcntl(descriptor, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    socket.set_write_timeout(Some(Duration::from_secs(20)))?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    loop {
        let (operation, fd): (Request, _) = match channel::receive(&mut socket) {
            Ok(request) => request,
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(error) => return Err(error),
        };
        let result = runtime.block_on(dispatch(operation, fd));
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
            if !matches!(
                args.as_slice(),
                ["-j", "-f", "-"]
                    | ["--check", "-j", "-f", "-"]
                    | ["-j", "list", "tables"]
                    | ["-j", "list", "table", "inet", _]
            ) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unsupported firewall operation",
                ));
            }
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
