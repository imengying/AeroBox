//! Optional Linux privilege delegation hook.
//!
//! By default (standalone `shoes`, `aerobox-server`, tests, or non-delegated
//! Linux processes), operations execute directly via local syscalls. Desktop
//! applications that isolate `CAP_NET_ADMIN`/`CAP_NET_RAW` in a helper process
//! register a [`Privileges`] implementation via [`install`] before starting
//! sessions.

#[cfg(target_os = "linux")]
use std::{
    io,
    os::fd::{BorrowedFd, OwnedFd},
    sync::Arc,
};

#[cfg(all(target_os = "linux", feature = "desktop-linux"))]
use futures::StreamExt;
#[cfg(all(target_os = "linux", feature = "desktop-linux"))]
use rtnetlink::{
    packet_core::{
        NLM_F_ACK, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload,
    },
    packet_route::RouteNetlinkMessage,
};

#[cfg(target_os = "linux")]
#[async_trait::async_trait]
pub trait Privileges: Send + Sync {
    fn delegated(&self) -> bool;
    fn mark(&self, socket: socket2::SockRef<'_>, value: u32) -> io::Result<()>;
    async fn mark_async(&self, socket: socket2::SockRef<'_>, value: u32) -> io::Result<()>;
    fn dns_admission(&self, socket: socket2::SockRef<'_>, blocked: bool) -> io::Result<()>;
    fn tun(&self, name: &str, offload: Option<bool>) -> io::Result<(OwnedFd, bool)>;
    #[cfg(feature = "desktop-linux")]
    async fn route(
        &self,
        handle: &rtnetlink::Handle,
        message: RouteNetlinkMessage,
    ) -> io::Result<()>;
    async fn nft(&self, lease: BorrowedFd<'_>, args: &[&str], input: &[u8]) -> io::Result<Vec<u8>>;
    async fn clear_dns(&self, mark: u32, mask: u32) -> io::Result<()>;
    fn sysctl(&self, interface: &str, ipv6: bool) -> io::Result<()>;
}

#[cfg(target_os = "linux")]
static PROVIDER: parking_lot::RwLock<Option<Arc<dyn Privileges>>> = parking_lot::RwLock::new(None);

#[cfg(target_os = "linux")]
pub fn install(provider: Arc<dyn Privileges>) {
    *PROVIDER.write() = Some(provider);
}

#[cfg(target_os = "linux")]
fn provider() -> Option<Arc<dyn Privileges>> {
    PROVIDER.read().clone()
}

#[cfg(all(target_os = "linux", feature = "tun"))]
pub(crate) fn delegated() -> bool {
    provider().is_some_and(|p| p.delegated())
}

#[cfg(target_os = "linux")]
pub(crate) fn mark(socket: socket2::SockRef<'_>, value: u32) -> io::Result<()> {
    if let Some(p) = provider() {
        p.mark(socket, value)
    } else {
        socket.set_mark(value)
    }
}

#[cfg(target_os = "linux")]
pub(crate) async fn mark_async(socket: socket2::SockRef<'_>, value: u32) -> io::Result<()> {
    if let Some(p) = provider() {
        p.mark_async(socket, value).await
    } else {
        socket.set_mark(value)
    }
}

#[cfg(all(target_os = "linux", feature = "desktop-linux"))]
pub(crate) fn dns_admission(socket: socket2::SockRef<'_>, blocked: bool) -> io::Result<()> {
    if let Some(p) = provider() {
        p.dns_admission(socket, blocked)
    } else {
        apply_dns_admission(socket, blocked)
    }
}

#[cfg(all(target_os = "linux", feature = "desktop-linux"))]
pub fn apply_dns_admission(socket: socket2::SockRef<'_>, blocked: bool) -> io::Result<()> {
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

#[cfg(all(target_os = "linux", feature = "tun"))]
pub(crate) fn tun(name: &str, offload: Option<bool>) -> io::Result<(OwnedFd, bool)> {
    let Some(p) = provider() else {
        return Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "network permission helper unavailable",
        ));
    };
    p.tun(name, offload)
}

#[cfg(all(target_os = "linux", feature = "desktop-linux"))]
pub(crate) async fn route(
    handle: &rtnetlink::Handle,
    message: RouteNetlinkMessage,
) -> io::Result<()> {
    if let Some(p) = provider() {
        return p.route(handle, message).await;
    }
    let mut packet = NetlinkMessage::from(message);
    packet.header.flags = route_flags(&packet)?;
    packet.finalize();
    execute_route(handle.clone(), packet).await
}

#[cfg(all(target_os = "linux", feature = "desktop-linux"))]
pub fn route_flags(packet: &NetlinkMessage<RouteNetlinkMessage>) -> io::Result<u16> {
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

#[cfg(all(target_os = "linux", feature = "desktop-linux"))]
pub async fn execute_route(
    mut handle: rtnetlink::Handle,
    packet: NetlinkMessage<RouteNetlinkMessage>,
) -> io::Result<()> {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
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

#[cfg(all(target_os = "linux", feature = "desktop-linux"))]
pub(crate) async fn nft(lease: BorrowedFd<'_>, args: &[&str], input: &[u8]) -> io::Result<Vec<u8>> {
    let Some(p) = provider() else {
        return Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "network permission helper unavailable",
        ));
    };
    p.nft(lease, args, input).await
}

#[cfg(all(target_os = "linux", feature = "desktop-linux"))]
pub(crate) async fn clear_dns(mark: u32, mask: u32) -> io::Result<()> {
    if let Some(p) = provider() {
        p.clear_dns(mark, mask).await
    } else {
        crate::desktop::linux::conntrack::clear_dns(mark, mask).await
    }
}

#[cfg(all(target_os = "linux", feature = "desktop-linux"))]
pub(crate) fn sysctl(interface: &str, ipv6: bool) -> io::Result<()> {
    if let Some(p) = provider() {
        p.sysctl(interface, ipv6)
    } else {
        apply_sysctl(interface, ipv6)
    }
}

#[cfg(all(target_os = "linux", feature = "desktop-linux"))]
pub fn apply_sysctl(interface: &str, ipv6: bool) -> io::Result<()> {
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
