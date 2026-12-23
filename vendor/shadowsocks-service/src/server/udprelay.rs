//! Shadowsocks UDP server

use std::{cell::RefCell, io, net::SocketAddr, sync::Arc, time::Duration};

use bytes::Bytes;
use futures::future;
use log::{debug, error, info, trace, warn};
use lru_time_cache::LruCache;
use rand::{RngExt, rngs::SmallRng};
use shadowsocks::{
    ServerConfig,
    config::ServerUser,
    lookup_then,
    net::{
        AcceptOpts, AddrFamily, UdpSocket as OutboundUdpSocket, UdpSocket as InboundUdpSocket,
        get_ip_stack_capabilities,
    },
    relay::{
        socks5::Address,
        udprelay::{MAXIMUM_UDP_PAYLOAD_SIZE, ProxySocket, options::UdpSocketControlData},
    },
};
use tokio::{runtime::Handle, sync::mpsc, task::JoinHandle, time};

use crate::net::{
    UDP_ASSOCIATION_KEEP_ALIVE_CHANNEL_SIZE, UDP_ASSOCIATION_SEND_CHANNEL_SIZE,
    packet_window::PacketWindowFilter,
};

use super::context::ServiceContext;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct SessionKey {
    client_session_id: u64,
    user_identity: Option<[u8; 16]>,
}

impl SessionKey {
    fn new(client_session_id: u64, user: Option<&ServerUser>) -> Self {
        Self {
            client_session_id,
            user_identity: user.map(|user| {
                user.identity_hash()
                    .try_into()
                    .expect("ServerUser identity hashes contain exactly 16 bytes")
            }),
        }
    }
}

type SessionMap = LruCache<SessionKey, UdpAssociation>;

/// UDP server instance
pub struct UdpServer {
    context: Arc<ServiceContext>,
    assoc_map: SessionMap,
    keepalive_tx: mpsc::Sender<SessionKey>,
    keepalive_rx: mpsc::Receiver<SessionKey>,
    time_to_live: Duration,
    listener: Arc<ProxySocket<InboundUdpSocket>>,
    svr_cfg: ServerConfig,
}

impl UdpServer {
    pub(crate) async fn new(
        context: Arc<ServiceContext>,
        svr_cfg: ServerConfig,
        capacity: Option<usize>,
        accept_opts: AcceptOpts,
    ) -> io::Result<Self> {
        let time_to_live = crate::DEFAULT_UDP_EXPIRY_DURATION;
        let assoc_map = match capacity {
            Some(capacity) => LruCache::with_expiry_duration_and_capacity(time_to_live, capacity),
            None => LruCache::with_expiry_duration(time_to_live),
        };

        let (keepalive_tx, keepalive_rx) = mpsc::channel(UDP_ASSOCIATION_KEEP_ALIVE_CHANNEL_SIZE);

        let socket = ProxySocket::bind_with_opts(context.context(), &svr_cfg, accept_opts).await?;
        let listener = Arc::new(socket);

        Ok(Self {
            context,
            assoc_map,
            keepalive_tx,
            keepalive_rx,
            time_to_live,
            listener,
            svr_cfg,
        })
    }

    /// Server's listen address
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Start server's accept loop
    pub async fn run(mut self) -> io::Result<()> {
        info!(
            "shadowsocks udp server listening on {}, inbound address {}",
            self.local_addr().expect("listener.local_addr"),
            self.svr_cfg.addr(),
        );

        let mut cleanup_timer = time::interval(self.time_to_live);

        let mut orx_opt = None;

        let cpus = Handle::current().metrics().num_workers();
        let mut other_receivers = Vec::new();
        if cpus > 1 {
            let (otx, orx) = mpsc::channel((cpus - 1) * 16);
            orx_opt = Some(orx);

            other_receivers.reserve(cpus - 1);
            trace!("udp server starting extra {} recv workers", cpus - 1);

            for _ in 1..cpus {
                let otx = otx.clone();
                let listener = self.listener.clone();

                other_receivers.push(tokio::spawn(async move {
                    let mut buffer = [0u8; MAXIMUM_UDP_PAYLOAD_SIZE];

                    loop {
                        let (n, peer_addr, target_addr, control) =
                            match Self::recv_one_packet(&listener, &mut buffer).await {
                                Some(s) => s,
                                None => continue,
                            };

                        if (otx
                            .send((
                                peer_addr,
                                target_addr,
                                control,
                                Bytes::copy_from_slice(&buffer[..n]),
                            ))
                            .await)
                            .is_err()
                        {
                            // If Result is error, the channel receiver is closed. We should exit the task.
                            break;
                        }
                    }
                }));
            }
        }

        struct MulticoreTaskGuard<'a> {
            tasks: &'a mut Vec<JoinHandle<()>>,
        }

        impl Drop for MulticoreTaskGuard<'_> {
            fn drop(&mut self) {
                for task in self.tasks.iter_mut() {
                    task.abort();
                }
            }
        }

        let _guard = MulticoreTaskGuard {
            tasks: &mut other_receivers,
        };

        type QueuedDataType = (SocketAddr, Address, UdpSocketControlData, Bytes);

        #[inline]
        async fn multicore_recv(
            orx_opt: &mut Option<mpsc::Receiver<QueuedDataType>>,
        ) -> QueuedDataType {
            match orx_opt {
                None => future::pending().await,
                Some(orx) => match orx.recv().await {
                    Some(t) => t,
                    None => unreachable!("multicore sender should keep at least 1"),
                },
            }
        }

        let mut buffer = [0u8; MAXIMUM_UDP_PAYLOAD_SIZE];
        // Make a clone to self.listener to avoid borrowing self
        let listener = self.listener.clone();
        loop {
            tokio::select! {
                _ = cleanup_timer.tick() => {
                    // cleanup expired associations. iter() will remove expired elements
                    self.assoc_map.iter();
                }

                peer_addr_opt = self.keepalive_rx.recv() => {
                    let peer_addr = peer_addr_opt.expect("keep-alive channel closed unexpectedly");
                    self.assoc_map.get(&peer_addr);
                }

                recv_result = Self::recv_one_packet(&listener, &mut buffer) => {
                    let (n, peer_addr, target_addr, control) = match recv_result {
                        Some(s) => s,
                        None => continue,
                    };

                    let data = &buffer[..n];
                    if let Err(err) = self.send_packet(&listener, peer_addr, target_addr, control, Bytes::copy_from_slice(data)).await {
                        debug!(
                            "udp packet relay {} with {} bytes failed, error: {}",
                            peer_addr,
                            data.len(),
                            err
                        );
                    }
                }

                recv_result = multicore_recv(&mut orx_opt), if orx_opt.is_some() => {
                    let (peer_addr, target_addr, control, data) = recv_result;
                    let data_len = data.len();
                    if let Err(err) = self.send_packet(&listener, peer_addr, target_addr, control, data).await {
                        debug!(
                            "udp packet relay {} with {} bytes failed, error: {}",
                            peer_addr,
                            data_len,
                            err
                        );
                    }
                }
            }
        }
    }

    async fn recv_one_packet(
        listener: &ProxySocket<InboundUdpSocket>,
        buffer: &mut [u8],
    ) -> Option<(usize, SocketAddr, Address, UdpSocketControlData)> {
        match listener.recv_from_with_ctrl(buffer).await {
            // A zero-length decrypted payload is a valid UDP datagram.
            Ok((length, peer, target, _, Some(control))) => Some((length, peer, target, control)),
            Ok(_) => {
                error!("SS2022 UDP packet is missing session metadata");
                None
            }
            Err(error) => {
                debug!("udp server recv packet failed. {}", error);
                None
            }
        }
    }

    async fn send_packet(
        &mut self,
        listener: &Arc<ProxySocket<InboundUdpSocket>>,
        peer_addr: SocketAddr,
        target_addr: Address,
        control: UdpSocketControlData,
        data: Bytes,
    ) -> io::Result<()> {
        // Reject invalid packet IDs before allocating or evicting an LRU slot.
        if control.packet_id == u64::MAX {
            debug!("udp client {} sent invalid packet_id u64::MAX", peer_addr);
            return Ok(());
        }
        let key = SessionKey::new(control.client_session_id, control.user.as_deref());
        if let Some(assoc) = self.assoc_map.get(&key) {
            return assoc.try_send((peer_addr, target_addr, data, control));
        }
        // In multi-user mode, bound sessions per user so one user cannot evict
        // every other user's active associations and reset their replay windows.
        const MAX_UDP_SESSIONS_PER_USER: usize = 256;
        if let Some(identity) = key.user_identity {
            let mut user_sessions: Vec<SessionKey> = self
                .assoc_map
                .peek_iter()
                .filter_map(|(existing_key, _)| {
                    (existing_key.user_identity == Some(identity)).then_some(*existing_key)
                })
                .collect();
            while user_sessions.len() >= MAX_UDP_SESSIONS_PER_USER {
                if let Some(oldest) = user_sessions.first().copied() {
                    user_sessions.remove(0);
                    self.assoc_map.remove(&oldest);
                } else {
                    break;
                }
            }
        }
        let assoc = UdpAssociation::new_session(
            self.context.clone(),
            listener.clone(),
            peer_addr,
            self.keepalive_tx.clone(),
            &control,
        );
        debug!(
            "created udp association for {} with session {}",
            peer_addr, key.client_session_id
        );
        assoc.try_send((peer_addr, target_addr, data, control))?;
        self.assoc_map.insert(key, assoc);
        Ok(())
    }
}

type UdpAssociationSendMessage = (SocketAddr, Address, Bytes, UdpSocketControlData);

struct UdpAssociation {
    assoc_handle: JoinHandle<()>,
    sender: mpsc::Sender<UdpAssociationSendMessage>,
}

impl Drop for UdpAssociation {
    fn drop(&mut self) {
        self.assoc_handle.abort();
    }
}

impl UdpAssociation {
    fn new_session(
        context: Arc<ServiceContext>,
        inbound: Arc<ProxySocket<InboundUdpSocket>>,
        peer_addr: SocketAddr,
        keepalive_tx: mpsc::Sender<SessionKey>,
        control: &UdpSocketControlData,
    ) -> Self {
        let (assoc_handle, sender) =
            UdpAssociationContext::create(context, inbound, peer_addr, keepalive_tx, control);
        Self {
            assoc_handle,
            sender,
        }
    }

    fn try_send(&self, data: UdpAssociationSendMessage) -> io::Result<()> {
        if self.sender.try_send(data).is_err() {
            let err = io::Error::other("udp relay channel full");
            return Err(err);
        }
        Ok(())
    }
}

struct ClientSessionContext {
    key: SessionKey,
    packet_window_filter: PacketWindowFilter,
    client_user: Option<Arc<ServerUser>>,
}

impl ClientSessionContext {
    fn new(control: &UdpSocketControlData) -> Self {
        Self {
            key: SessionKey::new(control.client_session_id, control.user.as_deref()),
            packet_window_filter: PacketWindowFilter::new(),
            client_user: control.user.clone(),
        }
    }
}

struct UdpAssociationContext {
    context: Arc<ServiceContext>,
    peer_addr: SocketAddr,
    outbound_ipv4_socket: Option<OutboundUdpSocket>,
    outbound_ipv6_socket: Option<OutboundUdpSocket>,
    keepalive_tx: mpsc::Sender<SessionKey>,
    keepalive_flag: bool,
    inbound: Arc<ProxySocket<InboundUdpSocket>>,
    // AEAD 2022
    client_session: ClientSessionContext,
    server_session_id: u64,
    server_packet_id: u64,
}

impl Drop for UdpAssociationContext {
    fn drop(&mut self) {
        debug!("udp association for {} is closed", self.peer_addr);
    }
}

thread_local! {
    static CLIENT_SESSION_RNG: RefCell<SmallRng> = RefCell::new(rand::make_rng());
}

#[inline]
fn generate_server_session_id() -> u64 {
    loop {
        let id = CLIENT_SESSION_RNG.with(|rng| rng.borrow_mut().random());
        if id != 0 {
            break id;
        }
    }
}

impl UdpAssociationContext {
    fn create(
        context: Arc<ServiceContext>,
        inbound: Arc<ProxySocket<InboundUdpSocket>>,
        peer_addr: SocketAddr,
        keepalive_tx: mpsc::Sender<SessionKey>,
        control: &UdpSocketControlData,
    ) -> (JoinHandle<()>, mpsc::Sender<UdpAssociationSendMessage>) {
        // Pending packets UDP_ASSOCIATION_SEND_CHANNEL_SIZE for each association should be good enough for a server.
        // If there are plenty of packets stuck in the channel, dropping excessive packets is a good way to protect the server from
        // being OOM.
        let (sender, receiver) = mpsc::channel(UDP_ASSOCIATION_SEND_CHANNEL_SIZE);

        let mut assoc = Self {
            context,
            peer_addr,
            outbound_ipv4_socket: None,
            outbound_ipv6_socket: None,
            keepalive_tx,
            keepalive_flag: false,
            inbound,
            client_session: ClientSessionContext::new(control),
            // server_session_id must be generated randomly
            server_session_id: generate_server_session_id(),
            server_packet_id: 0,
        };
        let handle = tokio::spawn(async move { assoc.dispatch_packet(receiver).await });

        (handle, sender)
    }

    async fn dispatch_packet(&mut self, mut receiver: mpsc::Receiver<UdpAssociationSendMessage>) {
        let mut outbound_ipv4_buffer = Vec::new();
        let mut outbound_ipv6_buffer = Vec::new();
        let mut keepalive_interval = time::interval(Duration::from_secs(1));

        loop {
            tokio::select! {
                packet_received_opt = receiver.recv() => {
                    let (peer_addr, target_addr, data, control) = match packet_received_opt {
                        Some(d) => d,
                        None => {
                            trace!("udp association for {} -> ... channel closed", self.peer_addr);
                            break;
                        }
                    };

                    self.dispatch_received_packet(peer_addr, &target_addr, &data, &control).await;
                }

                received_opt = receive_from_outbound_opt(&self.outbound_ipv4_socket, &mut outbound_ipv4_buffer), if self.outbound_ipv4_socket.is_some() => {
                    let (n, addr) = match received_opt {
                        Ok(r) => r,
                        Err(err) => {
                            error!("udp relay {} <- ... failed, error: {}", self.peer_addr, err);
                            // Socket failure. Reset for recreation.
                            self.outbound_ipv4_socket = None;
                            continue;
                        }
                    };

                    let addr = Address::from(addr);
                    self.send_received_respond_packet(addr, &outbound_ipv4_buffer[..n]).await;
                }

                received_opt = receive_from_outbound_opt(&self.outbound_ipv6_socket, &mut outbound_ipv6_buffer), if self.outbound_ipv6_socket.is_some() => {
                    let (n, addr) = match received_opt {
                        Ok(r) => r,
                        Err(err) => {
                            error!("udp relay {} <- ... failed, error: {}", self.peer_addr, err);
                            // Socket failure. Reset for recreation.
                            self.outbound_ipv6_socket = None;
                            continue;
                        }
                    };

                    let addr = Address::from(addr);
                    self.send_received_respond_packet(addr, &outbound_ipv6_buffer[..n]).await;
                }

                _ = keepalive_interval.tick() => {
                    if self.keepalive_flag {
                        let nat_key = self.client_session.key;

                        if self.keepalive_tx.try_send(nat_key).is_err() {
                            debug!("udp relay {:?} keep-alive failed, channel full or closed", nat_key);
                        } else {
                            self.keepalive_flag = false;
                        }
                    }
                }
            }
        }

        #[inline]
        async fn receive_from_outbound_opt(
            socket: &Option<OutboundUdpSocket>,
            buf: &mut Vec<u8>,
        ) -> io::Result<(usize, SocketAddr)> {
            match *socket {
                None => future::pending().await,
                Some(ref s) => {
                    if buf.is_empty() {
                        buf.resize(MAXIMUM_UDP_PAYLOAD_SIZE, 0);
                    }
                    s.recv_from(buf).await
                }
            }
        }
    }

    async fn dispatch_received_packet(
        &mut self,
        peer_addr: SocketAddr,
        target_addr: &Address,
        data: &[u8],
        control: &UdpSocketControlData,
    ) {
        trace!(
            "udp relay {} -> {} with {} bytes, control: {:?}",
            self.peer_addr,
            target_addr,
            data.len(),
            control,
        );

        let packet_id = control.packet_id;
        if !self
            .client_session
            .packet_window_filter
            .validate_packet_id(packet_id, u64::MAX)
        {
            debug!(
                "udp client {} packet_id {} out of window",
                self.peer_addr, packet_id
            );
            return;
        }

        // A replay must not redirect replies to an unvalidated source address.
        if peer_addr != self.peer_addr {
            debug!(
                "udp relay for {} changed to {}, session: {:?}",
                self.peer_addr, peer_addr, self.client_session.key.client_session_id
            );
            self.peer_addr = peer_addr;
        }

        if let Err(err) = self
            .dispatch_received_outbound_packet(target_addr, data)
            .await
        {
            debug!(
                "udp relay {} -> {} with {} bytes, error: {}",
                self.peer_addr,
                target_addr,
                data.len(),
                err
            );
        }
    }

    async fn dispatch_received_outbound_packet(
        &mut self,
        target_addr: &Address,
        data: &[u8],
    ) -> io::Result<()> {
        match *target_addr {
            Address::SocketAddress(sa) => self.send_received_outbound_packet(sa, data).await,
            Address::DomainNameAddress(ref dname, port) => time::timeout(
                Duration::from_secs(5),
                async {
                    lookup_then!(self.context.context_ref(), dname, port, |sa| {
                        self.send_received_outbound_packet(sa, data).await
                    })
                },
            )
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "UDP target DNS lookup timed out"))?
            .map(|_| ()),
        }
    }

    async fn send_received_outbound_packet(
        &mut self,
        original_target_addr: SocketAddr,
        data: &[u8],
    ) -> io::Result<()> {
        if self.context.is_target_ip_blocked(original_target_addr.ip()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "target IP is blocked by server outbound policy",
            ));
        }
        let ip_stack_caps = get_ip_stack_capabilities();

        let target_addr = match original_target_addr {
            SocketAddr::V4(ref v4) => {
                // If IPv4-mapped-IPv6 is supported.
                // Converts IPv4 address to IPv4-mapped-IPv6
                // All sockets will be created in IPv6 (nearly all modern OS supports IPv6 sockets)
                if ip_stack_caps.support_ipv4_mapped_ipv6 {
                    SocketAddr::new(v4.ip().to_ipv6_mapped().into(), v4.port())
                } else {
                    original_target_addr
                }
            }
            SocketAddr::V6(ref v6) => {
                // If IPv6 is not supported. Try to map it back to IPv4.
                if !ip_stack_caps.support_ipv6 || !ip_stack_caps.support_ipv4_mapped_ipv6 {
                    match v6.ip().to_ipv4_mapped() {
                        Some(v4) => SocketAddr::new(v4.into(), v6.port()),
                        None => original_target_addr,
                    }
                } else {
                    original_target_addr
                }
            }
        };

        let socket = match target_addr {
            SocketAddr::V4(..) => match self.outbound_ipv4_socket {
                Some(ref mut socket) => socket,
                None => {
                    let socket = OutboundUdpSocket::connect_any_with_opts(
                        AddrFamily::Ipv4,
                        self.context.connect_opts_ref(),
                    )
                    .await?;
                    self.outbound_ipv4_socket.insert(socket)
                }
            },
            SocketAddr::V6(..) => match self.outbound_ipv6_socket {
                Some(ref mut socket) => socket,
                None => {
                    let socket = OutboundUdpSocket::connect_any_with_opts(
                        AddrFamily::Ipv6,
                        self.context.connect_opts_ref(),
                    )
                    .await?;
                    self.outbound_ipv6_socket.insert(socket)
                }
            },
        };

        match socket.send_to(data, target_addr).await {
            Ok(n) => {
                if n != data.len() {
                    warn!(
                        "{} -> {} sent {} bytes != expected {} bytes",
                        self.peer_addr,
                        target_addr,
                        n,
                        data.len()
                    );
                }
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    async fn send_received_respond_packet(&mut self, mut addr: Address, data: &[u8]) {
        trace!(
            "udp relay {} <- {} received {} bytes",
            self.peer_addr,
            addr,
            data.len()
        );

        // Keep association alive in map
        self.keepalive_flag = true;

        // Convert IPv4-mapped-IPv6 to IPv4
        //
        // It is an undefined behavior in shadowsocks' protocol about how to handle IPv4-mapped-IPv6.
        // But for some implementations, they may expect the target address to be IPv4, because
        // the peer address is IPv4 when calling `sendto`.
        if let Address::SocketAddress(SocketAddr::V6(ref v6)) = addr
            && let Some(v4) = v6.ip().to_ipv4_mapped()
        {
            addr = Address::SocketAddress(SocketAddr::new(v4.into(), v6.port()));
        }

        // Increase Packet ID before send
        self.server_packet_id = match self.server_packet_id.checked_add(1) {
            Some(i) => i,
            None => {
                // FIXME: server_packet_id overflowed. There is no way to recover from this error.
                //
                // Application clients may open a new session when it couldn't receive proper respond.

                warn!(
                    "udp failed to send back {} bytes to client {}, from target {}, server packet id overflowed",
                    data.len(),
                    self.peer_addr,
                    addr
                );
                return;
            }
        };

        let mut control = UdpSocketControlData::default();
        control.client_session_id = self.client_session.key.client_session_id;
        control.server_session_id = self.server_session_id;
        control.packet_id = self.server_packet_id;
        control.user.clone_from(&self.client_session.client_user);

        match self
            .inbound
            .send_to_with_ctrl(self.peer_addr, &addr, &control, data)
            .await
        {
            Err(err) => {
                warn!(
                    "udp failed to send back {} bytes to client {}, from target {}, control: {:?}, error: {}",
                    data.len(),
                    self.peer_addr,
                    addr,
                    control,
                    err
                );
            }
            _ => {
                trace!(
                    "udp relay {} <- {} with {} bytes, control {:?}",
                    self.peer_addr,
                    addr,
                    data.len(),
                    control
                );
            }
        }
    }
}
