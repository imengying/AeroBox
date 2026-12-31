//! Local DNS ingress for IPv6 link-local destinations. Their interface scope
//! prevents policy routing through a different TUN, so nft DNATs these queries
//! to their own local source address and preserves the original DNS peer.
use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::Semaphore,
    task::{JoinHandle, JoinSet},
};

use crate::{network::dns::DnsContext, network::resolver::Resolver};

pub(super) struct DnsIngress {
    tcp: Arc<TcpListener>,
    udp: Arc<UdpSocket>,
    filters: parking_lot::Mutex<[bool; 2]>,
}

impl DnsIngress {
    pub(super) fn new() -> io::Result<Self> {
        for _ in 0..8 {
            match Self::bind() {
                Err(error) if error.kind() == io::ErrorKind::AddrInUse => continue,
                result => return result,
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "no shared TCP/UDP DNS ingress port available",
        ))
    }

    fn bind() -> io::Result<Self> {
        let tcp = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
        tcp.set_only_v6(true)?;
        tcp.set_nonblocking(true)?;
        crate::platform::privileges::dns_admission(SockRef::from(&tcp), true)?;
        tcp.bind(&"[::]:0".parse::<SocketAddr>().unwrap().into())?;
        tcp.listen(128)?;
        let address = tcp.local_addr()?;
        let udp = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
        udp.set_only_v6(true)?;
        udp.set_nonblocking(true)?;
        crate::platform::privileges::dns_admission(SockRef::from(&udp), true)?;
        udp.bind(&address)?;
        Ok(Self {
            tcp: Arc::new(TcpListener::from_std(tcp.into())?),
            udp: Arc::new(UdpSocket::from_std(udp.into())?),
            filters: parking_lot::Mutex::new([true; 2]),
        })
    }

    pub(super) fn port(&self) -> io::Result<u16> {
        Ok(self.tcp.local_addr()?.port())
    }

    pub(super) fn start(
        &self,
        resolver: Arc<dyn Resolver>,
    ) -> io::Result<Vec<JoinHandle<io::Result<()>>>> {
        // The caller has installed the inactive nft guard before starting any
        // workers. Until now even queued UDP and TCP handshakes were dropped.
        // Record each successful detach so a partial failure can be retried.
        let mut filters = self.filters.lock();
        for (filtered, socket) in filters
            .iter_mut()
            .zip([SockRef::from(&*self.tcp), SockRef::from(&*self.udp)])
        {
            if *filtered {
                crate::platform::privileges::dns_admission(socket, false)?;
                *filtered = false;
            }
        }
        drop(filters);
        let context = resolver
            .fake_dns_context()
            .unwrap_or_else(|| Arc::new(DnsContext::real(resolver)));
        let admission = Arc::new(Semaphore::new(128));
        let tcp = self.tcp.clone();
        let udp = self.udp.clone();
        let tcp_context = context.clone();
        let tcp_admission = admission.clone();
        Ok(vec![
            crate::runtime::network_tasks::spawn(async move {
                let mut queries = JoinSet::new();
                loop {
                    let (mut stream, _) = tokio::select! {
                        result = tcp.accept() => match result {
                            Ok(connection) => connection,
                            Err(error) => {
                                log::warn!("Link-local DNS accept failed: {error}");
                                tokio::time::sleep(Duration::from_millis(100)).await;
                                continue;
                            }
                        },
                        _ = queries.join_next(), if !queries.is_empty() => continue,
                    };
                    let Ok(permit) = tcp_admission.clone().try_acquire_owned() else {
                        continue;
                    };
                    let context = tcp_context.clone();
                    crate::runtime::network_tasks::spawn_in(&mut queries, async move {
                        let _permit = permit;
                        let _ = context.serve_tcp(&mut stream).await;
                    });
                }
            }),
            crate::runtime::network_tasks::spawn(async move {
                let mut queries = JoinSet::new();
                let mut bytes = vec![0; u16::MAX as usize];
                loop {
                    let (length, peer) = tokio::select! {
                        result = udp.recv_from(&mut bytes) => result?,
                        _ = queries.join_next(), if !queries.is_empty() => continue,
                    };
                    let Ok(permit) = admission.clone().try_acquire_owned() else {
                        continue;
                    };
                    let request = bytes[..length].to_vec();
                    let context = context.clone();
                    let socket = udp.clone();
                    crate::runtime::network_tasks::spawn_in(&mut queries, async move {
                        let _permit = permit;
                        if let Ok(Some(response)) = context.exchange(request, false).await {
                            let _ = socket.send_to(&response, peer).await;
                        }
                    });
                }
            }),
        ])
    }
}
