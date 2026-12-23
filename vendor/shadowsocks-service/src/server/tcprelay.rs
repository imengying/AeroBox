//! Shadowsocks TCP server

use std::{
    collections::HashMap,
    future::Future,
    io::{self, ErrorKind},
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use log::{debug, error, info, trace, warn};
use shadowsocks::{
    ProxyListener, ServerConfig,
    crypto::CipherKind,
    lookup_then,
    net::{AcceptOpts, TcpStream as OutboundTcpStream},
    relay::{
        socks5::Address,
        tcprelay::{ProxyServerStream, utils::copy_encrypted_bidirectional},
    },
};
use tokio::{
    net::TcpStream,
    sync::{OwnedSemaphorePermit, Semaphore},
    time,
};

use super::context::ServiceContext;

const MAX_TCP_CONNECTIONS: usize = 4096;
const MAX_TCP_CONNECTIONS_PER_IP: usize = 256;

struct TcpConnectionPermit {
    _global: OwnedSemaphorePermit,
    peer_ip: IpAddr,
    per_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

impl Drop for TcpConnectionPermit {
    fn drop(&mut self) {
        if let Ok(mut counts) = self.per_ip.lock()
            && let Some(count) = counts.get_mut(&self.peer_ip)
        {
            if *count <= 1 {
                counts.remove(&self.peer_ip);
            } else {
                *count -= 1;
            }
        }
    }
}

/// TCP server instance
pub struct TcpServer {
    context: Arc<ServiceContext>,
    svr_cfg: ServerConfig,
    listener: ProxyListener,
}

impl TcpServer {
    pub(crate) async fn new(
        context: Arc<ServiceContext>,
        svr_cfg: ServerConfig,
        accept_opts: AcceptOpts,
    ) -> io::Result<Self> {
        let listener =
            ProxyListener::bind_with_opts(context.context(), &svr_cfg, accept_opts).await?;
        Ok(Self {
            context,
            svr_cfg,
            listener,
        })
    }

    /// Server's listen address
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Start server's accept loop
    pub async fn run(self) -> io::Result<()> {
        info!(
            "shadowsocks tcp server listening on {}, inbound address {}",
            self.listener.local_addr().expect("listener.local_addr"),
            self.svr_cfg.addr()
        );

        let global_limit = Arc::new(Semaphore::new(MAX_TCP_CONNECTIONS));
        let per_ip_counts: Arc<Mutex<HashMap<IpAddr, usize>>> =
            Arc::new(Mutex::new(HashMap::new()));

        loop {
            let (local_stream, peer_addr) = match self.listener.accept().await {
                Ok(s) => s,
                Err(err) => {
                    error!("tcp server accept failed with error: {}", err);
                    time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
            };

            let Ok(global_permit) = global_limit.clone().try_acquire_owned() else {
                debug!("tcp server connection limit reached, dropping {}", peer_addr);
                continue;
            };
            let peer_ip = peer_addr.ip().to_canonical();
            let allowed = per_ip_counts
                .lock()
                .ok()
                .is_some_and(|mut counts| {
                    let count = counts.entry(peer_ip).or_insert(0);
                    if *count >= MAX_TCP_CONNECTIONS_PER_IP {
                        false
                    } else {
                        *count += 1;
                        true
                    }
                });
            if !allowed {
                debug!("tcp server per-ip connection limit reached, dropping {}", peer_addr);
                continue;
            }
            let permit = TcpConnectionPermit {
                _global: global_permit,
                peer_ip,
                per_ip: per_ip_counts.clone(),
            };

            let client = TcpServerClient {
                context: self.context.clone(),
                method: self.svr_cfg.method(),
                peer_addr,
                stream: local_stream,
                timeout: self.svr_cfg.timeout(),
            };

            tokio::spawn(async move {
                let _permit = permit;
                if let Err(err) = client.serve().await {
                    debug!("tcp server stream aborted with error: {}", err);
                }
            });
        }
    }
}

#[inline]
async fn timeout_fut<F, R>(duration: Option<Duration>, f: F) -> io::Result<R>
where
    F: Future<Output = io::Result<R>>,
{
    match duration {
        None => f.await,
        Some(d) => match time::timeout(d, f).await {
            Ok(o) => o,
            Err(..) => Err(ErrorKind::TimedOut.into()),
        },
    }
}

struct TcpServerClient {
    context: Arc<ServiceContext>,
    method: CipherKind,
    peer_addr: SocketAddr,
    stream: ProxyServerStream<TcpStream>,
    timeout: Option<Duration>,
}

impl TcpServerClient {
    async fn serve(mut self) -> io::Result<()> {
        let target_addr = match timeout_fut(self.timeout, self.stream.handshake()).await {
            Ok(a) => a,
            Err(err) if err.kind() == ErrorKind::UnexpectedEof => {
                debug!(
                    "tcp handshake failed, received EOF before a complete target Address, peer: {}",
                    self.peer_addr
                );
                return Ok(());
            }
            Err(err) if err.kind() == ErrorKind::TimedOut => {
                debug!(
                    "tcp handshake failed, timeout before a complete target Address, peer: {}",
                    self.peer_addr
                );
                return Ok(());
            }
            Err(err) => {
                warn!("tcp handshake failed. peer: {}, {}", self.peer_addr, err);
                // SS2022 rejects invalid authentication with RST and avoids TIME_WAIT.
                let stream = self.stream.into_inner();
                let _ = socket2::SockRef::from(&stream).set_linger(Some(Duration::ZERO));
                return Ok(());
            }
        };

        trace!(
            "accepted tcp client connection {}, establishing tunnel to {}",
            self.peer_addr, target_addr
        );

        let connect_fut = async {
            match target_addr {
                Address::SocketAddress(sa) => {
                    if self.context.is_target_ip_blocked(sa.ip()) {
                        return Err(io::Error::new(
                            ErrorKind::PermissionDenied,
                            "target IP is blocked by server outbound policy",
                        ));
                    }
                    OutboundTcpStream::connect_remote_with_opts(
                        self.context.context_ref(),
                        &Address::SocketAddress(sa),
                        self.context.connect_opts_ref(),
                    )
                    .await
                }
                Address::DomainNameAddress(ref dname, port) => {
                    lookup_then!(self.context.context_ref(), dname, port, |sa| {
                        if self.context.is_target_ip_blocked(sa.ip()) {
                            return Err(io::Error::new(
                                ErrorKind::PermissionDenied,
                                "resolved target IP is blocked by server outbound policy",
                            ));
                        }
                        OutboundTcpStream::connect_remote_with_opts(
                            self.context.context_ref(),
                            &Address::SocketAddress(sa),
                            self.context.connect_opts_ref(),
                        )
                        .await
                    })
                    .map(|(_, stream)| stream)
                }
            }
        };

        let mut remote_stream = match timeout_fut(self.timeout, connect_fut).await {
            Ok(s) => s,
            Err(err) => {
                debug!(
                    "tcp tunnel {} -> {} connect failed, error: {}",
                    self.peer_addr, target_addr, err
                );
                return Err(err);
            }
        };

        debug!(
            "established tcp tunnel {} <-> {} with {:?}",
            self.peer_addr,
            target_addr,
            self.context.connect_opts_ref()
        );

        match copy_encrypted_bidirectional(self.method, &mut self.stream, &mut remote_stream).await
        {
            Ok((rn, wn)) => {
                trace!(
                    "tcp tunnel {} <-> {} closed, L2R {} bytes, R2L {} bytes",
                    self.peer_addr, target_addr, rn, wn
                );
            }
            Err(err) => {
                trace!(
                    "tcp tunnel {} <-> {} closed with error: {}",
                    self.peer_addr, target_addr, err
                );
            }
        }

        Ok(())
    }
}
