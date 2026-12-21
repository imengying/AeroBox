//! SS2022 server instance.

use std::{future::Future, io, sync::Arc};

use aerobox_net_common::ssrf::SsrfPolicy;
use log::error;
use shadowsocks::{config::ServerConfig, crypto::CipherKind, net::AcceptOpts};
use tokio::task::JoinSet;

use super::{context::ServiceContext, tcprelay::TcpServer, udprelay::UdpServer};

pub struct ServerBuilder {
    svr_cfg: ServerConfig,
    udp_capacity: Option<usize>,
    ssrf_policy: SsrfPolicy,
}

impl ServerBuilder {
    pub fn new(svr_cfg: ServerConfig) -> Self {
        Self {
            svr_cfg,
            udp_capacity: None,
            ssrf_policy: SsrfPolicy::default(),
        }
    }

    pub fn set_udp_capacity(&mut self, capacity: usize) {
        self.udp_capacity = Some(capacity);
    }

    pub fn set_ssrf_policy(&mut self, policy: SsrfPolicy) {
        self.ssrf_policy = policy;
    }

    /// Bind both transports before starting either listener.
    pub async fn build(self) -> io::Result<Server> {
        if !matches!(
            self.svr_cfg.method(),
            CipherKind::AEAD2022_BLAKE3_AES_128_GCM
                | CipherKind::AEAD2022_BLAKE3_AES_256_GCM
                | CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305
        ) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "only SS2022 is supported",
            ));
        }
        let context = Arc::new(ServiceContext::new(self.ssrf_policy));
        let tcp_server = if self.svr_cfg.mode().enable_tcp() {
            Some(
                TcpServer::new(context.clone(), self.svr_cfg.clone(), AcceptOpts::default())
                    .await?,
            )
        } else {
            None
        };
        let udp_server = if self.svr_cfg.mode().enable_udp() {
            Some(
                UdpServer::new(
                    context,
                    self.svr_cfg,
                    self.udp_capacity,
                    AcceptOpts::default(),
                )
                .await?,
            )
        } else {
            None
        };
        Ok(Server {
            tcp_server,
            udp_server,
        })
    }
}

pub struct Server {
    tcp_server: Option<TcpServer>,
    udp_server: Option<UdpServer>,
}

impl Server {
    pub fn tcp_server(&self) -> Option<&TcpServer> {
        self.tcp_server.as_ref()
    }

    pub fn udp_server(&self) -> Option<&UdpServer> {
        self.udp_server.as_ref()
    }

    pub async fn run(self) -> io::Result<()> {
        self.run_until(std::future::pending()).await
    }

    pub async fn run_until(self, shutdown: impl Future<Output = ()>) -> io::Result<()> {
        let mut listeners = JoinSet::new();
        if let Some(server) = self.tcp_server {
            listeners.spawn(server.run());
        }
        if let Some(server) = self.udp_server {
            listeners.spawn(server.run());
        }
        tokio::pin!(shutdown);
        tokio::select! {
            _ = &mut shutdown => {
                listeners.shutdown().await;
                Ok(())
            }
            Some(result) = listeners.join_next() => {
                listeners.shutdown().await;
                match result {
                    Ok(Err(error)) => error!("server listener exited with error: {}", error),
                    Err(error) => error!("server listener task panicked: {}", error),
                    Ok(Ok(())) => {}
                }
                Err(io::Error::other("server listener exited unexpectedly"))
            }
        }
    }
}
