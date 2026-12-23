//! Context shared by a server's TCP and UDP listeners.

use std::net::IpAddr;

use aerobox_net_common::ssrf::SsrfPolicy;
use shadowsocks::{
    config::ServerType,
    context::{Context, SharedContext},
    net::ConnectOpts,
};

pub(crate) struct ServiceContext {
    context: SharedContext,
    connect_opts: ConnectOpts,
    ssrf_policy: SsrfPolicy,
}

impl ServiceContext {
    pub(crate) fn new(ssrf_policy: SsrfPolicy) -> Self {
        Self {
            // The protocol context enforces SS2022 authentication and replay checks.
            context: Context::new_shared(ServerType::Server),
            connect_opts: ConnectOpts::default(),
            ssrf_policy,
        }
    }

    pub(crate) fn context(&self) -> SharedContext {
        self.context.clone()
    }

    pub(crate) fn context_ref(&self) -> &Context {
        &self.context
    }

    pub(crate) fn connect_opts_ref(&self) -> &ConnectOpts {
        &self.connect_opts
    }

    /// Reject SSRF-prone destinations according to the server's unified policy.
    pub(crate) fn is_target_ip_blocked(&self, ip: IpAddr) -> bool {
        self.ssrf_policy.is_blocked(ip)
    }
}
