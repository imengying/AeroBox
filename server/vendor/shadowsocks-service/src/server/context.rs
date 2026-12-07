//! Context shared by a server's TCP and UDP listeners.

use std::net::IpAddr;

use shadowsocks::{
    config::ServerType,
    context::{Context, SharedContext},
    net::ConnectOpts,
};

pub(crate) struct ServiceContext {
    context: SharedContext,
    connect_opts: ConnectOpts,
    allow_loopback: bool,
}

impl Default for ServiceContext {
    fn default() -> Self {
        Self::new(false)
    }
}

impl ServiceContext {
    pub(crate) fn new(allow_loopback: bool) -> Self {
        Self {
            // The protocol context enforces SS2022 authentication and replay checks.
            context: Context::new_shared(ServerType::Server),
            connect_opts: ConnectOpts::default(),
            allow_loopback,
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

    /// Reject SSRF-prone destinations (loopback unless explicitly enabled,
    /// link-local / cloud metadata 169.254.0.0/16 & fe80::/10, unspecified, multicast, broadcast).
    pub(crate) fn is_target_ip_blocked(&self, ip: IpAddr) -> bool {
        match ip.to_canonical() {
            IpAddr::V4(v4) => {
                (!self.allow_loopback && v4.is_loopback())
                    || v4.is_unspecified()
                    || v4.is_link_local()
                    || v4.is_multicast()
                    || v4.is_broadcast()
            }
            IpAddr::V6(v6) => {
                (!self.allow_loopback && v6.is_loopback())
                    || v6.is_unspecified()
                    || v6.is_unicast_link_local()
                    || v6.is_multicast()
            }
        }
    }
}
