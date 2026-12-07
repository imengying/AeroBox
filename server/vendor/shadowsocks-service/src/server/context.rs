//! Context shared by a server's TCP and UDP listeners.

use shadowsocks::{
    config::ServerType,
    context::{Context, SharedContext},
    net::ConnectOpts,
};

pub(crate) struct ServiceContext {
    context: SharedContext,
    connect_opts: ConnectOpts,
}

impl Default for ServiceContext {
    fn default() -> Self {
        Self {
            // The protocol context enforces SS2022 authentication and replay checks.
            context: Context::new_shared(ServerType::Server),
            connect_opts: ConnectOpts::default(),
        }
    }
}

impl ServiceContext {
    pub(crate) fn context(&self) -> SharedContext {
        self.context.clone()
    }

    pub(crate) fn context_ref(&self) -> &Context {
        &self.context
    }

    pub(crate) fn connect_opts_ref(&self) -> &ConnectOpts {
        &self.connect_opts
    }
}
