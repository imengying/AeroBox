//! Server UDP replay window and queue limits.

pub(crate) mod packet_window;

pub(crate) const UDP_ASSOCIATION_SEND_CHANNEL_SIZE: usize = 1024;
pub(crate) const UDP_ASSOCIATION_KEEP_ALIVE_CHANNEL_SIZE: usize = 64;
