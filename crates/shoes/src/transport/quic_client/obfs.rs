use std::{io, sync::Arc};

use crate::config::quic_client::Obfuscation;

// Gecko fragments long QUIC headers; short headers retain Salamander's eight
// bytes of overhead. MTU discovery must leave room for that outer envelope.
pub(crate) const MAX_QUIC_MTU: u16 = 1452 - super::salamander::OVERHEAD;

/// Applied after socket protection/network binding, including every port hop.
pub(crate) fn wrap(
    socket: Arc<dyn quinn::AsyncUdpSocket>,
    obfs: Option<&Obfuscation>,
) -> io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
    if let Some(obfs) = obfs {
        obfs.validate()?;
    }
    Ok(match obfs {
        Some(obfs @ Obfuscation::Gecko { .. }) => {
            let (min, max) = obfs.gecko_packet_sizes().unwrap();
            super::gecko::Gecko::wrap(socket, obfs.password().clone(), min, max)?
        }
        Some(obfs @ Obfuscation::Salamander { .. }) => {
            super::salamander::Salamander::wrap(socket, obfs.password().clone())
        }
        None => socket,
    })
}
