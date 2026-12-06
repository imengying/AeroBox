//! Exercise the actual client configuration without compiling unrelated proxies.
//! TLS policy, certificate verification, key exchange and browser configuration
//! are production modules. Only unused application services are stubbed below.
#![allow(dead_code)]

#[path = "../../../vendor/shoes/src/crypto/rustcrypto_kx.rs"]
pub mod rustcrypto_kx;
include!(concat!(env!("OUT_DIR"), "/production.rs"));
#[path = "../../../vendor/shoes/src/config/types/tls.rs"]
pub mod tls;

pub use rustls_config_util::{
    create_dns_client_config, try_create_client_config_with_options, try_create_server_config,
};

pub fn naive_config(
    options: &tls::TlsClientOptions,
    quic: bool,
) -> std::io::Result<rustls::ClientConfig> {
    rustls_config_util::naive::create_config(options, quic, true, &[])
}

pub fn naive_policy_config(
    options: &tls::TlsClientOptions,
    verify: bool,
    quic: bool,
    fingerprints: &[String],
) -> std::io::Result<rustls::ClientConfig> {
    rustls_config_util::naive::create_config(options, quic, verify, fingerprints)
}

pub fn naive_pinned_config(
    options: &tls::TlsClientOptions,
) -> std::io::Result<rustls::ClientConfig> {
    rustls_config_util::naive::create_config(options, false, false, &[])
}

mod config {
    pub use crate::tls;
    pub use tls::TlsKeyExchangeGroups;
}
mod crypto {
    pub use crate::rustcrypto_kx;
}

mod clock {
    use std::{sync::Arc, time::Duration};
    #[derive(Debug)]
    struct FixtureTime;
    impl rustls::time_provider::TimeProvider for FixtureTime {
        fn current_time(&self) -> Option<rustls::pki_types::UnixTime> {
            Some(rustls::pki_types::UnixTime::since_unix_epoch(
                Duration::from_secs(1893456000),
            ))
        }
    }
    pub fn time_provider() -> Arc<dyn rustls::time_provider::TimeProvider> {
        Arc::new(FixtureTime)
    }
}

// These services are outside ordinary TLS configuration. Fail if a test reaches
// them, rather than replacing their security decisions with successful stubs.
mod certificates {
    #[derive(Debug)]
    pub struct Source;
    impl rustls::server::ResolvesServerCert for Source {
        fn resolve(
            &self,
            _: rustls::server::ClientHello<'_>,
        ) -> Option<std::sync::Arc<rustls::sign::CertifiedKey>> {
            panic!("certificate hot reload is outside this validation crate")
        }
    }
}
mod ech {
    #[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
    pub struct EchOptions;
    impl EchOptions {
        pub fn embed(&mut self) -> std::io::Result<()> {
            panic!("ECH acquisition is outside this validation crate")
        }
        pub fn static_config(&self) -> std::io::Result<Option<rustls::client::EchConfig>> {
            panic!("ECH acquisition is outside this validation crate")
        }
    }
}
mod reality {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[allow(non_camel_case_types)]
    pub enum CipherSuite {
        AES_128_GCM_SHA256,
        AES_256_GCM_SHA384,
        CHACHA20_POLY1305_SHA256,
    }
    impl CipherSuite {
        pub fn id(&self) -> u16 {
            match self {
                Self::AES_128_GCM_SHA256 => 0x1301,
                Self::AES_256_GCM_SHA384 => 0x1302,
                Self::CHACHA20_POLY1305_SHA256 => 0x1303,
            }
        }
    }
}

#[allow(unused_imports)]
mod production_transport {
    include!(concat!(env!("OUT_DIR"), "/transport.rs"));
    pub(crate) use transport::{CryptoTlsStream, TlsConnection, TlsReadMode};
}
use production_transport as transport;
#[path = "../../../vendor/shoes/src/sync_adapter.rs"]
mod sync_adapter;

// Boundary adapters only; handshakes, deframing, record I/O and kTLS are actual
// production modules. No application routing or JNI is needed for these peers.
mod tcp {
    pub mod socket_control {
        pub struct TcpSocketControl;
    }
}
mod control {
    pub mod flows {
        pub struct FlowEntry;
    }
}
pub mod async_stream {
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };
    use tokio::{
        io::{AsyncRead, AsyncWrite},
        net::TcpStream,
    };
    pub trait AsyncPing {
        fn supports_ping(&self) -> bool;
        fn poll_write_ping(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<bool>>;
    }
    pub trait AsyncStream: AsyncRead + AsyncWrite + AsyncPing + Unpin + Send {
        fn negotiated_alpn(&self) -> Option<&[u8]> {
            None
        }
        fn tcp_socket_control(
            &self,
        ) -> std::io::Result<Option<crate::tcp::socket_control::TcpSocketControl>> {
            Ok(None)
        }
        fn local_addr(&self) -> Option<std::net::SocketAddr> {
            None
        }
        fn peer_addr(&self) -> Option<std::net::SocketAddr> {
            None
        }
        fn flow(&self) -> Option<&std::sync::Arc<crate::control::flows::FlowEntry>> {
            None
        }
        fn plain_tcp(&self) -> Option<&TcpStream> {
            None
        }
        fn preferred_write_size(&self) -> Option<std::num::NonZeroUsize> {
            None
        }
    }
    impl<T: AsyncPing + Unpin + ?Sized> AsyncPing for Box<T> {
        fn supports_ping(&self) -> bool {
            (**self).supports_ping()
        }
        fn poll_write_ping(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<bool>> {
            Pin::new(&mut **self).poll_write_ping(cx)
        }
    }
    impl AsyncPing for TcpStream {
        fn supports_ping(&self) -> bool {
            false
        }
        fn poll_write_ping(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<std::io::Result<bool>> {
            Poll::Ready(Ok(false))
        }
    }
    impl AsyncStream for TcpStream {
        fn plain_tcp(&self) -> Option<&TcpStream> {
            Some(self)
        }
    }
}

pub async fn kernel_tls(
    socket: tokio::net::TcpStream,
    config: rustls::ClientConfig,
    tx: bool,
    rx: bool,
) -> std::io::Result<impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> {
    let session =
        rustls::ClientConnection::new(std::sync::Arc::new(config), "localhost".try_into().unwrap())
            .map_err(std::io::Error::other)?;
    let mut stream = transport::CryptoTlsStream::handshake(
        socket,
        transport::TlsConnection::new(session),
        transport::TlsReadMode::ExactRecords,
        &[],
    )
    .await?;
    stream.transfer_record_layer(tx, rx)?;
    assert_eq!(stream.alpn_protocol(), Some(&b"h2"[..]));
    Ok(stream)
}

// Run the same retry-handshake scenarios against both production wrappers.
#[path = "../../../vendor/shoes/src/tls_fragment.rs"]
mod android_fragment;
#[path = "../../../../../linux/src/net/tls_fragment.rs"]
mod linux_fragment;
mod net {
    pub(crate) use crate::{async_stream, control, dial_options};
}
mod dial_options {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    pub struct DialDuration(pub std::time::Duration);
}

pub fn fragmented(
    stream: Box<dyn async_stream::AsyncStream>,
    linux: bool,
    packet: bool,
    record: bool,
) -> std::io::Result<Box<dyn async_stream::AsyncStream>> {
    if linux {
        linux_fragment::TlsFragmentOptions {
            fragment: packet,
            record_fragment: record,
            fragment_fallback_delay: packet.then_some(dial_options::DialDuration(
                std::time::Duration::from_millis(20),
            )),
        }
        .wrap(stream)
    } else {
        android_fragment::TlsFragmentOptions {
            fragment: packet,
            record_fragment: record,
            fragment_fallback_delay: packet.then_some(dial_options::DialDuration(
                std::time::Duration::from_millis(20),
            )),
        }
        .wrap(stream)
    }
}
