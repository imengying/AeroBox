//! Compile the actual HTTP/2 session/stream sources without the unrelated protocol engine.
//! The adapters below supply only address types, the stream trait, and task spawning.
#![allow(dead_code, private_interfaces)]
use std::io;
extern crate self as aerobox_primitives;
#[path = "../../../../../crates/shoes/src/quic_client/brutal.rs"]
pub mod brutal;
#[path = "../../../../../crates/shoes/src/config/types/quic_client.rs"]
pub mod quic_options;
mod common {
    pub fn default_true() -> bool {
        true
    }
}
#[path = "../../../../../crates/shoes/src/anytls/anytls_client_handler.rs"]
pub mod anytls_client_handler;
#[path = "../../../../../crates/shoes/src/anytls/anytls_client_pool.rs"]
pub mod anytls_client_pool;
#[path = "../../../../../crates/shoes/src/anytls/anytls_client_session.rs"]
pub mod anytls_client_session;
#[path = "../../../../../crates/shoes/src/anytls/anytls_padding.rs"]
pub mod anytls_padding;
#[path = "../../../../../crates/shoes/src/anytls/anytls_stream.rs"]
pub mod anytls_stream;
#[path = "../../../../../crates/shoes/src/anytls/anytls_types.rs"]
pub mod anytls_types;
#[path = "../../../../../crates/aerobox-primitives/src/digest.rs"]
pub mod digest;
#[path = "../../../../../crates/shoes/src/http_handler/client.rs"]
pub mod http_proxy;
#[path = "../../../../../crates/shoes/src/stream_reader.rs"]
pub mod stream_reader;
pub(crate) use anytls_client_session::validate_client_metadata;
pub mod anytls {
    pub use crate::anytls_padding::PaddingFactory;
    pub use crate::{
        anytls_client_handler, anytls_client_pool, anytls_client_session, anytls_padding,
        anytls_stream, anytls_types,
    };
}

#[path = "../../../../../crates/shoes/src/http2/alpn.rs"]
pub mod alpn;
#[path = "../../../../../crates/shoes/src/http2/client.rs"]
pub mod client;
#[path = "../../../../../crates/shoes/src/naiveproxy/options.rs"]
pub mod header_options;
pub use header_options as options;
#[path = "../../../../../crates/shoes/src/naiveproxy/h2_multi_stream.rs"]
pub mod h2_multi_stream;
#[path = "../../../../../crates/shoes/src/naiveproxy/naive_client_session.rs"]
pub mod naive_client_session;
#[path = "../../../../../crates/shoes/src/naiveproxy/naive_padding_stream.rs"]
pub mod naive_padding_stream;
#[path = "../../../../../crates/shoes/src/naiveproxy/request.rs"]
pub mod request;
#[path = "../../../../../crates/shoes/src/stream_transport/mod.rs"]
pub mod stream_transport;
#[path = "../../../../../crates/shoes/src/websocket/early_data.rs"]
mod websocket_options;
pub mod naiveproxy {
    pub use crate::{
        h2_multi_stream, header_options as options, naive_client_session, naive_padding_stream,
        request,
    };
}
mod uot {
    pub const UOT_V1_MAGIC_ADDRESS: &str = "sp.udp-over-tcp.arpa";
    pub const UOT_V2_MAGIC_ADDRESS: &str = "sp.v2.udp-over-tcp.arpa";
}
#[path = "../../../../../crates/shoes/src/http2/stream.rs"]
pub mod stream;
#[path = "../../../../../crates/shoes/src/http2/transport.rs"]
pub mod transport;

pub mod http2 {
    pub use crate::{alpn, client, stream, transport};
}
const STREAM_WINDOW: u32 = 256 * 1024;
const CONNECTION_WINDOW: u32 = 2 * 1024 * 1024;
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
mod util {
    pub fn allocate_vec(size: usize) -> Vec<u8> {
        vec![0; size]
    }
    pub const SHUTDOWN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
}
mod network_tasks {
    pub fn spawn<F>(future: F) -> tokio::task::JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        tokio::spawn(future)
    }
}
pub mod address {
    use std::{
        fmt,
        net::{Ipv4Addr, Ipv6Addr},
    };
    #[derive(Clone, Debug)]
    pub enum Address {
        Ipv4(Ipv4Addr),
        Ipv6(Ipv6Addr),
        Hostname(String),
    }
    impl Address {
        pub fn hostname(&self) -> Option<&str> {
            match self {
                Self::Hostname(host) => Some(host),
                _ => None,
            }
        }
    }
    impl fmt::Display for Address {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::Ipv4(ip) => ip.fmt(f),
                Self::Ipv6(ip) => ip.fmt(f),
                Self::Hostname(host) => host.fmt(f),
            }
        }
    }
    #[derive(Clone, Debug)]
    pub struct ResolvedLocation(NetLocation);
    impl ResolvedLocation {
        pub fn location(&self) -> &NetLocation {
            &self.0
        }
        pub fn into_location(self) -> NetLocation {
            self.0
        }
        pub fn address(&self) -> &Address {
            self.0.address()
        }
        pub fn resolved_addr(&self) -> Option<std::net::SocketAddr> {
            None
        }
        pub fn set_resolved(&mut self, _: std::net::SocketAddr) {
            unimplemented!("DNS is outside this IO harness")
        }
    }
    impl From<NetLocation> for ResolvedLocation {
        fn from(value: NetLocation) -> Self {
            Self(value)
        }
    }
    #[derive(Clone, Debug)]
    pub struct NetLocation(Address, u16);
    impl fmt::Display for NetLocation {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "{}:{}", self.0, self.1)
        }
    }
    impl NetLocation {
        pub fn new(address: Address, port: u16) -> Self {
            Self(address, port)
        }
        pub fn address(&self) -> &Address {
            &self.0
        }
        pub fn port(&self) -> u16 {
            self.1
        }
    }
}
pub mod async_stream {
    use std::{
        io,
        pin::Pin,
        task::{Context, Poll},
    };
    use tokio::io::{AsyncRead, AsyncWrite};
    pub trait AsyncPing {
        fn supports_ping(&self) -> bool;
        fn poll_write_ping(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<bool>>;
    }
    pub trait AsyncStream: AsyncRead + AsyncWrite + AsyncPing + Unpin + Send + Sync {
        fn negotiated_alpn(&self) -> Option<&[u8]> {
            None
        }
        fn peer_addr(&self) -> Option<std::net::SocketAddr> {
            None
        }
        fn tcp_socket_control(
            &self,
        ) -> io::Result<Option<crate::tcp::socket_control::TcpSocketControl>> {
            Ok(None)
        }
    }
    impl<T: AsyncPing + Unpin + ?Sized> AsyncPing for Box<T> {
        fn supports_ping(&self) -> bool {
            (**self).supports_ping()
        }
        fn poll_write_ping(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<io::Result<bool>> {
            Pin::new(&mut **self).poll_write_ping(cx)
        }
    }
    pub trait AsyncMessageStream: Send {}
    impl AsyncPing for tokio::io::DuplexStream {
        fn supports_ping(&self) -> bool {
            false
        }
        fn poll_write_ping(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<bool>> {
            Poll::Ready(Ok(false))
        }
    }
    impl AsyncStream for tokio::io::DuplexStream {}
}

pub async fn open(
    io: tokio::io::DuplexStream,
    timeouts: Option<(std::time::Duration, std::time::Duration)>,
) -> io::Result<(client::H2ClientSession, Box<dyn async_stream::AsyncStream>)> {
    let session = if let Some((idle, ping)) = timeouts {
        transport_session(io, idle, ping, true).await?
    } else {
        client::H2ClientSession::new(Box::new(io)).await?
    };
    let stream = open_stream(&session).await?;
    Ok((session, stream))
}

pub async fn transport_session(
    io: tokio::io::DuplexStream,
    idle: std::time::Duration,
    ping: std::time::Duration,
    permit_without_stream: bool,
) -> io::Result<client::H2ClientSession> {
    client::H2ClientSession::new_transport(Box::new(io), idle, ping, permit_without_stream).await
}

pub async fn open_stream(
    session: &client::H2ClientSession,
) -> io::Result<Box<dyn async_stream::AsyncStream>> {
    let request = http::Request::builder()
        .method("PUT")
        .uri("https://peer.example/tunnel")
        .body(())
        .unwrap();
    let stream = session.reserve().open_late(request, false).await?;
    Ok(Box::new(stream))
}

pub async fn open_connect_stream(
    session: &client::H2ClientSession,
) -> io::Result<Box<dyn async_stream::AsyncStream>> {
    let request = http::Request::builder()
        .method("CONNECT")
        .uri("target.test:443")
        .body(())
        .unwrap();
    let (_, stream) = session.reserve().open(request).await?;
    Ok(Box::new(stream))
}

pub mod config {
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub enum HttpVersion {
        #[default]
        H1,
        H2,
    }
    pub use crate::quic_options as quic_client;
}
// Duration decoding is tested by the real App/config path. This harness only uses
// None defaults, so reject any duration input instead of supplying another parser.
pub mod dial_options {
    #[derive(Clone, Copy, Debug)]
    pub struct DialDuration(pub std::time::Duration);
    impl serde::Serialize for DialDuration {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.serialize_str(&format!("{}ns", self.0.as_nanos()))
        }
    }
    impl<'de> serde::Deserialize<'de> for DialDuration {
        fn deserialize<D: serde::Deserializer<'de>>(_: D) -> Result<Self, D::Error> {
            Err(serde::de::Error::custom(
                "duration decoding is outside this IO harness",
            ))
        }
    }
}
mod resolver {
    pub trait Resolver: Send + Sync {}
    pub async fn resolve_single_address(
        _: &std::sync::Arc<dyn Resolver>,
        _: &crate::address::NetLocation,
    ) -> std::io::Result<std::net::SocketAddr> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
}
pub mod tcp {
    pub mod carrier_dialer {
        #[derive(Debug, PartialEq, Eq)]
        pub struct RouteKey(pub Vec<usize>);
        pub trait CarrierDialer: Send + Sync {
            fn route_key(&self) -> &RouteKey;
        }
    }
    pub mod socket_control {
        pub struct TcpSocketControl;
    }
    pub mod tcp_handler {
        use crate::{
            address::ResolvedLocation,
            async_stream::{AsyncMessageStream, AsyncStream},
        };
        use std::{io, sync::Arc};
        pub struct ClientTransport<'a> {
            pub route: Arc<dyn super::carrier_dialer::CarrierDialer>,
            pub open: futures::future::BoxFuture<'a, io::Result<Box<dyn AsyncStream>>>,
        }
        impl<'a> ClientTransport<'a> {
            pub fn wrap<F, R>(self, _: F) -> Self
            where
                F: FnOnce(Box<dyn AsyncStream>) -> R,
            {
                // Tests call setup_client_tcp_stream with the real in-memory carrier.
                unimplemented!("outbound dialing is outside this IO harness")
            }
        }
        pub struct TcpClientSetupResult {
            pub client_stream: Box<dyn AsyncStream>,
            pub early_data: Option<Vec<u8>>,
        }
        #[async_trait::async_trait]
        pub trait TcpClientHandler: std::fmt::Debug + Send + Sync {
            fn validate_alpn(&self, _: Option<&[u8]>) -> io::Result<()> {
                Ok(())
            }

            fn has_session_pool(&self) -> bool {
                false
            }
            fn supports_udp_over_tcp(&self) -> bool {
                false
            }
            async fn try_reuse_tcp_stream(
                &self,
                _: &ResolvedLocation,
            ) -> io::Result<Option<TcpClientSetupResult>> {
                Ok(None)
            }
            async fn prepare_target(
                &self,
                target: ResolvedLocation,
                _: &Arc<dyn crate::resolver::Resolver>,
            ) -> io::Result<ResolvedLocation> {
                Ok(target)
            }
            async fn connect_client_tcp(
                &self,
                _: ClientTransport<'_>,
                _: ResolvedLocation,
            ) -> io::Result<TcpClientSetupResult> {
                Err(io::ErrorKind::Unsupported.into())
            }
            async fn connect_client_udp(
                &self,
                _: ClientTransport<'_>,
                _: ResolvedLocation,
            ) -> io::Result<Box<dyn AsyncMessageStream>> {
                Err(io::ErrorKind::Unsupported.into())
            }
            async fn setup_client_tcp_stream(
                &self,
                stream: Box<dyn AsyncStream>,
                _: ResolvedLocation,
            ) -> io::Result<TcpClientSetupResult> {
                Ok(TcpClientSetupResult {
                    client_stream: stream,
                    early_data: None,
                })
            }
            async fn setup_client_udp_bidirectional(
                &self,
                _: Box<dyn AsyncStream>,
                _: ResolvedLocation,
            ) -> io::Result<Box<dyn AsyncMessageStream>> {
                Err(io::ErrorKind::Unsupported.into())
            }
        }
    }
}
#[derive(Debug)]
struct Payload;
#[async_trait::async_trait]
impl tcp::tcp_handler::TcpClientHandler for Payload {}

pub fn anytls_handler(
    metadata: &str,
    disable_reuse: bool,
) -> io::Result<anytls_client_handler::AnyTlsClientHandler> {
    anytls_client_handler::AnyTlsClientHandler::with_options(
        "fixture".into(),
        std::sync::Arc::new(anytls_padding::PaddingFactory::new(b"stop=1\n0=0-0").unwrap()),
        false,
        anytls_client_pool::PoolOptions {
            disable_reuse,
            ..Default::default()
        },
    )
    .with_client_metadata(metadata.into())
}

pub fn hysteria_controller(
    config: &quic_options::Hysteria2ClientConfig,
    rate: Option<u64>,
) -> std::sync::Arc<dyn quinn::congestion::ControllerFactory + Send + Sync> {
    brutal::controller(config, rate)
}

struct NegotiatedIo {
    io: tokio::io::DuplexStream,
    alpn: Option<Vec<u8>>,
}
impl tokio::io::AsyncRead for NegotiatedIo {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_read(cx, buf)
    }
}
impl tokio::io::AsyncWrite for NegotiatedIo {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_shutdown(cx)
    }
}
impl async_stream::AsyncPing for NegotiatedIo {
    fn supports_ping(&self) -> bool {
        false
    }
    fn poll_write_ping(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<bool>> {
        std::task::Poll::Ready(Ok(false))
    }
}
impl async_stream::AsyncStream for NegotiatedIo {
    fn negotiated_alpn(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }
}

pub async fn connect_http_proxy(
    version: config::HttpVersion,
    options: http_proxy::HttpClientOptions,
    alpn: Option<&[u8]>,
    io: tokio::io::DuplexStream,
) -> io::Result<tcp::tcp_handler::TcpClientSetupResult> {
    use tcp::tcp_handler::TcpClientHandler;
    let handler = http_proxy::HttpTcpClientHandler::with_options(None, None, version, options)?;
    handler.validate_alpn(alpn)?;
    handler
        .setup_client_tcp_stream(
            Box::new(NegotiatedIo {
                io,
                alpn: alpn.map(Vec::from),
            }),
            address::NetLocation::new(address::Address::Hostname("target.test".into()), 443).into(),
        )
        .await
}

pub fn validate_transport_alpn(config: serde_json::Value, alpn: Option<&[u8]>) -> io::Result<()> {
    use tcp::tcp_handler::TcpClientHandler;
    let config: stream_transport::Config<()> =
        serde_json::from_value(config).map_err(io::Error::other)?;
    stream_transport::Handler::new(config, "origin.example:443".into(), Box::new(Payload))?
        .validate_alpn(alpn)
}

pub async fn wrap_transport(
    config: serde_json::Value,
    io: tokio::io::DuplexStream,
) -> io::Result<Box<dyn async_stream::AsyncStream>> {
    use tcp::tcp_handler::TcpClientHandler;
    let config: stream_transport::Config<()> =
        serde_json::from_value(config).map_err(io::Error::other)?;
    let handler =
        stream_transport::Handler::new(config, "origin.example:443".into(), Box::new(Payload))?;
    Ok(handler
        .setup_client_tcp_stream(
            Box::new(io),
            address::NetLocation::new(address::Address::Hostname("target.example".into()), 443)
                .into(),
        )
        .await?
        .client_stream)
}

mod socks_handler {
    pub fn write_location_to_vec(
        location: &crate::address::NetLocation,
    ) -> std::io::Result<Vec<u8>> {
        use crate::address::Address;
        let mut result = Vec::new();
        match location.address() {
            Address::Ipv4(ip) => {
                result.push(1);
                result.extend(ip.octets());
            }
            Address::Ipv6(ip) => {
                result.push(4);
                result.extend(ip.octets());
            }
            Address::Hostname(host) => {
                result.extend([3, u8::try_from(host.len()).map_err(std::io::Error::other)?]);
                result.extend(host.as_bytes());
            }
        }
        result.extend(location.port().to_be_bytes());
        Ok(result)
    }
}
mod vless {
    pub struct VlessMessageStream<T>(T);
    impl<T> VlessMessageStream<T> {
        pub fn new(stream: T) -> Self {
            Self(stream)
        }
    }
    impl<T: Send> crate::async_stream::AsyncMessageStream for VlessMessageStream<T> {}
}

pub fn validate_websocket_headers(headers: serde_json::Value, early_data: bool) -> io::Result<()> {
    let headers = serde_json::from_value(headers).map_err(io::Error::other)?;
    websocket_options::validate_client_early_data(
        Some("/ws"),
        Some(&headers),
        if early_data { 1024 } else { 0 },
        if early_data {
            Some("Sec-WebSocket-Protocol")
        } else {
            None
        },
    )
}
