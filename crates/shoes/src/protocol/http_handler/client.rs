use crate::address::{Address, NetLocation, ResolvedLocation};
use crate::config::HttpVersion;
use crate::network::resolver::{Resolver, resolve_single_address};
use crate::transport::async_stream::AsyncStream;
use crate::transport::http2::client::{H2ClientSession, StreamReservation, format_authority};
use crate::transport::stream_reader::StreamReader;
use crate::transport::tcp::tcp_handler::{TcpClientHandler, TcpClientSetupResult};
use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use log::debug;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::AsyncWriteExt;

#[cfg(test)]
#[path = "../../transport/http2/client_proxy_tests.rs"]
mod h2_tests;

pub(super) fn create_http_auth_token(username: &str, password: &str) -> String {
    BASE64.encode(format!("{username}:{password}"))
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpClientOptions {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub headers: crate::protocol::naiveproxy::options::Headers,
    #[serde(default)]
    pub alpn_fallback: bool,
    #[serde(default)]
    pub idle_timeout: Option<crate::network::dial_options::DialDuration>,
    #[serde(default)]
    pub ping_timeout: Option<crate::network::dial_options::DialDuration>,
}
impl HttpClientOptions {
    pub fn validate(&self, version: HttpVersion) -> std::io::Result<()> {
        let headers = self.headers.parsed()?;
        if version == HttpVersion::H2 && headers.contains_key("host") {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "HTTP/2 CONNECT cannot carry a Host header",
            ));
        }
        if version == HttpVersion::H1
            && (self.alpn_fallback
                || self.idle_timeout.is_some_and(|value| !value.0.is_zero())
                || self.ping_timeout.is_some_and(|value| !value.0.is_zero()))
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "HTTP/2 settings require HTTP/2 CONNECT",
            ));
        }
        if headers.get_all("host").iter().count() > 1 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "HTTP proxy requires a single Host header",
            ));
        }
        if !self.path.is_empty() {
            let path = self.path.parse::<http::uri::PathAndQuery>().map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid HTTP proxy path")
            })?;
            if !self.path.starts_with('/') || self.path.contains('#') || path.as_str() != self.path
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "invalid HTTP proxy path",
                ));
            }
            if version == HttpVersion::H2 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "HTTP/2 CONNECT cannot carry a path",
                ));
            }
        }
        Ok(())
    }
}

pub struct HttpTcpClientHandler {
    auth_header: Option<String>,
    resolver: Option<Arc<dyn Resolver>>,
    version: HttpVersion,
    session: parking_lot::Mutex<Option<H2ClientSession>>,
    reuse_enabled: AtomicBool,
    options: HttpClientOptions,
}

impl std::fmt::Debug for HttpTcpClientHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpTcpClientHandler")
            .field(
                "auth_header",
                &self.auth_header.as_ref().map(|_| "[redacted]"),
            )
            .field("resolver", &self.resolver.is_some())
            .field("version", &self.version)
            .finish()
    }
}

impl HttpTcpClientHandler {
    pub fn new(
        auth_credentials: Option<(String, String)>,
        resolver: Option<Arc<dyn Resolver>>,
        version: HttpVersion,
    ) -> Self {
        let auth_header = auth_credentials.map(|(username, password)| {
            format!("Basic {}", create_http_auth_token(&username, &password))
        });
        Self {
            auth_header,
            resolver,
            version,
            session: parking_lot::Mutex::new(None),
            reuse_enabled: AtomicBool::new(false),
            options: HttpClientOptions::default(),
        }
    }

    pub fn with_options(
        auth: Option<(String, String)>,
        resolver: Option<Arc<dyn Resolver>>,
        version: HttpVersion,
        options: HttpClientOptions,
    ) -> std::io::Result<Self> {
        options.validate(version)?;
        let mut handler = Self::new(auth, resolver, version);
        handler.options = options;
        Ok(handler)
    }

    async fn connect_location(
        &self,
        remote_location: ResolvedLocation,
    ) -> std::io::Result<NetLocation> {
        // Resolve hostname to IP if resolver is configured.
        // Bypasses DNS issues when the upstream proxy has DNS problems.
        // Uses pre-resolved address if available, otherwise resolves here.
        Ok(if let Some(ref resolver) = self.resolver {
            if let Some(resolved_addr) = remote_location.resolved_addr() {
                // Use pre-resolved address
                debug!(
                    "HTTP CONNECT using pre-resolved {} -> {}",
                    remote_location.location(),
                    resolved_addr
                );
                let address = match resolved_addr.ip() {
                    std::net::IpAddr::V4(ip) => Address::Ipv4(ip),
                    std::net::IpAddr::V6(ip) => Address::Ipv6(ip),
                };
                NetLocation::new(address, resolved_addr.port())
            } else if remote_location.address().hostname().is_some() {
                let socket_addr =
                    resolve_single_address(resolver, remote_location.location()).await?;
                debug!(
                    "HTTP CONNECT resolved {} -> {}",
                    remote_location.location(),
                    socket_addr
                );
                let address = match socket_addr.ip() {
                    std::net::IpAddr::V4(ip) => Address::Ipv4(ip),
                    std::net::IpAddr::V6(ip) => Address::Ipv6(ip),
                };
                NetLocation::new(address, socket_addr.port())
            } else {
                remote_location.into_location()
            }
        } else {
            remote_location.into_location()
        })
    }

    async fn open_h2(
        &self,
        session: H2ClientSession,
        reservation: StreamReservation,
        target: ResolvedLocation,
        warm: bool,
    ) -> std::io::Result<Option<TcpClientSetupResult>> {
        let location = self.connect_location(target).await?;
        let mut request = http::Request::builder()
            .method(http::Method::CONNECT)
            .version(http::Version::HTTP_2)
            .uri(format_authority(&location));
        for (name, value) in self.options.headers.parsed()?.iter() {
            request = request.header(name, value);
        }
        if let Some(auth) = &self.auth_header {
            let mut value = http::HeaderValue::from_str(auth).map_err(std::io::Error::other)?;
            value.set_sensitive(true);
            request = request.header(http::header::PROXY_AUTHORIZATION, value);
        }
        let result = reservation
            .open(request.body(()).map_err(std::io::Error::other)?)
            .await;
        let (response, stream) = match result {
            Ok(result) => result,
            Err(error) => {
                let mut slot = self.session.lock();
                if !error.error.is_reset()
                    && slot
                        .as_ref()
                        .is_some_and(|current| current.same_generation(&session))
                {
                    *slot = None;
                }
                // A pre-send miss is safe to redial, but submitted CONNECTs are never replayed.
                if warm && !error.sent {
                    return Ok(None);
                }
                return Err(error.into());
            }
        };
        if !response.status.is_success() {
            return Err(std::io::Error::other(format!(
                "HTTP CONNECT failed: {}",
                response.status
            )));
        }
        Ok(Some(TcpClientSetupResult {
            client_stream: Box::new(stream),
            early_data: None,
        }))
    }
}

#[async_trait]
impl TcpClientHandler for HttpTcpClientHandler {
    async fn prepare_target(
        &self,
        mut target: ResolvedLocation,
        resolver: &Arc<dyn Resolver>,
    ) -> std::io::Result<ResolvedLocation> {
        if self.resolver.is_some()
            && target.resolved_addr().is_none()
            && target.address().hostname().is_some()
        {
            target.set_resolved(resolve_single_address(resolver, target.location()).await?);
        }
        Ok(target)
    }

    fn validate_alpn(&self, alpn: Option<&[u8]>) -> std::io::Result<()> {
        match self.version {
            HttpVersion::H1 => crate::transport::http2::alpn::validate_http1(alpn),
            HttpVersion::H2 if self.options.alpn_fallback && alpn != Some(b"h2") => {
                crate::transport::http2::alpn::validate_http1(alpn)
            }
            HttpVersion::H2 => crate::transport::http2::alpn::validate_http2(alpn),
        }
    }

    async fn try_reuse_tcp_stream(
        &self,
        target: &ResolvedLocation,
    ) -> std::io::Result<Option<TcpClientSetupResult>> {
        if self.version != HttpVersion::H2 {
            return Ok(None);
        }
        self.reuse_enabled.store(true, Ordering::Relaxed);
        let session = self.session.lock().clone();
        let Some(session) = session else {
            return Ok(None);
        };
        let Some(reservation) = session.try_reserve() else {
            return Ok(None);
        };
        self.open_h2(session, reservation, target.clone(), true)
            .await
    }

    async fn setup_client_tcp_stream(
        &self,
        mut client_stream: Box<dyn AsyncStream>,
        remote_location: ResolvedLocation,
    ) -> std::io::Result<TcpClientSetupResult> {
        if self.version == HttpVersion::H2
            && (!self.options.alpn_fallback || client_stream.negotiated_alpn() == Some(b"h2"))
        {
            // The supplied carrier already embodies the selected route and wrappers.
            let idle = self
                .options
                .idle_timeout
                .map(|value| value.0)
                .unwrap_or_default();
            let ping = self
                .options
                .ping_timeout
                .map(|value| value.0)
                .unwrap_or_default();
            let session = if !idle.is_zero() || !ping.is_zero() {
                H2ClientSession::new_transport(client_stream, idle, ping, true).await?
            } else {
                H2ClientSession::new(client_stream).await?
            };
            let reservation = session.reserve();
            // Only eligible first-hop routes probe reuse before building a carrier.
            if self.reuse_enabled.load(Ordering::Relaxed) {
                *self.session.lock() = Some(session.clone());
            }
            return self
                .open_h2(session, reservation, remote_location, false)
                .await
                .map(|result| result.expect("cold CONNECT cannot be a reuse miss"));
        }
        let connect_location = self.connect_location(remote_location).await?;

        let authority = format_authority(&connect_location);
        let headers = self.options.headers.parsed()?;
        if !self.options.path.is_empty()
            && headers
                .get("host")
                .is_some_and(|host| connect_location.address().hostname() != host.to_str().ok())
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "HTTP CONNECT cannot combine path with a different Host",
            ));
        }
        let target = if self.options.path.is_empty() {
            &authority
        } else {
            &self.options.path
        };
        let mut connect_str = format!("CONNECT {target} HTTP/1.1\r\n");
        if !self.options.path.is_empty() && !headers.contains_key("host") {
            connect_str.push_str(&format!("Host: {authority}\r\n"));
        }
        for (name, value) in headers.iter() {
            connect_str.push_str(name.as_str());
            connect_str.push_str(": ");
            connect_str.push_str(value.to_str().map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "HTTP proxy header must be textual",
                )
            })?);
            connect_str.push_str("\r\n");
        }

        if let Some(ref header) = self.auth_header {
            connect_str.push_str("Proxy-Authorization: ");
            connect_str.push_str(header);
            connect_str.push_str("\r\n");
        }
        connect_str.push_str("\r\n");
        client_stream.write_all(&connect_str.into_bytes()).await?;
        client_stream.flush().await?;

        let mut stream_reader = StreamReader::new();
        let line = stream_reader.read_line(&mut client_stream).await?;

        // Expected response: HTTP/1.1 200 Connection established\r\n\r\n
        let mut status = line.split(' ');
        if !matches!(status.next(), Some("HTTP/1.1" | "HTTP/1.0")) || status.next() != Some("200") {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("HTTP CONNECT request failed: {line}"),
            ));
        }

        loop {
            let line = stream_reader.read_line(&mut client_stream).await?;
            if line.is_empty() {
                break;
            }
        }

        let early_data = stream_reader.unparsed_data();
        let early_data = if early_data.is_empty() {
            None
        } else {
            Some(early_data.to_vec())
        };

        Ok(TcpClientSetupResult {
            client_stream,
            early_data,
        })
    }
}
