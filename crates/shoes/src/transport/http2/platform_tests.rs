use super::client;
use crate::{
    address, config, network::dial_options, protocol::http_handler as http_proxy,
    transport::async_stream, transport::stream_transport, transport::tcp,
    transport::websocket as websocket_options,
};
use std::io;
async fn open(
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

async fn transport_session(
    io: tokio::io::DuplexStream,
    idle: std::time::Duration,
    ping: std::time::Duration,
    permit_without_stream: bool,
) -> io::Result<client::H2ClientSession> {
    client::H2ClientSession::new_transport(Box::new(io), idle, ping, permit_without_stream).await
}

async fn open_stream(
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

async fn open_connect_stream(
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

#[derive(Debug)]
struct Payload;
#[async_trait::async_trait]
impl tcp::tcp_handler::TcpClientHandler for Payload {
    async fn setup_client_tcp_stream(
        &self,
        client_stream: Box<dyn async_stream::AsyncStream>,
        _: address::ResolvedLocation,
    ) -> io::Result<tcp::tcp_handler::TcpClientSetupResult> {
        Ok(tcp::tcp_handler::TcpClientSetupResult {
            client_stream,
            early_data: None,
        })
    }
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

async fn connect_http_proxy(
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

fn validate_transport_alpn(config: serde_json::Value, alpn: Option<&[u8]>) -> io::Result<()> {
    use tcp::tcp_handler::TcpClientHandler;
    let config: stream_transport::Config<()> =
        serde_json::from_value(config).map_err(io::Error::other)?;
    stream_transport::Handler::new(config, "origin.example:443".into(), Box::new(Payload))?
        .validate_alpn(alpn)
}

async fn wrap_transport(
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
fn validate_websocket_headers(headers: serde_json::Value, early_data: bool) -> io::Result<()> {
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
mod headers;
mod keepalive;
