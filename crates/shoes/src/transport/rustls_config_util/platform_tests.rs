use super::{TlsClientParams, create_dns_client_config, naive};
use crate::{
    config::tls, network::dial_options, transport::async_stream, transport::crypto as transport,
    transport::tls_fragment,
};
fn naive_config(
    options: &tls::TlsClientOptions,
    quic: bool,
) -> std::io::Result<rustls::ClientConfig> {
    naive::create_config(options, quic, true, &[])
}

fn naive_policy_config(
    options: &tls::TlsClientOptions,
    verify: bool,
    quic: bool,
    fingerprints: &[String],
) -> std::io::Result<rustls::ClientConfig> {
    naive::create_config(options, quic, verify, fingerprints)
}

fn naive_pinned_config(options: &tls::TlsClientOptions) -> std::io::Result<rustls::ClientConfig> {
    naive::create_config(options, false, false, &[])
}

async fn kernel_tls(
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

fn fragmented(
    stream: Box<dyn async_stream::AsyncStream>,
    _linux: bool,
    packet: bool,
    record: bool,
) -> std::io::Result<Box<dyn async_stream::AsyncStream>> {
    tls_fragment::TlsFragmentOptions {
        fragment: packet,
        record_fragment: record,
        fragment_fallback_delay: packet.then_some(dial_options::DialDuration(
            std::time::Duration::from_millis(20),
        )),
    }
    .wrap(stream)
}
mod alps;
mod certificate_policy;
mod fragmentation;
mod kernel_tls;
mod mldsa_chain;
mod naive_tls;
mod ordinary_tls;
