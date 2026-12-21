use rustls::ProtocolVersion;
use std::io;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

async fn exercise(
    version: &'static rustls::SupportedProtocolVersion,
    cipher: rustls::CipherSuite,
    tx: bool,
    rx: bool,
    update: bool,
    truncated: bool,
) -> bool {
    let certificate = rustls::pki_types::CertificateDer::from(
        include_bytes!("../../../../../crates/aerobox-crypto/tests/fixtures/p256-chain/leaf.der")
            .to_vec(),
    );
    let ca = rustls::pki_types::CertificateDer::from(
        include_bytes!("../../../../../crates/aerobox-crypto/tests/fixtures/p256-chain/ca.der").to_vec(),
    );
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(
        include_bytes!("../../../../../crates/aerobox-crypto/tests/fixtures/p256-chain/key.der").to_vec(),
    );
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.clone()).unwrap();
    let mut provider = aerobox_crypto::provider();
    provider
        .cipher_suites
        .retain(|suite| suite.suite() == cipher);
    let provider = Arc::new(provider);
    let mut server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate, ca], key.into())
        .unwrap();
    server.alpn_protocols = vec![b"h2".to_vec()];
    let mut client = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[version])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.enable_secret_extraction = true;
    client.alpn_protocols = vec![b"h2".to_vec()];
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    socket.set_nodelay(true).unwrap();
    let is_tls13 = version.version == ProtocolVersion::TLSv1_3;
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        socket.set_nodelay(true).unwrap();
        let mut tls = tokio_rustls::TlsAcceptor::from(Arc::new(server))
            .accept(socket)
            .await
            .unwrap();
        for n in 0..3u8 {
            if is_tls13 && update {
                tls.get_mut().1.refresh_traffic_keys().unwrap();
            }
            tls.write_all(&[n]).await.unwrap();
            tls.flush().await.unwrap();
            let mut ack = [0];
            tls.read_exact(&mut ack).await.unwrap();
            assert_eq!(ack, [n]);
        }
        let mut input = Vec::new();
        tls.read_to_end(&mut input).await.unwrap();
        assert_eq!(input.len(), 256 * 1024);
        if is_tls13 && update {
            // A half-closed client must still install receive keys, without
            // trying to send a KeyUpdate response after close_notify.
            tls.get_mut().1.refresh_traffic_keys().unwrap();
        }
        tls.write_all(&input).await.unwrap();
        if truncated {
            tls.flush().await.unwrap();
        } else {
            tls.shutdown().await.unwrap();
        }
    });
    let mut tls = match aerobox_tls_options_check::kernel_tls(socket, client, tx, rx).await {
        Ok(stream) => stream,
        Err(error) if error.to_string().starts_with("enable Linux kTLS:") => {
            server.abort();
            let _ = server.await;
            eprintln!("kTLS not enabled by this kernel: {error}");
            return false;
        }
        Err(error) => panic!("{cipher:?} TX={tx} RX={rx}: {error}"),
    };
    for n in 0..3u8 {
        let mut value = [0];
        tls.read_exact(&mut value).await.unwrap();
        assert_eq!(value, [n]);
        tls.write_all(&[n]).await.unwrap();
        // A small request should reach the peer without an explicit flush.
    }
    let data: Vec<_> = (0..256 * 1024).map(|n| (n % 251) as u8).collect();
    tls.write_all(&data).await.unwrap();
    tls.shutdown().await.unwrap();
    let mut received = Vec::new();
    let result = tls.read_to_end(&mut received).await;
    if truncated {
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(
            tls.read_u8().await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    } else {
        result.unwrap();
    }
    assert_eq!(received, data);
    assert!(tls.write_all(b"late").await.is_err());
    server.await.unwrap();
    true
}

#[tokio::test]
#[ignore = "requires a kernel with TLS ULP and all tested cipher modules"]
async fn kernel_records_cross_ciphers_directions_and_half_close() {
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        for (version, ciphers) in [
            (
                &rustls::version::TLS13,
                [
                    rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
                    rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
                    rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
                ],
            ),
            (
                &rustls::version::TLS12,
                [
                    rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                    rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                    rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                ],
            ),
        ] {
            for cipher in ciphers {
                for (tx, rx) in [(true, false), (false, true), (true, true)] {
                    assert!(exercise(version, cipher, tx, rx, false, false).await);
                }
            }
        }
        for (tx, rx) in [(true, false), (false, true), (true, true)] {
            assert!(
                exercise(
                    &rustls::version::TLS13,
                    rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
                    tx,
                    rx,
                    false,
                    true
                )
                .await
            );
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires a kernel implementing TLS 1.3 kTLS KeyUpdate"]
async fn kernel_tls13_key_updates_preserve_half_closed_reads() {
    tokio::time::timeout(std::time::Duration::from_secs(15), async {
        for cipher in [
            rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
            rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        ] {
            for (tx, rx) in [(true, false), (false, true), (true, true)] {
                assert!(exercise(&rustls::version::TLS13, cipher, tx, rx, true, false).await);
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn external_record_engine_handles_keys_ciphers_and_half_close_without_kernel_support() {
    tokio::time::timeout(std::time::Duration::from_secs(15), async {
        for (version, ciphers) in [
            (
                &rustls::version::TLS13,
                [
                    rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
                    rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
                    rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
                ],
            ),
            (
                &rustls::version::TLS12,
                [
                    rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                    rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                    rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                ],
            ),
        ] {
            for cipher in ciphers {
                for truncated in [false, true] {
                    assert!(exercise(version, cipher, false, false, true, truncated).await);
                }
            }
        }
    })
    .await
    .unwrap();
}
