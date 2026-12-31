use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};

fn handshake(
    client: ClientConfig,
    certificate: &rcgen::CertifiedKey<rcgen::KeyPair>,
    quic: bool,
    name: &str,
) -> Result<(), rustls::Error> {
    let mut server = crate::transport::rustls_config_util::try_create_server_config(
        certificate.cert.pem().as_bytes(),
        certificate.signing_key.serialize_pem().as_bytes(),
        vec![],
        &[],
        &[],
        &Default::default(),
    )
    .unwrap();
    server.alpn_protocols = vec![if quic { b"h3".to_vec() } else { b"h2".to_vec() }];
    let name = name.to_owned().try_into().unwrap();
    if quic {
        use rustls::quic::{ClientConnection, Connection, ServerConnection, Version};
        let mut client = Connection::Client(ClientConnection::new(
            Arc::new(client),
            Version::V1,
            name,
            vec![],
        )?);
        let mut server = Connection::Server(ServerConnection::new(
            Arc::new(server),
            Version::V1,
            vec![],
        )?);
        for _ in 0..16 {
            let mut bytes = Vec::new();
            client.write_hs(&mut bytes);
            if !bytes.is_empty() {
                server.read_hs(&bytes)?;
            }
            bytes.clear();
            server.write_hs(&mut bytes);
            if !bytes.is_empty() {
                client.read_hs(&bytes)?;
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                assert_eq!(client.alpn_protocol(), Some(b"h3".as_slice()));
                return Ok(());
            }
        }
    } else {
        let mut client = rustls::ClientConnection::new(Arc::new(client), name)?;
        let mut server = rustls::ServerConnection::new(Arc::new(server))?;
        for _ in 0..16 {
            let mut bytes = Vec::new();
            client.write_tls(&mut bytes).unwrap();
            let mut input = std::io::Cursor::new(bytes);
            while input.position() < input.get_ref().len() as u64 {
                server.read_tls(&mut input).unwrap();
                server.process_new_packets()?;
            }
            let mut bytes = Vec::new();
            server.write_tls(&mut bytes).unwrap();
            let mut input = std::io::Cursor::new(bytes);
            while input.position() < input.get_ref().len() as u64 {
                client.read_tls(&mut input).unwrap();
                client.process_new_packets()?;
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                assert_eq!(client.alpn_protocol(), Some(b"h2".as_slice()));
                return Ok(());
            }
        }
    }
    panic!("Naive TLS handshake did not complete");
}

#[test]
fn naive_tcp_and_quic_honor_pki_insecure_and_both_pin_types() {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_hash = aerobox_primitives::digest::digest(
        &aerobox_primitives::digest::SHA256,
        cert.cert.der().as_ref(),
    );
    let leaf_pin: String = cert_hash
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let (_, parsed) = x509_parser::parse_x509_certificate(cert.cert.der().as_ref()).unwrap();
    let spki_pin = STANDARD.encode(aerobox_primitives::digest::digest(
        &aerobox_primitives::digest::SHA256,
        parsed.public_key().raw,
    ));
    for quic in [false, true] {
        let options = TlsClientOptions::default();
        let client = create_config(&options, quic, true, &[]).unwrap();
        assert!(handshake(client, &cert, quic, "localhost").is_err());
        let client = create_config(&options, quic, false, &[]).unwrap();
        handshake(client, &cert, quic, "wrong.test").unwrap();

        let trusted = TlsClientOptions {
            root_certificates: vec![cert.cert.pem()],
            ..Default::default()
        };
        let client = create_config(&trusted, quic, true, &[]).unwrap();
        handshake(client, &cert, quic, "localhost").unwrap();
        let client = create_config(&trusted, quic, true, &[]).unwrap();
        assert!(handshake(client, &cert, quic, "wrong.test").is_err());

        let client = create_config(&options, quic, false, std::slice::from_ref(&leaf_pin)).unwrap();
        handshake(client, &cert, quic, "wrong.test").unwrap();
        let client = create_config(&options, quic, false, &["00".repeat(32)]).unwrap();
        assert!(handshake(client, &cert, quic, "localhost").is_err());

        let pinned = TlsClientOptions {
            certificate_public_key_sha256: vec![spki_pin.clone()],
            ..Default::default()
        };
        let client = create_config(&pinned, quic, false, &[]).unwrap();
        handshake(client, &cert, quic, "wrong.test").unwrap();
        let wrong_pin = TlsClientOptions {
            certificate_public_key_sha256: vec![STANDARD.encode([0u8; 32])],
            ..Default::default()
        };
        let client = create_config(&wrong_pin, quic, false, &[]).unwrap();
        assert!(handshake(client, &cert, quic, "localhost").is_err());
    }
}
