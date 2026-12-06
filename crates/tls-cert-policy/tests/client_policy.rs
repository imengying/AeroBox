// Shared behavioral contract, included by the Linux unit suite and Android's
// focused production-TLS harness. All revoked fixtures use a real blocked SPKI;
// no test-only key is added to the production rejection list.
use std::{io, sync::Arc, time::Duration};

use base64::{Engine, engine::general_purpose::STANDARD};
use rustls::{
    ClientConfig, Connection, Error, ServerConfig,
    client::danger::ServerCertVerifier,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
};
use sha2::{Digest, Sha256};

use super::{TlsClientOptions, client_builders, dns_config};

pub(super) type ClientBuilder =
    fn(&TlsClientOptions, bool, bool, &[String]) -> io::Result<ClientConfig>;

fn compromised_key() -> rcgen::KeyPair {
    // The publicly disclosed eMudhra P-384 scalar 4. Its SPKI SHA-256 is
    // 63ecefee431d49523bc1136c4e72d0206a477086caf606cd5cf025686c109cf8.
    let mut pkcs8 = vec![
        0x30, 0x4e, 0x02, 0x01, 0x00, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
        0x01, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, 0x04, 0x37, 0x30, 0x35, 0x02, 0x01, 0x01,
        0x04, 0x30,
    ];
    pkcs8.extend_from_slice(&[0; 47]);
    pkcs8.push(4);
    rcgen::KeyPair::from_pkcs8_der_and_sign_algo(
        &PrivatePkcs8KeyDer::from(pkcs8),
        &rcgen::PKCS_ECDSA_P384_SHA384,
    )
    .unwrap()
}

fn parameters(name: &str, ca: bool, serial: u64) -> rcgen::CertificateParams {
    let mut params = rcgen::CertificateParams::new(vec![name.into()]).unwrap();
    params.serial_number = Some(serial.into());
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    if ca {
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages.push(rcgen::KeyUsagePurpose::KeyCertSign);
    } else {
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    }
    params
}

struct Fixture {
    root: rcgen::CertifiedIssuer<'static, rcgen::KeyPair>,
    chain: Vec<CertificateDer<'static>>,
    key: rcgen::KeyPair,
}

impl Fixture {
    fn new(revoked_leaf: bool, revoked_intermediate: bool, serial: u64) -> Self {
        let root = rcgen::CertifiedIssuer::self_signed(
            parameters("root.test", true, 1),
            rcgen::KeyPair::generate().unwrap(),
        )
        .unwrap();
        let intermediate = rcgen::CertifiedIssuer::signed_by(
            parameters("issuer.test", true, serial),
            if revoked_intermediate {
                compromised_key()
            } else {
                rcgen::KeyPair::generate().unwrap()
            },
            &root,
        )
        .unwrap();
        let key = if revoked_leaf {
            compromised_key()
        } else {
            rcgen::KeyPair::generate().unwrap()
        };
        let leaf = parameters("localhost", false, serial + 1)
            .signed_by(&key, &intermediate)
            .unwrap();
        Self {
            root,
            chain: vec![leaf.der().clone(), intermediate.der().clone()],
            key,
        }
    }

    fn options(&self, policy: &str) -> TlsClientOptions {
        let mut options = TlsClientOptions {
            root_certificates: vec![self.root.pem()],
            ..Default::default()
        };
        match policy {
            "pki" | "insecure" | "certificate pin" => {}
            "leaf pin" => {
                options.certificate_chain_sha256 =
                    vec![STANDARD.encode(Sha256::digest(self.chain[0].as_ref()))];
            }
            "public key pin" => {
                let (_, cert) = x509_parser::parse_x509_certificate(&self.chain[0]).unwrap();
                options.certificate_public_key_sha256 =
                    vec![STANDARD.encode(Sha256::digest(cert.public_key().raw))];
            }
            "CA pin" => {
                options.certificate_chain_sha256 =
                    vec![STANDARD.encode(Sha256::digest(self.chain[1].as_ref()))];
            }
            _ => unreachable!(),
        }
        options
    }

    fn server(&self, quic: bool) -> ServerConfig {
        let mut config = ServerConfig::builder_with_provider(aerobox_crypto::shared_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                self.chain.clone(),
                PrivatePkcs8KeyDer::from(self.key.serialize_der()).into(),
            )
            .unwrap();
        config.alpn_protocols = vec![if quic { b"h3".to_vec() } else { b"h2".to_vec() }];
        config
    }
}

fn transfer(from: &mut Connection, to: &mut Connection) -> Result<(), Error> {
    let mut bytes = Vec::new();
    from.write_tls(&mut bytes).unwrap();
    let mut input = bytes.as_slice();
    while !input.is_empty() {
        to.read_tls(&mut input).unwrap();
        to.process_new_packets()?;
    }
    Ok(())
}

fn handshake(mut client: ClientConfig, fixture: &Fixture, quic: bool) -> Result<(), Error> {
    client.alpn_protocols = vec![if quic { b"h3".to_vec() } else { b"h2".to_vec() }];
    let name = ServerName::try_from("localhost").unwrap();
    if quic {
        use rustls::quic::{ClientConnection, Connection, ServerConnection, Version};
        let mut client = Connection::Client(ClientConnection::new(
            Arc::new(client),
            Version::V1,
            name,
            vec![],
        )?);
        let mut server = Connection::Server(ServerConnection::new(
            Arc::new(fixture.server(true)),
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
                return Ok(());
            }
        }
    } else {
        let mut client = Connection::Client(rustls::ClientConnection::new(Arc::new(client), name)?);
        let mut server = Connection::Server(rustls::ServerConnection::new(Arc::new(
            fixture.server(false),
        ))?);
        for _ in 0..16 {
            transfer(&mut client, &mut server)?;
            transfer(&mut server, &mut client)?;
            if !client.is_handshaking() && !server.is_handshaking() {
                return Ok(());
            }
        }
    }
    panic!("certificate policy handshake did not complete");
}

fn assert_revoked<T: std::fmt::Debug>(result: Result<T, Error>) {
    assert!(
        matches!(
            result,
            Err(Error::InvalidCertificate(rustls::CertificateError::Revoked))
        ),
        "{result:?}"
    );
}

#[test]
fn production_tls_and_quic_reject_compromised_leaf_and_chain_despite_node_overrides() {
    for (revoked_leaf, revoked_intermediate) in [(false, false), (true, false), (false, true)] {
        let fixture = Fixture::new(revoked_leaf, revoked_intermediate, 10);
        for (name, builder) in client_builders() {
            for quic in [false, true] {
                for policy in [
                    "pki",
                    "insecure",
                    "certificate pin",
                    "leaf pin",
                    "public key pin",
                    "CA pin",
                ] {
                    let fingerprints = if policy == "certificate pin" {
                        vec![
                            Sha256::digest(fixture.chain[0].as_ref())
                                .iter()
                                .map(|byte| format!("{byte:02x}"))
                                .collect(),
                        ]
                    } else {
                        vec![]
                    };
                    let config = builder(
                        &fixture.options(policy),
                        policy == "pki",
                        quic,
                        &fingerprints,
                    )
                    .unwrap_or_else(|error| panic!("{name}/{policy}/{quic}: {error}"));
                    let result = handshake(config, &fixture, quic);
                    if revoked_leaf || revoked_intermediate {
                        assert_revoked(result);
                    } else {
                        result.unwrap_or_else(|error| panic!("{name}/{policy}/{quic}: {error}"));
                    }
                }
            }
        }
    }
}

#[test]
fn compromised_explicit_trust_anchor_is_rejected_before_handshake() {
    let root =
        rcgen::CertifiedIssuer::self_signed(parameters("root.test", true, 3), compromised_key())
            .unwrap();
    let options = TlsClientOptions {
        root_certificates: vec![root.pem()],
        ..Default::default()
    };
    for (_, builder) in client_builders() {
        for quic in [false, true] {
            for verify in [false, true] {
                let error = builder(&options, verify, quic, &[]).unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
                assert!(error.to_string().contains("Revoked"), "{error}");
            }
        }
    }
}

#[test]
fn dns_tls_and_quic_apply_revocation_without_disabling_trust_checks() {
    for (leaf, intermediate) in [(true, false), (false, true)] {
        let fixture = Fixture::new(leaf, intermediate, 10);
        for quic in [false, true] {
            assert_revoked(handshake(dns_config(), &fixture, quic));
        }
    }
    let healthy = Fixture::new(false, false, 10);
    assert!(matches!(
        handshake(dns_config(), &healthy, false),
        Err(Error::InvalidCertificate(
            rustls::CertificateError::UnknownIssuer
        ))
    ));
}

#[test]
fn wrapper_rejects_reissued_keys_before_permissive_normal_and_ech_verifiers() {
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified};
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Debug, Default)]
    struct Permissive {
        normal: AtomicUsize,
        ech: AtomicUsize,
    }
    impl ServerCertVerifier for Permissive {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            self.normal.fetch_add(1, Ordering::Relaxed);
            Ok(ServerCertVerified::assertion())
        }
        fn verify_ech_rejection_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            self.ech.fetch_add(1, Ordering::Relaxed);
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            unreachable!("this test calls the certificate verification hooks directly")
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            unreachable!("this test calls the certificate verification hooks directly")
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            vec![]
        }
    }
    let inner = Arc::new(Permissive::default());
    let policy = aerobox_tls_cert_policy::wrap(inner.clone());
    let name = ServerName::try_from("localhost").unwrap();
    let now = UnixTime::since_unix_epoch(Duration::from_secs(1893456000));
    let mut certificates = Vec::new();
    for serial in [10, 42] {
        let fixture = Fixture::new(false, true, serial);
        certificates.push(fixture.chain[1].clone());
        assert_revoked(policy.verify_server_cert(
            &fixture.chain[0],
            &fixture.chain[1..],
            &name,
            &[],
            now,
        ));
        assert_revoked(policy.verify_ech_rejection_cert(
            &fixture.chain[0],
            &fixture.chain[1..],
            &name,
            &[],
            now,
        ));
    }
    assert_ne!(certificates[0], certificates[1]);
    let spki = |cert: &CertificateDer<'_>| {
        let (_, cert) = x509_parser::parse_x509_certificate(cert).unwrap();
        cert.public_key().raw.to_vec()
    };
    assert_eq!(spki(&certificates[0]), spki(&certificates[1]));
    assert_eq!(inner.normal.load(Ordering::Relaxed), 0);
    assert_eq!(inner.ech.load(Ordering::Relaxed), 0);

    let fixture = Fixture::new(false, false, 10);
    policy
        .verify_server_cert(&fixture.chain[0], &fixture.chain[1..], &name, &[], now)
        .unwrap();
    policy
        .verify_ech_rejection_cert(&fixture.chain[0], &fixture.chain[1..], &name, &[], now)
        .unwrap();
    assert_eq!(inner.normal.load(Ordering::Relaxed), 1);
    assert_eq!(inner.ech.load(Ordering::Relaxed), 1);

    let mut roots = rustls::RootCertStore::empty();
    roots.add(fixture.root.der().clone()).unwrap();
    let verifier = aerobox_tls_cert_policy::wrap(
        rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            aerobox_crypto::shared_provider(),
        )
        .build()
        .unwrap(),
    );
    verifier
        .verify_ech_rejection_cert(&fixture.chain[0], &fixture.chain[1..], &name, &[], now)
        .unwrap();
    let wrong_name = ServerName::try_from("wrong.test").unwrap();
    assert!(
        verifier
            .verify_ech_rejection_cert(
                &fixture.chain[0],
                &fixture.chain[1..],
                &wrong_name,
                &[],
                now
            )
            .is_err()
    );
}
