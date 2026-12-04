use aerobox_tls_options_check::{
    naive_config,
    tls::{TlsClientFingerprint, TlsClientOptions},
    try_create_client_config_with_options,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use rustls::{
    ClientConfig, ClientConnection, NamedGroup, RootCertStore, ServerConfig, ServerConnection,
    client::{
        ApplicationSettings, ApplicationSettingsCodepoint as Codepoint, ClientHelloLayout,
        RandomizedClientHello, Resumption,
    },
};
use std::{collections::BTreeMap, sync::Arc};

const CERT: &[u8] = include_bytes!("../../../crates/aerobox-crypto/tests/fixtures/ecdsa-cert.der");
const KEY: &[u8] = include_bytes!("../../../crates/aerobox-crypto/tests/fixtures/ecdsa-key.der");

fn options(fingerprint: Option<TlsClientFingerprint>) -> TlsClientOptions {
    TlsClientOptions {
        fingerprint,
        root_certificates: vec![format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            STANDARD.encode(CERT)
        )],
        ..Default::default()
    }
}

fn config(fingerprint: Option<TlsClientFingerprint>, alpn: &[&str]) -> ClientConfig {
    try_create_client_config_with_options(
        true,
        vec![],
        alpn.iter().map(|s| (*s).to_owned()).collect(),
        true,
        None,
        false,
        &Default::default(),
        &options(fingerprint),
    )
    .unwrap()
}

fn take<'a>(input: &mut &'a [u8], count: usize) -> &'a [u8] {
    let (head, tail) = input.split_at(count);
    *input = tail;
    head
}

fn vector<'a>(input: &mut &'a [u8], width: usize) -> &'a [u8] {
    let count = take(input, width)
        .iter()
        .fold(0usize, |n, b| (n << 8) | usize::from(*b));
    take(input, count)
}

fn names(mut extension: &[u8]) -> Vec<Vec<u8>> {
    let mut list = vector(&mut extension, 2);
    assert!(extension.is_empty());
    let mut result = vec![];
    while !list.is_empty() {
        result.push(vector(&mut list, 1).to_vec());
    }
    result
}

fn first_flight(config: ClientConfig) -> (ClientConnection, Vec<u8>, BTreeMap<u16, Vec<u8>>) {
    let mut client = ClientConnection::new(Arc::new(config), "localhost".try_into().unwrap())
        .expect("ALPN override must produce a valid ClientHello");
    let mut wire = vec![];
    client.write_tls(&mut wire).unwrap();
    let mut records = wire.as_slice();
    let mut handshake = vec![];
    while !records.is_empty() {
        assert_eq!(take(&mut records, 1), [22]);
        take(&mut records, 2);
        handshake.extend_from_slice(vector(&mut records, 2));
    }
    let mut message = handshake.as_slice();
    assert_eq!(take(&mut message, 1), [1]);
    let mut hello = vector(&mut message, 3);
    assert!(message.is_empty());
    take(&mut hello, 34);
    vector(&mut hello, 1);
    vector(&mut hello, 2);
    vector(&mut hello, 1);
    let mut extensions = vector(&mut hello, 2);
    assert!(hello.is_empty());
    let mut fields = BTreeMap::new();
    while !extensions.is_empty() {
        let id = u16::from_be_bytes(take(&mut extensions, 2).try_into().unwrap());
        assert!(
            fields
                .insert(id, vector(&mut extensions, 2).to_vec())
                .is_none()
        );
    }
    (client, wire, fields)
}

fn complete_handshake(mut client: ClientConnection, first_flight: &[u8], selected: &[u8]) {
    let mut config = ServerConfig::builder_with_provider(Arc::new(aerobox_crypto::provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CERT.into()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(KEY.to_vec()).into(),
        )
        .unwrap();
    config.alpn_protocols = vec![selected.to_vec()];
    let mut server = ServerConnection::new(Arc::new(config)).unwrap();
    server.read_tls(&mut &first_flight[..]).unwrap();
    server.process_new_packets().unwrap();
    for _ in 0..12 {
        let mut wire = vec![];
        server.write_tls(&mut wire).unwrap();
        client.read_tls(&mut wire.as_slice()).unwrap();
        client.process_new_packets().unwrap();
        wire.clear();
        client.write_tls(&mut wire).unwrap();
        server.read_tls(&mut wire.as_slice()).unwrap();
        server.process_new_packets().unwrap();
        if !client.is_handshaking() && !server.is_handshaking() {
            assert_eq!(client.alpn_protocol(), Some(selected));
            assert_eq!(server.alpn_protocol(), Some(selected));
            assert!(client.peer_application_settings().is_none());
            return;
        }
    }
    panic!("TLS 1.3 handshake did not finish");
}

#[test]
fn browser_alps_follows_the_actual_alpn_offer() {
    for fingerprint in [
        Some(TlsClientFingerprint::Chrome133),
        Some(TlsClientFingerprint::Qq11_1),
        None, // Naive's dedicated production constructor.
    ] {
        for alpn in [
            &[][..],
            &["http/1.1"][..],
            &["h2"][..],
            &["http/1.1", "h2"][..],
            &["proxy-test/1"][..],
        ] {
            let config = match fingerprint {
                Some(profile) => config(Some(profile), alpn),
                None => {
                    let mut config = naive_config(&options(None), false).unwrap();
                    if !alpn.is_empty() {
                        config.alpn_protocols =
                            alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
                    }
                    config
                }
            };
            // Default offers remain h2 + HTTP/1.1; overrides remain exact.
            let expected: Vec<_> = if alpn.is_empty() {
                vec![b"h2".to_vec(), b"http/1.1".to_vec()]
            } else {
                alpn.iter().map(|p| p.as_bytes().to_vec()).collect()
            };
            assert_eq!(config.alpn_protocols, expected);
            let offers_h2 = expected.iter().any(|name| name == b"h2");
            let (client, wire, fields) = first_flight(config);
            assert_eq!(names(&fields[&16]), expected);
            let codepoint = if fingerprint == Some(TlsClientFingerprint::Qq11_1) {
                17513
            } else {
                17613
            };
            assert_eq!(
                fields.get(&codepoint).map(|value| names(value)),
                offers_h2.then(|| vec![b"h2".to_vec()]),
                "{fingerprint:?}, ALPN {alpn:?}"
            );
            let other_codepoint = if codepoint == 17513 { 17613 } else { 17513 };
            assert!(!fields.contains_key(&other_codepoint));
            complete_handshake(client, &wire, &expected[0]);
        }
    }
}

#[test]
fn both_alps_codepoints_filter_protocols_and_omit_empty_offers() {
    for (codepoint, id) in [(Codepoint::Legacy, 17513), (Codepoint::Chrome, 17613)] {
        for (alpn, expected) in [
            (vec!["h2", "http/1.1"], vec!["http/1.1", "h2"]),
            (vec!["http/1.1"], vec!["http/1.1"]),
            (vec!["proxy-test/1"], vec![]),
        ] {
            let mut config = config(None, &alpn);
            config.application_settings = Some(
                ApplicationSettings::new(
                    codepoint,
                    ["http/1.1", "h2", "unoffered/1"]
                        .iter()
                        .map(|name| (name.as_bytes().to_vec(), vec![]))
                        .collect(),
                )
                .unwrap(),
            );
            let (_, _, fields) = first_flight(config);
            let expected: Vec<_> = expected.iter().map(|p| p.as_bytes().to_vec()).collect();
            assert_eq!(
                fields.get(&id).map(|value| names(value)),
                (!expected.is_empty()).then_some(expected)
            );
        }
    }
}

#[test]
fn randomized_alps_can_be_omitted_without_changing_its_plan() {
    let plan = RandomizedClientHello::new(
        0x0303,
        0x0304,
        &[0x1301, 0xc02b],
        &[0x0403, 0x0401, 0x0503, 0x0501, 0x0201, 0x0601, 0x0804],
        &[29, 23, 24],
        &[29],
        &[0, 35, 13, 11, 10, 21, 51, 45, 43, 16, 17513],
    )
    .unwrap();
    let mut provider = aerobox_crypto::randomized::provider(&[0x1301, 0xc02b]).unwrap();
    provider.kx_groups = [
        NamedGroup::X25519,
        NamedGroup::secp256r1,
        NamedGroup::secp384r1,
    ]
    .into_iter()
    .map(|name| {
        provider
            .kx_groups
            .iter()
            .copied()
            .find(|group| group.name() == name)
            .unwrap()
    })
    .collect();
    let mut base = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    base.application_settings =
        Some(ApplicationSettings::new(Codepoint::Legacy, vec![(b"h2".to_vec(), vec![])]).unwrap());
    base.client_hello_layout = Some(ClientHelloLayout::Randomized);
    base.randomized_client_hello = Some(Arc::new(plan));
    base.initial_key_share_groups = vec![NamedGroup::X25519];
    base.require_ems = false;
    base.cert_compressors.clear();
    base.cert_decompressors.clear();
    base.resumption = Resumption::disabled();
    for alpn in [&["h2"][..], &["http/1.1"][..]] {
        let mut config = base.clone();
        config.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
        let expected = config.alpn_protocols.clone();
        let (_, _, fields) = first_flight(config);
        assert_eq!(names(&fields[&16]), expected);
        assert_eq!(
            fields.get(&17513).map(|value| names(value)),
            alpn.contains(&"h2").then(|| vec![b"h2".to_vec()])
        );
        assert!(!fields.contains_key(&17613));
    }
}
