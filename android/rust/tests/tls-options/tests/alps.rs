use aerobox_tls_options_check::{
    naive_config,
    tls::{TlsClientFingerprint, TlsClientOptions},
    try_create_client_config_with_options,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use rustls::{
    ClientConfig, ClientConnection, ServerConfig, ServerConnection,
    client::{ApplicationSettings, ApplicationSettingsCodepoint as Codepoint},
};
use std::{collections::BTreeMap, sync::Arc};

const CERT: &[u8] = include_bytes!("../../../../../crates/aerobox-crypto/tests/fixtures/ecdsa-cert.der");
const KEY: &[u8] = include_bytes!("../../../../../crates/aerobox-crypto/tests/fixtures/ecdsa-key.der");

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
        Some(TlsClientFingerprint::Chrome),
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
            let codepoint = 17613;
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
fn browser_retry_rejects_already_sent_groups_even_with_a_cookie() {
    fn retry(first: &[u8], selected: u16, cookie: bool) -> Vec<u8> {
        let session_len = usize::from(first[43]);
        let session = &first[44..44 + session_len];
        let mut body = vec![3, 3];
        body.extend_from_slice(&[
            0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65,
            0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2,
            0xc8, 0xa8, 0x33, 0x9c,
        ]);
        body.push(session_len as u8);
        body.extend_from_slice(session);
        body.extend_from_slice(&[0x13, 0x01, 0]);
        let mut extensions = vec![0, 43, 0, 2, 3, 4, 0, 51, 0, 2];
        extensions.extend_from_slice(&selected.to_be_bytes());
        if cookie {
            extensions.extend_from_slice(&[0, 44, 0, 3, 0, 1, 42]);
        }
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);
        let mut message = vec![2, 0, (body.len() >> 8) as u8, body.len() as u8];
        message.extend_from_slice(&body);
        let mut record = vec![22, 3, 3];
        record.extend_from_slice(&(message.len() as u16).to_be_bytes());
        record.extend_from_slice(&message);
        record
    }
    for fingerprint in [TlsClientFingerprint::Chrome, TlsClientFingerprint::Firefox] {
        let (_, _, initial) = first_flight(config(Some(fingerprint), &["h2"]));
        let mut encoded = initial[&51].as_slice();
        let mut shares = vector(&mut encoded, 2);
        let mut groups = vec![];
        while !shares.is_empty() {
            let group = u16::from_be_bytes(take(&mut shares, 2).try_into().unwrap());
            vector(&mut shares, 2);
            if group & 0x0f0f != 0x0a0a {
                groups.push(group);
            }
        }
        assert!(groups.contains(&29));
        if fingerprint == TlsClientFingerprint::Firefox {
            assert!(groups.contains(&23));
        }
        for cookie in [false, true] {
            for &group in &groups {
                let (mut client, first, _) = first_flight(config(Some(fingerprint), &["h2"]));
                client
                    .read_tls(&mut retry(&first, group, cookie).as_slice())
                    .unwrap();
                assert_eq!(
                    client.process_new_packets().unwrap_err(),
                    rustls::Error::PeerMisbehaved(
                        rustls::PeerMisbehaved::IllegalHelloRetryRequestWithOfferedGroup
                    )
                );
            }
            let (mut client, first, _) = first_flight(config(Some(fingerprint), &["h2"]));
            client
                .read_tls(&mut retry(&first, 24, cookie).as_slice())
                .unwrap();
            client
                .process_new_packets()
                .expect("P384 is supported but was not already offered");
            let mut second = vec![];
            client.write_tls(&mut second).unwrap();
            assert!(!second.is_empty());
        }
    }
}
