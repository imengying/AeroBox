use crate::transport::rustls_config_util::browser;
use rustls::{ClientConfig, RootCertStore, pki_types::UnixTime, time_provider::TimeProvider};
use std::{sync::Arc, time::Duration};
#[derive(Debug)]
struct FixedTime;
impl TimeProvider for FixedTime {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::from_secs(1893456000)))
    }
}
pub fn config(enabled: bool, chrome: bool, mutual: bool) -> ClientConfig {
    let mut roots = RootCertStore::empty();
    roots
        .add(
            include_bytes!("../../../../../aerobox-crypto/tests/fixtures/rsa-cert.der")
                .as_slice()
                .into(),
        )
        .unwrap();
    let provider = browser::provider();
    let builder = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots);
    let mut config = if mutual {
        builder
            .with_client_auth_cert(
                vec![
                    include_bytes!("../../../../../aerobox-crypto/tests/fixtures/rsa-cert.der")
                        .as_slice()
                        .into(),
                ],
                rustls::pki_types::PrivatePkcs8KeyDer::from(
                    include_bytes!("../../../../../aerobox-crypto/tests/fixtures/rsa-key.der")
                        .to_vec(),
                )
                .into(),
            )
            .unwrap()
    } else {
        builder.with_no_client_auth()
    };
    config.time_provider = Arc::new(FixedTime);
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    if chrome {
        browser::configure(&mut config, false).unwrap();
    }
    config.enable_tls12_renegotiation = enabled;
    config.max_fragment_size = Some(137);
    config
}
