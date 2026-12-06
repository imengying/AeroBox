use super::{create_dns_client_config as dns_config, try_create_client_config_with_options};
use crate::net::config::tls::TlsClientOptions;

fn client_builders() -> Vec<(&'static str, contract::ClientBuilder)> {
    // Linux Naive and QUIC use this same production TLS constructor.
    vec![("ordinary/Naive", |options, verify, quic, fingerprints| {
        try_create_client_config_with_options(
            verify,
            fingerprints.to_vec(),
            vec![],
            true,
            None,
            quic,
            &Default::default(),
            options,
        )
    })]
}

mod contract {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../crates/tls-cert-policy/tests/client_policy.rs"
    ));
}
