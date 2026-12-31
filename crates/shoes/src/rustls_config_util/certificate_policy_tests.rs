use super::{TlsClientParams, create_dns_client_config as dns_config};
use crate::config::tls::TlsClientOptions;

fn client_builders() -> Vec<(&'static str, contract::ClientBuilder)> {
    // Linux Naive and QUIC use this same production TLS constructor.
    vec![("ordinary/Naive", |options, verify, quic, fingerprints| {
        TlsClientParams {
            verify_webpki: verify,
            server_fingerprints: fingerprints,
            tls13_only: quic,
            ..Default::default()
        }
        .build(&Default::default(), options)
    })]
}

mod contract {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../tls-cert-policy/tests/client_policy.rs"
    ));
}
