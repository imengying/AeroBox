use super::{
    TlsClientParams, create_dns_client_config as dns_config, naive_policy_config,
    tls::TlsClientOptions,
};

fn client_builders() -> Vec<(&'static str, contract::ClientBuilder)> {
    vec![
        ("ordinary", |options, verify, quic, fingerprints| {
            TlsClientParams {
                verify_webpki: verify,
                server_fingerprints: fingerprints,
                tls13_only: quic,
                ..Default::default()
            }
            .build(&Default::default(), options)
        }),
        ("Naive", naive_policy_config),
    ]
}

mod contract {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../tls-cert-policy/tests/client_policy.rs"
    ));
}
