use aerobox_tls_options_check::{
    create_dns_client_config as dns_config, naive_policy_config, tls::TlsClientOptions,
    try_create_client_config_with_options,
};

fn client_builders() -> Vec<(&'static str, contract::ClientBuilder)> {
    vec![
        ("ordinary", |options, verify, quic, fingerprints| {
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
        }),
        ("Naive", naive_policy_config),
    ]
}

mod contract {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../../crates/tls-cert-policy/tests/client_policy.rs"
    ));
}
