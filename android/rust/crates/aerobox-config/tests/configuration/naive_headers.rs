use aerobox_config::convert_outbound;
use serde_json::{Value, json};

fn node(quic: bool, headers: Value) -> Value {
    json!({"type":"naive","tag":"proxy","server":"naive.example","server_port":443,
        "quic":quic,"extra_headers":headers,"tls":{"enabled":true,"server_name":"naive.example"}})
}
fn headers(quic: bool, value: Value) -> Value {
    let converted = convert_outbound(node(quic, value), "$.outbounds[2]").unwrap();
    let client = &converted["client_chains"][0]["chain"][0];
    if quic {
        client["protocol"]["settings"]["extra_headers"].clone()
    } else {
        client["protocol"]["protocol"]["settings"]["extra_headers"].clone()
    }
}

#[test]
fn naive_preserves_all_header_values_and_empty_arrays() {
    for quic in [false, true] {
        assert_eq!(
            headers(
                quic,
                json!({"x-one":"one","x-many":["first","second"],"x-empty":[],"x-empty-value":[""]})
            ),
            json!({"x-one":"one","x-many":["first","second"],"x-empty":[],"x-empty-value":[""]})
        );
    }
}

#[test]
fn naive_rejects_non_string_header_values() {
    for (input, suffix) in [
        (json!([]), ""),
        (json!({"x":23}), ".x"),
        (json!({"x":["first",23]}), ".x[1]"),
        (json!({"x":[null]}), ".x[0]"),
    ] {
        let error = convert_outbound(node(false, input), "$.outbounds[2]").unwrap_err();
        assert_eq!(error.path, format!("$.outbounds[2].extra_headers{suffix}"));
        assert!(error.message.starts_with("expected "));
    }
}
#[test]
fn naive_rejects_options_that_conflict_with_its_handshake_profile() {
    for quic in [false, true] {
        for (key, value) in [
            ("disable_sni", json!(true)),
            ("min_version", json!("1.2")),
            ("max_version", json!("1.3")),
            ("cipher_suites", json!(["TLS_AES_128_GCM_SHA256"])),
            ("utls", json!({"enabled":true,"fingerprint":"chrome"})),
            ("alpn", json!(["h2"])),
            ("fragment", json!(true)),
            ("client_certificate", json!("certificate")),
        ] {
            let mut input = node(quic, json!({}));
            input["tls"][key] = value;
            assert!(convert_outbound(input, "$.outbounds[2]").is_err(), "{key}");
        }
    }
}

#[test]
fn naive_preserves_certificate_verification_and_public_key_pins() {
    for quic in [false, true] {
        for insecure in [false, true] {
            let mut input = node(quic, json!({}));
            input["tls"]["insecure"] = insecure.into();
            let converted = convert_outbound(input.clone(), "$.outbounds[0]").unwrap();
            let client = &converted["client_chains"][0]["chain"][0];
            let tls = &client[if quic { "quic_settings" } else { "protocol" }];
            assert_eq!(tls["verify"], !insecure);

            let pin = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
            input["tls"]["certificate_public_key_sha256"] = pin.into();
            let converted = convert_outbound(input, "$.outbounds[0]").unwrap();
            let client = &converted["client_chains"][0]["chain"][0];
            let tls = &client[if quic { "quic_settings" } else { "protocol" }];
            assert_eq!(tls["verify"], false);
            assert_eq!(
                tls["options"]["certificate_public_key_sha256"],
                json!([pin])
            );
        }
    }
}
