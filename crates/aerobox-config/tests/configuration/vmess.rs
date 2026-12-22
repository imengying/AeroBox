use aerobox_config::convert_outbound;
use serde_json::json;

#[test]
fn vmess_aead_ciphers_are_preserved() {
    for cipher in ["none", "zero", "aes-128-gcm", "chacha20-poly1305"] {
        let converted = convert_outbound(
            json!({
                "type": "vmess",
                "tag": "aead",
                "server": "127.0.0.1",
                "server_port": 443,
                "uuid": "d9ad4eab-f118-492b-a99b-e0e27332b4b2",
                "security": cipher
            }),
            "$.outbounds[0]",
        )
        .unwrap();
        let protocol = &converted["client_chains"][0]["chain"][0]["protocol"];
        assert!(protocol.get("alter_id").is_none());
        assert_eq!(protocol["cipher"], cipher);
    }
}
