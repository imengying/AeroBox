#[test]
fn bbr2_constructs_its_own_controller_for_naive_and_native_quic() {
    let control: super::quic_client::CongestionControl = serde_yaml::from_str("bbr2").unwrap();
    assert_eq!(control, super::quic_client::CongestionControl::Bbr2);
    let controller = control.factory().build(std::time::Instant::now(), 1200);
    assert!(controller.into_any().is::<quinn::congestion::Bbr2>());
    let bbr1 = super::quic_client::CongestionControl::Bbr
        .factory()
        .build(std::time::Instant::now(), 1200);
    assert!(bbr1.into_any().is::<quinn::congestion::Bbr>());
}

use super::quic_client::HoppingConfig;
use crate::config::{ClientConfig, Transport};

#[test]
fn hy2_defaults_and_validation() {
    let config: ClientConfig =
        serde_yaml::from_str("address: '127.0.0.1:443'\nprotocol: {type: hy2, password: secret}")
            .unwrap();
    assert_eq!(config.transport, Transport::Quic);
    assert!(!format!("{config:?}").contains("secret"));
    assert!(crate::transport::quic_client::validate(&config, true).is_ok());
    assert!(crate::transport::quic_client::validate(&config, false).is_err());
    for field in ["zero_rtt: true", "typo: true"] {
        assert!(
            serde_yaml::from_str::<ClientConfig>(&format!(
                "address: '127.0.0.1:443'\nprotocol: {{type: hy2, password: secret, {field}}}"
            ))
            .is_err()
        );
    }
    for rate in ["-1", ".nan", ".inf", "4294967296", "0.0000001"] {
        let config: ClientConfig = serde_yaml::from_str(&format!(
            "address: '127.0.0.1:443'\nprotocol: {{type: hy2, password: secret, up_mbps: {rate}}}"
        ))
        .unwrap();
        assert!(
            crate::transport::quic_client::validate(&config, true).is_err(),
            "{rate}"
        );
    }
}

#[test]
fn tuic_defaults_and_strict_uuid_validation() {
    let base = "address: '127.0.0.1:443'\nprotocol: {type: tuic, password: secret-password, uuid: '01234567-89ab-1def-0123-456789abcdef'}";
    let config: ClientConfig = serde_yaml::from_str(base).unwrap();
    assert_eq!(config.transport, Transport::Quic);
    assert!(crate::transport::quic_client::validate(&config, true).is_ok());
    assert!(!format!("{config:?}").contains("secret-password"));
    assert!(!format!("{config:?}").contains("01234567"));
    for invalid in [
        base.replace("01234567-89ab-1def-0123-456789abcdef", "named-user"),
        base.replace("type: tuic", "type: tuic, heartbeat_interval_ms: 0"),
    ] {
        let config = serde_yaml::from_str(&invalid).unwrap();
        assert!(crate::transport::quic_client::validate(&config, true).is_err());
    }
}

#[test]
fn hopping_ranges_and_intervals_are_validated() {
    let mut config = HoppingConfig {
        ports: "443, 1000-1002,443,65535".into(),
        interval_secs: None,
        min_interval_secs: None,
        max_interval_secs: None,
    };
    assert_eq!(
        config.parse_ports().unwrap(),
        [443, 1000, 1001, 1002, 65535]
    );
    assert_eq!(config.interval().unwrap(), (30, 30));
    config.min_interval_secs = Some(5);
    config.max_interval_secs = Some(10);
    assert_eq!(config.interval().unwrap(), (5, 10));
    config.interval_secs = Some(5);
    assert!(config.interval().is_err());
    config.interval_secs = None;
    config.max_interval_secs = None;
    assert!(config.interval().is_err());
    config.max_interval_secs = Some(4);
    assert!(config.interval().is_err());
    for ports in ["", "0", "443,0", "65536", "3-1", "1-", "1:3"] {
        config.ports = ports.into();
        assert!(config.parse_ports().is_err());
    }
}
