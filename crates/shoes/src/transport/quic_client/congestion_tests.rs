use super::brutal::controller as hysteria_controller;
use crate::config::quic_client::Hysteria2ClientConfig;
use serde_json::json;
use std::time::{Duration, Instant};

#[test]
fn hysteria_selects_independent_congestion_and_controls_loss_compensation() {
    let now = Instant::now();
    for congestion in ["bbr", "reno"] {
        for disabled in [false, true] {
            let config: Hysteria2ClientConfig = serde_json::from_value(json!({
                "password":"fixture", "congestion_control":congestion,
                "disable_loss_compensation":disabled,
            }))
            .unwrap();
            config.validate().unwrap();
            let auto = hysteria_controller(&config, None)
                .build(now, 1200)
                .into_any();
            assert_eq!(auto.is::<quinn::congestion::Bbr>(), congestion == "bbr");
            assert_eq!(
                auto.is::<quinn::congestion::NewReno>(),
                congestion == "reno"
            );
            let mut fixed = hysteria_controller(&config, Some(1_000_000)).build(now, 1200);
            assert_eq!(fixed.pacing_rate_bytes(), Some(1_000_000));
            fixed.on_packets_lost(now, 100);
            assert_eq!(
                fixed.pacing_rate_bytes(),
                Some(if disabled { 1_000_000 } else { 1_250_000 })
            );
            assert_eq!(
                fixed.clone_box().pacing_rate_bytes(),
                fixed.pacing_rate_bytes()
            );
            fixed.on_packets_lost(now + Duration::from_secs(6), 0);
            assert_eq!(fixed.pacing_rate_bytes(), Some(1_000_000));
        }
    }
    for unsupported in ["cubic", "bbr2", "new_reno"] {
        assert!(
            serde_json::from_value::<Hysteria2ClientConfig>(json!({
                "password":"fixture", "congestion_control":unsupported,
            }))
            .is_err()
        );
    }
}

#[test]
fn hysteria_hopping_bounds_are_checked_by_runtime_config() {
    for (min, max, valid) in [
        (5, 5, true),
        (30, 120, true),
        (4, 30, false),
        (30, 5, false),
    ] {
        let config: Hysteria2ClientConfig = serde_json::from_value(json!({
            "password":"fixture", "hopping":{"ports":"443,1000-1002", "min_interval_secs":min, "max_interval_secs":max},
        })).unwrap();
        assert_eq!(config.validate().is_ok(), valid);
    }
}
