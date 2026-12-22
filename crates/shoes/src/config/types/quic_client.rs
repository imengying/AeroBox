use std::{fmt, io};

use serde::{Deserialize, Serialize};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CongestionControl {
    #[default]
    Cubic,
    Bbr,
    Bbr2,
    #[serde(alias = "reno", alias = "new_reno")]
    NewReno,
}
impl CongestionControl {
    pub(crate) fn factory(
        self,
    ) -> std::sync::Arc<dyn quinn::congestion::ControllerFactory + Send + Sync> {
        use quinn::congestion::{Bbr2Config, BbrConfig, CubicConfig, NewRenoConfig};
        match self {
            Self::Cubic => std::sync::Arc::new(CubicConfig::default()),
            Self::Bbr => std::sync::Arc::new(BbrConfig::default()),
            Self::Bbr2 => std::sync::Arc::new(Bbr2Config::default()),
            Self::NewReno => std::sync::Arc::new(NewRenoConfig::default()),
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(transparent)]
pub struct Secret(pub String);

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Hysteria2ClientConfig {
    pub password: Secret,
    #[serde(default)]
    pub up_mbps: f64,
    #[serde(default)]
    pub down_mbps: f64,
    #[serde(default)]
    pub congestion_control: Hysteria2Congestion,
    #[serde(default)]
    pub disable_loss_compensation: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfs: Option<Obfuscation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hopping: Option<HoppingConfig>,
    #[serde(default = "super::common::default_true")]
    pub udp_enabled: bool,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Hysteria2Congestion {
    #[default]
    Bbr,
    Reno,
}

impl Hysteria2Congestion {
    pub(crate) fn factory(
        self,
    ) -> std::sync::Arc<dyn quinn::congestion::ControllerFactory + Send + Sync> {
        match self {
            Self::Bbr => std::sync::Arc::new(quinn::congestion::BbrConfig::default()),
            Self::Reno => std::sync::Arc::new(quinn::congestion::NewRenoConfig::default()),
        }
    }
}

impl Hysteria2ClientConfig {
    pub fn validate(&self) -> io::Result<()> {
        for rate in [self.up_mbps, self.down_mbps] {
            if !rate.is_finite()
                || !(0.0..=f64::from(u32::MAX)).contains(&rate)
                || (rate > 0.0 && rate * 125_000.0 < 1.0)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "HY2 bandwidth must be zero (automatic) or at least one byte per second, at most 4294967295 Mbps",
                ));
            }
        }
        http::HeaderValue::from_str(&self.password.0)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid HY2 auth header"))?;
        if let Some(obfs) = &self.obfs {
            obfs.validate()?;
        }
        if let Some(hopping) = &self.hopping {
            hopping.parse_ports()?;
            hopping.interval()?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub enum Obfuscation {
    Salamander {
        password: Secret,
    },
    Gecko {
        password: Secret,
        #[serde(default)]
        min_packet_size: u16,
        #[serde(default)]
        max_packet_size: u16,
    },
}

impl Obfuscation {
    pub fn password(&self) -> &Secret {
        match self {
            Self::Salamander { password } | Self::Gecko { password, .. } => password,
        }
    }

    pub(crate) fn gecko_packet_sizes(&self) -> Option<(u16, u16)> {
        match self {
            Self::Gecko {
                min_packet_size,
                max_packet_size,
                ..
            } => Some((
                if *min_packet_size == 0 {
                    512
                } else {
                    *min_packet_size
                },
                if *max_packet_size == 0 {
                    1200
                } else {
                    *max_packet_size
                },
            )),
            Self::Salamander { .. } => None,
        }
    }

    pub(crate) fn validate(&self) -> io::Result<()> {
        if self.password().0.len() < 4 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "HY2 obfuscation password must contain at least 4 bytes",
            ));
        }
        if let Some((min, max)) = self.gecko_packet_sizes()
            && (min > max || max > 2048)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Gecko packet sizes must satisfy 1 <= min_packet_size <= max_packet_size <= 2048 (zero uses the default)",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HoppingConfig {
    pub ports: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_interval_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_interval_secs: Option<u64>,
}

impl HoppingConfig {
    pub(crate) fn parse_ports(&self) -> io::Result<Vec<u16>> {
        let invalid = || {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid HY2 hopping ports: expected ports or inclusive start-end ranges in 1..65535",
            )
        };
        let mut ports = std::collections::BTreeSet::new();
        for part in self.ports.split(',') {
            let (start, end) = part.split_once('-').unwrap_or((part, part));
            let start: u16 = start.trim().parse().map_err(|_| invalid())?;
            let end: u16 = end.trim().parse().map_err(|_| invalid())?;
            if start == 0 || end < start {
                return Err(invalid());
            }
            ports.extend(start..=end);
        }
        Ok(ports.into_iter().collect())
    }

    pub(crate) fn interval(&self) -> io::Result<(u64, u64)> {
        let invalid = || {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "HY2 hopping requires interval_secs (default 30) or an ordered min_interval_secs/max_interval_secs pair, at least 5 seconds",
            )
        };
        let (min, max) = match (
            self.interval_secs,
            self.min_interval_secs,
            self.max_interval_secs,
        ) {
            (None, None, None) => (30, 30),
            (Some(interval), None, None) => (interval, interval),
            (None, Some(min), Some(max)) => (min, max),
            _ => return Err(invalid()),
        };
        if min < 5
            || max < min
            || std::time::Instant::now()
                .checked_add(std::time::Duration::from_secs(max))
                .is_none()
        {
            return Err(invalid());
        }
        Ok((min, max))
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TuicUdpMode {
    #[default]
    Native,
    Quic,
}

fn default_heartbeat() -> u64 {
    10_000
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TuicClientConfig {
    /// Permit TLS ticket early CONNECT writes; authentication still waits for Finished.
    #[serde(default)]
    pub zero_rtt_handshake: bool,
    /// SagerNet UoT v2 on a TUIC CONNECT stream, distinct from native TUIC UDP.
    #[serde(default)]
    pub udp_over_stream: bool,
    #[serde(default)]
    pub congestion_control: CongestionControl,
    pub uuid: Secret,
    pub password: Secret,
    #[serde(default)]
    pub udp_relay_mode: TuicUdpMode,
    #[serde(default = "default_heartbeat")]
    pub heartbeat_interval_ms: u64,
    #[serde(default = "super::common::default_true")]
    pub udp_enabled: bool,
}

impl TuicClientConfig {
    pub fn uuid_bytes(&self) -> io::Result<[u8; 16]> {
        if !matches!(self.uuid.0.len(), 32 | 36) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUIC requires a hexadecimal UUID",
            ));
        }
        uuid::Uuid::parse_str(&self.uuid.0)
            .map(|id| *id.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid TUIC UUID"))
    }
    pub fn validate(&self) -> io::Result<()> {
        self.uuid_bytes()?;
        if self.udp_over_stream && self.udp_relay_mode == TuicUdpMode::Quic {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUIC udp_over_stream conflicts with udp_relay_mode: quic",
            ));
        }
        if !(1..=30_000).contains(&self.heartbeat_interval_ms) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUIC heartbeat_interval_ms must be 1..=30000",
            ));
        }
        Ok(())
    }
}
