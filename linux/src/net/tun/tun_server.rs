//! Linux TUN device configuration and creation.

use std::net::IpAddr;

use log::info;
use tun::{Configuration as TunConfiguration, Device};

/// Configuration for a created Linux TUN device or a supplied descriptor.
#[derive(Clone, Debug)]
pub struct TunServerConfig {
    /// None selects offload automatically for created Linux devices.
    pub segmentation_offload: Option<bool>,
    pub resource_limits: crate::net::config::tun::TunResourceLimits,
    /// MTU size for the TUN interface.
    /// Default: 1500
    pub mtu: u16,
    /// Enable TCP connection handling.
    /// Default: true
    pub tcp_enabled: bool,
    /// Enable UDP packet handling.
    /// Default: true
    pub udp_enabled: bool,
    /// Enable ICMP (ping) handling.
    /// Default: true
    pub icmp_enabled: bool,
    /// Configuration applied when creating a device.
    pub tun_name: Option<String>,
    pub address: Option<IpAddr>,
    pub netmask: Option<IpAddr>,
    pub destination: Option<IpAddr>,
    /// An existing device descriptor, including one supplied by the privilege helper.
    pub raw_fd: Option<i32>,
    /// Transfer ownership of the supplied descriptor when true.
    pub close_fd_on_drop: bool,
    /// Whether the supplied descriptor includes a packet information header.
    pub packet_information: bool,
}

impl Default for TunServerConfig {
    fn default() -> Self {
        Self {
            segmentation_offload: None,
            resource_limits: Default::default(),
            mtu: 1500,
            tcp_enabled: true,
            udp_enabled: true,
            icmp_enabled: true,
            tun_name: None,
            address: None,
            netmask: None,
            destination: None,
            raw_fd: None,
            close_fd_on_drop: true,
            packet_information: false,
        }
    }
}

impl TunServerConfig {
    #[cfg(test)]
    pub fn segmentation_offload(mut self, enabled: bool) -> Self {
        self.segmentation_offload = Some(enabled);
        self
    }

    pub(crate) fn offload_enabled(&self) -> std::io::Result<bool> {
        let eligible = self.raw_fd.is_none() && !self.packet_information;
        if self.segmentation_offload == Some(true) && !eligible {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "TUN segmentation offload requires a created Linux device without packet information",
            ));
        }
        Ok(self
            .segmentation_offload
            .unwrap_or(eligible && self.tcp_enabled))
    }

    /// Create a new TunServerConfig with default values.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the MTU.
    pub fn mtu(mut self, mtu: u16) -> Self {
        self.mtu = mtu;
        self
    }

    /// Set the TUN device name (Linux only).
    pub fn tun_name(mut self, name: impl Into<String>) -> Self {
        self.tun_name = Some(name.into());
        self
    }

    /// Set the TUN device address (Linux only).
    pub fn address(mut self, addr: IpAddr) -> Self {
        self.address = Some(addr);
        self
    }

    /// Set the TUN device netmask (Linux only).
    pub fn netmask(mut self, mask: IpAddr) -> Self {
        self.netmask = Some(mask);
        self
    }

    /// Set the TUN device destination/gateway (Linux only).
    pub fn destination(mut self, dest: IpAddr) -> Self {
        self.destination = Some(dest);
        self
    }

    /// Use an existing TUN device descriptor.
    pub fn raw_fd(mut self, fd: i32) -> Self {
        self.raw_fd = Some(fd);
        self
    }

    /// Set whether to close the FD on drop.
    pub fn close_fd_on_drop(mut self, close: bool) -> Self {
        self.close_fd_on_drop = close;
        self
    }

    /// Set whether a supplied descriptor includes packet information.
    pub fn packet_information(mut self, pi: bool) -> Self {
        self.packet_information = pi;
        self
    }

    /// Enable or disable TCP connection handling.
    pub fn tcp_enabled(mut self, enabled: bool) -> Self {
        self.tcp_enabled = enabled;
        self
    }

    /// Enable or disable UDP packet handling.
    pub fn udp_enabled(mut self, enabled: bool) -> Self {
        self.udp_enabled = enabled;
        self
    }

    /// Enable or disable ICMP (ping) handling.
    pub fn icmp_enabled(mut self, enabled: bool) -> Self {
        self.icmp_enabled = enabled;
        self
    }

    /// Create a synchronous TUN device from this configuration.
    ///
    /// Returns ordinary IP framing. Segmentation offload is managed by `run_tun_server`.
    #[cfg(test)]
    pub fn create_sync_device(&self) -> std::io::Result<Device> {
        self.create_device(false)
    }

    pub(super) fn create_device(&self, offload: bool) -> std::io::Result<Device> {
        let mut config = TunConfiguration::default();
        config.mtu(self.mtu);
        if let Some(ref name) = self.tun_name {
            config.tun_name(name);
        }
        if let Some(addr) = self.address {
            config.address(addr);
        }
        if let Some(mask) = self.netmask {
            config.netmask(mask);
        }
        if let Some(dest) = self.destination {
            config.destination(dest);
        }
        config.platform_config(|p| {
            p.ensure_root_privileges(true);
            p.vnet_hdr(offload);
        });
        config.up();

        if let Some(fd) = self.raw_fd {
            info!("Creating TUN device from raw FD: {}", fd);
            config.raw_fd(fd);
            config.close_fd_on_drop(self.close_fd_on_drop);
        }

        tun::create(&config)
            .map_err(|e| std::io::Error::other(format!("Failed to create TUN device: {}", e)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(target_os = "linux")]
    #[ignore = "requires CAP_NET_ADMIN and /dev/net/tun"]
    fn public_device_factory_preserves_unframed_packets() {
        use std::os::fd::AsRawFd;
        for config in [
            TunServerConfig::new(),
            TunServerConfig::new().segmentation_offload(true),
        ] {
            let device = config.create_sync_device().unwrap();
            let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
            assert_eq!(
                unsafe { libc::ioctl(device.as_raw_fd(), libc::TUNGETIFF, &mut request) },
                0
            );
            assert_eq!(
                unsafe { request.ifr_ifru.ifru_flags } as libc::c_int & libc::IFF_VNET_HDR,
                0
            );
        }
    }

    #[test]
    fn offload_selection_never_mutates_provided_descriptors() {
        let owned = TunServerConfig::new();
        assert_eq!(owned.offload_enabled().unwrap(), cfg!(target_os = "linux"));
        assert!(
            !owned
                .clone()
                .segmentation_offload(false)
                .offload_enabled()
                .unwrap()
        );
        for close in [false, true] {
            let provided = owned.clone().raw_fd(-1).close_fd_on_drop(close);
            assert!(!provided.offload_enabled().unwrap());
            assert!(
                provided
                    .segmentation_offload(true)
                    .offload_enabled()
                    .is_err()
            );
        }
        let framed = owned.packet_information(true);
        assert!(!framed.offload_enabled().unwrap());
        assert!(framed.segmentation_offload(true).offload_enabled().is_err());
    }
}
