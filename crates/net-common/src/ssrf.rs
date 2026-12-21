//! Outbound SSRF IP filtering policy shared across all server protocols.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Controls which non-global outbound destinations a server rejects.
///
/// Unspecified, link-local (including cloud metadata `169.254.0.0/16` and
/// `fe80::/10`), multicast, and broadcast addresses are always blocked.
/// Loopback is blocked unless `allow_loopback` is set, and private/CGNAT/ULA
/// ranges are additionally blocked when `block_private` is set.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SsrfPolicy {
    pub allow_loopback: bool,
    pub block_private: bool,
}

impl SsrfPolicy {
    pub const fn new(allow_loopback: bool, block_private: bool) -> Self {
        Self {
            allow_loopback,
            block_private,
        }
    }

    pub fn is_blocked(self, ip: IpAddr) -> bool {
        is_blocked_outbound_ip(ip, self)
    }
}

/// Returns `true` if `ip` (including IPv4-mapped IPv6 addresses) is rejected by `policy`.
pub fn is_blocked_outbound_ip(ip: IpAddr, policy: SsrfPolicy) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => is_blocked_v4(v4, policy),
        IpAddr::V6(v6) => is_blocked_v6(v6, policy),
    }
}

fn is_blocked_v4(v4: Ipv4Addr, policy: SsrfPolicy) -> bool {
    let o = v4.octets();
    let always_blocked = v4.is_unspecified()
        || v4.is_link_local()
        || v4.is_multicast()
        || v4.is_broadcast()
        || o[0] == 0; // RFC 1122 "this network" (0.0.0.0/8)
    if always_blocked {
        return true;
    }
    if !policy.allow_loopback && v4.is_loopback() {
        return true;
    }
    if policy.block_private {
        let is_cgnat = o[0] == 100 && (o[1] & 0b1100_0000) == 64; // 100.64.0.0/10
        let is_benchmark = o[0] == 198 && (o[1] & 0xfe) == 18; // 198.18.0.0/15
        if v4.is_private() || v4.is_documentation() || is_cgnat || is_benchmark {
            return true;
        }
    }
    false
}

fn is_blocked_v6(v6: Ipv6Addr, policy: SsrfPolicy) -> bool {
    let always_blocked = v6.is_unspecified() || v6.is_unicast_link_local() || v6.is_multicast();
    if always_blocked {
        return true;
    }
    if !policy.allow_loopback && v6.is_loopback() {
        return true;
    }
    if policy.block_private {
        let seg = v6.segments();
        let is_ula = (seg[0] & 0xfe00) == 0xfc00; // fc00::/7
        let is_site_local = (seg[0] & 0xffc0) == 0xfec0; // fec0::/10 (deprecated)
        let is_discard = seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0; // 100::/64
        let is_doc = seg[0] == 0x2001 && seg[1] == 0x0db8; // 2001:db8::/32
        if is_ula || is_site_local || is_discard || is_doc {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_blocks_loopback_and_always_restricted_ranges() {
        let default = SsrfPolicy::default();
        let allow_lb = SsrfPolicy::new(true, false);

        for ip in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
            let parsed: IpAddr = ip.parse().unwrap();
            assert!(default.is_blocked(parsed));
            assert!(!allow_lb.is_blocked(parsed));
        }

        for ip in [
            "0.0.0.0",
            "0.1.2.3",
            "::",
            "169.254.169.254",
            "::ffff:169.254.169.254",
            "fe80::1",
            "224.0.0.1",
            "255.255.255.255",
            "ff02::1",
        ] {
            let parsed: IpAddr = ip.parse().unwrap();
            assert!(default.is_blocked(parsed), "{ip} should be blocked");
            assert!(allow_lb.is_blocked(parsed), "{ip} must stay blocked");
        }

        // Private ranges are allowed unless `block_private` is enabled.
        for ip in [
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "fd00::1",
        ] {
            let parsed: IpAddr = ip.parse().unwrap();
            assert!(!default.is_blocked(parsed));
        }
    }

    #[test]
    fn block_private_rejects_rfc1918_cgnat_ula_and_mapped_v4() {
        let strict = SsrfPolicy::new(false, true);
        let strict_with_lb = SsrfPolicy::new(true, true);

        for ip in [
            "10.0.0.1",
            "172.16.5.4",
            "192.168.1.10",
            "::ffff:10.0.0.1",
            "::ffff:192.168.1.10",
            "100.64.1.1",
            "198.18.0.1",
            "192.0.2.1",
            "fc00::1",
            "fd12:3456::1",
            "fec0::1",
            "100::1",
            "2001:db8::1",
        ] {
            let parsed: IpAddr = ip.parse().unwrap();
            assert!(strict.is_blocked(parsed), "{ip} should be blocked");
            assert!(
                strict_with_lb.is_blocked(parsed),
                "{ip} should stay blocked when allow_loopback=true"
            );
        }

        // Loopback still obeys allow_loopback independently of block_private.
        assert!(strict.is_blocked("127.0.0.1".parse().unwrap()));
        assert!(!strict_with_lb.is_blocked("127.0.0.1".parse().unwrap()));

        // Global public addresses remain permitted.
        for ip in [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "2606:4700:4700::1111",
        ] {
            let parsed: IpAddr = ip.parse().unwrap();
            assert!(!strict.is_blocked(parsed), "{ip} should be allowed");
        }
    }
}
