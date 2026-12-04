// Keep configuration regressions in one integration binary to avoid repeated linking.
// Filter individual modules with: cargo test -p aerobox-config --test configuration android::

mod android;
mod android11;
mod anytls;
mod browser360;
mod browser_tls;
mod brutal;
mod certificate_pins;
mod conversion;
mod dial;
mod ech;
mod naive_headers;
mod naive_windows;
mod network_policy;
mod network_strategy;
mod random_fingerprint;
mod randomized_fingerprint;
mod tls_fragment;
mod transport;
mod tuic_uot;
mod vmess;
