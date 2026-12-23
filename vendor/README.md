# Vendored Crates Inventory

AeroBox vendors a minimal set of forked or patched crates under `vendor/` to preserve pure-Rust builds (no C/C++ crypto or native compiler probes on Android), expose explicit RustCrypto providers, and support AeroBox protocol/browser extensions.

| Crate | Baseline Version | Purpose / AeroBox Modifications | Detailed Notes |
| --- | --- | --- | --- |
| `blake3` | `1.8.7` | Pure-Rust `build.rs` with no `cc` crate, C compiler probes, or assembly build steps; retains pure-Rust SIMD on x86/x86_64. | See `vendor/blake3/build.rs` |
| `h2` | `0.4.20` | Adds `client::Builder::chromium_connect_mode(true)` for Naive CONNECT framing and Chromium HTTP/2 header/priority behavior. | [h2/AEROBOX.md](h2/AEROBOX.md) |
| `h3` (`h3`, `h3-quinn`) | `0.0.8` | Wires local RustCrypto-backed `quinn`, `rustls`, and `rcgen` for HTTP/3 transports and tests. | `vendor/h3/Cargo.toml` |
| `hickory-dns` (`net`, `proto`, `resolver`) | `0.26.3` | Adds `tls-rustcrypto`, `https-rustcrypto`, `quic-rustcrypto`, and `h3-rustcrypto` features backed by `aerobox-crypto`. | [hickory-dns/AEROBOX-PATCHES.md](hickory-dns/AEROBOX-PATCHES.md) |
| `ml-dsa` | `0.1.0-rc` | Pure-Rust ML-DSA implementation used by `aerobox-primitives` and `aerobox-crypto` with `zeroize` support. | `vendor/ml-dsa/Cargo.toml` |
| `nix` | `0.31.x` | Pinned Linux/Android syscall bindings used across desktop and TUN layers. | `vendor/nix/Cargo.toml` |
| `quinn` & `quinn-proto` | `0.11.x` | Adds `rustcrypto`/`rustls-rustcrypto` provider features plus runtime congestion-control and fixed-rate pacing hooks (Hysteria2 Brutal / BBR2). | [quinn-proto/AEROBOX-PATCHES.md](quinn-proto/AEROBOX-PATCHES.md) |
| `rcgen` | `0.14.x` | Adds pure-Rust `rustcrypto` feature backed by `aerobox-primitives` (no `ring`/`aws-lc-rs`). | `vendor/rcgen/Cargo.toml` |
| `rustls` | `0.23.46` | Exposes `custom-provider`, `brotli-decompress`/`brotli-custom`, `zlib-custom`, ECH rejection verifier hook, and browser TLS profile controls without native C crypto. | `vendor/rustls/rustls/Cargo.toml` |
| `shadowsocks-service` | `1.25.0` | Trimmed Linux SS2022 server service for `aerobox-server` integrated with `aerobox-net-common` SSRF policies. | `vendor/shadowsocks-service/Cargo.toml` |
| `smoltcp` | `0.14.0` | Embedded userspace TCP/IP stack for TUN mode (`crates/shoes`). | `vendor/smoltcp/Cargo.toml` |
| `softbuffer` | `0.4.x` | Minimal Wayland-only software buffer backend for Linux Slint rendering without X11/extra backends. | `vendor/softbuffer/Cargo.toml` |

## Maintenance Rules

- Keep `vendor/` free of unused upstream fixtures, websites, fuzz corpora, benchmarks, and standalone `Cargo.lock` files (exceptions: `vendor/h3/Cargo.lock` and `vendor/quinn-proto/Cargo.lock`, used by `android/rust/scripts/test-h3.sh` and `test-quinn.sh`).
- All `[patch.crates-io]` entries should point to `vendor/` from the root Cargo workspace.
- Drop a vendored crate as soon as upstream ships equivalent pure-Rust provider and extension hooks.
