> 源码目录：[android/rust](../../../android/rust)。文中的构建命令和源码相对路径以该目录为准。

# AeroBox Android Rust sources

This directory is `android/rust/` in the AeroBox repository. The scope is the
features exposed by the original Android sing-box application. Rust 2024 owns
protocols, packet processing and cryptography; Kotlin owns the Android platform
and UI. Product TLS/QUIC uses the explicit Rust crypto provider.

- `crates/aerobox-config`: validates and translates the Android configuration.
- `crates/aerobox-android`: JNI, runtime lifecycle, probes and diagnostics.
- `vendor/shoes`: protocol, DNS, routing and TUN runtime.
- `crates/aerobox-crypto`, `crates/aerobox-primitives`: Rust cryptography.
- `crates/aerobox-fingerprint`: the Android app's TLS fingerprint options.

Kotlin platform sources live in `../app/src/main/kotlin/com/aerobox/core/native/`.
From the repository root, run `cd android` before invoking Gradle; it builds the
Rust JNI libraries automatically. The bounded build wrapper always runs commands
from `android/` and stores its shared lock in `rust/target/build-control/` there.
See [development instructions](../rust.md) and
[integration status](../rust-integration.md).

The standalone core was imported from commit
`4c312077739ec7e2e94ac9cef1e29437f1ce017e`.
`docs/` contains historical implementation and verification notes, not a new
feature roadmap. Old absolute paths and AAR instructions describe earlier builds.
Original third-party licenses remain alongside vendored source.
