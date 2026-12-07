> 源码目录：[android/rust](../../../android/rust)。文中的构建命令和源码相对路径以该目录为准。

# AeroBox Android Rust sources

This directory is `android/rust/` in the AeroBox repository. Rust 2024 owns
protocols, packet processing and cryptography; Kotlin owns the Android platform
and UI. Product TLS/QUIC uses the explicit Rust crypto provider.

The Android app ships only `arm64-v8a`. The shared `shoes` engine also builds for
Linux amd64/arm64 with glibc or musl for `server/`; JNI and VPN callbacks are tested
on Linux hosts with the `embedded-platform` feature. Android VPN traffic retains
`VpnService.protect(fd)` and physical-network DNS callbacks.

- `crates/aerobox-config`: validates and translates the Android configuration.
- `crates/aerobox-android`: JNI, runtime lifecycle, probes and diagnostics.
- `vendor/shoes`: protocol, DNS, routing and TUN runtime.
- `crates/aerobox-crypto`, `crates/aerobox-primitives`: Rust cryptography.

The adapter owns private cache paths and TUN address/route/DNS calculation.
Kotlin passes the validated interface options to `VpnService.Builder` and keeps
Android permissions, app selection, lockdown and network callbacks. Logs cross
JNI as a string array without a JSON envelope or Kotlin JSON parsing.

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
