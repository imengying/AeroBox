# AeroBox core tests

Run these commands from the repository root.

| Check | Command |
| --- | --- |
| Shared core unit tests | `cargo test --locked -p shoes --lib` |
| CLI lifecycle and reload | `cargo test --locked -p shoes --features network-fixtures --test process_contract` |
| Android platform callbacks on Linux | `bash android/rust/scripts/test-android-platform.sh` |
| Local Go peers and Linux import tests | `tools/test-protocols.sh` |
| Tsubasa unit and Go interoperability tests | `tools/test-protocols.sh --tsubasa` |

The Go peers in [fixtures](fixtures/) are test executables. Their modules are
pinned separately from the application dependencies. The Linux interoperability
workflow also supplies the optional sing-box and Xray binaries using
`AEROBOX_TEST_PEER` and `AEROBOX_TEST_XRAY`.

[Cargo.toml](../Cargo.toml) lists the features required by the integration,
external-network, optional-peer, privileged and stress suites. Run privileged
network tests in an isolated test environment.
