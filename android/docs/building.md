# Rust + Kotlin Android builds

The AeroBox repository contains the application, Kotlin JNI callbacks, Rust core
and patched Rust dependencies under `android/`. CI jobs use the same workflow revision.
No external core checkout, AAR, repository variable or core token is required.

The workflows live at the repository root:
[Android CI](../../.github/workflows/android-ci.yml) and
[Android release builder](../../.github/workflows/android-release.yml).
[Unified release](../../.github/workflows/release.yml) calls both platform builders
for a `vMAJOR.MINOR.PATCH` tag and publishes when both builders succeed.
Android shell steps default to `working-directory: android`; helper scripts live in
`android/scripts/ci/`. Paths below are relative to `android/` unless stated
otherwise. From the repository root, enter the project before local commands:

```sh
cd android
```

The toolchain is JDK 25, Android SDK 37.2, Build Tools 37.0.0, NDK 30.0.16248370,
Gradle Wrapper 9.8.2, and the exact Rust version in `rust/rust-toolchain.toml`.
CI uses [android-native.yml](../../.github/workflows/android-native.yml) to build
the four Android ABIs on separate runners, each with one Cargo job and the existing
memory limit. Exact native source matches reuse finished JNI libraries; otherwise
Cargo reuses a per-ABI dependency cache and rebuilds changed sources. Test sources
and documentation do not invalidate the finished-library cache. Kotlin-only edits
therefore do not recompile Rust. Each fresh ABI build runs the normal/build
dependency and shared-library audits.

The native jobs transfer libraries through artifacts retained for one day.
`:app:buildRustNative -PAEROBOX_PREBUILT_JNI_DIR=rust/target/ci-jni` verifies the
checkout revision, profile and SHA-256 before importing them. Without this property,
local builds compile from source, sequentially for the selected ABIs.
`scripts/ci/build-rust-core.sh` remains a local/standalone CI entry point for that
source build; the normal APK task also builds missing native libraries automatically.

`scripts/ci/run-regression-tests.sh` runs Rust formatting, the App's configuration checks, Android host
lifecycle/DNS/probe/connection tests and Kotlin tests under the same resource
limit. It builds a small host `check-config` entry point and passes its path through
`AEROBOX_CONFIG_CHECKER` so the Kotlin generator's VPN/probe documents are checked
by the same native validator used by JNI. Configuration tests share one executable with separate feature modules;
lifecycle, DNS cancellation and descriptor ownership checks are retained. The same
executable accepts `--check-rules PATH`; rule-file tests use the production SRS
decoder/compiler to verify atomic replacement and recovery from damaged caches.
The script accepts additional Gradle tasks/properties: CI runs unit tests, packaging
and lint in one invocation, using `assembleBeta` + `lintBeta` for beta, or
`assembleRelease` + `lintRelease` for formal releases and PRs.
TLS/crypto/fingerprint changes additionally select the small `tls-options` suite,
including ALPN/ALPS, certificate chains and the external TLS record engine.
Actual kTLS offload tests are opt-in and require the host kernel TLS modules. Tags and manual runs also
run it; Kotlin-only PRs skip it. Set `AEROBOX_TEST_TLS=1` for the same local check.
HTTP/2, gRPC, stream-transport and related handshake changes select the lightweight
`http2-transport` suite for ALPN, real local-peer keepalive/fallback behavior,
AnyTLS metadata and session reuse, and Hysteria 2 congestion/Gecko UDP sockets and hopping. Changes to
those AnyTLS/Hysteria implementation paths also select this focused suite. Tags and
manual runs also select it; set `AEROBOX_TEST_HTTP2=1` for the same local check.
Full vendored protocol/library suites are not part of the default gate. Run a
relevant protocol suite only when its implementation changes; ordinary App work
does not require compiling the full kernel test binary or repeating device checks.
`rust/scripts/test-android-platform.sh` runs the focused native host tests.
`:app:testRustPlatform` runs the
actual Kotlin platform classes with mocked Android/JNI boundaries: VPN lifecycle,
system DNS, connection ownership and standalone probe network handover. The four
individual tasks are also available for focused checks. They use the wrapper's
Kotlin compiler; device validation remains separate.
Before signing,
both workflows audit each packaged APK's JNI names, signatures and platform
callbacks after R8. Removed JNI methods also cause the audit to fail if retained.

Kotlin bridge sources are compiled directly in the app. Their JNI entry points
and callbacks are retained by `app/proguard-rules.pro`; BBRv2 notices are included
in `app/src/main/assets/aerobox/licenses/bbr2/`.

`rust/scripts/run-bounded-build.py` serializes build commands and limits the entire
process group to 5 GiB RAM and 1 GiB swap. Hosted Ubuntu's passwordless sudo starts
the systemd scope. The same entry point covers Gradle tests, lint and packaging.
The wrapper resolves the Android project from its own location and uses
`rust/target/build-control/build.lock` for serialization, including when invoked
from the repository root. It runs the wrapped command from `android/`. Gradle's
root project is also `android/`; the Git root is its parent. Native build inputs,
the repository commit, library hashes and memory logs are retained with build
logs. Cached Rust libraries must match the native sources of the Kotlin checkout.

Both Android workflows capture shell stdout and stderr with
`scripts/ci/ci-log.sh`, including SDK setup, asset preparation, signing and
publication. The combined log is `build-logs/build.log`; native jobs record their
revision and library hashes there and retain resource-limit reports after failures.
Build logs and lint report artifacts are retained for three days. APKs are
published from `app/build/outputs/apk/{beta,release}/dist/`: beta uploads directly;
formal APKs use a one-day staging artifact, joined with the Linux package by a
single publisher. It checks all five files, uploads to a draft, then publishes.
Android beta continues to use a temporary testing key.

For local builds, run the commands in [rust.md](rust.md). Standalone Gradle JVM tests do
not require native binaries and explicitly skip the cross-language configuration
and SRS checks when `AEROBOX_CONFIG_CHECKER` is absent; the CI regression script
always runs them.
See [field-support.md](field-support.md) for supported fields and validation limits.
Use `-PAEROBOX_ABIS=x86_64` for an emulator or
`-PAEROBOX_ABIS=arm64-v8a` for a phone; the default is all four original ABIs.
Rust defaults to the optimized release profile; `AEROBOX_RUST_PROFILE=dev` is
available as a Gradle property for local debugging. Only the selected ABIs are
packaged. Native changes invalidate the Gradle task and are rebuilt by Cargo;
Kotlin-only edits reuse its generated libraries.

Routing assets remain SRS files prepared by `scripts/ci/prepare-geo-assets.sh`.
The script locates `app/src/main/assets/rules/` relative to itself; it works from
any current directory without `GITHUB_WORKSPACE`. The CI workflow publishes
`android-beta` for `main` and manual runs; the release workflow handles
`v*` tags together with Linux. The app update check recognizes unified stable tags.
Day-to-day main pushes and PRs remain path-filtered; feature branch pushes are not
built a second time in addition to their PR. Shared release-workflow changes
validate both platforms. Signing remains in the Android workflows.
No remote workflow or publication is needed for local validation.
