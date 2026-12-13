> 源码目录：[android](../../android)。文中的构建命令和源码相对路径以该目录为准。

# Rust + Kotlin Android builds

The AeroBox repository contains the application, Kotlin JNI callbacks, Rust core
and patched Rust dependencies under `android/`. CI jobs use the same workflow revision.
No external core checkout, AAR, repository variable or core token is required.

The workflows live at the repository root:
[Android CI](../../.github/workflows/android-ci.yml) checks Android changes independently.
The single [Release workflow](../../.github/workflows/release.yml) builds Android
arm64, Linux amd64 and the four Linux server archives in separate jobs for a
`vMAJOR.MINOR.PATCH` tag, starting at `v0.1.0`, and publishes one Release when
all builds succeed. The local Android
application version is `0.1.0` (versionCode `100`); tag builds pass the release version.
Android shell steps default to `working-directory: android`; helper scripts live in
`android/scripts/ci/`. Paths below are relative to `android/` unless stated
otherwise. From the repository root, enter the project before local commands:

```sh
cd android
```

The toolchain is JDK 25, Android SDK 37.2, Build Tools 37.0.0, NDK 30.0.16248370,
Gradle Wrapper 9.8.2, and the exact Rust version in `rust/rust-toolchain.toml`.
CI uses [android-native.yml](../../.github/workflows/android-native.yml) to build
only `arm64-v8a` (`aarch64-linux-android`), with one Cargo job and the existing
memory limit. Exact native source matches reuse the finished JNI library; otherwise
Cargo reuses the dependency cache and rebuilds changed sources. Failed builds also
save the dependency cache. Test sources and documentation do not invalidate the
finished-library cache. Kotlin-only edits therefore do not recompile Rust. Each
fresh native build runs the normal/build dependency and shared-library audits.

Android UI dependencies use Compose BOM `2026.12.00` (Compose `1.13.1`,
Material 3 `1.5.0`) and Lifecycle `2.11.1`. The shared app theme uses
`MaterialExpressiveTheme`; dynamic colors and the app typography are supplied by
AeroBox. Build plugins are Kotlin / Compose compiler `2.5.0`, KSP `2.3.15` and
AGP `9.5.3`. Password fields use `OutlinedSecureTextField`; hidden PEM keys use the same
secure control and switch to multiline editing when revealed, sharing the original
text state without changing pasted newlines. Saving and navigating back flush
text state into the durable draft before checking changes. Core, Lifecycle and Work
use their main artifacts; Room no longer declares its empty KTX artifact.
The app excludes Navigation's transitive `core-ktx`: its older classes are already
included in Core and otherwise cause duplicate-class failures during packaging.
See the [Android KTX migration table](https://developer.android.com/kotlin/ktx).
Versions are pinned in the Gradle scripts. Dependency changes require
Kotlin/Room compilation, unit/platform checks and lint before release packaging.
Sources: [Material 3 release notes](https://developer.android.com/jetpack/androidx/releases/compose-material3#1.5.0),
[Compose BOM mapping](https://developer.android.com/develop/ui/compose/bom/bom-mapping),
[Kotlin 2.5](https://kotlinlang.org/docs/whatsnew25.html).

The native job transfers its arm64 library through an artifact retained for one day.
`:app:buildRustNative -PAEROBOX_PREBUILT_JNI_DIR=rust/target/ci-jni` verifies the
checkout revision, profile and SHA-256 before importing them. Without this property,
local builds compile the arm64 library from source.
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
and lint in one invocation, using `assembleBeta` + `lintBeta`. Tagged builds run
`assembleRelease` + `lintRelease`, followed by APK auditing and signing; they do not
repeat the CI regression suites.
TLS/crypto/fingerprint changes additionally select the small `tls-options` suite,
including ALPN/ALPS, certificate chains and the external TLS record engine.
Actual kTLS offload tests are opt-in and require the host kernel TLS modules. Manual
CI runs also select this suite; Kotlin-only PRs skip it. Set `AEROBOX_TEST_TLS=1`
for the same local check.
HTTP/2, gRPC, stream-transport and related handshake changes select the lightweight
`http2-transport` suite for ALPN, real local-peer keepalive/fallback behavior,
AnyTLS metadata and session reuse, and Hysteria 2 congestion/Gecko UDP sockets and hopping. Changes to
those AnyTLS/Hysteria implementation paths also select this focused suite. Manual
CI runs also select it; set `AEROBOX_TEST_HTTP2=1` for the same local check.
Full vendored protocol/library suites are not part of the default gate. Run a
relevant protocol suite only when its implementation changes; ordinary App work
does not require compiling the full kernel test binary or repeating device checks.
`rust/scripts/test-android-platform.sh` runs the focused native host tests,
including compilation of the real JNI bridge without starting a JVM. Probe
cancellation tests verify socket cleanup and isolation from the active VPN and
other probes; Kotlin checks cover cancellation before and during a blocking call.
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

The app UI and notifications always use Simplified Chinese. App strings live in
the default `res/values/` resources; only `zh-rCN` translations from dependencies
are packaged. There is no language preference or Android per-app language list.
Android configuration uses a TUN entry and ordinary DNS, without local SOCKS/HTTP
listeners or FakeIP. SOCKS/HTTP outbound nodes remain supported.

`rust/scripts/run-bounded-build.py` serializes build commands and limits the entire
process group to 5 GiB RAM and 1 GiB swap. Hosted Ubuntu's passwordless sudo starts
the systemd scope. The same entry point covers Gradle tests, lint and packaging.
The wrapper resolves the Android project from its own location and uses
`rust/target/build-control/build.lock` for serialization, including when invoked
from the repository root. It runs the wrapped command from `android/`. Gradle's
root project is also `android/`; the Git root is its parent. Native build inputs,
the repository commit, library hashes and memory logs are retained with build
logs. Cached Rust libraries must match the native sources of the Kotlin checkout.

Android CI and tagged builds capture shell stdout and stderr with
`scripts/ci/ci-log.sh`, including SDK setup and signing.
The combined log is `build-logs/build.log`; the native job records its revision and
library hash and retains resource-limit reports after failures. Build logs and
lint report artifacts are retained for three days. CI uploads its single APK as
`aerobox-android-ci-arm64-v8a`, retained for three days; it does not publish a Beta
Release. Tagged builds use a one-day staging artifact, joined with the Linux
and server packages by the single Release publisher, which checks all release assets before publishing.

`scripts/ci/package-apk.sh beta|release` requires exactly one APK containing only
arm64 native libraries, audits its JNI after R8, signs and verifies it, then writes
`app/build/outputs/apk/<variant>/dist/AeroBox-arm64-v8a.apk`. With
`AEROBOX_VERSION_NAME=0.1.0`, the name is `AeroBox-0.1.0-arm64-v8a.apk`.
CI `beta` builds use a fresh temporary testing key without signing secrets;
tagged `release` builds require the repository signing secrets (`KEYSTORE_BASE64`,
`KEYSTORE_PASSWORD`, `KEY_ALIAS`, `KEY_PASSWORD`) and fail if any are missing or
if a debug certificate is detected. Installing a build signed with a different
key requires uninstalling the previous installation first; keep any needed
settings in a backup.

For local builds, run the commands in [rust.md](rust.md). Standalone Gradle JVM tests do
not require native binaries and explicitly skip the cross-language configuration
and SRS checks when `AEROBOX_CONFIG_CHECKER` is absent; the CI regression script
always runs them.
See [field-support.md](field-support.md) for supported fields and validation limits.
Android APKs support only `arm64-v8a`; the Gradle and shell build entries reject
other Android ABIs. Host JVM/Rust checks still run on the build host's architecture.
Rust defaults to the optimized release profile; `AEROBOX_RUST_PROFILE=dev` is
available as a Gradle property for local debugging. Native changes invalidate the Gradle task and are rebuilt by Cargo;
Kotlin-only edits reuse its generated libraries.

Pinned SRS assets, version markers and upstream licenses are checked into
`app/src/main/assets/rules/`. Builds use these verified files without calling
GitHub APIs or downloading rule branches; the app can still update its runtime
cache. See [routing assets](../routing-assets.md) for provenance and refresh steps.
Day-to-day main pushes and PRs
run Android CI only for Android sources or its CI/native workflow changes; manual CI runs are also
available. Feature branch pushes are not built a second time in addition to their PR.
The single Release workflow handles `v*` tags together with Linux. The app update
check recognizes unified stable tags. Main pushes no longer create or update `android-beta`.
No remote workflow or publication is needed for local validation.
