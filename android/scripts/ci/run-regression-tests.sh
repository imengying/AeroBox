#!/usr/bin/env bash
set -euo pipefail
project_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
repo_root="$(cd -- "$project_dir/.." && pwd)"
cd "$repo_root"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$repo_root/target}"
if [[ "$CARGO_TARGET_DIR" != /* ]]; then
  export CARGO_TARGET_DIR="$PWD/$CARGO_TARGET_DIR"
fi
cargo fmt -p aerobox-config -p aerobox-subscription -p aerobox-android -- --check
cargo clippy --no-deps --locked \
  -p aerobox-config -p aerobox-subscription -p aerobox-android \
  --all-targets -- -D warnings
# Default checks cover the App boundary. Run protocol-specific suites only
# when changing that implementation; vendored library suites are not a gate.
cargo test --locked -p aerobox-config -p aerobox-subscription
bash "$project_dir/rust/scripts/test-android-platform.sh"
cargo build --locked -p aerobox-android --lib --example check-config
export AEROBOX_HOST_JNI_DIR="$CARGO_TARGET_DIR/debug"
export AEROBOX_CONFIG_CHECKER="$CARGO_TARGET_DIR/debug/examples/check-config"
checks=()
if [[ "${AEROBOX_TEST_TLS:-0}" == 1 ]]; then
  checks+=(rustls_config_util::platform_tests:: crypto::transport_tests::)
fi
if [[ "${AEROBOX_TEST_HTTP2:-0}" == 1 ]]; then
  checks+=(http2::platform_tests:: anytls::metadata_tests:: naiveproxy::session_tests:: quic_client::gecko_socket_tests:: quic_client::congestion_tests::)
fi
if (( ${#checks[@]} )); then
  cargo test --locked -p shoes --no-default-features --features embedded-platform --lib -- "${checks[@]}"
fi
cd "$project_dir"
./gradlew --no-daemon --max-workers=1 -Pkotlin.compiler.execution.strategy=in-process \
  --stacktrace :app:testDebugUnitTest :app:testRustPlatform "$@"
