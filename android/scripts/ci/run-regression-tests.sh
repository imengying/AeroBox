#!/usr/bin/env bash
set -euo pipefail
project_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
repo_root="$(cd -- "$project_dir/.." && pwd)"
cd "$project_dir/rust"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$project_dir/rust/target}"
if [[ "$CARGO_TARGET_DIR" != /* ]]; then
  export CARGO_TARGET_DIR="$PWD/$CARGO_TARGET_DIR"
fi
cargo fmt --manifest-path "$repo_root/crates/aerobox-config/Cargo.toml" --check
cargo fmt --manifest-path "$repo_root/crates/aerobox-subscription/Cargo.toml" --check
cargo fmt --manifest-path crates/aerobox-android/Cargo.toml --check
cargo clippy --locked --manifest-path "$repo_root/crates/aerobox-config/Cargo.toml" --all-targets -- -D warnings
cargo clippy --locked --manifest-path "$repo_root/crates/aerobox-subscription/Cargo.toml" --all-targets -- -D warnings
cargo clippy --locked --manifest-path crates/aerobox-android/Cargo.toml --all-targets -- -D warnings
# Default checks cover the App boundary. Run protocol-specific suites only
# when changing that implementation; vendored library suites are not a gate.
cargo test --locked --manifest-path "$repo_root/crates/aerobox-config/Cargo.toml"
cargo test --locked --manifest-path "$repo_root/crates/aerobox-subscription/Cargo.toml"
bash scripts/test-android-platform.sh
cargo build --locked --manifest-path crates/aerobox-android/Cargo.toml --lib --example check-config
export AEROBOX_HOST_JNI_DIR="$CARGO_TARGET_DIR/debug"
export AEROBOX_CONFIG_CHECKER="$CARGO_TARGET_DIR/debug/examples/check-config"
if [[ "${AEROBOX_TEST_TLS:-0}" == 1 ]]; then
  cargo test --locked --manifest-path tests/tls-options/Cargo.toml
fi
if [[ "${AEROBOX_TEST_HTTP2:-0}" == 1 ]]; then
  cargo test --locked --manifest-path tests/http2-transport/Cargo.toml
fi
cd "$project_dir"
./gradlew --no-daemon --max-workers=1 -Pkotlin.compiler.execution.strategy=in-process \
  --stacktrace :app:testDebugUnitTest :app:testRustPlatform "$@"
