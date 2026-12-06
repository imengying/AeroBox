#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname -- "${BASH_SOURCE[0]}")/../.."

# PRs use their base SHA; pushes use the previous commit. Tags, first pushes
# and manual runs have no usable base, so they run both focused suites.
run_tls=1
if [[ -n "${BASE_COMMIT:-}" ]] && git cat-file -e "$BASE_COMMIT^{commit}" 2>/dev/null &&
  git diff --quiet "$BASE_COMMIT" HEAD -- \
    ':(top)crates/tls-cert-policy' \
    rust/crates/aerobox-crypto rust/crates/aerobox-primitives \
    rust/vendor/rustls rust/vendor/shoes/src/rustls_config_util \
    rust/vendor/shoes/src/rustls_config_util.rs rust/tests/tls-options \
    rust/vendor/shoes/src/tls_client_handler.rs rust/vendor/shoes/src/reality \
    rust/vendor/shoes/src/tls_fragment.rs rust/vendor/shoes/src/tls_fragment \
    rust/vendor/shoes/src/http2/alpn.rs \
    rust/vendor/shoes/src/config/types/tls.rs rust/vendor/shoes/src/crypto \
    rust/vendor/shoes/src/async_stream.rs rust/vendor/shoes/src/sync_adapter.rs \
    rust/Cargo.toml rust/Cargo.lock rust/.cargo rust/rust-toolchain.toml scripts/ci; then
  run_tls=0
fi
printf 'AEROBOX_TEST_TLS=%s\n' "$run_tls" >> "${GITHUB_ENV:?GITHUB_ENV is required}"
printf 'Focused TLS checks: %s\n' "$run_tls"

run_http2=1
if [[ -n "${BASE_COMMIT:-}" ]] && git cat-file -e "$BASE_COMMIT^{commit}" 2>/dev/null &&
  git diff --quiet "$BASE_COMMIT" HEAD -- \
    rust/vendor/shoes/src/http2 rust/vendor/shoes/src/stream_transport \
    rust/vendor/shoes/src/http_handler.rs rust/vendor/shoes/src/http_handler \
    rust/vendor/shoes/src/naiveproxy rust/vendor/shoes/src/anytls \
    rust/vendor/shoes/src/quic_client rust/vendor/shoes/src/network_tasks.rs \
    rust/vendor/shoes/tests/fixtures/gecko-vectors.json rust/vendor/quinn \
    rust/vendor/shoes/src/config/types/quic_client.rs rust/vendor/quinn-proto \
    rust/vendor/shoes/src/async_stream.rs rust/vendor/shoes/src/dial_options.rs \
    rust/vendor/shoes/src/config/lower.rs rust/vendor/shoes/src/config/validate.rs \
    rust/vendor/shoes/src/config/types/client.rs rust/vendor/shoes/src/stream_reader.rs \
    rust/vendor/shoes/src/crypto/crypto_tls_stream.rs rust/crates/aerobox-primitives/src/digest.rs \
    rust/vendor/shoes/src/websocket rust/vendor/h2 \
    rust/vendor/shoes/src/tls_client_handler.rs rust/vendor/shoes/src/reality \
    rust/tests/http2-transport rust/Cargo.toml rust/Cargo.lock rust/.cargo \
    rust/rust-toolchain.toml scripts/ci; then
  run_http2=0
fi
printf 'AEROBOX_TEST_HTTP2=%s\n' "$run_http2" >> "$GITHUB_ENV"
printf 'Focused HTTP2 checks: %s\n' "$run_http2"
