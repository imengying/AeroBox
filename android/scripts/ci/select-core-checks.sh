#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname -- "${BASH_SOURCE[0]}")/../.."

# PRs use their base SHA; pushes use the previous commit. Tags, first pushes
# and manual runs have no usable base, so they run both focused suites.
run_tls=1
if [[ -n "${BASE_COMMIT:-}" ]] && git cat-file -e "$BASE_COMMIT^{commit}" 2>/dev/null &&
  git diff --quiet "$BASE_COMMIT" HEAD -- \
    ':(top)crates/aerobox-crypto' ':(top)crates/aerobox-primitives' \
    ':(top)crates/net-common' ':(top)crates/tls-cert-policy' \
    ':(top)vendor/rustls' ':(top)vendor/rcgen' \
    ':(top)crates/shoes/src/transport/rustls_config_util' \
    ':(top)crates/shoes/src/transport/rustls_config_util.rs' \
    ':(top)crates/shoes/src/transport/tls_client_handler.rs' ':(top)crates/shoes/src/protocol/reality' \
    ':(top)crates/shoes/src/transport/tls_fragment.rs' ':(top)crates/shoes/src/transport/tls_fragment' \
    ':(top)crates/shoes/src/transport/http2/alpn.rs' \
    ':(top)crates/shoes/src/config/types/tls.rs' ':(top)crates/shoes/src/transport/crypto' \
    ':(top)crates/shoes/src/transport/async_stream.rs' ':(top)crates/shoes/src/transport/sync_adapter.rs' \
    ':(top)Cargo.toml' ':(top)Cargo.lock' \
    rust/crates/aerobox-android/Cargo.toml \
    rust/.cargo ':(top)rust-toolchain.toml' scripts/ci; then
  run_tls=0
fi
printf 'AEROBOX_TEST_TLS=%s\n' "$run_tls" >> "${GITHUB_ENV:?GITHUB_ENV is required}"
printf 'Focused TLS checks: %s\n' "$run_tls"

run_http2=1
if [[ -n "${BASE_COMMIT:-}" ]] && git cat-file -e "$BASE_COMMIT^{commit}" 2>/dev/null &&
  git diff --quiet "$BASE_COMMIT" HEAD -- \
    ':(top)crates/shoes/src/transport/http2' ':(top)crates/shoes/src/transport/stream_transport' \
    ':(top)crates/shoes/src/protocol/http_handler.rs' ':(top)crates/shoes/src/protocol/http_handler' \
    ':(top)crates/shoes/src/protocol/naiveproxy' ':(top)crates/shoes/src/protocol/anytls' \
    ':(top)crates/shoes/src/transport/quic_client' ':(top)crates/shoes/src/runtime/network_tasks.rs' \
    ':(top)crates/shoes/tests/fixtures/gecko-vectors.json' ':(top)vendor/quinn' \
    ':(top)crates/shoes/src/config/types/quic_client.rs' ':(top)vendor/quinn-proto' \
    ':(top)crates/shoes/src/transport/async_stream.rs' ':(top)crates/shoes/src/network/dial_options.rs' \
    ':(top)crates/shoes/src/config/lower.rs' ':(top)crates/shoes/src/config/validate.rs' \
    ':(top)crates/shoes/src/config/types/client.rs' ':(top)crates/shoes/src/transport/stream_reader.rs' \
    ':(top)crates/shoes/src/transport/crypto/crypto_tls_stream.rs' ':(top)crates/aerobox-primitives/src/digest.rs' \
    ':(top)crates/shoes/src/transport/websocket' ':(top)vendor/h2' \
    ':(top)crates/shoes/src/transport/tls_client_handler.rs' ':(top)crates/shoes/src/protocol/reality' \
    ':(top)Cargo.toml' ':(top)Cargo.lock' \
    rust/crates/aerobox-android/Cargo.toml \
    rust/.cargo ':(top)rust-toolchain.toml' scripts/ci; then
  run_http2=0
fi
printf 'AEROBOX_TEST_HTTP2=%s\n' "$run_http2" >> "$GITHUB_ENV"
printf 'Focused HTTP2 checks: %s\n' "$run_http2"
