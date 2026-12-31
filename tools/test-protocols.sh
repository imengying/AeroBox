#!/bin/sh
set -eu

cd "$(dirname "$0")/.."
repo_root=$(pwd)
mode=${1:-interop}
case "$mode" in
    --unit|--crypto|--ktls|--tsubasa|interop) ;;
    *) printf 'Usage: %s [--unit|--crypto|--ktls|--tsubasa]\n' "$0" >&2; exit 2 ;;
esac
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-"$repo_root/target"}
mkdir -p "$CARGO_TARGET_DIR"
export CARGO_TARGET_DIR=$(cd "$CARGO_TARGET_DIR" && pwd)
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0

if [ "$mode" = --crypto ]; then
    cargo test --locked --manifest-path crates/aerobox-crypto/Cargo.toml -- --test-threads=1
    exit 0
fi

run_unit_tests() {
    cargo test --locked --manifest-path crates/aerobox-crypto/Cargo.toml -- --test-threads=1
    cargo test --locked --manifest-path crates/shoes/Cargo.toml --lib -- \
        diagnostics:: control::flows:: copy_bidirectional:: network_tasks:: resolver::tests:: vless::vless_response_stream:: vmess:: tsubasa:: packet_encoding:: xudp::client_stream:: tls_client_handler:: anytls:: ss_plugin:: \
        quic_client::tuic_uot_tests quic_client::hop:: quic_client::hysteria2:: quic_client::gecko:: \
        quic_client::early_tests ech:: tls_fragment:: tcp::fast_open:: dial_options:: crypto:: \
        config:: uuid_util:: client_proxy_chain:: tcp::chain_builder:: http_handler:: xhttp:: \
        dns::builder::tests dns::composite_resolver:: dns::parsed:: dns::routing:: dns::exchange:: dns::keepalive_tests:: dns::recovery_tests:: vless::encryption:: vless::vision_unpad:: vless::vision_stream:: rustls_config_util:: reality:: \
        tcp::socket_connector_impl::tests::configured_quic_handshake_timeout --test-threads=1
}
if [ "$mode" = --unit ]; then
    run_unit_tests
    exit 0
fi
if [ "$mode" = --ktls ]; then
    # Explicit environment test: Linux 6.14+ with kTLS and cipher modules.
    # Keep failures fatal when requested; ordinary CI does not assume support.
    cargo test --locked --manifest-path crates/shoes/Cargo.toml --lib crypto::ktls::tests:: \
        -- --ignored --nocapture --test-threads=1
    exit 0
fi

test_output=$CARGO_TARGET_DIR/protocol-peers
mkdir -p "$test_output"
test_output=$(cd "$test_output" && pwd)

build_peer() {
    CGO_ENABLED=0 GOMAXPROCS=1 go -C "crates/shoes/tests/fixtures/$1-peer" \
        build -mod=readonly -trimpath -p 1 -o "$test_output/$1-peer" .
}

build_peer tsubasa
export AEROBOX_TSUBASA_PEER="$test_output/tsubasa-peer"
if [ "$mode" = --tsubasa ]; then
    cargo test --locked -p shoes --lib tsubasa:: -- --include-ignored --test-threads=2
    exit 0
fi

for peer in vmess obfs tuic ech tls-profile naive; do
    build_peer "$peer"
done
export AEROBOX_VMESS_PEER="$test_output/vmess-peer"
export AEROBOX_OBFS_PEER="$test_output/obfs-peer"
export AEROBOX_TUIC_PEER="$test_output/tuic-peer"
export AEROBOX_ECH_PEER="$test_output/ech-peer"
export AEROBOX_TLS_PROFILE_PEER="$test_output/tls-profile-peer"
export AEROBOX_NAIVE_PEER="$test_output/naive-peer"
cargo xtask tls12-peer
export AEROBOX_TLS12_RENEGOTIATION_PEER="$test_output/tls12-renegotiation-peer"
(cd crates/aerobox-crypto/tests/fixtures/cbc-peer &&
    CGO_ENABLED=0 GOMAXPROCS=1 go build -p 1 -o "$test_output/cbc-peer" main.go)
export AEROBOX_CBC_PEER="$test_output/cbc-peer"
(cd crates/shoes/tests/fixtures/tls-fragment-peer &&
    CGO_ENABLED=0 GOMAXPROCS=1 go build -trimpath -p 1 -o "$test_output/tls-fragment-peer" main.go)
export AEROBOX_TLS_FRAGMENT_PEER="$test_output/tls-fragment-peer"
cargo test --locked --manifest-path crates/aerobox-crypto/Cargo.toml \
    --test alps_interop --test cbc_interop --test chrome155_ech \
    --test chrome155_layout --test chrome155_tls12 --test tls12_renegotiation \
    -- --ignored --test-threads=1
cargo test --locked --manifest-path crates/shoes/Cargo.toml --lib -- \
    reality::browser_interop crypto::stream_interop vmess::interop_tests tsubasa::interop_tests ss_plugin:: quic_client::tuic_uot_tests \
    quic_client::early_tests ech:: tls_fragment:: tcp::socket_connector_impl::early_tests rustls_config_util::browser:: \
    --ignored --nocapture --test-threads=1
# P-384 forces HelloRetryRequest for the default and both browser profiles.
AEROBOX_ECH_CURVE=24 AEROBOX_ECH_TICKETS=1 \
    cargo test --locked --manifest-path crates/shoes/Cargo.toml --lib \
    ech::tests::interop::tcp_and_quic_ech_accept_rotation_rejection_and_public_auth_with_go \
    -- --ignored --nocapture
if [ "${AEROBOX_TEST_KTLS_REKEY:-0}" = 1 ]; then
    # Requires Linux 6.14+ with TLS and the tested cipher modules enabled.
    cargo test --locked --manifest-path crates/shoes/Cargo.toml --lib \
        crypto::ktls::tests::linux_tls13_key_updates -- --ignored --nocapture
fi
cargo test --locked -p aerobox-for-linux --test ss_plugin_interop -- --ignored --nocapture
cargo test --locked -p aerobox-for-linux --test naive_interop -- --ignored --nocapture
if [ -n "${AEROBOX_TEST_PEER:-}" ]; then
    SHOES_TEST_SING_BOX_BIN="$AEROBOX_TEST_PEER" \
    cargo test --locked --manifest-path crates/shoes/Cargo.toml --features optional-peer-tests --lib \
        quic_client::interop:: -- --nocapture --test-threads=1
    cargo test --locked --manifest-path crates/shoes/Cargo.toml --lib \
        network::dns::recovery_tests::proxy::recursive_doh_over_reality_with_and_without_vision_uses_inner_tls \
        -- --ignored --exact --nocapture
    cargo test --locked -p aerobox-for-linux --test interop -- --ignored --nocapture --test-threads=1 \
        --skip xhttp_subscriptions
fi
if [ -n "${AEROBOX_TEST_XRAY:-}" ]; then
    cargo test --locked -p aerobox-for-linux --test interop xhttp_subscriptions -- --ignored --nocapture
fi
