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

if [ "$mode" = --crypto ] || [ "$mode" = --unit ]; then
    cargo test --locked -p aerobox-crypto -- --test-threads=1
    [ "$mode" = --unit ] || exit 0
    cargo test --locked -p shoes --lib
    exit 0
fi
if [ "$mode" = --ktls ]; then
    # Explicit environment test: Linux 6.14+ with kTLS and cipher modules.
    # Keep failures fatal when requested; ordinary CI does not assume support.
    cargo test --locked -p shoes --lib crypto::ktls::tests:: \
        -- --ignored --nocapture --test-threads=1
    exit 0
fi

test_output=$CARGO_TARGET_DIR/protocol-peers
mkdir -p "$test_output"

build_peer() {
    name=$1
    shift
    CGO_ENABLED=0 go -C "crates/shoes/tests/fixtures/$name-peer" \
        build -mod=readonly -trimpath "$@" -o "$test_output/$name-peer" .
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
build_peer mux -tags debug
export AEROBOX_MUX_PEER="$test_output/mux-peer"
export AEROBOX_VMESS_PEER="$test_output/vmess-peer"
export AEROBOX_OBFS_PEER="$test_output/obfs-peer"
export AEROBOX_TUIC_PEER="$test_output/tuic-peer"
export AEROBOX_ECH_PEER="$test_output/ech-peer"
export AEROBOX_TLS_PROFILE_PEER="$test_output/tls-profile-peer"
export AEROBOX_NAIVE_PEER="$test_output/naive-peer"
cargo xtask tls12-peer
export AEROBOX_TLS12_RENEGOTIATION_PEER="$test_output/tls12-renegotiation-peer"
(cd crates/aerobox-crypto/tests/fixtures/cbc-peer &&
    CGO_ENABLED=0 go build -trimpath -o "$test_output/cbc-peer" main.go)
export AEROBOX_CBC_PEER="$test_output/cbc-peer"
(cd crates/shoes/tests/fixtures/tls-fragment-peer &&
    CGO_ENABLED=0 go build -trimpath -o "$test_output/tls-fragment-peer" main.go)
export AEROBOX_TLS_FRAGMENT_PEER="$test_output/tls-fragment-peer"
cargo test --locked -p aerobox-crypto \
    --test alps_interop --test cbc_interop --test chrome155_ech \
    --test chrome155_layout --test chrome155_tls12 --test tls12_renegotiation \
    -- --ignored --test-threads=1
cargo test --locked -p shoes --lib -- \
    naive_http2_and_http3_with_independent_go_peer naive_http3_advertises_independent_windows_to_go_peer \
    all_mux_protocols_exchange_tcp_and_udp_with_go_sing_mux h2mux::brutal::interop_tests \
    reality::browser_interop crypto::stream_interop vmess::interop_tests tsubasa::interop_tests ss_plugin:: quic_client::tuic_uot_tests \
    quic_client::early_tests ech:: tls_fragment:: tcp::socket_connector_impl::early_tests rustls_config_util::browser:: \
    --ignored --nocapture --test-threads=1
# P-384 forces HelloRetryRequest for the default and both browser profiles.
AEROBOX_ECH_CURVE=24 AEROBOX_ECH_TICKETS=1 \
    cargo test --locked -p shoes --lib \
    ech::tests::interop::tcp_and_quic_ech_accept_rotation_rejection_and_public_auth_with_go \
    -- --ignored --nocapture
if [ "${AEROBOX_TEST_KTLS_REKEY:-0}" = 1 ]; then
    # Requires Linux 6.14+ with TLS and the tested cipher modules enabled.
    cargo test --locked -p shoes --lib \
        crypto::ktls::tests::linux_tls13_key_updates -- --ignored --nocapture
fi
cargo test --locked -p aerobox-for-linux --test ss_plugin_interop --test naive_interop -- --ignored --nocapture
if [ -n "${AEROBOX_TEST_PEER:-}" ]; then
    SHOES_TEST_SING_BOX_BIN="$AEROBOX_TEST_PEER" \
    cargo test --locked -p shoes --features optional-peer-tests --lib \
        quic_client::interop:: -- --nocapture --test-threads=1
    cargo test --locked -p shoes --lib \
        network::dns::recovery_tests::proxy::recursive_doh_over_reality_with_and_without_vision_uses_inner_tls \
        -- --ignored --exact --nocapture
    cargo test --locked -p aerobox-for-linux --test interop -- --ignored --nocapture --test-threads=1 \
        --skip xhttp_subscriptions
fi
if [ -n "${AEROBOX_TEST_XRAY:-}" ]; then
    cargo test --locked -p aerobox-for-linux --test interop xhttp_subscriptions -- --ignored --nocapture
fi
