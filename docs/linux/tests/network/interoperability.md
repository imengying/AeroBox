> 源码目录：[linux/tests/network](../../../../linux/tests/network)。文中的构建命令和源码相对路径以该目录为准。

# Test Suites

Tests are grouped by runtime prerequisites, not just protocol. Nested network targets are explicitly registered in `linux/Cargo.toml`.
Register new targets there, and add case modules to their target's `.rs` file.
An unreferenced file under `tests/network/cases/` is not compiled or run.

## Local Checks

Run from the repository's `linux/` directory. Limit Rust build concurrency on small machines:

```sh
export CARGO_BUILD_JOBS=1
cargo test --locked -- --test-threads=1
cargo test --locked --features network-fixtures --test network_process_contract -- --test-threads=1
cargo fmt --package aerobox-for-linux --check
cargo clippy --all-targets --all-features --locked -- -D warnings
```

Library tests cover protocol parsers and adapters, authentication, routing and
configuration, resource limits, deterministic backpressure, and rootless TUN and
WireGuard paths. Binary and process-contract tests cover startup, validation,
signals, reload rejection, listener replacement, and cleanup. The `network-fixtures` feature enables the development process driver.
The application has no mobile FFI entry point or independent core executable.

Clippy's `--all-features` compiles optional tests but does not execute them.
Likewise, a filtered `cargo test` command that matches zero tests succeeds; check
the reported test count when renaming modules or changing CI filters.
The nonzero-test guard checks the aggregate output. Independently required
targets or filters need separate guarded invocations so one cannot mask another.

Tests that relaunch themselves should use `aerobox_test_support::isolated::run_isolated`,
which requires exactly one passing child test, not just exit status zero. Custom
namespace or environment launchers can use `assert_one_test_passed` on their
captured output. Empty-filter and failed-child regressions exercise the guard.

`test_local_server` and `test_local_server_streaming` reject HTTP error responses. Use
`test_http_with_options` for intentional error-status assertions, and
`test_local_server_streaming_verified` for bulk-transfer correctness rather than
the output-discarding throughput helper.
The curl POST helper kills and reaps its child on stdin write/flush failure;
the Linux regression uses an isolated fake curl and verifies both `BrokenPipe`
and cleanup. Dropping a pending curl request now requests termination of its direct
child through Tokio's process ownership. Cancellation tests cover output waiting
and a POST body larger than the measured stdin pipe capacity. Reaping after
cancellation is best effort, not a synchronous barrier; override scripts must
`exec` their payload rather than leave descendants outside that ownership.

The optional [pinned AnyTLS reference peer](fixtures/anytls-peer.md)
can run the ignored TCP/UoT pooling test. UoT packets are decoded by
the reference library and delivered to a real loopback UDP endpoint, which checks
message boundaries and transforms replies. This prevents a symmetric framing bug
from passing through a byte-stream echo. Ordinary library runs do not require Go
or an external peer binary.

The shared VLESS/connected-UoT message adapter has focused tests under
`src/net/vless/vless_message_stream/tests.rs`: split headers/bodies, truncated EOF,
coalesced messages, small output-buffer retries, maximum/rejected frame sizes,
and cancellation under backpressure followed by shutdown flushing. Run them with:

```sh
cargo test --locked --lib vless::vless_message_stream::tests::
```

## Integration Targets

| Target | Feature | Prerequisites and scope |
| --- | --- | --- |
| `network_integration` | `integration-tests` | Local endpoints, AeroBox fixture subprocesses, and sing-box for peer cases. Includes TCP/UDP protocols, chaining, sniffing, Fake DNS, resource lifecycle, and userspace WireGuard. |
| `network_process_contract` | `network-fixtures` | AeroBox fixture subprocesses; Unix-only cases exercise signals and filesystem reloads. |
| `network_rule_allocation` | None | Local rule compilation and allocation limits. |
| `network_retention_allocation` | None | Isolated requested-heap retention across failed compilation, generation replacement, retained owners, and final destruction. |
| `network_matcher_invariants` | None | Fixed-seed port-range membership against a linear oracle, including Boolean composition and boundary cases. |
| `network_rule_properties` | None | Bounded deterministic rule parser mutations and cross-format properties; no peers or network. |
| `network_optional_peer` | `optional-peer-tests` | sing-box, Mihomo, Xray, shadowsocks-rust, and Naive Caddy as required by each case. Includes carrier sharing and idle reuse. |
| `network_xhttp_interop` | `integration-tests` | Local-only filters or pinned Xray and Mihomo; see [XHTTP.md](XHTTP.md). |
| `network_ws_early_data` | `integration-tests` | Local WS/WSS TCP/UDP, split prefixes, automatic standard-header reception with omitted/zero server limits, remaining VLESS carrier mismatches, and SOCKS chaining. `optional-peer-tests` also runs sing-box, Xray, and Mihomo in both directions and against default fixture servers, with plaintext carrier captures. These targets are opt-in; the root workflows define the selected CI coverage. |
| `network_reality_interop` | `optional-peer-tests` | Pinned Xray and local TLS camouflage endpoints. |
| `network_vless_encryption_interop` | `optional-peer-tests` | Pinned Xray, Mihomo, and sing-box; see the [fixture guide](fixtures/vless_encryption.md). |
| `network_external_network` | `external-network-tests` | Internet access and sing-box for DNS, external REALITY, and proxy cases. |
| `network_privileged` | `privileged-tests` | Select a case explicitly. Kernel TUN needs Linux, `/dev/net/tun`, `ip`, IPv6 loopback, and passwordless sudo. Kernel WireGuard also needs `wg` and namespace tools. Native Naive cases have separate binary, libcronet, and CA prerequisites. |
| `network_stress` | `stress-tests` | Sustained traffic and benchmarks. All 35 two-GiB throughput cases are ignored by default; select one explicitly with `--ignored --exact --nocapture` and prepare its peer or TUN prerequisites. |

Examples:

```sh
# Local relay contract, without an external peer binary.
cargo test --locked --features integration-tests --test network_integration plain_tcp_relay:: -- --test-threads=1

# The full local-protocol suite also requires sing-box.
AEROBOX_TEST_SING_BOX_BIN=/absolute/path/to/sing-box \
  cargo test --locked --features integration-tests --test network_integration -- --test-threads=1

# Includes same-name device replacement and active-flow teardown.
cargo test --locked --features privileged-tests --test network_privileged tun_kernel:: -- --test-threads=1

# SS2022 client identity headers: Xray, shadowsocks-rust, and sing-box UoT.
AEROBOX_TEST_XRAY_BIN=/absolute/path/to/xray \
AEROBOX_TEST_SSSERVER_BIN=/absolute/path/to/ssserver \
AEROBOX_TEST_SING_BOX_BIN=/absolute/path/to/sing-box \
  cargo test --locked --features optional-peer-tests --test network_optional_peer \
    shadowsocks_identity:: -- --test-threads=1
```

Use absolute peer paths to avoid accidentally testing a different installed
version. Most fixtures accept `AEROBOX_TEST_SING_BOX_BIN`, `AEROBOX_TEST_MIHOMO_BIN`,
`AEROBOX_TEST_XRAY_BIN`, `AEROBOX_TEST_SSSERVER_BIN`, or `AEROBOX_TEST_NAIVE_CADDY_BIN`.
The dedicated VLESS/REALITY fixtures additionally use `XRAY_BINARY` and
`MIHOMO_BINARY`; their fixture guide and workflow specify the exact pins.
Requested but unavailable peers should fail, not silently skip.

The WebSocket early-data suite requires sing-box 1.14.3 or newer because older
clients discard bytes read ahead during the HTTP upgrade. The original fixture references sing-box 1.14.3 and Mihomo 1.19.31: all three client
carriers, standard-header server reception, and default fixture server reception.

Run the focused early-data, framing, configuration-validation, and factory tests with:

```sh
cargo test --locked --lib -- websocket:: config::validate::tests::websocket_early_data_
```

These cover parser boundaries, explicit limits above the automatic cap,
routing before decoding, and independently
scheduled reader/writer success, failure, cancellation, and timeout paths.
Plaintext integration captures compare the exact AeroBox VLESS first-flight prefix,
including its configured split point. Peer captures allow different write batching.
WSS cases verify end-to-end delivery, not decrypted carrier contents.

The oversized AnyTLS padding test pins sing-box 1.15.0-alpha.13 through
`AEROBOX_TEST_ANYTLS_SING_BOX_BIN`; locally it falls back to the normal sing-box
selection. The 1.14 releases require authentication padding to fit in their first
read and cannot handle this fixture's 40,000-byte auth padding. Other sing-box
peer tests retain their existing pins.

The SS2022 identity tests use Xray 26.10.31, shadowsocks-rust `ssserver` 1.25.0,
and sing-box 1.14.1 with multi-user Shadowsocks and SagerNet UoT. They cover
both AES key sizes, concurrent users, ordered relays, wrong/missing/reordered
identity rejection, large bidirectional transfers, half-close, server-first data,
and TCP/UoT behind an HTTP proxy hop. Explicit runs need all three peers for this suite;
`ssserver` uses `AEROBOX_TEST_SSSERVER_BIN` locally.
Xray and shadowsocks-rust must return the complete payload after client upload
EOF. sing-box uses reply-first exchanges: the pinned build truncates replies
after early upload EOF even with a single-key SS2022 configuration. All three
peers must deliver server-first data and clean EOF after the acknowledged exchange.

## Bounded Rule Properties

`network_rule_properties` is explicitly registered in `linux/Cargo.toml`. It uses
the public `load_source` and compiler budget APIs without exposing private
protocol parsers or adding dependencies. Three existing JSON/SRS/text fixtures
seed 288 deterministic truncation/bit-flip/insertion/trailing-byte mutations.
Each is loaded twice with a fresh compiler to compare rejection or predicate
results; untouched seeds must parse successfully. The fixed seed is
`0x726c7365745f3234`; failures identify format, case and bytes. Retain a minimal
reproducer, not a growing generated corpus.

Inputs are capped at 4 KiB. Each mutation has a 72 MiB accounting budget (the
existing regex compiler conservatively reserves 64 MiB even for small patterns).
A separate 2 MiB compressed expansion must hit a 4 MiB accounting budget before
full inflation; generated exact-domain rules compare the shared JSON/text subset
with normalized queries and Mihomo's pattern case/trailing-dot normalization.
Sing-box's intentionally different uppercase-literal behavior is not treated as
a cross-format equivalence. Existing allocator regressions remain authoritative for actual peak
allocations; accounting budgets are not RSS guarantees. To bound an already-built test executable, use `timeout --kill-after=5s 30s TEST_BINARY
--test-threads=1`. No unbounded randomized runner or stress workload is enabled.

Follow-ups: MRS/DAT, YAML aliases/depth, DNS/HTTP/TLS framing and protocol state
machines need their own small seeds, decompression/window caps and cancellation
properties. Broader differential cases must only compare intentionally shared
semantics with pinned peers and preserve fixture licensing. No new peer or
libFuzzer toolchain is required for this first surface.

## AeroBox checks

The application maintains its Linux checks in the repository-root
`.github/workflows/linux-*.yml` workflows and
[`tools/xtask`](../../../../linux/tools/xtask). See the
[development guide](../../development.md) for the selected protocol,
application, Wayland and independent-peer checks. Upstream mobile, cross-target,
Docker and standalone release workflows are not included.
