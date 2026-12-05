> 对应源码：[linux](../../../linux)。本目录保存来源及许可记录；`licenses/` 指本文档目录下的许可附件。

# AeroBox networking source provenance

Upstream: https://github.com/cfal/shoes
Revision: 7680938b96a245a21d9e481ad009205b956e4436 (2026-11-16)
Archive: https://codeload.github.com/cfal/shoes/tar.gz/7680938b96a245a21d9e481ad009205b956e4436
License: MIT; upstream LICENSE retained in this directory.

The maintained source is now in `src/net`, part of the main AeroBox Cargo package.
Protocol tests, peers and sample configurations are in `tests/network`.
The old independent Cargo package, binary, version and mobile FFI entry points
have been removed. A feature-gated protocol driver exists only for development tests.
It includes the native core work developed for AeroBox; no external proxy process
is launched. Native crypto backends use explicit AeroBox RustCrypto
providers and local patches for rustls, Quinn, rcgen, BLAKE3 and related crates.
The upstream license and notices are retained.

Upstream Docker/cross-compilation, standalone release and JavaScript benchmark
drivers are omitted. AeroBox uses `cargo xtask` for its own development and
packaging; protocol fixtures and the Rust benchmark assertions remain in-tree.

AeroBox additions include the embedded lifecycle controller, platform socket
protection/DNS integration, Android borrowed TUN support, strict configuration
conversion, native Shadowsocks/SOCKS UDP, UoT v1/v2, Android stream transports,
SMUX/YAMUX/H2MUX client pooling, Naive HTTP/3, negotiated HY2 bandwidth,
and conditional DNS routing. Linux integration also includes app-owned network
state, native Trojan UDP, VMess/VLESS packet encoding, per-node UDP restrictions,
node admission validation, connection deadlines, configurable TCP/H2 keepalive,
domain-aware DNS rule matching, AEAD-only VMess authentication and bounded
response parsing, and embedded network recovery. Legacy VMess authentication
and CFB payload encryption have been removed. These changes are
tracked by the parent repository.

Protocol support and parameter limitations are documented in
[the application protocol guide](../protocols.md). Test-only reference
peers are separate programs and are not runtime dependencies.
