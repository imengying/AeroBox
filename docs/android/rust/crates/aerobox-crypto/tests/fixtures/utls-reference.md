> 源码目录：[android/rust/crates/aerobox-crypto/tests/fixtures/utls-reference](../../../../../../../android/rust/crates/aerobox-crypto/tests/fixtures/utls-reference)。文中的命令以该目录为准。

# Fixed uTLS ClientHello reference

This is an independent Go test tool. It is never compiled or linked into the
AeroBox application. `go.mod` pins `github.com/refraction-networking/utls v1.8.3-0.20261108164504-a13c59ffe98b`
with `go.sum`, matching Xray 26.11.9.
There is no absolute filesystem replacement or dependency on a local checkout.

Run from this directory with Go 1.27 and Python 3:

```sh
CGO_ENABLED=0 GOMAXPROCS=2 go run -mod=readonly . > captures.json
python3 normalize.py captures.json > normalized-captures.json
CGO_ENABLED=0 GOMAXPROCS=2 go run -mod=readonly . negotiate > negotiation.json
```

`captures.json` contains 16 configuration cases for each of Android 11 OkHttp
and Chrome 155. The fake socket captures the actual first record written by
uTLS and then returns EOF: **this proves wire construction, not a successful
server handshake**. The small ALPN wrapper reproduces sing-box v1.14.7's rule
of replacing an existing ALPN extension and filtering ALPS to that offer,
including removal when no protocol overlaps. The tool is
otherwise directly using the pinned uTLS library, not importing all sing-box.

`normalized-captures.json` removes random session IDs, client randoms, key share
bytes and ECH ciphertext. It preserves cipher/extension order, field lengths,
GREASE relationships, and the relationship between hybrid and standalone
X25519 public keys. Chrome's middle extension order and GREASE ECH length are
random by design, so this file is one permitted sample, not a fixed byte string
to compare without normalization rules. Android's `random_and_session_id_zeroed_hex`
is a complete deterministic record for each captured configuration.

`negotiation.json` has 16 **completed** in-memory client/server handshakes and
four-byte echo exchanges with Go's standard TLS server. They demonstrate
Android TLS 1.0/1.1/1.2, overridden min/max/cipher/group settings, client
certificate authentication, and lack of resumption despite an explicit cache.
The public certificate fixtures in the parent directory are used with a fixed
2030 verification time; `AEROBOX_CRYPTO_FIXTURES` can override that directory.
No deployed credentials or signing keys are needed.

The ECH capture cases use a fixed test-only X25519 key to encode an ECHConfigList. Android 11 remains historical comparison data only; it does not enable that browser profile in AeroBox. Ordinary TLS version support is tested separately.

Provenance: wire captures regenerated on 2026-12-03 from the pinned published module with the [sing-box ALPN/ALPS fix](https://github.com/SagerNet/sing-box/commit/ac752224f6cadb4c5bf363ea20e279e8931d2c19). Chrome155 includes signature GREASE, ML-DSA signature schemes and the trust_anchors extension. The Rust layout is compared against this capture with random fields normalized. ML-DSA certificate chains and CertificateVerify handshakes are separately checked by `tests/tls-options/tests/mldsa_chain.rs`, using independently generated Go PKI fixtures and OpenSSL TLS peers. The current matrix performs 22 ordinary TLS / Chrome connections across nine chain variants. Capture data alone does not prove negotiation support.
