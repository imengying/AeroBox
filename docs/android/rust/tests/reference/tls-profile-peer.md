> 源码目录：[android/rust/tests/reference/tls-profile-peer](../../../../../android/rust/tests/reference/tls-profile-peer)。文中的命令以该目录为准。

# Independent TLS profile test peer

This Go reference server is a test tool only. It is never linked into the app or Rust kernel. It uses independent Go cryptographic primitives for bounded TLS 1.3 handshakes, authenticated transcripts, real key exchanges, optional Brotli/zlib certificate compression, ALPN/ALPS, record size limits, fixture client authentication, tickets and early-data acceptance/rejection. It has no production ticket management, general client PKI or ECH server implementation.

```sh
CGO_ENABLED=0 go test -mod=readonly -count=1 .
CGO_ENABLED=0 go run -mod=readonly . -selftest > selftest.json
CGO_ENABLED=0 go build -mod=readonly -trimpath -o /tmp/aerobox-tls-profile-peer .
/tmp/aerobox-tls-profile-peer -fixtures ../../../crates/aerobox-crypto/tests/fixtures
```

The self-test uses standard Go TLS and fixed Chrome155 from `github.com/refraction-networking/utls v1.8.3-0.20261108164504-a13c59ffe98b`, matching the Linux reference. Twenty cases cover full authenticated echo and close_notify, hybrid/P256/P384/cookie retries, ALPS/compression/SCT, and malformed handshakes. Separate Go tests check resumption plus HRR with an explicitly added PSK extension. The application Chrome policy disables resumption; the PSK cases validate the underlying TLS implementation.

The server prints a localhost port as JSON, authenticates the handshake, echoes application data and exchanges close_notify. `-tickets`, `-early=accept|reject`, `-rotate-server-settings`, `-mutual` and the hex settings arguments select targeted protocol scenarios. Malformed-message flags exercise rejection rather than weakening normal verification. Public test certificates use a fixed verification time in 2030.

REALITY modes independently verify ClientHello metadata, certificate HMAC and Ed25519 CertificateVerify. `-reality-browser` checks the current Chrome155 hybrid/X25519 share layout. Old vendor-specific layouts and randomized REALITY generators have been removed. The remaining explicit duplex-exchange option is a generic test protocol for exporter, record-limit and data-transfer tests; its historical CLI spelling does not enable an additional browser profile.

Set `AEROBOX_TLS_PROFILE_PEER` to the freshly built executable when running the corresponding ignored Rust tests. A Go self-test validates the reference itself; it does not prove that the current Rust client or Android device passed those cases.

Protocol sources: [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446.html), [RFC 8879](https://www.rfc-editor.org/rfc/rfc8879.html), and the [ALPS draft](https://datatracker.ietf.org/doc/html/draft-vvv-tls-alps-01). The ALPS payload is opaque here; this server does not validate HTTP/2 behavior.
