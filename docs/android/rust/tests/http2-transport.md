> 源码目录：[android/rust/tests/http2-transport](../../../../android/rust/tests/http2-transport)。文中的构建命令和源码相对路径以该目录为准。

# Focused transport regression checks

This host crate compiles production HTTP/2 sessions, HTTP CONNECT clients, stream
transports, AnyTLS sessions/pools, Naive HTTP/2 framing, and Hysteria 2 congestion
controllers and obfuscation sockets directly. It checks PING timeouts, idle
detection, ALPN fallback, repeated headers, AnyTLS metadata/reuse, and Hysteria
loss compensation and hopping bounds. HTTP and AnyTLS checks use independent
local wire peers. Gecko uses captured sing-quic wire vectors, actual UDP sockets,
and the production hopping/network-task owners to check fragmentation, reordered
reassembly, GRO, bounded queues, MTU overhead and socket retirement. Its Quinn
dependency enables UDP runtime support without compiling the TLS engine.
Small adapters provide unrelated runtime types; no protocol implementation is
copied here.

From the repository root, enter the Android project and use the shared build limit:

```sh
cd android
python3 rust/scripts/run-bounded-build.py -- cargo +1.100.0 test --locked \
  --manifest-path rust/tests/http2-transport/Cargo.toml
```

Full WebSocket upgrade assertions remain in the runtime's existing
`websocket/early_tests.rs` tests. The Kotlin-to-native configuration contract runs
through `scripts/ci/run-regression-tests.sh`; set `AEROBOX_TEST_HTTP2=1` to also
run this suite. See [field support](../../field-support.md) for scope.
