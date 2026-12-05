> 源码目录：[android/rust/crates/aerobox-crypto/validation/reality](../../../../../../android/rust/crates/aerobox-crypto/validation/reality)。文中的构建命令和源码相对路径以该目录为准。

# Production REALITY authentication validation

Compiles the kernel's actual authentication, certificate verification, ML-DSA,
and RustCrypto key-exchange modules. A minimal configuration/time bridge avoids
rebuilding the whole kernel while testing these modules independently.
From the repository root, enter the Android project before running:

```sh
cd android
AEROBOX_TLS_PROFILE_PEER="$PWD/rust/target/reference-peers/tls-profile" \
  CARGO_TARGET_DIR="$PWD/rust/crates/aerobox-crypto/target" \
  python3 rust/scripts/run-bounded-build.py -- cargo test --offline --locked \
  --manifest-path rust/crates/aerobox-crypto/validation/reality/Cargo.toml --test interop -- --test-threads=1
```

The Go reference at `rust/tests/reference/tls-profile-peer` independently authenticates
metadata and checks the browser wrapper's standalone X25519 shape. Tests also
exercise generic independent hybrid/X25519 shares and reject invalid HMAC,
signatures, short IDs, Finished, and retries. It is never a product dependency.
