# AeroBox

个人使用的多平台纯 Rust 网络代理项目，包含 Android 客户端、Linux 桌面客户端与独立节点服务端。

## 协议

- **客户端（Android / Linux）**：Shadowsocks / SS2022、VMess、VLESS（TLS / REALITY / Vision / Encryption）、Trojan、AnyTLS、Hysteria 2、TUIC、Tsubasa、Naive、SOCKS5、HTTP。
- **服务端（`aerobox-server`）**：VLESS（TLS / REALITY / Vision / Encryption）、Shadowsocks 2022、Tsubasa。

## 构建

- Android：`android/gradlew -p android :app:assembleRelease`（原生库在 `android/rust/crates/aerobox-android`）
- Linux：`cargo build --manifest-path linux/Cargo.toml --release`
- 服务端：`cargo build --manifest-path server/Cargo.toml --release`
