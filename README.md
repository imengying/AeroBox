# AeroBox

个人使用的多平台网络代理项目。Android 客户端、Linux 桌面客户端和独立节点服务端共享 Rust 网络核心。Android 界面使用 Kotlin 和 Jetpack Compose，Linux 界面使用 Slint。

## 支持的协议

| 平台 | 协议 |
| --- | --- |
| Android / Linux | Shadowsocks / SS2022、VMess、VLESS、Trojan、AnyTLS、Hysteria 2、TUIC、Tsubasa、Naive、SOCKS5、HTTP |
| 服务端 | VLESS（TLS / REALITY / Vision / Encryption）、Shadowsocks 2022、Tsubasa |

## 构建

在仓库根目录执行对应命令。Rust 工具链版本见 [rust-toolchain.toml](rust-toolchain.toml)。

| 目标 | 构建命令 | 产物 |
| --- | --- | --- |
| Android | `android/gradlew -p android :app:assembleRelease` | `android/app/build/outputs/apk/release/` |
| Linux | `cargo build --locked -p aerobox-for-linux --release` | `target/release/AeroBox` |
| 服务端 | `cargo build --locked -p aerobox-server --release` | `target/release/aerobox-server` |

## Tsubasa 服务端配置

服务端使用 sing-box 风格的 JSON，监听器放在 `inbounds` 数组中。VLESS 和 Shadowsocks 2022 的字段见[配置示例](server/config.example.json)。以下步骤只启用 Tsubasa。

### 1. 准备配置文件

将 `aerobox-server` 和 [tsubasa.example.json](server/tsubasa.example.json) 放在同一目录，执行以下命令生成密码。

```sh
umask 077
cp tsubasa.example.json config.json
./aerobox-server generate tsubasa-password
```

把生成的密码填入 `config.json` 的 `password` 字段，留空无法启动。示例默认只监听本机。需要从其他设备连接时，将 `listen` 改为服务端网卡的 IP，并放行 UDP 8444。

```json
{
  "log": { "level": "error" },
  "inbounds": [
    {
      "type": "tsubasa",
      "tag": "tsubasa-udp",
      "listen": "127.0.0.1",
      "listen_port": 8444,
      "password": ""
    }
  ]
}
```

### 2. 检查并启动

```sh
./aerobox-server check -c config.json
./aerobox-server run -c config.json
```

客户端选择 Tsubasa，填写客户端可访问的服务器地址、端口 `8444` 和相同密码。`check` 只校验配置，启动时才会绑定端口。

### 3. 按需调整入站

| 字段 | 用法 |
| --- | --- |
| `users` | 多用户时可删除入站的 `password`，改用 `"users": [{"name": "phone", "password": "<独立密码>"}]`。每个用户使用不同密码。 |
| `listen_ports` | 例如 `[8445]`，表示在主端口之外再监听 UDP 8445。放行附加端口后，将客户端 `paths` 设为 `2`。主端口和附加端口去重后最多 64 个。 |
| `fec` | 前向纠错，默认关闭。 |
| `pq` | 后量子握手支持，默认开启。 |
| `max_rate` | 可选的发送速率上限。`"100M"` 表示 100 Mbit/s，`"10MB"` 表示 10 MB/s。 |

`paths`、`also`、`look`、`obfs` 和 `obfs_mode` 在客户端设置。

## 开发验证

```sh
cargo test --locked -p aerobox-config -p aerobox-subscription -p aerobox-server
cargo test --locked -p shoes --lib tsubasa::
android/gradlew -p android :app:testDebugUnitTest
```

Linux 协议测试会自动构建 Tsubasa 的 Go 参考程序，在本机回环地址上验证 Rust 和 Go 两个方向的 TCP、UDP 收发和多客户端并发。参考程序使用 `crates/shoes/tests/fixtures/tsubasa-peer/go.mod` 锁定的上游版本，仅供测试，不随应用发布。常规 `cargo test` 跳过 Go 用例。安装 Go 1.27.5 后，可在仓库根目录运行 `tools/test-protocols.sh` 验证各协议，也可单独运行 Tsubasa 互测。

```sh
tools/test-protocols.sh --tsubasa
```
