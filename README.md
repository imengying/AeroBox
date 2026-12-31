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

## 服务端配置

[完整示例](server/config.example.json) 在一个 JSON 文件中同时启用三个入站。只需要一种协议时，保留 `inbounds` 数组中对应的对象即可。下面的命令假设已将 `aerobox-server` 放入 `PATH`，本地构建也可以直接使用 `./target/release/aerobox-server`。

### 准备配置并启动

1. 复制示例，生成所需的凭据。每条生成命令都将结果输出到终端，需手动替换配置中的占位符。

   ```sh
   umask 077
   cp server/config.example.json config.json
   aerobox-server generate uuid
   aerobox-server generate ss2022-128
   aerobox-server generate tsubasa-password
   ```

2. 修改 `config.json`。示例默认只监听 `127.0.0.1`。需要其他设备连接时，将相应的 `listen` 改为服务器网卡的 IP，并放行对应的 TCP 或 UDP 端口。保留 VLESS 示例时还需准备 TLS 证书和私钥。
3. 先检查配置，再启动服务。检查命令不会绑定端口，端口是否已被其他进程占用以启动结果为准。

   ```sh
   aerobox-server check -c config.json
   aerobox-server run -c config.json
   ```

配置文件至少需要一个入站。每个入站的 `listen_port` 取值为 1–65535，`tag` 可省略，填写时必须非空且唯一。以下各节的 JSON 都是 `inbounds` 数组中的单个对象。

### VLESS

示例使用 TCP 8443、TLS 和 Vision。将 `<UUID>` 替换为 `generate uuid` 的结果。证书和私钥的相对路径以配置文件所在目录为准。

```json
{
  "type": "vless",
  "tag": "vless-vision",
  "listen": "127.0.0.1",
  "listen_port": 8443,
  "users": [
    { "name": "phone", "uuid": "<UUID>", "flow": "xtls-rprx-vision" }
  ],
  "tls": {
    "enabled": true,
    "certificate_path": "fullchain.pem",
    "key_path": "privkey.pem"
  }
}
```

- 客户端填写相同的 UUID 和 `flow`，启用 TLS，服务器名称填写证书对应的域名。多个用户共用一个入站时，所有用户的 `flow` 必须一致。不使用 Vision 时，省略所有用户的 `flow`。
- Vision 需要启用 TLS 或配置 VLESS Encryption。运行 `aerobox-server generate vless-encryption` 后，将 `decryption` 放在服务端入站中，与 `users` 同级，将 `encryption` 填入客户端。
- 使用 REALITY 时，运行 `aerobox-server generate reality-keypair`。在 `tls` 中启用 `reality`，配置 `private_key`、`short_id` 和 `handshake`（含 `server`、`server_port`），移除证书、私钥文件和 `alpn` 字段。客户端使用对应的公钥和短 ID。短 ID 为偶数位十六进制字符串，最长 16 位。

### Shadowsocks 2022

示例在 8388 端口同时监听 TCP 和 UDP。客户端的 `method` 和 `password` 与此单用户入站相同。

```json
{
  "type": "shadowsocks",
  "tag": "ss2022",
  "listen": "127.0.0.1",
  "listen_port": 8388,
  "method": "2022-blake3-aes-128-gcm",
  "password": "<服务端 Base64 密钥>"
}
```

| `method` | 生成密钥 | 多用户 |
| --- | --- | --- |
| `2022-blake3-aes-128-gcm` | `aerobox-server generate ss2022-128` | 支持 |
| `2022-blake3-aes-256-gcm` | `aerobox-server generate ss2022-256` | 支持 |
| `2022-blake3-chacha20-poly1305` | `aerobox-server generate ss2022-256` | 不支持 |

只需一种传输时，将 `network` 设为 `"tcp"` 或 `"udp"`。使用 AES-GCM 多用户模式时，保留入站的 `password`，添加 `users` 数组，每个用户填写 `name` 和独立生成的同长度 `password`。客户端密码格式为 `服务端密钥:用户密钥`，服务端两个字段各填一个密钥。

### Tsubasa

Tsubasa 使用 UDP。将 `<密码>` 替换为 `aerobox-server generate tsubasa-password` 的结果。下面的示例监听 8444 和 8445 两个 UDP 端口，单端口使用时可省略 `listen_ports`。

```json
{
  "type": "tsubasa",
  "tag": "tsubasa-udp",
  "listen": "127.0.0.1",
  "listen_port": 8444,
  "listen_ports": [8445],
  "password": "<密码>",
  "fec": false,
  "pq": true
}
```

- 客户端填写主端口 8444 和相同密码。需要多路径时，将客户端 `paths` 设为 2。服务端会通告监听端口，主端口和附加端口去重后最多 64 个。客户端的 `also` 可填写同一服务端的其他 IP 或带端口的地址，如 `192.0.2.10,[2001:db8::1]:8445`。
- 服务端至少配置 `password` 或一个 `users` 用户。每个用户都要填写非空的 `name` 和 `password`，所有密码必须互不相同。
- `fec` 控制前向纠错，默认关闭。`pq` 控制后量子握手支持，默认开启。`max_rate` 可省略，`"100M"` 表示 100 Mbit/s，`"10MB"` 表示 10 MB/s。
- 服务端自动识别客户端模式。`look`、`obfs`、`obfs_mode` 和 `paths` 都是客户端字段，写进入站会导致配置检查失败。

## 开发验证

```sh
cargo test --locked -p aerobox-config -p aerobox-subscription -p aerobox-tsubasa -p aerobox-server
android/gradlew -p android :app:testDebugUnitTest
```

Tsubasa 的 Go 互操作测试需要另行构建的 `interopcheck` 辅助程序。常规测试会将这些用例标记为跳过。有可执行文件时，单独运行以下命令。

```sh
TSUBASA_GO_INTEROP_BIN=/path/to/interopcheck cargo test --locked -p aerobox-tsubasa --test go_interop -- --ignored
```
