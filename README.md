# AeroBox

[![Android CI](https://github.com/imengying/AeroBox/actions/workflows/android-ci.yml/badge.svg)](https://github.com/imengying/AeroBox/actions/workflows/android-ci.yml) [![Linux CI](https://github.com/imengying/AeroBox/actions/workflows/linux-ci.yml/badge.svg)](https://github.com/imengying/AeroBox/actions/workflows/linux-ci.yml) [![Server CI](https://github.com/imengying/AeroBox/actions/workflows/server-ci.yml/badge.svg)](https://github.com/imengying/AeroBox/actions/workflows/server-ci.yml) [下载 Releases](https://github.com/imengying/AeroBox/releases) · [开发文档](docs/index.md)

AeroBox 包含 Android、Linux 代理客户端和独立的节点服务端。客户端采用 Rust 网络内核与平台原生界面，提供订阅、节点、DNS、规则分流和连接管理。服务端使用 Rust 提供 VLESS 与 Shadowsocks 2022 入站。各端分别构建和验证，通过统一版本发布。

| 平台 | 系统与架构要求 | 界面 | 发布文件 |
| --- | --- | --- | --- |
| Android | Android 12+（API 31），arm64-v8a | Kotlin / Jetpack Compose / Material 3 | `AeroBox-<版本>-arm64-v8a.apk` |
| Linux | Wayland 桌面，Intel 或 AMD x86_64 | Rust / Slint | `AeroBoxForLinux-linux-amd64.tar.gz` |
| 节点服务端 | Linux，amd64 或 arm64，glibc 或 musl | Rust 命令行 | `AeroBoxServer-linux-<架构>-<libc>.tar.gz` |

各端只维护表中列出的原生平台与架构，构建时直接检查目标。共享 Rust 内核服务于 Android 和 Linux，Linux 开发机上的 JNI 测试入口用于验证 Android 平台回调。

当前版本从 `0.1.0` 开始，开发阶段沿 `0.x` 迭代，功能完善后再进入 `1.0.0`。

## 下载

从 [GitHub Releases](https://github.com/imengying/AeroBox/releases) 下载对应平台的安装包。首个统一标签为 `v0.1.0`，发布流程汇总 Android、Linux 桌面和四种节点服务端产物。

日常提交生成的测试产物保留 3 天。Android CI 提供 `aerobox-android-ci-arm64-v8a`，Linux CI 提供 `linux-ci-amd64`，Server CI 提供 `aerobox-server-ci-amd64-glibc`。下载入口位于对应工作流的运行页面。

Android 正式 Release 发布包使用仓库配置的正式签名密钥签名，并随发布附带 `SHA256SUMS` 校验清单；日常 CI 测试产物仍使用临时测试签名，在正式版与 CI 测试版之间切换安装前需先卸载旧版并备份数据。

## 功能与协议

- 订阅导入与更新、节点选择与编辑、延迟测试。
- 全局代理与规则分流、自定义 DNS、IPv6 和 Geo 规则集。
- 连接查看、日志与诊断、设置及订阅备份。
- Android 使用系统 VPN，并支持分应用代理；Linux 支持系统代理与 TUN 虚拟网卡。

客户端支持 Shadowsocks、VMess、VLESS、Trojan、AnyTLS、Hysteria 2、TUIC、Naive、SOCKS5 和 HTTP Proxy。具体传输方式、可编辑字段和验证限制见 [Android 字段支持](docs/android/field-support.md) 与 [Linux 协议与订阅](docs/linux/protocols.md)。

两端浏览器 TLS 指纹统一提供 Chrome 与 Firefox，具体行为见 [TLS 策略](docs/tls-fingerprints.md)。

订阅可导入常见 Clash / Clash.Meta YAML、sing-box outbound JSON 和节点分享链接。导入以节点信息为主，订阅中的分流规则不会直接替换应用规则。订阅和备份含有连接凭据，请妥善保管。

## Android 使用

下载安装 arm64 APK，导入订阅或本地节点，选择节点和路由模式，启动连接并授予系统 VPN 权限。界面与通知固定为简体中文。

### 节点与连接

- 支持订阅手动及自动更新、本地导入、扫码和单节点导入，并可读取部分订阅流量与到期信息。
- 节点列表提供逐项编辑和删除。远程订阅更新会覆盖节点编辑；本地导入可选择已有分组或新建分组。
- 订阅添加或编辑失败时保留输入并显示原因，修正后可直接重试；远程订阅名称可留空自动识别。
- 路由模式包括全局代理、规则分流和直连；可设置分应用代理、自定义 DNS（包括 DNS over TLS / HTTPS）与 IPv6。
- 支持开机自连、系统始终开启 VPN、断线自动重连和通知栏快捷切换。在设置中的「连接详情」查看当前连接，日志页可导出诊断。

Android 还支持 Shadowsocks 2022；节点高级设置包括 AnyTLS 空闲会话池、Hysteria 2 跳跃端口、TUIC / Naive QUIC 拥塞控制、传输层与 TLS 参数。TLS 节点支持跳过证书验证、整证书 SHA-256 和 SPKI 公钥固定校验，Naive 的 HTTPS 与 QUIC 模式均支持这些策略。

Clash 的证书指纹、ClientHello 指纹和客户端证书/私钥分别导入并保留对应字段；整证书固定校验使用 AeroBox 的 `tls.certificate_sha256` 字段。Hysteria 2 带宽按整数 Mbps 存储，带单位的 Clash 带宽会精确换算，无法精确表示的值会报告导入错误。

Android 仅通过系统 VPN 提供代理，不支持 SOCKS/HTTP 入站、局域网代理或 FakeIP；SOCKS/HTTP 出站节点仍可使用。

日志只展示错误与异常退出诊断；正常停止、用户结束应用或权限变化导致的退出不记为错误。

### 备份

可手动备份订阅、节点、设置和自定义规则。恢复时保留现有节点，添加备份中的副本，并按备份恢复设置。备份包含明文凭据。

## Linux 使用

### 安装与更新

安装包适用于 x86_64 Linux 的 Wayland 会话。界面使用 Slint 软件渲染，运行需要 fontconfig、libxkbcommon 和 Wayland。文件选择器使用 XDG Desktop Portal。

```sh
tar -xzf AeroBoxForLinux-linux-amd64.tar.gz
cd AeroBoxForLinux-linux-amd64
./install.sh
```

安装器默认将程序放入 `~/.local/bin/AeroBox`，随后可从应用菜单启动，也可直接运行解压目录中的 `./AeroBox`。成品不需要 Rust 工具链。

更新时重新运行安装器，完全退出旧进程后再启动。`./uninstall.sh` 卸载程序并保留用户数据。自定义位置使用 `PREFIX=/目标目录 ./install.sh`，卸载时使用相同的 `PREFIX`；系统级安装使用 `sudo env PREFIX=/usr/local ./install.sh`。图形界面以普通用户运行。

### 连接与测速

1. 导入订阅链接、文件或节点内容，支持常见 YAML、JSON、Base64 和节点分享链接。
2. 点击订阅卡片切换订阅，点击节点卡片选择节点。每个订阅分别记住所选节点；运行中切换失败会恢复原连接。
3. 在首页选择「规则」或「全局」，点击右下角「启动」。全局使用所选节点；规则按启用的规则分流，未匹配的连接使用所选节点。模式切换会断开旧连接。
4. 节点卡片下方可单独测速，右下角悬浮按钮测试当前订阅，未启动连接时也可测速。连接页可查看和断开连接，设置页提供日志级别与连接诊断。

延迟通过测试网址的 HTTP HEAD 请求测量。支持连接复用时，先完成代理与 HTTPS 握手，再用同一连接的第二次请求计算往返耗时；服务器主动关闭连接时保留首次请求的完整耗时。整个测试受设置中的超时限制，批量测速逐个显示结果。结果反映经节点访问测试网址的延迟，受网址及当时网络状态影响。

首页显示当前节点名称与出口 IP、上传下载、连接数、运行时间及 AeroBox 整体内存。启用 IPv6 后分别显示并更新 IPv4 与 IPv6，点击该卡片重新检测。字体默认跟随桌面，也可设置为 9–18 pt，布局随字体和显示缩放调整。

### 系统代理与虚拟网卡

系统代理适用于 GNOME 及使用 GSettings 代理配置的桌面环境。应用优先通过 `dconf` 批量写入，缺少该命令时通过 `gsettings` 逐项写入。停止时恢复本次修改前的桌面设置，异常退出后在下次启动时恢复。期间手动修改的桌面代理会保留。Brave / Chromium 可使用桌面代理，浏览器扩展或启动参数指定的代理可能覆盖它。HTTP / SOCKS 入口固定为本机 `127.0.0.1:2080`，不提供局域网共享和端口设置。

TUN 使用内部 Rust 网络栈，需要 `/dev/net/tun`、`nftables` 命令及网络管理权限，Arch Linux 可安装 `nftables libcap polkit`。从首页启用虚拟网卡时，缺少权限会弹出桌面授权框；授权后在当前窗口启用虚拟网卡，取消或启用失败时保留原连接与设置。权限辅助进程负责 TUN、路由、防火墙和套接字标记，界面及协议处理以普通权限运行。更新替换程序后，再次启用时会按需授权。

TUN 的路由与防回环由引擎管理，停止时清理。默认网络断开时保留接管并暂停转发，联网后自动重建连接。应用启动时若已有授权，会检查并清理异常退出遗留的网络状态。启用 TUN 时也会检查。关闭主窗口会停止网络运行并恢复桌面代理。

### DNS 与规则

直连 DNS 和远程 DNS 支持 `udp://`、`tcp://`、`tls://`、`https://` 和 `quic://`，例如 `udp://223.5.5.5`、`tls://dns.alidns.com`、`https://cloudflare-dns.com/dns-query`。HTTPS DNS 地址不能包含账号、查询参数或片段。

节点域名使用直连 DNS 解析，远程 DNS 经所选节点查询，命中直连域名规则时使用直连 DNS。直连 DNS 自身使用域名时通过系统解析器引导。IPv6、DNS 缓存、嗅探和私网绕行可在设置中调整；关闭 IPv6 后，接管的 AAAA 查询返回空结果，不查询上游。

内置与 Android 同来源的中国大陆 IP、域名和广告拦截规则。安装包附带初始 SRS 数据，运行时在线更新并缓存，默认每 1440 分钟更新。中国大陆规则默认直连，广告拦截默认关闭。

规则支持直连、代理、拦截，以及域名、域名后缀、域名关键字、IP 网段和端口条件。自定义域名规则同时控制 DNS 分流和拦截，优先于内置大陆规则，拦截规则仍优先。IP、端口等条件仅在域名本身足以确定匹配时影响 DNS，其余条件在连接时判断。全局模式忽略普通分流和广告规则，「绕过局域网」与 IPv6 等网络限制仍生效，TUN 与本机代理入口一致。

可添加在线 JSON / SRS 规则或编辑本地规则。更换来源或格式时先校验新数据，失败保留原规则；格式有效的空集合表示清空匹配项，空响应或损坏数据不会替换缓存。新增 SRS 规则时须填写链接或本地文件路径。恢复的 SRS 可以使用备份中的数据。SRS 由 Rust 直接读取，编辑内容后保存为 JSON，无需外部编译器。规则来源及许可见 [规则资源说明](docs/routing-assets.md)。

订阅、规则下载和出口 IP 检测在连接运行时使用当前代理，停止后直连；代理失败时不会为下载自动改走直连。

### 数据、日志与备份

数据位于 `$XDG_CONFIG_HOME/AeroBoxForLinux/`，默认 `~/.config/AeroBoxForLinux/`。`state.json` 保存设置、订阅和规则，`window.json` 保存本机窗口大小，规则缓存也位于此目录。系统代理恢复记录位于 `$XDG_STATE_HOME/AeroBoxForLinux/`，默认 `~/.local/state/AeroBoxForLinux/`，由同一桌面用户的实例共享。

日志默认级别为 `error`，保存在数据目录的 `logs/AeroBox.log`，每份最多 1 MiB，保留两份轮转文件。记录与显示均遵循所选级别，默认只记录错误；启动和运行状态通过界面呈现，不额外写入日志。日志包含时间和级别，并隐藏 URL 和具名凭据；分享前仍应检查节点名称、目标地址等个人信息。清空日志同时清理历史文件，`AeroBox --version` 可查看实际版本与构建修订。

备份导出订阅、凭据、规则及设置；恢复时合并资源，重名资源生成副本，窗口尺寸和登录启动保留本机值。配置读取与恢复校验字段、节点选择及规则内容，缺失或无效数据不会写入半份状态。恢复默认设置保留订阅、节点、规则、当前选择及窗口尺寸。

备份上限为 32 MiB，订阅和规则集分别最多 5000 项，合并后也检查数量限制。导出前校验状态与 SRS 内容，损坏或超限时保留目标位置已有的备份。成功应用规则更改后回收不再使用的缓存文件。

## 节点服务端

服务端入口为 `aerobox-server`，支持 VLESS、TLS / REALITY、XTLS Vision、VLESS Encryption，以及 Shadowsocks 2022 的 TCP 与 UDP 转发。JSON 入站字段参考 sing-box v1.14.8，配置支持范围见下表，未知字段会在检查时报告错误。[VLESS 入站](https://sing-box.sagernet.org/configuration/inbound/vless/) · [Shadowsocks 入站](https://sing-box.sagernet.org/configuration/inbound/shadowsocks/)

这是直接转发到目标的节点服务端，只接受下列入站字段。不支持 TUN、系统代理、订阅、测速、规则分流、客户端连接统计或管理 API。VLESS 使用原生 TCP，可叠加 TLS、REALITY 或 VLESS Encryption；不支持 WebSocket、gRPC、HTTP Upgrade、XHTTP 和 `multiplex` 配置，填写时会报错。域名目标使用服务器的系统 DNS。

### 安装与配置

按服务器架构选择 `amd64` 或 `arm64`。glibc 包在 Ubuntu 24.04 构建，musl 包为静态可执行文件。以 amd64 musl 包为例，解压后生成节点凭据。

```sh
tar -xzf AeroBoxServer-linux-amd64-musl.tar.gz
cd AeroBoxServer-linux-amd64-musl
cp config.example.json config.json
chmod 600 config.json
./aerobox-server generate uuid
./aerobox-server generate ss2022-128
```

编辑 `config.json`，将生成的值填入 VLESS 的 `users[].uuid` 和 SS2022 的 `password`。示例中的 VLESS 使用 TLS 证书，需要填写 `tls.certificate_path` 与 `tls.key_path`，相对路径以配置文件所在目录为准。可按需要保留一个或多个入站。`listen` 默认是 `127.0.0.1`，对外提供节点时填写服务器监听地址，如 `0.0.0.0` 或 `::`，并在防火墙放行对应 TCP / UDP 端口。

```sh
./aerobox-server check -c config.json
./aerobox-server run -c config.json
```

`check` 校验配置、凭据与证书，`run` 绑定端口并启动服务。停止时发送 SIGTERM 或按 Ctrl+C，进程关闭监听和连接。修改配置后重新启动服务。日志写入标准错误，默认级别为 `error`。需要诊断时在配置中设置 `"log": { "level": "debug" }`，支持 `trace`、`debug`、`info`、`warn`、`error` 和 `off`，`log.disabled: true` 关闭日志。

| 配置位置 | 支持字段与行为 |
| --- | --- |
| 根对象 | `log` 和 `inbounds`，入站数组至少包含一项 |
| 日志 | `log.level`、`log.disabled` |
| 所有入站 | `type`、`tag`、`listen`、`listen_port`，已设置的 `tag` 必须唯一；检查同一传输上的监听地址重叠 |
| VLESS | `users`、`tls`、`decryption`，每个用户包含 `name`、标准 UUID 格式的 `uuid`、`flow` |
| VLESS flow | 留空或 `xtls-rprx-vision`，同一入站的用户使用相同 flow |
| TLS | `enabled`、`server_name`、`certificate`／`certificate_path`、`key`／`key_path`、`alpn`、`reality` |
| REALITY | `enabled`、`private_key`、`short_id`、`handshake.server`、`handshake.server_port`、`max_time_difference`，`short_id` 接受字符串或数组 |
| SS2022 | `method`、`password`、`users`、`network`，省略 `network` 同时监听 TCP 和 UDP，也可指定 `tcp` 或 `udp` |
| SS2022 用户 | `name`、`password`，AES-GCM 方法支持多用户 |

### VLESS 凭据与传输

普通 TLS 使用 PEM 证书与私钥，可以分别通过文件路径或内联 `certificate`／`key` 提供；内联值接受字符串或逐行数组，每项必须在内联与路径之间二选一。设置 `flow: "xtls-rprx-vision"` 后启用 Vision。REALITY 使用 `generate reality-keypair` 生成密钥对，服务端填写私钥，客户端填写公钥，并配置 `tls.reality.handshake` 与 `tls.server_name`。握手目标支持域名或 IP，`server_name` 填写目标支持的域名。`short_id` 使用最多 16 位、长度为偶数的十六进制字符串。

REALITY 的 `max_time_difference` 默认采用 60 秒安全窗口，接受至少 1 秒的整秒非负时长（如 `"1m"`、`"30s"`）；仅在显式设为 `"0"` 时关闭时间差检查。服务端默认拦截回环地址（`127.0.0.0/8`、`::1`）、链路本地/云元数据地址（`169.254.0.0/16`、`fe80::/10`）及组播/未指定地址出站，并启用默认连接与流数量上限；本地环回调试可使用 `aerobox-server run -c config.json --allow-loopback`。普通 TLS 和 REALITY 的参数分开校验，禁用 TLS 时不能留下未生效的 TLS 参数。VLESS 的用户 `name` 作为配置标注，不提供按用户流量统计或配额。

```sh
./aerobox-server generate reality-keypair
./aerobox-server generate vless-encryption
```

VLESS Encryption 使用生成结果中的 `decryption` 作为入站字段，客户端使用配对的 `encryption`。这是 AeroBox 扩展字段，采用 `mlkem768x25519plus`，可以与 Vision 一起使用。服务端和客户端的 UUID、flow 与加密参数需要对应。

### Shadowsocks 2022 密钥

| `method` | 随机密钥长度 | 生成命令 |
| --- | --- | --- |
| `2022-blake3-aes-128-gcm` | 16 字节 | `aerobox-server generate ss2022-128` |
| `2022-blake3-aes-256-gcm` | 32 字节 | `aerobox-server generate ss2022-256` |
| `2022-blake3-chacha20-poly1305` | 32 字节 | `aerobox-server generate ss2022-256` |

`password` 填写命令输出的 Base64 密钥。AES 多用户模式在入站 `password` 中填写服务端密钥，在 `users` 中为每个用户配置独立的 `name` 与 `password`。客户端的 `password` 按 `服务端密钥:用户密钥` 组合，两部分使用同一加密方法要求的长度。

SS2022 的 TCP 认证握手和目标连接各限时 15 秒，已建立的连接不受该时限限制。每个入站最多保留 1024 个 UDP 会话（多用户模式下单用户上限 256 个），空闲 5 分钟后回收。

## 本地构建与开发

客户端源码位于 `android/` 和 `linux/`，节点服务端入口、配置与打包脚本位于 `server/`。各端使用对应工具链、依赖锁文件与构建入口，`crates/net-common/` 提供共用的域名匹配、缓冲区读取、TLS 记录解析和校验函数，`crates/tls-cert-policy/` 提供共用的证书拒绝策略。全部开发、协议、测试和审查文档集中在根目录 [docs/](docs/index.md)；Git 配置和工作流集中在仓库根目录。

### Android 构建

需要 JDK 25、Android SDK 37.2、Build Tools 37.0.0、NDK 30.0.16248370，以及 [工具链配置](android/rust/rust-toolchain.toml) 指定的 Rust。Gradle Wrapper 固定为 9.8.2 并校验下载包 SHA-256。先安装 Rust 的 `aarch64-linux-android` target，再从仓库根目录执行：

```sh
cd android
python3 rust/scripts/run-bounded-build.py -- ./gradlew --no-daemon --max-workers=1 \
  :app:testDebugUnitTest :app:lintDebug :app:assembleDebug
```

Gradle 自动构建 arm64 JNI 库；统一入口串行执行构建，将进程组内存限制为 5 GiB。APK 和原生构建产物位于 `android/app/build/` 与 `android/rust/target/`。Release 构建、签名和完整回归入口见 [Android 构建说明](docs/android/building.md)，内核与 Kotlin 桥接说明见 [Android 开发说明](docs/android/rust.md)。

### Linux 构建

需要 Rust 1.100、C/C++ 编译工具、CMake、pkg-config，以及 fontconfig、libxkbcommon 和 Wayland 开发库（不依赖 GTK / Qt）。安装依赖后，从仓库根目录执行：

```sh
cd linux
cargo build --release --locked
cargo xtask test
cargo xtask ui
cargo xtask package
```

构建产物位于 `linux/target/`，安装包位于 `linux/target/packages/`。系统依赖安装、无头界面验证、协议测试及文件布局见 [Linux 开发说明](docs/linux/development.md)。

### 服务端构建

需要 Rust 1.100、C/C++ 编译工具、CMake、pkg-config 和 binutils，使用 Rust 2024 edition。进入 `server/` 会按目录内的工具链文件选择 `1.100.0`。从仓库根目录执行以下命令，产物位于 `server/target/release/`。

```sh
cd server
cargo build --release --locked
target/release/aerobox-server --version
```

服务端通过库复用 `android/rust/vendor/shoes` 中的 VLESS 实现，使用专用启动入口，不启用客户端连接统计；构建关闭 TUN feature，不编译虚拟网卡、IP 栈和路由管理依赖。SS2022 TCP / UDP 使用裁剪后的 `shadowsocks-service` 服务端子集，来源和补丁见 [服务端依赖说明](docs/server/third-party.md)。CI 使用独立的 sing-box 与 Xray 客户端验证协议互通，包括 TLS 1.3 内层大载荷和 SS2022 空 UDP 数据报。四种发布目标为 `x86_64-unknown-linux-gnu`、`aarch64-unknown-linux-gnu`、`x86_64-unknown-linux-musl`、`aarch64-unknown-linux-musl`，分别在对应架构的 runner 上构建。musl 目标安装 `musl-tools` 并静态链接，打包时核验版本、CPU 架构和 ELF 链接方式。

服务端打包还需要 Python 3.11 或更新版本，用于离线核验依赖许可证。更新 `server/Cargo.lock` 后，从仓库根目录运行 `python3 server/scripts/licenses.py --generate` 补齐许可证；该更新命令会按锁文件校验下载来源，常规打包不联网。

## CI 与发布

| 变更或操作 | 执行的平台 |
| --- | --- |
| `main` 提交或 PR 修改 `android/**` | Android，共享的服务端依赖变更同时运行 Server CI |
| `main` 提交或 PR 只修改 `linux/**` | Linux |
| `main` 提交或 PR 只修改 `server/**` | Server，执行 amd64 glibc 构建与协议互通测试 |
| 修改 `crates/**` | Android、Linux、Server |
| 同时修改多个平台 | 对应 CI 分别执行 |
| 只修改根 README、LICENSE 或 `docs/**` | 不构建 |
| 修改某个平台的 CI 工作流 | 按该工作流的条件执行，不触发另一端 |
| 推送 `v0.1.0` 形式的标签 | Android arm64、Linux amd64 与四种服务端包并行构建，统一发布 |
| 手动运行 Release 并填写已存在的 `v*` 标签 | 固定该标签提交，执行同一发布流程 |

日常检查由 Android CI、Linux CI 和 Server CI 按变更目录执行。`main` 提交、PR 与手动 CI 验证代码并上传测试产物，不更新 GitHub Release。其他分支通过 PR 或手动验证，避免分支推送和 PR 重复构建；Linux 互操作与模糊测试另有定时任务。

唯一发布入口是 [Release](.github/workflows/release.yml)。标签采用 `vMAJOR.MINOR.PATCH`，可带 `-rc.1` 等预发布后缀；Android 版本号映射要求 MINOR、PATCH 不超过 99。各端显示相同的标签版本，APK、Linux 桌面包与四种服务端包全部就绪后才公开同一个 Release。

Linux CI 的单元、进程、命名空间和界面检查共用一组开发 features，避免分别重编内核测试程序；协议互通工作流不再由纯界面、样式或图标修改触发。

日常功能回归留在 CI，发布检查版本、打包、安装及 JNI 接口。Android CI 使用 Beta 变体，发布使用 Release 变体，各自编译与 lint 一次；原生源码未变时复用精确匹配的 JNI 缓存，变化时复用 Rust 依赖缓存。打包前检查 JNI 库的提交、构建类型和 SHA-256，打包后审计 R8/JNI 接口。

CI 测试包与诊断日志保留 3 天，发布产物通过保留 1 天的临时 Artifact 汇总。发布使用仓库的 `GITHUB_TOKEN`，正式版 Android APK 使用仓库 secrets（`KEYSTORE_BASE64`、`KEYSTORE_PASSWORD`、`KEY_ALIAS`、`KEY_PASSWORD`）签名，并始终从源码重新编译并审计 arm64 JNI 库。

## 来源与许可

Android 与 Linux 的源码分别沿自 AeroBoxForAndroid 与 AeroBoxForLinux，现统一在 AeroBox 中开发和发布，原提交历史保留。Android 的原始内核与外部配置格式参考 [SagerNet/sing-box](https://github.com/SagerNet/sing-box)，使用 AndroidX、Jetpack Compose、Room、WorkManager 与 Kotlin / JNI 桥接。Linux 源于 GUI-for-Cores / GUI.for.SingBox，界面参考 [Material 3](https://m3.material.io) 和 [FlClash](https://github.com/chen08209/FlClash)，订阅流程参考 [Hiddify](https://github.com/hiddify/hiddify-app)。

节点服务端复用项目的 Rust 内核，并使用 MIT 许可的 shadowsocks-rust 提供 SS2022 服务。锁定依赖的补充许可保存在 [server/licenses/dependencies.txt](server/licenses/dependencies.txt)，打包时与内核许可及当前 Rust 工具链的标准库声明一同附带。

Android 遵循 [GPL-3.0-or-later](android/LICENSE)，Linux 与服务端遵循 [GPL-3.0](linux/LICENSE)，许可索引见 [LICENSE](LICENSE)。第三方组件保留各自许可证与来源声明，详见 [Linux 第三方来源](docs/linux/third-party.md) 及对应平台的 vendor 目录。
