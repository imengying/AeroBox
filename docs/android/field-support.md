> 源码目录：[android](../../android)。文中的构建命令和源码相对路径以该目录为准。

# Android 前端与内核字段支持

本表描述当前 Android 的导入、节点模型、编辑器、配置生成和 Rust 运行时之间的支持边界。
Linux 的导入与配置转换实现用作对照，但两端没有完全相同的字段集合。
原生配置检查通过表示字段能够进入运行时，并不等同于所有服务端、指纹和网络组合已经完成互通验收。

浏览器 ClientHello 指纹只支持 Chrome 与 Firefox，与 Linux 使用同一导入规则；具体映射和握手边界见 [TLS 策略](../tls-fingerprints.md)。

## 当前配置链路

订阅和 URI 先转换为 `ProxyNode`，编辑器通过 `NodeEditDraft` 修改同一模型。
`OutboundConfigBuilder` 生成配置，`aerobox-config` 转换后交给 JNI 使用的
`AndroidRuntime.check_details` 校验。Rust 在初始化时接收 App 私有目录，在检查、启动和测速的同一次 JSON 解析中补充规则缓存路径；Kotlin 不再重编码配置。
Rust 同时校验 TUN 地址和 MTU，并计算默认路由与不占用接口地址的 DNS 地址；Kotlin 只把这些值交给 `VpnService.Builder`，处理授权、分应用规则和 lockdown。启动前保留一次原生配置检查，VPN 会话不再重复完整检查。
保存节点时仍需通过原生校验；编辑器的提前提示不能替代它。

| 范围 | 已接通的主要字段 | 约束 |
| --- | --- | --- |
| Shadowsocks / Shadowsocks 2022 | 加密方式、密码、SIP003 插件、UoT、复用 | ShadowTLS 不在支持范围；插件模式及密码仍由原生校验 |
| VMess | UUID、alter ID、安全方式、填充、长度认证、packet encoding、传输、TLS、复用 | 字段组合须通过对应协议校验 |
| VLESS | UUID、额外 encryption、Vision、REALITY、packet encoding、传输、复用 | 传统 Vision 要求 TLS/REALITY 和纯 TCP；加密 Vision 可使用附加传输；两者都要求 XUDP 且禁止复用 |
| Trojan | 密码、TLS/REALITY、传输、复用 | TLS 必需 |
| AnyTLS | 密码、TLS、空闲检查间隔、空闲超时、最小空闲会话数、客户端元数据、禁用复用 | 元数据原样写入 SETTINGS，禁止换行注入并限制 UTF-8 字节长度；禁用复用时建立新连接 |
| Hysteria 2 | 密码、TLS、Salamander/Gecko 与包长范围、跳跃端口与随机间隔范围、上下行整数 Mbps、BBR/Reno、禁用丢包补偿 | BBR/Reno 用于未启用 Brutal 的拥塞控制；补偿开关作用于 Brutal |
| TUIC | UUID、密码、TLS、拥塞控制、UDP relay/over-stream、0-RTT、心跳 | Clash `reduce-rtt` 和毫秒 `heartbeat-interval` 转为对应字段；内核心跳要求整秒，不做取整 |
| Naive HTTPS / QUIC | 用户名、密码、证书校验、额外请求头、并发、流窗口、QUIC 会话窗口与拥塞控制、UoT | 使用自身握手特征，不支持任意 ClientHello 配置或 mTLS |
| SOCKS | 用户名、密码、SOCKS 5、UoT | App 不提供 SOCKS 节点的外层 TLS，也不支持 SOCKS 4/4a |
| HTTP | 用户名、密码、TLS、路径、请求头、版本选择、禁止降级、空闲/PING 超时 | 自动模式在 TLS 且无路径/Host 时选择 HTTP/2，否则 HTTP/1；明确 HTTP/2 不允许路径或 Host |
| 通用网络与拨号 | TCP/UDP 选择、连接超时、接口/网络选择、回退、TCP keepalive 等已有拨号字段 | Clash `udp:false` 映射为 TCP-only；不代表关闭底层 QUIC 所需的 UDP 连接 |
| TLS | SNI、版本、密码套件、曲线、ALPN、指纹、自定义 CA、叶证书/证书链/SPKI pin、mTLS、ECH、分片、握手超时、kTLS TX/RX | 握手超时覆盖 TCP、REALITY、QUIC、Naive；依协议和指纹限制组合；kTLS 要求系统内核和协商的密码套件支持 |
| 流传输 | WS、HTTP Upgrade、HTTP/2、gRPC 及现有 QUIC 传输 | gRPC `permit_without_stream` 已控制实际 HTTP/2 PING 策略 |
| 复用 | smux / yamux / h2mux、连接/流数量、padding、Brutal 带宽 | 不丢弃非法值或替换为默认值；启用 Brutal 要求上下行带宽均为正数 |

以上共 11 种 `ProxyType`，Naive HTTPS 与 QUIC 属于同一种类型。
编辑器依据协议显示适用字段，导入后不适用但已有值的字段可修正或清除。
Brutal 调试开关仍只提供关闭/清除入口；kTLS 在适用的普通 TCP TLS 节点上可独立选择发送和接收。

## 本轮修正的字段行为

- 请求头共用一个解析器，保留重复名称的多个值和空值，Cookie 中的分号不再被拆开。
  Host 单独编辑和原始请求头编辑保持同步。非法头名称、值和结构直接报错。
- Clash `fingerprint` 按 Linux 的行为转为 Base64 证书链 pin；`certificate-sha256` 保留十六进制叶证书 pin，SPKI pin 单独存储。非法或冲突来源产生诊断。
  多行 PEM 数组会组成完整证书或私钥；非空内联内容优先于文件路径，与 Linux 一致。
- `P256`、`P384`、`P521` 映射到原生曲线名称。HTTP/1、WS 和 Upgrade 使用适配的默认 ALPN；
  gRPC / HTTP/2 要求 `h2`。显式列表缺少所需协议在配置阶段报错，TLS/REALITY 握手后再检查实际协商结果。
  HTTP/1 允许未协商 ALPN；gRPC/HTTP2 流传输和 Naive 要求实际协商 `h2`。
  HTTP 代理自身允许 ALPN 降级时，根据实际协商结果发送 HTTP/1 或 HTTP/2；开启禁止降级后，不匹配会在发送 CONNECT 前失败。
- gRPC 的 `permit_without_stream` 不再被读取后丢弃。`idle_timeout` 未填或为 0 时不启用保活，
  `ping_timeout` 未填或为 0 时使用 15 秒；开关控制没有活动流时是否继续 PING，不主动保留连接或建立会话池。
- 复用数量保留显式 0 和负数，交由原生范围检查；小数、溢出和非数字值在导入阶段报错。
  `max_streams > 0` 与非零 `max_connections` / `min_streams` 互斥；省略和 0 均表示未指定。
  未指定数量时每条连接达到 8 个流后扩池；单独设置 `min_streams` 或 `max_streams` 时按其阈值扩池。
  每条路由最多 64 条连接、每条连接最多 128 个流，超过容量等待释放。编辑器同步显示冲突字段。
  未知复用协议错误包含 `multiplex.protocol`，不再只返回无法反序列化的泛化错误。
- VMess alter ID、WS early data 与 Naive 并发使用精确整数读取，JSON、Clash 和 URI 不再截断小数或丢弃显式非法值。
  SOCKS 的非 5 版本和 Naive 非正并发会进入原生拒绝路径，不能静默变成 SOCKS5 或默认并发。
- UoT 的开关、版本及对象结构按实际类型校验，拒绝拼写错误、冲突版本、未知对象字段和不支持的协议组合。
  版本只支持 1/2；Clash 单独指定版本不自动启用 UoT，与 Linux 保持一致。
- VMess/VLESS/Trojan 的 HTTP 流传输在无 TLS 时使用 HTTP/1，非零 `idle_timeout` / `ping_timeout` 会明确报错，编辑器提供提示和清除入口。
  这项限制不影响 HTTP 代理节点显式选择 HTTP/2 的 h2c 模式。gRPC 的自定义 path/method、Upgrade 的自定义 method，以及非 gRPC 的 service_name 不会被静默忽略。
  编辑器切换传输时仍保留隐藏草稿，只有当前传输的适用字段参与生成；导入时显式指定的不适用参数会产生诊断。
- 连接处于 STARTING 时修改运行设置会等待启动结果，连接成功后重载新设置；等待超时或取消不保存未应用的值。
  用户停止连接时，新设置保留供下次使用，不自动重启连接。

## 新接通的高级字段

- AnyTLS `client_metadata` 与 `disable_reuse` 贯通 JSON、Clash、URI、编辑器和原生会话池。
  元数据保留空格、Unicode 和等号，不能包含 CR/LF，最大 65479 个 UTF-8 字节。
- HTTP `version`（0/空为自动，1/2 为指定版本）、`disable_version_fallback`、`idle_timeout`、`ping_timeout` 已接通。
  非零空闲/PING 超时只用于 HTTP/2；无 TLS 的显式 HTTP/2 使用 h2c。
  HTTP/2 代理允许降级时默认 ALPN 为 `h2,http/1.1`，禁止降级时只提供 `h2`；已有浏览器指纹自身的限制仍生效。
- TLS `handshake_timeout` 支持整毫秒、最大 4294967295 毫秒，0/空使用 15 秒默认值。
  ECH 准备与重试共用截止时间；QUIC 0-RTT 的确认过程同样受限。整体拨号/测速截止时间仍可更早结束连接。
- TLS `certificate_chain_sha256` 接受 Base64 SHA-256。叶证书、SPKI、证书链 pin 是备选匹配，`insecure` 不绕过指定的 pin。
  若匹配的是对端提供的 CA，仍验证它到叶证书的链、域名和有效期，不能把任意固定 CA 附加到无关证书后取得信任。
  自定义 CA 与 pin 冲突，REALITY 不接受普通证书 pin。
- Hysteria 2 `congestion_control` 支持 `bbr` / `reno`；`disable_loss_compensation` 控制 Brutal 的丢包补偿。
  `hop_interval_max` 与最小跳跃间隔组成随机范围，Clash `hop-interval: 10-30` 无损导入为 10–30 秒。
  非默认范围需要跳跃端口，最小值至少 5 秒且最大值不得小于最小值。

- Hysteria 2 Gecko 使用真实分片、乱序重组、GRO 拆包和有界队列，普通 UDP、跳端口及网络切换共用实现。
  `obfs.min_packet_size` / `max_packet_size` 默认分别为 512 / 1200，0 选择默认；生效值必须满足 `1 ≤ min ≤ max ≤ 2048`。
  密码至少 4 个 UTF-8 字节；包长字段不能附加到 Salamander。
- VLESS `encryption` 接受 `mlkem768x25519plus` 的 native / xorpub / random 模式、0rtt / 1rtt 和公钥链；空值或 `none` 关闭。
  加密 Vision 只放在 VLESS 层，外部 TLS/REALITY 不再重复开启 Vision。可单独使用或叠加 TLS、REALITY、WS 等传输。
  编辑器检查语法，原生验证器继续检查密钥。测试用本地真实连接覆盖三种模式、Vision 开关、TCP/WS 和恢复连接。
- kTLS `kernel_tx` / `kernel_rx` 支持普通直连 TCP TLS（含 Naive HTTPS），握手与证书校验仍由 rustls 完成。
  拒绝 QUIC、REALITY、传统 Vision、TLS 分片和 detour 组合；默认关闭，不支持的系统内核、密码套件或 KeyUpdate 会报错。
  TLS 记录处理保留会话票据、收发密钥更新、半关闭与截断检测。kTLS 是可选系统能力，不保证每台 Android 设备都有对应模块。

新增字段参与节点身份与订阅更新判断，参数变化会使旧测速结果失效；当前 Room schema 和备份列同步维护，不增加旧版迁移层。

## 明确拒绝的配置

订阅导入拒绝非空 `detour`，避免把需要前置代理的节点静默变成直连；当前没有链式代理编辑模型。
VLESS 客户端拒绝服务端 `decryption` 字段。ShadowTLS、Brutal 调试等已有边界保持明确诊断。
这不是对任意未知订阅字段的完整拒绝表；Rust 接收到的运行配置仍执行严格字段校验。

## 验证方式

在 `android/` 执行：

```sh
AEROBOX_TEST_TLS=1 AEROBOX_TEST_HTTP2=1 \
  bash scripts/ci/run-regression-tests.sh
```

该脚本编译宿主 `check-config`，将真实 Kotlin 配置生成器的输出送入 JNI 同源的原生校验。
矩阵覆盖每种节点的 VPN、测速、TCP-only 配置，浏览器指纹与各 HTTP 传输、PEM/mTLS、曲线、
明确拒绝的字段，以及路由模式 × IPv6 的 VPN 配置。Android 仅生成 TUN 入口和普通 DNS，
配置生成与原生入口回归同时验证不支持 SOCKS/HTTP/Mixed 入站、FakeIP DNS 及 `store_fakeip` 字段；出站代理协议保持支持。
Android 配置入口只接受单个 TUN 入站，测速配置可使用空入站。SOCKS、HTTP、Mixed 入站会直接报错；TUN `stack` 只支持 `mixed`（省略时使用该实现），`address` 只接受 IP 前缀数组，不接受单字符串或原生 `addresses` 别名。
另有导入/编辑/备份行为测试、启动中修改设置的交错测试，真实本地 HTTP/2/AnyTLS 对端的保活、降级、元数据和会话复用测试，
以及 Android 宿主入口对静默 TCP/UDP 对端的握手超时与取消测试。证书链测试运行真实 TLS 握手，包含无关证书附加可信 CA 的拒绝路径。
HTTP/2 对端测试检查 PING 超时保留 `TimedOut` 和底层错误链，覆盖建流、响应头、读写与关闭；远端流重置不会被后续连接超时覆盖。
测速取消同时覆盖未连接和 VPN 运行中的单次请求，验证实际 socket 关闭、其他测速保留，以及 VPN 继续接受连接。
Gecko 另有参考实现向量、真实 UDP 与跳端口回环；TLS 外部记录层的密码套件、KeyUpdate 和半关闭测试无需 kTLS 模块。
两项实际内核卸载测试显式忽略，需要具备对应模块的系统手动执行：

```sh
cd rust
CARGO_TARGET_DIR="$PWD/target" cargo test --locked --manifest-path tests/tls-options/Cargo.toml \
  --test kernel_tls -- --ignored
```

本次宿主返回 `enable Linux kTLS: No such file or directory`，未把实际内核卸载计为通过。

单独运行 `:app:testDebugUnitTest` 时不要求原生二进制，因此会跳过这一条跨语言矩阵；
CI 的回归脚本始终提供校验器并执行它。相关原生代码变化才额外选择轻量 TLS/HTTP2 套件，
无需为了此矩阵编译完整内核测试程序、Android APK 或启动模拟器。

当前验证不包括真机 TUN 验收、公网协议互通、所有服务端实现、QUIC 0-RTT 实际恢复和每种指纹组合。
构建和测试入口见 [building.md](building.md)。
