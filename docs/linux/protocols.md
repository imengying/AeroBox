> 源码目录：[linux](../../linux)。文中的构建命令和源码相对路径以该目录为准。

# 协议与订阅

支持 Shadowsocks（含 SS2022）、VMess、VLESS、Trojan、AnyTLS、Hysteria2、TUIC、Naive、SOCKS5 和 HTTP。不提供 ShadowTLS、Snell。最近的上游检查、修复和待补功能见 [2026-12-01 协议检查](protocol-review-2026-12-01.md)。

原生出站配置严格检查字段。Clash 和分享链接忽略额外元数据，转换时会校验参与连接的参数。VMess 仅使用 AEAD 认证，导入时忽略旧的 `alterId` 和 `aid` 字段。HTTP CONNECT 需要 TCP，不能指定仅允许 UDP 的 `network`。

订阅导入和刷新会跳过无效节点并记录原因。多个有效节点同名时保留首个原名，其余按出现顺序添加编号，避开所有原名。例如，依次导入 `A`、`A`、`A (2)`，结果为 `A`、`A (3)`、`A (2)`。手动编辑节点列表时要求名称唯一。

分享链接支持以下查询参数。时长需带单位，如 `30s` 或 `2m`。

| 协议 | 查询参数 | 约束 |
| --- | --- | --- |
| AnyTLS | `idle_session_check_interval`、`idle_session_timeout`、`min_idle_session` | 时长为整秒，会话数为非负整数 |
| Hysteria2 | `mport`、`hop_interval`、`hop_interval_max`、`up_mbps`、`down_mbps` | 非零跳跃间隔需要端口列表，带宽允许小数 |
| Shadowsocks、SOCKS5、Naive | `udp_over_tcp`、`udp_over_tcp_version` | 版本可选 1 或 2。分享链接仅提供版本时启用 UoT，Clash 需要显式开启。关闭时忽略版本 |
| HTTP 代理 | `version`、`disable_version_fallback`、`idle_timeout`、`ping_timeout` | 版本可选 1 或 2，非零保活超时需要 HTTP/2 |

Shadowsocks 支持应用内实现的 `obfs-local`（HTTP / TLS 混淆）和 `v2ray-plugin`（WebSocket、TLS、Xray mux 帧、QUIC）。Clash 的 `plugin-opts` 和 SIP003 分享链接参数会转换到同一实现；插件证书文件在启动时读取。原生 SS UDP 直接使用服务器的 UDP 端口，TCP 插件不会改变 UDP 的线协议。WebSocket mux 当前每个连接使用一个逻辑流，不跨连接共享会话；QUIC 则复用会话中的双向流。

`client-fingerprint: chrome` / `firefox`、分享链接 `fp` 和 JSON `tls.utls` 使用应用内的 Rust TLS 实现，覆盖普通 TLS 与 REALITY。Chrome 按 Xray 26.11.9 固定使用的 [uTLS Chrome155 模板](https://github.com/refraction-networking/utls/blob/a13c59ffe98b/u_parrots.go)构造握手：15 种真实密码套件（包括 TLS 1.2 CBC / RSA）、GREASE、扩展顺序随机化、Brotli 证书解压及 h2 ALPS 17613。ALPS 只包含实际 ALPN 中的协议；HTTP/1.1 或自定义 ALPN 不携带 h2 ALPS。新增 ML-DSA-44/65/87 的真实证书链与握手签名验证、独立签名 GREASE，以及 Chrome155 的信任锚标识扩展。该扩展仅影响服务端证书选择，不改变配置的信任根。X25519MLKEM768 与 X25519 分别生成独立密钥。ALPS 17513/17613 的参数交换、重试、恢复和早期数据由 TLS 层实现，但应用 Chrome 配置按固定模板关闭会话恢复及 0-RTT。

普通 Chrome TLS 1.2 允许一次服务端发起的安全重协商，校验此前 Finished、证书、ALPN 和 EMS，重新认证后再继续发送应用数据。Chrome 的显式版本、密码套件、曲线设置必须与模板相符；Vision / ECH / REALITY 内部仍强制 TLS 1.3。Chrome155 是 TCP TLS 模板，不能用于 QUIC。Firefox 仍是基于实际能力的 Firefox120 风格布局，提供第二份独立 P-256 共享，不宣称完整浏览器模拟。两者都不包含浏览器的 HTTP 行为。

未启用 ECH 时带 GREASE ECH；启用后使用真实加密 ClientHello。REALITY 的 Chrome / Firefox 握手同时提供 X25519MLKEM768 和独立 X25519 共享，以独立 X25519 密钥派生认证信息，TLS 交换由目标服务器协商；其特殊证书验签规则仅限 REALITY。客户端认证版本标识为 1.8.2，与当前 sing-box / Mihomo 一致。

TLS 指纹在导入时统一转换：名称去除首尾空白且忽略大小写后，`chrome` 使用当前 Chrome 模板；`firefox`、空值和其他名称（如 `safari`、`ios`、`edge`、`random`）统一使用当前 Firefox 实现。Clash、分享链接和 JSON 均遵循此规则，覆盖普通 TLS 与 REALITY。转换后只启用 Chrome / Firefox，不实现来源名称对应的浏览器模板，也不改变证书校验、SNI 或 REALITY 认证。JSON 可通过 `tls.utls.enabled: false` 关闭浏览器指纹。普通 TCP 浏览器握手默认 ALPN 为 `h2`、`http/1.1`；WebSocket / HTTP Upgrade 默认 `http/1.1`，gRPC / HTTP2 / Naive 默认 `h2`（Naive QUIC 使用 `h3`）。HTTP 代理与 XHTTP 按所选 HTTP 版本设置 ALPN；显式列表必须包含所选版本，开始传输前校验协商结果。REALITY 支持显式 ALPN 和已实现的 TLS 1.3 密码套件。

TLS 接收 `P256`、`P384`、`P521`、`X25519` 和 `X25519MLKEM768` 曲线名称，证书与客户端密钥可用 PEM 文本、按行数组或文件路径，非空内联值优先。`certificate_sha256` 校验完整叶证书，`certificate_public_key_sha256` 校验叶证书公钥，均使用 Base64 SHA-256；任一固定哈希匹配即可认证自签名证书，仍验证握手签名，不能与自定义信任证书同用。Clash `fingerprint` 为证书 SHA-256 十六进制值，命中 CA 时还会验证证书链和服务名；`certificate` / `private-key` 为客户端证书和私钥，与浏览器指纹无关。字段语义参考 [sing-box TLS](https://sing-box.sagernet.org/configuration/shared/tls/) 和 [Mihomo TLS](https://wiki.metacubex.one/config/proxies/tls/)。

VMess / VLESS 的用户标识支持 UUID 和字符串。VLESS 支持 `encryption: none` 与 `mlkem768x25519plus` 原生加密（`native` / `xorpub` / `random`，`0rtt` / `1rtt`），Clash、JSON 与分享链接均保留参数。REALITY 未填写 `short-id` 时使用协议的空 ID。AnyTLS 支持 `idle-session-check-interval`、`idle-session-timeout`（整数秒）、`min-idle-session`、`client-metadata` 和 `disable-reuse`，`disable-reuse: true` 在流结束时关闭承载连接，后续流重新拨号；JSON / 分享链接使用 `disable_reuse`。`min-idle-session: 0` 仍允许复用。UDP 通过原生 UoT v2 传输；`udp: false` 或 `udp-over-tcp: false` 会禁用 UDP。

导入和更新保留有效节点，无法导入的节点记录序号、名称和具体字段原因；界面提示跳过数量，不另设导入结果页面。

协议名称相同不代表所有参数组合都已完成互通验证。节点导入、运行配置校验和本地协议测试覆盖各自的边界；具体服务端仍须用实际连接验证。

VMess 使用 AEAD 认证，载荷支持 `auto`、`aes-128-gcm`、`chacha20-poly1305`、`none` / `zero`，支持 TCP、UDP、TLS 及现有传输组合。`global_padding` 与 `authenticated_length` 按所选载荷方案应用。

VLESS 的 `xtls-rprx-vision` 使用 TLS、REALITY 或 VLESS 原生加密，不与 WebSocket、gRPC 等额外传输或多路复用叠加；Vision UDP 使用 XUDP。节点声明 `network: "tcp"` 时禁止转发 UDP，`network: "udp"` 时禁止转发 TCP；选择器不会为被禁止的请求改用其他节点。限制作用于业务流量，UDP 所需的 TCP 承载（如 UoT）仍可使用。

XHTTP 支持 JSON、Clash `network: xhttp` / `xhttp-opts` 和分享链接导入，提供 HTTP/1.1、HTTP/2、HTTP/3，以及 `auto`、`packet-up`、`stream-up`、`stream-one` 模式。支持路径、Host、自定义请求头、填充长度、分包大小、发送间隔和 gRPC 请求头开关。TLS 默认使用 HTTP/2，ALPN 为 `h3` 时使用 HTTP/3；REALITY 使用 HTTP/2。普通 TLS 共用 ECH、分片、证书验证和 kTLS 的实现及限制。上游 `downloadSettings`、XMUX 和扩展的头部/载荷放置选项尚未接入。

VMess / VLESS 支持普通 UDP、XUDP 与 `packetaddr` 编码；VLESS 默认 XUDP，VMess 默认普通 UDP，`packet_encoding` 可设为 `"xudp"`、`"packetaddr"` 或空字符串。`packetaddr` 在发送前按节点 DNS 策略解析目标域名并编码 IP 地址。XUDP 支持跨传输分片发送最长 65535 字节的数据报；空数据报在线协议中没有 UDP 载荷语义，需使用 `packetaddr` 或支持空包的原生 UDP 编码。导入时检查用户标识、密钥、TLS 参数和内联证书，订阅更新保留有效节点并报告无效项；证书文件在启动时读取检查。

Hysteria2 支持 Salamander / Gecko 混淆、Brutal 带宽参数和端口跳跃。Gecko 对长头 QUIC 数据报分片、填充并逐片使用 Salamander；JSON 使用 `obfs.type: gecko` 和 `obfs` 内的 `min_packet_size` / `max_packet_size`，Clash 使用 `obfs-min-packet-size` / `obfs-max-packet-size`，分享链接使用 `minPacketSize` / `maxPacketSize`，均转换到同一实现。填充目标缺省为 512–1200 字节，零表示默认值，范围须满足 `1 <= min <= max <= 2048`；已有载荷超过目标时不再填充。Clash 的 `ports`、`hop-interval`（整数秒或 `15-30` 范围）、`up` / `down`（支持 bps / Kbps / Mbps / Gbps / Tbps 单位）以及分享链接 `mport` 会保留；JSON 使用 `server_ports`、`hop_interval`、`hop_interval_max`、`up_mbps` / `down_mbps`。带宽保留小数，缺省为自动控制。

实测 sing-box 1.14.7 的 Gecko 入站会因 1452 字节接收缓冲截断较大的填充包，2048 字节填充可能导致握手超时。与该版本连接时可使用默认范围或不超过 1400 字节的自定义范围。本应用支持完整接收 2048 字节填充，不静默修改用户配置。

Hysteria2 / TUIC 支持 [QUIC 字段](https://sing-box.sagernet.org/configuration/shared/quic/)：`initial_packet_size`、`disable_path_mtu_discovery`、`idle_timeout`、`keep_alive_period`、`stream_receive_window`、`connection_receive_window`、`max_concurrent_streams`。时长精确到毫秒，零或空时长使用默认值；单流窗口为 16 KiB–64 MiB，连接窗口为 16 KiB–128 MiB，并计入连接内存预算。初始包为 1200–1452 字节，Salamander 上限扣除 8 字节混淆头；并发参数按 sing-quic 的语义控制对端发起的双向流，上限 1024。`server_ports` 接收单个范围字符串或数组，空数组继续使用 `server_port`。

TUIC 支持 `udp_relay_mode: native`、`udp_relay_mode: quic` 和独立的 `udp_over_stream`（SagerNet UoT v2），后者不能与显式 UDP relay mode 同用。`heartbeat`、Clash `heartbeat-interval` 支持毫秒精度；`disable-sni` 保留证书验证，只控制线上 SNI。TUIC 的 `zero_rtt_handshake` / Clash `reduce-rtt` 启用 TLS 1.3 会话恢复与 0-RTT；首次连接完成完整握手，后续连接使用服务端票据。早期 TCP 数据有界缓存，服务端验证完成且确认拒绝早期数据后才重发；网络错误不会触发盲目重放，UDP 在认证完成后发送。要求仅混合密钥交换的配置不能使用 0-RTT。

节点支持 `connect_timeout`，例如 `250ms`、`1.5s`、`1m30s`，统一限制节点 DNS 解析和连接尝试的耗时。TCP 节点还支持 `disable_tcp_keep_alive`、`tcp_keep_alive` 和 `tcp_keep_alive_interval`；保活时间按 Linux 套接字的秒精度向上取整，例如 `250ms` 为 1 秒、`1.5s` 为 2 秒，结果上限 32767 秒。零或空时长使用默认值。这些 TCP 设置不适用于 QUIC。

Naive 支持 HTTP/2 与 HTTP/3。HTTP/2 的 `stream_receive_window` 按上游 Naive/Cronet 的语义设置**连接窗口**，单流窗口为其一半（向下取整）；默认分别为 128 MiB、64 MiB。HTTP/3 的 `stream_receive_window` 与 `quic_session_receive_window` 分别控制单流和连接窗口，默认 6 MiB、15 MiB，独立生效。零表示默认；HTTP/2 不接受非零 QUIC 连接窗口。受内存预算限制，单流窗口范围为 16 KiB–64 MiB，连接窗口为 16 KiB–128 MiB，HTTP/2 的连接窗口因此至少 32 KiB。支持这些参数不代表复现 Chromium 的全部网络行为。

`tls.handshake_timeout` 控制 TLS、REALITY 和 QUIC 握手等待时间，支持毫秒精度，缺省为 15 秒；超时会关闭连接。Clash `handshake-timeout` 的数字按秒转换。

gRPC / HTTP2 传输支持 `idle_timeout` 和 `ping_timeout`；gRPC 还支持 `permit_without_stream`。空闲达到设定时间后发送 PING，有接收活动时推迟检查，未在期限内收到确认则关闭失效连接。`idle_timeout` 缺省或为零时关闭检查，`ping_timeout` 缺省或为零时使用 15 秒。

HTTP 传输的 `host` 支持多个候选，每次建立传输时随机选择。Clash 的 `smux` 设置可导入为 smux / yamux / h2mux；关闭时不应用其参数。SOCKS 和 Naive 的 Clash 节点支持导入 UoT 开关与版本。复用 `max_streams` 与非零 `max_connections` / `min_streams` 互斥；0 和省略均表示未指定。全省略默认每条连接达到 8 个流后扩池，单独配置 `min_streams` 或 `max_streams` 使用对应阈值；仍受每条路由 64 条连接、每条连接 128 个流的资源上限约束。

HTTP 代理出站支持 HTTP/1.1 和 HTTP/2 CONNECT。`version` 可指定 `1` 或 `2`；默认在启用 TLS 且未设置路径或 Host 请求头时使用 HTTP/2，否则使用 HTTP/1.1。TLS 协商允许 HTTP/1.1 回退，`disable_version_fallback: true` 可关闭回退；不会在发送业务数据失败后重放请求。HTTP/2 支持连接复用以及 `idle_timeout`、`ping_timeout`。

当前覆盖上述客户端功能，并非 sing-box 全部配置。HTTP 代理出站的 HTTP/3、Hysteria2 Realm、Mimic、BBR profile、TCP Brutal 多路复用、SOCKS4/4a 尚未实现。Naive 的 HTTP/2、HTTP/3 与 HTTP 代理出站是不同实现。单节点 DNS 由应用设置统一管理。

`tcp_fast_open`、`tcp_multi_path` 使用 Linux 的 TCP Fast Open 和 MPTCP 套接字；它们只适用于 TCP 传输。MPTCP 是否使用多条路径取决于操作系统和服务端配置。`udp_fragment` 控制 IPv4 / IPv6 UDP 套接字的分片策略，并同步作用于 QUIC 和 Hysteria2 端口跳跃创建的套接字。

ECH 支持 `tls.ech.enabled`、内联 PEM `config`、PEM 文件 `config_path` 和 DNS HTTPS 记录发现；`query_server_name` 可覆盖查询域名。Clash `ech-opts.config` 按其格式接收 base64 ECHConfigList。TCP TLS 和 QUIC 均支持 ECH，HTTPS 记录按 TTL 缓存。服务端轮换配置时，仅在公用名称的证书和握手验证通过后重试一次，新的配置在第二次握手成功后缓存；不会降级为明文 ClientHello。ECH 需要 DNS 形式的 TLS 服务名及启用 SNI，不能与 REALITY 同用。

`tls.fragment` 拆分 ClientHello 的 TCP 发送，`tls.record_fragment` 拆分 TLS 记录，两者支持普通 TLS 与 REALITY。`fragment_fallback_delay` 为等待 TCP 确认的备用延时，缺省为 `500ms`。分片不适用于 QUIC；与 ECH 同用时拆分的是加密 ClientHello 外层的公开 SNI。

`tls.kernel_tx` / `tls.kernel_rx` 分别启用 Linux kTLS 发送和接收，可以单独开启。支持 TLS 1.2 / 1.3 的 AES-128-GCM、AES-256-GCM、ChaCha20-Poly1305，并处理会话票据、密钥更新、关闭通知和半关闭。TLS 1.3 密钥更新要求 Linux 6.14 或更新版本及相应 kTLS 配置；操作系统缺少能力会返回具体错误。kTLS 需要直接 TCP 承载，不能与 QUIC、REALITY、Vision 的原始 TLS 切换或嵌套加密承载组合。Chrome 的 TLS 1.2 安全重协商连接也不能交给 kTLS；Chrome 的 TLS 1.3 连接可以。


互通测试入口为 `scripts/test-protocols.sh`，使用固定依赖的独立 Go 服务。`scripts/test-protocols.sh --ktls` 单独运行全部 kTLS 环境测试，要求 Linux 6.14+ 且已启用 kTLS 与所需密码算法；普通 `--unit` 回归不依赖这些内核能力。

代理节点的普通 TLS 证书链额外拒绝 NaiveProxy 公布的八个已泄露 eMudhra 公钥，覆盖叶证书、中间证书和 ECH 公共名称重试验证。该检查在证书固定与信任策略外层执行，更换证书序列号无法绕过公钥拒绝名单；这不是完整的浏览器动态吊销服务。


XHTTP 新增 `session_id_placement` / `seq_placement`（`path`、`header`、`cookie`、`query`）、`session_id_key` / `seq_key` 和 `uplink_http_method`。Clash 使用对应连字符拼写；分享链接 `extra` 使用 Xray 的 `sessionIDPlacement`、`sessionIDKey`、`seqPlacement`、`seqKey`、`uplinkHTTPMethod`。保持默认路径方式，非默认方式已通过 Xray HTTP/1、HTTP/2、HTTP/3、REALITY 与四种模式的 TCP / UDP 互通。应用目前仍不接受 downloadSettings、XMUX 生命周期策略、载荷头部 / Cookie 放置和自定义填充策略。

Hysteria2 支持 `congestion_control: bbr | reno`，在未协商固定带宽时生效；固定带宽继续使用 Brutal。`disable_loss_compensation: true` 关闭客户端上行 Brutal 的丢包补偿，发生丢包时保持配置速率。Clash 对应 `congestion-controller`、`disable-loss-compensation`；分享链接沿用 JSON 拼写。此开关不会修改远端服务端的下载策略。

“绕过局域网”独立于全局 / 规则模式，在 IPv6 禁用策略之后、普通路由和兜底代理之前生效。TUN 与混合代理入口共用这组规则，模式切换不会丢失局域网绕过；关闭开关后恢复所选模式的正常路由。

TLS 分片覆盖首次及 HelloRetryRequest 后的第二次 ClientHello，保留 CCS 和握手内容；写入取消后继续完成原有待发送数据。Android 与 Linux 的代理及 DNS TLS 共用根目录 `crates/tls-cert-policy` 中的泄露公钥拒绝策略，自定义 CA、证书固定和跳过普通链验证均不能绕过。
