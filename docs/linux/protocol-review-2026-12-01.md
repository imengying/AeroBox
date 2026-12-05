> 源码目录：[linux](../../linux)。文中的构建命令和源码相对路径以该目录为准。

# 协议检查：2026-12-01

范围是应用当前能导入和连接的十类节点，以及它们共用的 TLS、REALITY、XHTTP。检查结合官方协议文档、发布记录和本项目代码；上游程序的版本号不等于线协议版本。本项目使用 Rust 实现，上游 Go 程序只作为独立测试服务端。

## 本次修正

- REALITY 客户端认证版本从 1.8.1 调整为 1.8.2。配置 `minClientVer: 1.8.2` 的 Xray 服务端会拒绝旧标识；这是 [sing-box 同期修复](https://github.com/SagerNet/sing-box/commit/0a03261e)确认的部署问题。新增版本门槛覆盖到 Xray 互通测试。当前 Chrome / Firefox REALITY 已同时发送混合和独立 X25519 密钥共享，符合[新版 Xray 的要求](https://github.com/SagerNet/sing-box/commit/39501357)。
- 代理 TLS 增加已泄露 eMudhra 公钥拒绝名单，依据 [NaiveProxy 的安全修复](https://github.com/klzgrad/naiveproxy/commit/23953c90e3b9f08f8d0c6ede92ae35f357af6f73)的八个 SPKI SHA-256 值。本项目使用 Rust TLS，没有 Chromium 的这份拒绝名单，因此不能仅更新测试程序。检查覆盖叶证书、中间证书与 ECH 拒绝后的公共名称验证，并位于证书固定、自定义信任和跳过 CA 验证的外层。使用同一泄露公钥重新签发证书仍会被拒绝。
- CI 的独立服务端从 sing-box 1.14.4 / Xray 26.10.31 更新为 [sing-box 1.14.6](https://github.com/SagerNet/sing-box/releases/tag/v1.14.6) / [Xray 26.11.9](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9)，固定下载地址和 SHA-256；修正移动测试目录后的 Go 缓存路径。

## 逐项结果

| 协议 / 共用能力 | 当前覆盖 | 检查结论与待补内容 |
| --- | --- | --- |
| Shadowsocks | AEAD、SS2022、应用内 obfs / v2ray-plugin、TCP / UDP | [SIP022](https://shadowsocks.org/doc/sip022.html)仍是现有 SS2022 的规范依据；本次未发现必须升级的协议版本。 |
| VMess | AEAD、TCP / UDP 与多种传输 | [V2Fly](https://www.v2fly.org/developer/protocols/vmess.html)仍将 AEAD 作为推荐认证，MD5 认证已弃用；已删除 MD5 / alter-ID 认证和 CFB 载荷实现，导入只接受当前协议支持的参数。 |
| VLESS / REALITY / Vision | 原生后量子加密、Vision、REALITY | 修正认证版本门槛。新 Xray 的 XDRIVE 是另一个传输功能，当前未支持；并非现有 VLESS 节点必需升级。 |
| Trojan | TLS、TCP、UDP | [官方协议](https://trojan-gfw.github.io/trojan/protocol)的基本认证与 UDP 帧格式未发现需要变更之处；同时受益于公共 TLS 修复。 |
| AnyTLS | 会话复用、空闲控制、UoT v2、metadata | [anytls-go 0.0.13](https://github.com/anytls/anytls-go/releases/tag/v0.0.13)增加禁用会话复用选项并改进关闭行为；现已接通 JSON、Clash 和分享链接的禁用复用开关，并保留关闭承载连接的底层回归测试。`min-idle-session: 0` 不等于禁用复用。 |
| Hysteria 2 | Salamander、Brutal、端口跳跃、QUIC 参数 | [2.14.0](https://github.com/apernet/hysteria/releases/tag/app%2Fv2.14.0)主要涉及服务端 ACL 与 UDP 性能；当前仍缺少[官方配置](https://v2.hysteria.network/docs/advanced/Full-Client-Config/)中的 Realm、Mimic 和 BBR profile；已补齐 Reno 及关闭 Brutal 丢包补偿选项。拥塞参数属于本地策略，并不表示线协议升级。 |
| TUIC | v5、native / quic UDP、UoT、0-RTT | [官方规范](https://github.com/tuic-protocol/tuic/blob/master/SPEC.md)版本仍为 `0x05`；未发现 v6 迁移要求。 |
| Naive | HTTP/2、HTTP/3、填充、窗口参数 | [154.0.8037.49-5](https://github.com/klzgrad/naiveproxy/releases/tag/v154.0.8037.49-5)的证书修复已应用于本项目代理 TLS。Rust HTTP 实现仍不等同于 Chromium 的完整网络行为。 |
| SOCKS | SOCKS5、TCP / UDP、可选 UoT | [RFC 1928](https://www.rfc-editor.org/rfc/rfc1928.html)对应当前支持；SOCKS4/4a 未接入应用导入层。 |
| HTTP 代理 | HTTP/1.1 / HTTP/2 CONNECT、复用、回退 | [CONNECT](https://www.rfc-editor.org/rfc/rfc9110.html#name-connect)路径无版本迁移需求；HTTP/3 代理仍未实现，不能与 Naive HTTP/3 混为一谈。 |
| 浏览器 TLS 指纹 | Chrome155、基于能力的 Firefox120 风格布局 | Chrome155 已更新并与固定 uTLS 样本逐字段比对，ML-DSA-44/65/87 证书链和握手与 Go 互通。Firefox148 仍未完整实现。 [Xray 26.11.9](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9)已默认 Chrome155+；[sing-box 更新](https://github.com/SagerNet/sing-box/commit/3e34bc17)已切换新 uTLS / Firefox148 / Safari26.3。2026-12-03 修正指纹导入规则：明确指定 chrome 使用当前 Chrome，其余名称统一转换为当前 Firefox；不恢复旧浏览器模板。Firefox 布局仍明确标为受实际能力限制。 |
| XHTTP | h1 / h2 / h3、四种模式、基本填充与分包参数 | [上游说明](https://github.com/XTLS/Xray-core/discussions/4113)中的会话 / 序号头部、Cookie、查询参数放置与自定义上行方法已接入；downloadSettings、XMUX、载荷放置和填充策略尚未接入。 |

本轮优先完成 Chrome155、XHTTP 元数据放置、Hysteria 2 的 Reno / Brutal 开关及 AnyTLS 禁用复用，同时删除 VMess 旧实现。Firefox148、XHTTP 独立下载与 XMUX、HY2 BBR profile / Realm / Mimic 仍是独立待补功能。未知参数继续明确报错，避免导入成功但实际未生效。

证书拒绝名单仅覆盖上述已确认的八个公钥，不是浏览器完整的动态吊销服务。此检查也不是所有服务端、网络环境和高级参数组合的完整验收。

## 初次合并验证（本轮跟进前）

- `cargo test --workspace --locked -- --test-threads=1`：3144 项通过，0 项失败，73 项按默认设置忽略；显式外部互通测试另行执行如下。
- 工作区格式检查、Clippy（所有目标）、`ui-smoke` Clippy 和全部可选功能编译检查通过。
- 网络任务归属检查覆盖 372 个生产模块；开发工具测试通过。
- `scripts/test-protocols.sh` 全程通过，执行 46 个显式互通测试。其中 sing-box 1.14.6 的应用集成测试覆盖 62 组节点 / 传输组合，Xray 26.11.9 覆盖 20 组 XHTTP 模式 / TLS / REALITY 组合；REALITY 服务端显式要求 `minClientVer: 1.8.2`。
- 独立 Go TLS 参考服务端自身测试通过；八个 SPKI 哈希逐字节与官方补丁核对一致。
- 共享加密组件依赖树不包含 ring、AWS-LC、OpenSSL 或 cc。

这些互通结果只针对测试中实际启用的组合，不覆盖表中标明未实现的功能，也未执行需要系统特权的 TUN / kTLS 测试。


## 跟进修正

- 修复全局模式漏掉局域网直连规则的问题；TUN 与混合代理入口共享规则。回归测试实际校验 HTTP / SOCKS 直连或代理、反复切换模式和开关，并检查 TUN 的 IPv4 / IPv6 规则与优先级；没有创建特权 TUN 网卡。
- Chrome155 使用 [Xray 固定的 uTLS 提交](https://github.com/refraction-networking/utls/tree/a13c59ffe98b)，新增签名 GREASE、ML-DSA 三套参数的实际验证、信任锚扩展，删除 Chrome133 模板；独立 Go 工具与样本同步更新。
- XHTTP 互通矩阵从 20 组扩展到 100 组，新增 header / cookie / query / path 组合及 PUT / PATCH；每组均校验 TCP 与 UDP 数据。
- 删除 VMess 旧认证、CFB 和旧响应头状态机，保留 AEAD 独立服务端矩阵；正常的 UUID / 字符串身份和现代载荷测试仍保留。
- Trojan / HTTPUpgrade 的独立参考服务端改为 Xray，保留该组合的完整数据校验。sing-box 1.14.6 在 [Trojan 认证](https://github.com/SagerNet/sing-box/blob/v1.14.6/transport/trojan/service.go)中要求单次 `Read` 恰好得到 56 字节，而 [HTTPUpgrade](https://github.com/SagerNet/sing-box/blob/v1.14.6/transport/v2rayhttpupgrade/server.go)移交缓冲连接时可能返回短读取，因此原组合偶发 `bad request size`；客户端协议实现没有针对该测试增加延时或重试。

## 本轮验证

- 工作区全量执行及失败用例修正后的分组复跑（含文档示例），合计 3144 项通过、0 项失败、74 项默认忽略。核心单元测试 2837 项全部通过；修正 HY2 分享链接字段遗漏与 Chrome155 的旧报文预期后，订阅单元测试及全部默认应用集成测试均完成验证。
- `scripts/test-protocols.sh`：47 项显式互通测试全部通过。应用矩阵仍覆盖 62 组节点 / 传输组合，其中 61 组使用 sing-box，Trojan / HTTPUpgrade 使用 Xray；XHTTP 另覆盖 100 组组合。
- 工作区 Clippy（含 `ui-smoke`）、全部可选功能编译和网络任务归属检查通过；后者覆盖 371 个生产模块。
- Chrome155 的 Go TLS 参考服务端自身测试通过；真实 ML-DSA-44/65/87 证书链和握手互通通过。
- Wayland 全流程检查通过，覆盖出口重新检测、仅 IPv4 卡片、窗口缩放、订阅导入与弹窗释放。无头测试固定使用简单输入法，并在检查释放前让 GTK 处理队列回调；本机默认 Wayland 输入法保留文本控件的现象已用独立 GTK C 程序复现。

没有创建特权 TUN 网卡或执行 kTLS 环境测试。LAN 修复以实际 HTTP / SOCKS 流量和 TUN 共用路由配置校验，仍需部署新构建后在实际网卡环境验证。
