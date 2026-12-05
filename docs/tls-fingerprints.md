# 浏览器 TLS 策略

Android 与 Linux 的 ClientHello 指纹只提供 Chrome、Firefox 两种选择；普通 TCP TLS / REALITY 默认使用 Firefox，也可以显式关闭。此设置调整代理连接的 TLS 握手，不限制用户设备使用哪种浏览器。

## 配置与导入

| 输入 | 使用的策略 |
| --- | --- |
| 明确指定 `chrome`（忽略大小写及首尾空白） | Chrome |
| 未指定指纹、未填写名称或其他已启用的指纹名称 | Firefox |
| JSON `tls.utls.enabled=false`，或 Android 编辑器选择“不使用” | 普通 TLS |

此规则应用于普通 TCP TLS / REALITY 的 Clash `client-fingerprint`、URI 指纹参数及 JSON `tls.utls`；JSON 省略 `utls.enabled` 视为启用。它只归一外部订阅输入；内部配置仅接受 `chrome` / `firefox`，不包含旧浏览器模板、随机选择器或版本迁移。Android 的存储、编辑、导出与配置生成使用相同策略，显式关闭时导出 `enabled:false`。

Clash 的 `fingerprint` 是证书固定校验字段，与 ClientHello 指纹不同，不能混用。具体字段见 [Android 支持表](android/field-support.md) 和 [Linux 协议说明](linux/protocols.md)。

## 实现边界

Chrome 使用固定 Chrome155 模板，参考 [Xray 固定的 uTLS 提交](https://github.com/refraction-networking/utls/tree/a13c59ffe98b)。它包含真实可协商的 15 种套件、独立的混合与 X25519 密钥共享、GREASE、扩展乱序、Brotli 证书解压、ML-DSA 验证和信任锚标识扩展。ALPS 仅声明实际 ALPN 中的协议；HTTP/1.1 连接不会携带 h2 设置。普通 Chrome 支持 TLS 1.2/1.3，REALITY / Vision / ECH 路径使用 TLS 1.3；显式版本、套件与曲线必须符合所选策略。应用关闭 Chrome 会话恢复和 0-RTT。

Firefox 根据实际密码提供者生成 Firefox 风格的套件、组、签名与扩展顺序。普通握手可提供第二份独立密钥共享，真实 ECH 继续使用已有认证路径。它不宣称与某个完整 Firefox 版本逐字节等价。两种策略都不模拟浏览器的 HTTP 行为。

Android 的 Naive TCP / QUIC 使用协议自身固定的 Chromium 150 策略；Naive 与普通 QUIC 均不接收节点的浏览器选择器。Linux 的 Naive 和 QUIC 走各自现有 TLS 配置路径，不能把 Android 的 Naive 模板视为两端共有实现。两端均禁止将 Chrome155 TCP 模板用于 QUIC。

## 验证入口

Android 配置映射位于 `android/rust/crates/aerobox-config/tests/configuration/browser_tls.rs`；生产 TLS 工厂的 ALPN/ALPS、Firefox 布局与 HRR 检查复用 `android/rust/tests/tls-options/`。Chrome 字段捕获及握手回归位于 `android/rust/crates/aerobox-crypto/tests/chrome155_*.rs`，独立 Go 参考工具仅参与测试。Linux 的对应回归由 `linux/scripts/test-protocols.sh` 选择。

首包字段对照、内存握手、独立对端互通和 Android 真机运行是不同验证范围；配置可生成或首包匹配不能代替真实协议与设备验收。
