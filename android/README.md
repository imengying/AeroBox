# AeroBox for Android
[![API](https://img.shields.io/badge/API-31%2B-brightgreen.svg?style=flat)](https://android-arsenal.com/api?level=31) [![Android CI](https://github.com/imengying/AeroBox/actions/workflows/android-ci.yml/badge.svg)](https://github.com/imengying/AeroBox/actions/workflows/android-ci.yml) [Releases](https://github.com/imengying/AeroBox/releases) [![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](./LICENSE)

AeroBox for Android combines a Rust 2024 proxy core with a native Kotlin Android app.

一款采用 Rust 2024 内核和 Kotlin 原生界面的 Android 通用代理软件。Android 工程位于 AeroBox 仓库的 `android/`，内核、配置与节点编辑在此同目录维护，支持范围见 [Rust 开发说明](docs/rust.md)。

## 下载 / Downloads

- [GitHub Releases](https://github.com/imengying/AeroBox/releases)：Android 正式版本使用 `android-v*` 标签
- [Android 测试版本](https://github.com/imengying/AeroBox/releases/tag/android-beta)

## 功能 / Features

- 基于 Rust 内核的 Android VPN 模式代理
- 订阅管理、手动更新、自动更新
- 节点编辑、搜索、批量删除、复制到本地分组、JSON 导出
- 订阅、节点、设置和自定义规则的手动备份与合并恢复
- 分应用代理
- 路由模式切换：全局代理 / 规则分流 / 直连
- 使用官方 Geo 规则集
- DNS 自定义，支持 DNS over TLS / HTTPS
- IPv6 支持、开机自连、系统始终开启 VPN、断线自动重连
- 节点延迟测试、错误日志、按需连接详情、诊断导出、通知栏快捷切换
- Material 3 + Jetpack Compose 界面

## 支持的代理协议 / Supported Proxy Protocols

- Shadowsocks
- Shadowsocks 2022
- VMess
- VLESS
- Trojan
- AnyTLS
- Hysteria 2
- TUIC
- SOCKS5
- HTTP Proxy
- Naive

节点高级设置包含 AnyTLS 空闲会话池、Hysteria 2 跳跃端口、TUIC/Naive QUIC 拥塞控制、传输层与 TLS 参数。TLS 节点支持跳过证书验证、整证书 SHA-256 和 SPKI 公钥固定校验；Naive 的 HTTPS、QUIC 模式均支持这些验证策略。具体可编辑字段随协议及传输方式变化。

## 支持的订阅格式 / Supported Subscription Formats

- Clash / Clash.Meta YAML
- 常见 URI 节点订阅格式
- sing-box outbound JSON / 常见 JSON 节点列表
- 支持读取部分订阅流量与到期信息
- 支持本地、扫码和单节点导入

说明：

- 当前主要是导入节点信息
- Clash 的证书指纹、ClientHello 指纹和客户端证书/私钥分别导入；JSON 导出保留对应字段。整证书固定校验使用 AeroBox 的 `tls.certificate_sha256` 字段
- Hysteria 2 带宽按整数 Mbps 存储；带单位的 Clash 带宽会精确换算，无法精确表示的值会报告导入错误
- 订阅中的分流规则等信息不会直接照搬进应用配置
- 远程订阅更新会覆盖节点编辑；需要保留的节点可复制到本地分组
- 备份包含明文凭据；恢复保留现有节点并添加备份中的副本，设置按备份恢复

## 系统要求 / Requirements

- Android 12+ (`minSdk 31`)
- 推荐使用 GitHub Actions 构建发布版本

## 本地开发 / Development

使用 JDK 25、Rust（版本见 `rust/rust-toolchain.toml`）、Android SDK 37.2 / Build Tools 37.0.0 和 NDK 30.0.16248370。
Gradle 9.8.2 由仓库中的 Wrapper 固定，并校验下载包 SHA-256。
Rust 源码与 Kotlin 桥接同仓库维护，Gradle 自动构建 JNI 库。

先安装 Rust Android targets。从仓库根目录进入 Android 工程，准备规则资源后构建：

```sh
cd android
bash scripts/ci/prepare-geo-assets.sh
python3 rust/scripts/run-bounded-build.py -- ./gradlew :app:testDebugUnitTest :app:lintRelease
python3 rust/scripts/run-bounded-build.py -- ./gradlew -PAEROBOX_ABIS=arm64-v8a :app:assembleDebug
```

统一构建入口限制进程组内存为 5 GiB，串行执行 Rust 和 Kotlin 构建。
本节的工具链文件及命令路径均相对 `android/`；Java 使用系统默认 JDK。
Android CI 与正式发布位于根目录的 [android-ci.yml](../.github/workflows/android-ci.yml) 和 [android-release.yml](../.github/workflows/android-release.yml)，辅助脚本位于 `android/scripts/ci/`。
完整构建约定见 [docs/building.md](docs/building.md)，开发与验证范围见 [docs/rust.md](docs/rust.md)。

## Credits

- Core: Rust runtime and vendored libraries in [rust/](rust/)
- Original Android core and external configuration formats: [SagerNet/sing-box](https://github.com/SagerNet/sing-box)
- Android runtime bridge: Kotlin / JNI
- UI & Android stack: AndroidX, Jetpack Compose, Room, WorkManager

## License

GPL-3.0-or-later

See [LICENSE](./LICENSE).
