# 开发文档

项目仅在仓库根目录保留一份 `README.md`。开发说明、内核记录、测试说明和审查记录统一放在根目录的 `docs/`，按主题命名。Android、Linux 客户端和节点服务端源码分别位于 `android/`、`linux/` 和 `server/`；各文档开头标明命令应使用的源码目录。

## 常用入口

| 内容 | 文档 |
| --- | --- |
| 项目结构、CI 与统一发布 | [项目说明](../README.md) |
| 节点服务端配置与构建 | [服务端说明](../README.md#节点服务端) |
| 节点服务端依赖与协议补丁 | [依赖来源](server/third-party.md) |
| Android 构建与测试 | [构建说明](android/building.md) |
| Android 前端与内核开发 | [Rust + Kotlin 开发](android/rust.md) |
| Android 协议及字段支持 | [字段支持表](android/field-support.md) |
| 两端浏览器 TLS 策略 | [Chrome 与 Firefox](tls-fingerprints.md) |
| 内置规则与更新来源 | [规则资源](routing-assets.md) |
| Android 包体积与裁剪 | [APK 体积](android/apk-size.md) |
| Linux 构建、测试与文件布局 | [开发说明](linux/development.md) |
| Linux 协议及订阅字段 | [协议支持](linux/protocols.md) |
| Linux 网络诊断与专项验证 | [网络验证](linux/network-validation.md) |
| Linux 第三方源码与许可 | [来源说明](linux/third-party.md) |
| 项目审查与改进记录 | [整体审查](project-review-2026-12-04.md) |

## 详细记录

- [Android Rust 内核](android/rust/overview.md)、[平台接入](android/rust/android/app-integration.md)、[平台测试说明](android/rust/android/tests)与[协议参考测试](android/rust/tests)。
- [Android 密码组件](android/rust/crates/aerobox-crypto.md)与[Linux 密码组件](linux/crates/crypto.md)。
- [Linux 协议互通测试](linux/tests/network/interoperability.md)、[XHTTP 验证](linux/tests/network/XHTTP.md)与[规则资源](routing-assets.md)。
- [Linux 维护检查](linux/maintenance-review-2026-12-03.md)与[后续改进](linux/maintenance-followup-2026-12-04.md)。

带日期的审查、迁移和设备验证记录描述当时的代码与环境；当前构建方式、功能范围和验证边界以常用入口中的文档为准。历史记录中的本地产物路径用于定位当时的证据，产物不随仓库提交。
