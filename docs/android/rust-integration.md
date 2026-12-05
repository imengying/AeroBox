# Android Rust 内核来源与边界

Android 工程的 Rust 源码最初从独立 core 的提交 `4c312077739ec7e2e94ac9cef1e29437f1ce017e` 导入。源码、锁文件、第三方许可及平台测试现统一位于 [android/rust](../../android/rust/)，Kotlin 平台桥接位于 [core/native](../../android/app/src/main/kotlin/com/aerobox/core/native/)。开发入口见 [Rust + Kotlin 开发](rust.md)，构建入口见 [构建说明](building.md)。

Gradle 直接编译同一提交中的 arm64 JNI 与 Kotlin，内核和 App 不通过 AAR 或外部仓库分发。生命周期、系统 DNS、TUN 文件描述符与网络回调由平台桥接提供；协议、分流和密码实现位于 Rust。只维护当前接口与配置，不保留旧内核 API 或数据库迁移层。

## 当前能力来源

- 外部节点格式与基础协议参考原 Android App 使用的 sing-box，当前实际字段以 [支持表](field-support.md) 为准。
- 浏览器 TLS 统一采用 [Chrome / Firefox 策略](../tls-fingerprints.md)。Naive 独立使用 Chromium 150 的 TCP / QUIC 策略；H2/H3 参数和参考工具见 [Naive 测试说明](rust/tests/reference/naive-profile-peer.md)。
- BBRv2 的来源、许可和实现差异保存在 [源码声明](../../android/rust/vendor/quinn-proto/src/congestion/bbr2/SOURCES.md)，对应通知随 APK 打包。
- `vendor/h2` 的专用 Naive 改动见 [来源说明](../../android/rust/vendor/h2/AEROBOX.md)。其他第三方许可保留在对应组件目录。

## 验证边界

宿主配置、密码与协议握手、Kotlin 平台回归、R8/JNI 检查及设备 VPN 验证分别提供不同证据。当前构建不能复用旧 AAR、四 ABI 安装包或已删除浏览器模板的测试数量作为通过结论。

保留的 [设备验证](rust/android-device-smoke.md)、[网络验证](rust/android-network-validation.md) 与 [网络切换记录](rust/android-network-handover.md) 描述当时的测试环境和源码。它们不表示当前 arm64 包已完成真机运行，也不覆盖所有服务端、Private DNS 和长期切网组合。当前版本的验证结果应记录实际执行的任务与限制。
