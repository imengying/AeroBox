> 源码目录：[android](../../android)。文中的构建命令和源码相对路径以该目录为准。

# Rust + Kotlin 开发

Android 工程位于 AeroBox 仓库的 `android/`。下文路径均相对此工程目录：Rust 源码位于 `rust/`，Kotlin 平台桥接位于 `app/src/main/kotlin/com/aerobox/core/native/`，由同一次提交维护。共用的网络解析和证书策略代码位于仓库根目录的 `crates/`，Gradle 与 JNI 缓存跟踪这些源码。工程不再依赖相邻 `core` 仓库、外部 AAR 或单独的内核仓库变量。

## 功能范围

Android 支持 11 种节点类型、对应传输与 TLS 选项、普通 DNS、SRS 与自定义规则、分应用、测速、连接管理、日志、流量、备份和订阅。代理流量只通过系统 VPN 接入，不支持 SOCKS/HTTP 入站、局域网代理或 FakeIP。界面与通知固定使用简体中文，不支持语言选择或系统应用语言入口。SOCKS/HTTP 出站节点继续支持。节点字段以当前 `ProxyNode`、编辑器和 Rust 配置转换实现为准，不支持 ShadowTLS 和服务端功能。

按全新项目维护，只使用当前接口与配置。实现以简洁、高效为准，不增加旧版本兼容、历史数据迁移或旧内核接口。依赖升级须同步检查编译器、插件和实际调用的 API。

Kotlin 负责界面、订阅、配置、VpnService、TUN 建立和系统网络回调；Rust 2024 负责协议、TUN 数据处理及密码运算。`RustCore` 管理初始化、配置检查和测速，`AeroBoxVpnService` 持有 `RustVpnSession`。会话直接提供流量、连接和日志，平台回调通过 JNI 接入。原生函数及回调的 R8 保留规则在 `app/proguard-rules.pro`。

高频查询尽量在 Rust 中完成整理：流量一次 JNI 返回两个整数，避免状态预查询和 JSON；连接快照由 Rust 生成页面需要的字段，Kotlin 只解析一次并传递不可变列表。查询与关闭并发时核对会话身份，避免把正常停止记录为统计故障。Android 系统对象与 Compose 状态仍由 Kotlin 管理。

测速在进入 JNI 前登记独立请求，Kotlin 协程取消会传到该请求的原生取消令牌，关闭其 DNS/握手/探测任务。取消一个测速不停止 VPN 或其他测速；JNI 返回并完成相应清理后才释放临时平台对象，正常取消不写错误日志。请求 ID 不复用，取消和完成均回收登记，避免开始前取消或迟到回调影响新请求。

外部节点 URI、Clash/sing-box JSON 和 SRS 仍是支持的数据格式。Rust 配置转换会拒绝未知字段；订阅导入对已确认但未接入的 Linux 字段给出诊断，不声称会拒绝任意未知订阅字段。不能通过忽略字段来声称实现功能。数据库和备份仍使用当前 schema；旧内核 API 和版本迁移层不属于此开发分支。

Android 配置在 Rust 侧只经过一次 JSON 解析，再直接转换为运行时结构。App 不接受原型 `schema_version`、原生配置数组、混入的 `native` 配置或已废弃的 `experimental.v2ray_api`；启动、切换节点与测速只保留实际使用的 JNI 入口。TUN 由 Android VpnService 创建并传入文件描述符，配置层不再提供按 Linux 设备名创建 TUN 的旁路。

浏览器指纹只提供 Chrome 与 Firefox，配置导入、编辑和内核运行统一使用 [两端 TLS 策略](../tls-fingerprints.md)。

## 应用结构

Android 保持单个 `app` Gradle 模块，通过包和依赖注入划分职责。`AppContainer` 创建应用级数据库与仓库，`AppViewModelFactory` 只给页面注入需要的依赖。

| 位置 | 职责 |
| --- | --- |
| `ui/screens`、`ui/components` | Compose 展示、系统界面入口与用户事件 |
| `viewmodel` | 页面状态、协程生命周期与操作反馈；分组、备份、日志各自使用独立 ViewModel |
| `data/repository`、`data/database` | 订阅读取、事务、设置和备份；文档元数据及流读取在 IO，内容解析和节点去重在 Default |
| `core/config`、`core/subscription` | 当前字段的配置生成与外部订阅格式解析 |
| `service`、`core/native` | Android VPN 生命周期、网络回调及 Rust JNI 边界 |
| `rust` | 配置验证、协议、路由、DNS、TUN 数据处理及密码运算 |

`SubscriptionMessages` 单独整理订阅结果的提示文案，`DiagnosticReport` 生成日志导出的诊断内容。`UiOperationState` 统一跟踪并发操作，所有操作结束后才清除忙碌状态，协程取消不会变成失败提示。分组改名与文件操作由 ViewModel 持有任务，避免页面重建中断任务。

自动更新只处理启用了自动更新的远程订阅。`SubscriptionUpdateScheduler` 使用最短更新间隔作为周期，在首次调度及每次成功更新后通过 `setNextScheduleTimeOverride` 指定最早到期时间。WorkManager 的最小周期间隔、联网条件与系统调度仍会影响实际执行时间。

只保留当前 Room schema 和备份格式。`PendingRestore` 用于当前数据库与设置之间的崩溃恢复；自动更新任务调度失败只记录错误，不能把已提交的恢复报成失败。已删除未使用的节点分享导出入口，字段回归直接覆盖生产用的出站配置生成器，备份继续通过独立的备份编解码器处理。

## 节点字段

Gecko、VLESS encryption 与可选 kTLS 已接通模型、导入、编辑和原生运行逻辑。kTLS 依赖设备内核，默认关闭；系统不支持时明确失败。字段组合和验证范围以支持表为准。

当前协议、字段链路、本轮修复和 Linux 差异见 [字段支持表](field-support.md)。配置校验通过不等同于所有服务端和网络组合已经互通验收。

AnyTLS 的空闲检查间隔、空闲超时和最小保留会话数已贯通 Clash/JSON 导入、Room、编辑器、配置生成与原生会话池。Clash 间隔使用秒数，JSON 使用带单位的时长；当前内核的显式间隔和超时范围为 6 到 4294967295 个整秒，留空使用 30 秒。最小会话数允许显式为 0。

TLS 的 ClientHello 指纹、整证书 SHA-256（十六进制）、证书链 SHA-256 与 SPKI SHA-256（Base64）分别存储。Clash `fingerprint` 与 Linux 一致映射为证书链 pin，`certificate-sha256` 为叶证书 pin。三种 pin 为备选匹配，可替代公共 CA 验证；固定 CA 时仍校验链、域名和有效期。与自定义 CA 同时配置时报告冲突，`insecure` 不会绕过已指定的 pin。Clash 的 `certificate`/`private-key` 按 mTLS 客户端凭据导入，`ech-opts.config` 的 Base64 按 ECH CONFIGS PEM 传给内核。

Naive HTTPS 与 QUIC 共用节点的证书验证策略，保留自身的握手特征；任意 ClientHello 配置和 mTLS 仍不属于 Naive 支持范围。额外请求头保留所有值。编辑器根据当前协议和传输显示生效字段，冲突字段仍可修改或清除，保存前继续执行原生配置检查。

Hysteria 2 带宽当前使用整数 Mbps，Clash 的 K/M/G/T 单位和字节单位只做无损换算；无法表示的值会产生导入诊断，不做取整。Hy2/AnyTLS URI 支持省略端口时默认 443，Hy2 还支持地址中的跳跃端口及 `pinSHA256`。

## 构建

使用系统默认 JDK 25、Android SDK 37.2 / Build Tools 37.0.0、NDK 30.0.16248370 和 Gradle Wrapper 9.8.2。Rust 版本固定在 `rust/rust-toolchain.toml`。仅构建 `arm64-v8a`，首次安装 `aarch64-linux-android` Rust target。规则初始数据已随源码保存，见 [资源说明](../routing-assets.md)。当前默认应用版本为 `0.1.0`／versionCode `100`，统一发布从 `v0.1.0` 开始。

从仓库根目录先进入 Android 工程，再执行后续命令：

```sh
cd android

# JVM 回归只编译 Kotlin，不构建 Rust。
python3 rust/scripts/run-bounded-build.py -- ./gradlew --no-daemon --max-workers=1 :app:testDebugUnitTest

# arm64 调试 APK；普通 Kotlin 修改复用未变化的 Rust 库。
python3 rust/scripts/run-bounded-build.py -- ./gradlew --no-daemon --max-workers=1 \
  -PAEROBOX_ABIS=arm64-v8a :app:assembleDebug

# 只构建 arm64 Release APK。
python3 rust/scripts/run-bounded-build.py -- ./gradlew --no-daemon --max-workers=1 :app:assembleRelease
```

`buildRustNative` 自动调用 Cargo、检查纯 Rust 依赖和动态链接库，并把原生库交给 AGP。Cargo 缓存位于 `rust/target/android-cargo/`，生成的 JNI 库位于 `app/build/generated/rust/jniLibs/`。Kotlin 桥接直接参与 App 编译和 R8，不再打包、解包 AAR。`AEROBOX_ABIS` 仅接受 `arm64-v8a`，其他 Android ABI 不再构建；宿主测试仍使用构建机架构。Rust 默认 `release`，本地调试可用 `-PAEROBOX_RUST_PROFILE=dev`。

Linux 构建入口串行执行并限制内存为 5 GiB、swap 为 1 GiB；需要 systemd scope 权限。构建脚本按自身位置定位 `android/`，构建锁与资源日志位于 `android/rust/target/build-control/`（相对仓库根目录），不使用 Git 顶层目录作为 Android 工程根目录。构建和模拟器错开运行。CI 使用同一 Gradle 任务，不需要 `AEROBOX_CORE_REPOSITORY`、`AEROBOX_CORE_REF` 或内核访问 token；详见 [building.md](building.md)。

## 验证范围

默认 CI 仅运行 App 配置、Android 原生接口及 Kotlin 回归。日常开发按实际修改点验证：页面或文案调整做必要编译检查，连接和配置逻辑运行相关回归，修改协议时才运行对应专项。通过后不重复扩大测试，不因小改动重跑全部协议或设备验收。

配置用例通过一个 `configuration` 集成入口按功能模块组织，避免为每个文件重复链接测试程序。回归脚本还构建宿主 `check-config`，让真实 Kotlin 生成配置经过 JNI 同源的原生校验。其 `--check-rules PATH` 入口供 JVM 规则文件回归复用实际 SRS 解码器与编译器；单独执行 JVM 任务而未提供校验器时会明确跳过配置矩阵与 SRS 回归。

`aerobox-android` 的宿主单测同时编译实际 JNI 适配器，在本地即可发现 JNI 类型和接口错误；不要求启动 JVM 或 Android 模拟器。arm64 交叉编译及 R8 后的方法/签名审计仍由构建流程执行，宿主检查不能代替设备运行验收。

规则下载和内置资源解压均在完整校验后原子替换，失败保留旧缓存与版本；原始 SRS 上限为 64 MiB，内置 XZ 解码器内存上限为 128 MiB。启动时在 IO 线程验证缓存，损坏文件可回退内置资源；界面显示文件状态不触发规则编译。新增 JNI 校验入口纳入现有 R8 后审计。

CI 对 TLS/密码/指纹路径变更额外执行轻量 `tls-options`，覆盖 ALPS 必须属于实际 ALPN 的线格式与握手回归。HTTP/2、gRPC、相关传输及握手变化选择轻量 `http2-transport`，检查协商策略和真实本地 HTTP/2 对端的保活行为。手动 CI 执行两者；普通 Kotlin PR 不编译这两个专项套件。统一 Release 只编译、lint、审计与签名，不重复完整 CI 回归。

`vendor/shoes`、HTTP/2、HTTP/3 等底层库的整套测试不作为默认门槛。即使只过滤某个模块，`cargo test --lib` 仍需编译整个内核测试程序；不要用它验证普通 App 改动。历史测试数量不代表产品功能范围，也不作为继续扩展功能的依据。

已清除重复的宿主 CLI、桌面进程管理/特权网络测试、外网冒烟测试、压力与吞吐基准，以及 App 不支持的协议集成用例。保留 App 边界、实际协议、路由和内存释放检查。底层 `shoes` 可执行程序仍供协议互通用例充当测试对端；Android 只使用嵌入式库。测试目录、构建清单和锁文件同步维护，清理不升级依赖。

WireGuard、Snell、Sudoku、XHTTP 和 ShadowTLS 的协议实现、配置分支、专属测试及 WireGuard 依赖已从内核移除。Naive 使用的 HTTP/3 流适配、Vision 使用的 TLS Hello 解析已移至共享模块；VPN 的 IP/TCP 栈、Chrome/Firefox TLS 策略和 Shadowsocks 插件继续保留。独立测试及夹具不触发 Gradle 的 Android 原生库重建。

裁剪后 arm64 Release APK 为 14.12 MiB，原 sing-box 版为 21.24 MiB；对比口径、实际清理范围和验证边界见 [APK 体积与裁剪](apk-size.md)。

## 接续状态

独立 core 的会话决策和源码来源见 [整合记录](rust-integration.md)。根目录的 `docs/android/rust/` 保留迁移过程中的协议及设备记录，旧目录和旧安装包路径仅用于历史溯源。以当前构建及实际验证结果判断交付范围，不将配置可生成或 App 可编译视为全部协议已验收。

TLS 分片覆盖首次及 HelloRetryRequest 后的第二次 ClientHello，保留 CCS 和握手内容；写入取消后继续完成原有待发送数据。Android 与 Linux 的代理及 DNS TLS 共用根目录 `crates/tls-cert-policy` 中的泄露公钥拒绝策略，自定义 CA、证书固定和跳过普通链验证均不能绕过。
