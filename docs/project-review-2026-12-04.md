# AeroBox 项目审查与改进

首次审查：2026-12-04；最近更新：2026-12-06。由一个主代理、两个子代理检查并修改 Android、Linux 和公共构建流程。本文保留当前结论与验证边界；功能入口见 [文档索引](index.md)。

## 当前项目约定

- Android 只构建 arm64-v8a，Linux 只构建 amd64；两端独立编译、分别维护依赖锁文件。
- 版本从 `0.1.0` 开始，完善期间使用 `0.x`。日常 CI 按源码目录触发并上传测试产物；一个 `release.yml` 接收统一 `v*` 标签或手动选择的已有标签，在独立任务构建两端后发布同一个 Release。不再自动更新 android-beta / linux-beta。
- Android 暂用临时测试签名。只维护当前配置与接口，不增加旧库、旧字段或旧内核迁移层。
- Android 固定简体中文，删除语言选择、局域网 SOCKS/HTTP 入站和域名兼容模式（FakeIP）；VPN 只生成 TUN 入站与真实 DNS。设置页只显示应用版本。
- 项目 README 只保留根目录一份；开发文档集中在根目录 `docs/`。第三方源码许可与必要的来源声明保留在对应组件目录。

## Android 前端与内核

现有 11 种节点类型的导入、编辑、存储、备份、配置生成和 Rust 校验已逐项检查。实际支持范围与明确拒绝的参数见 [字段支持表](android/field-support.md)，不将 Linux 的全部字段视为自动可用于 Android。

已接通 gRPC 空闲 PING、HTTP 版本与超时、AnyTLS 元数据和连接复用、TLS 握手截止时间与证书链 pin、Hysteria 2 拥塞与跳端口设置、Gecko、VLESS encryption，以及 kTLS 独立 TX/RX。HTTP 传输在发送代理请求前校验协商 ALPN；ECH 重试共用握手截止时间。模型、节点身份和当前备份格式同步维护。

浏览器指纹只保留 Chrome / Firefox，清除旧浏览器模板、随机选择器、废弃参考工具及对应测试文档。Chrome 使用与 Linux 相同的 Chrome155 模板，实际接入混合密钥交换、ML-DSA 证书链及握手签名验证；Firefox 根据已实现的密码能力生成握手。Naive 保留自身 Chromium 150 策略。配置语义与限制见 [TLS 策略](tls-fingerprints.md)。

Android 依赖更新为 Compose BOM 2026.12.00 / Material 3 1.5.0、Lifecycle 2.11.1、Kotlin 2.5.0、KSP 2.3.15 和 AGP 9.5.3。主题使用 MaterialExpressiveTheme，下拉菜单和 BottomSheet 适配新的稳定 API。密码与私钥隐藏时使用 SecureTextField，私钥显示时复用同一文本状态进行多行编辑，保留粘贴原文与换行；编辑草稿在保存和返回前同步最新输入。Core、Lifecycle、Work 的空 KTX 依赖改用主库，Room 移除重复 KTX 依赖；同时排除 Navigation 传入的旧 core-ktx，避免与新版 Core 重复定义类。

## 数据与运行状态

- **损坏规则覆盖有效缓存**：下载与内置解压先写临时文件，经 JNI 同源 SRS 解码器完整校验后再原子替换；失败保留原缓存。启动检查在 IO 线程和更新锁内完成，即使损坏缓存的版本更高，也会回退到内置资源。
- **订阅刷新覆盖新选择**：在节点修改锁内取得快照，事务成功后用 DataStore 条件更新修复选择。保留用户期间的新选择，跨订阅操作按固定顺序加锁；回归覆盖取消、失败与备份恢复交错。
- **STARTING 阶段设置不一致**：保存运行设置前等待启动结果，连接成功后重载；超时和取消不保存。配置锁先于 STARTING 预留，避免互相等待；继续保留重载失败补偿。
- **Linux 导出无法恢复的备份**：导出与恢复共用 32 MiB 文件上限、订阅/规则集各 5000 项限制，验证状态及 SRS；合并后再次检查数量，输出有界，成功后原子替换。

## Linux 授权

保留原来的桌面授权方式：首次启用 TUN 缺少网络权限时，通过 `pkexec setcap` 为当前可执行文件设置 NET_ADMIN / NET_RAW，授权成功后仅启动网络助手并在当前窗口启用 TUN；取消授权保留原连接与设置。替换程序后按需重新授权，无需在每次启动时重复授权。

主进程创建网络助手后撤销自身 capabilities，界面和协议处理以普通权限运行。助手只接受父进程继承的两条 Unix socketpair，通过 SCM_RIGHTS 传递描述符，没有公开监听地址。实现见 [网络授权](../linux/src/privileges.rs)。文件 capabilities 属于可执行文件，私有通道限制调用来源；它们不提供按桌面会话或按单条网络命令的权限隔离。

## 使用反馈修复

- Android 首页节点选择和节点管理页删除搜索框，节点管理删除全选、复制/分享和批量操作，保留逐项编辑与删除；连接详情作为设置中的独立入口，主题菜单按内容收紧宽度。
- 订阅添加、编辑的失败结果留在表单，保留原输入并允许修正重试，提交中阻止重复请求；远程订阅名称可留空自动识别。连续打开外部订阅链接时取消旧提交，旧回调不能关闭新表单。数据库保存成功后的自动更新调度故障单独记录，避免误报导入失败后重试产生重复订阅。
- 停止或切换 VPN 后，流量采样在等待前后及发布结果前检查会话是否仍有效；正常关闭不生成内核未运行错误，持续采样故障仍触发故障处理。
- 用户主动退出、停止系统用户或更改权限产生的 Android 退出记录不进入错误历史；崩溃、ANR 和其他异常退出仍保留。
- Linux 移除授权后的 GUI 退出/重启，文件授权只应用于新启动的权限助手。应用与内核日志统一遵循所选级别；默认 error 不写入或显示 INFO，启动和网络状态不再重复写日志。

## CI 与构建耗时

用户反馈的 Linux 44 分钟失败发生在包检查：真实版本含修订号 `AeroBox 2.2.1 (9ac4aee)`，旧断言却只接受不含修订号的文本。已统一 CLI 与检查契约，提前运行轻量版本回归，并在构建失败时保存 Cargo 缓存。

Linux 中文输入与 Portal 检查改用带虚拟键盘的 Sway，补齐 IBus GTK 模块；内层脚本失败立即终止。继续验证真实预编辑/“你好”提交、Portal 设置、剪贴板和分数缩放。

本轮还修正现有网络集成测试的三处过时假设：REDIRECT 计数不再被同链的 DNS DNAT 计数覆盖；重载回滚用例使用真正发生在激活阶段的故障；网络恢复检查按当前事件顺序等待就绪和重连。保留实际流量、源地址、资源身份和故障清理断言，未通过增加超时或跳过检查消除失败。

当前耗时优化：

- Android 原生专项按相关源码路径选择；配置测试归并到同一程序，减少重复链接。构建、单测、lint 复用 Gradle 调用及同变体产物。
- Linux 日常 Clippy、工作区/进程、权限和 UI 检查统一使用 `network-fixtures,ui-smoke`，减少不同 feature 集合导致的重复编译；release 包继续使用生产 feature。纯 UI、图标、样式和 Wayland 脚本改动不触发协议专项。
- 两端直接使用随源码固定的规则种子。Android 构建不再查询 GitHub 最新 Release 或下载浮动分支，资源来源、哈希及更新入口见 [规则资源](routing-assets.md)。

本地检查不能证明 GitHub runner 的总耗时；本轮不承诺固定分钟数或提速比例。

## 已发布版本验证

`8768044` / `v0.1.0` 的 Android Release Kotlin 编译、204 项 JVM 单测（无跳过）、29 组平台边界检查、Release lint 及 Debug/Release 重复类检查通过；90 份生成配置经过同源 Rust 校验器检查，规则回归使用真实 SRS 解码器。Rust 配置 72 项、原生宿主 27 项、轻量 HTTP/2 38 项、TLS 12 项、选定密码组件默认测试 16 项通过。另行运行的 23 项 Go 独立对端测试覆盖 Chrome TLS 1.2/1.3、ECH、ALPS、HRR、证书压缩、恢复、TLS 1.2 安全重协商及普通 TLS 的认证拒绝路径。ML-DSA 验证包含 239 个独立向量及普通 TLS / Chrome 共 22 次 OpenSSL 真实握手。lint 的唯一提示为 ChromeOS x86 ABI，而项目明确只支持 arm64。

Linux 统一 CI feature 下的完整 workspace/all-targets Clippy 通过；恢复原授权方式后再通过 lib/bin/tests Clippy、2 项权限通道单测、1 项授权生命周期回归和两轮私有命名空间真实流量/清理检查。复用本地 Sway 工具完成中文 IBus/libpinyin 预编辑与提交、GUI 进程读取 Portal 设置，以及节点选择、设置、全屏布局、导入和剪贴板回归。静止页面 500 ms 内没有持续请求动画帧，GUI capabilities 已清除。工作流 actionlint、Rust 格式、脚本语法和文档链接也纳入本地核对。

既有 `managed_kernel_capture_and_cleanup` 在独立 user/net/mount/PID 命名空间的一组 IPv6 配置下完整通过（37.86 秒），覆盖恢复、切网、nft 安装后消失、更新失败、半提交、读表故障和清理。未启用可选 resolved 分支，也未将其余五组 IPv6 默认/回环变体计为通过。

`v0.1.0` 的 Android CI、Linux CI 和独立协议互通均已通过，双端 Release 构建与发布也已通过。Android CI 约 18 分钟，Linux CI 约 33 分钟，Linux 工作区测试步骤仍占约 20 分钟。本机未执行 Android 真机验收，没有运行全部公网协议互通；真实 kTLS 卸载受宿主内核限制，不能用共用记录引擎测试代替。历史设备记录只描述当时源码与环境，不作为当前版本的通过结论。上述结果属于已发布版本，12 月 6 日使用反馈修复的验证另行记录。

## 12 月 6 日使用反馈验证（22ed882）

Android 的 Debug / Release Kotlin 编译、202 项 JVM 单测（无失败、错误或跳过）、29 组平台边界检查和 Release lint 通过；90 份生成配置继续通过同源 Rust 校验器。覆盖订阅失败后修正重试、重复提交与取消、流量采样遇到停止或会话切换，以及正常退出与真实崩溃的日志分类。删除已移除的批量选择、导出功能对应测试，保留实际配置字段与协议回归。lint 仍仅提示项目明确不支持的 ChromeOS x86 ABI；本轮未执行 Android 真机验收。

Linux 的 3 项日志单测、3 项授权与日志器隔离回归、5 项诊断集成检查通过，包含默认 error 级别下真实监听启停和应用 INFO 不进入日志，而 ERROR 正常保留；取消授权或激活失败保留原连接，关闭应用回收等待中的授权进程。私有命名空间内完成实际文件授权后接入助手的回归，GUI 进程不变且各线程 capabilities 保持为空，授权期间原连接保留，随后两轮 TUN IPv4/IPv6 TCP/UDP/DNS 与清理通过。隔离 Wayland 会话的中文预编辑、提交、GUI 读取 Portal 设置与完整页面流程通过，静止页面 500 ms 内没有持续动画帧。全工作区、全部目标的 Clippy（`-D warnings`）、Rust 格式与 206 个文档相对链接检查通过。

该提交的 Android CI、Linux CI 与独立协议互通检查均已通过。

## 12 月 6 日 Android 内核融合复核

继续由一个主代理、两个子代理检查 Kotlin 字段链路、Rust 配置与传输实现。统一 UoT、VMess alter ID、WS early data、Naive 并发的精确读取，修复 SOCKS 版本和非法并发被默认值替代的问题；不适用的传输字段明确诊断，编辑器保留切换时的隐藏草稿。协议范围仍为既有 11 种类型，模型与 Room、备份列一致，无需迁移。详见 [字段支持表](android/field-support.md)。

测速取消贯通 Kotlin、JNI 和单次原生请求，实际关闭对应探测 socket，其他测速与 VPN 保持有效。JNI 适配器纳入宿主测试编译，R8 审计同步使用当前方法签名。HTTP/2 与 gRPC 保留 PING 超时的 `TimedOut` 分类及底层错误链，远端流重置不会被之后的超时覆盖。

本地 212 项 JVM 单测、29 组平台边界检查、96 份同源 Rust 配置校验、73 项 Rust 配置测试、28 项宿主/DNS/会话测试及 15 项 HTTP/2 对端测试通过；Release lint 仅保留项目既定的 ChromeOS ABI 提示。Release R8 编译及输出 DEX 的 JNI 方法、签名和平台回调审计通过，207 个文档相对链接有效。新增验证覆盖调用前取消、并发测速隔离、实际连接清理、活动 VPN 继续握手，以及非法字段进入原生拒绝路径。本轮未执行 arm64 真机或全部公网服务端组合验收。

本地验证日志位于 `android/build-logs/`、`android/rust/target/verification/` 和 `linux/target/verification/`；这些构建产物不随仓库提交。
