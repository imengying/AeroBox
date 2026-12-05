# AeroBox 整体审查：2026-12-04

本轮由一个主代理和两个子代理协作，分别检查跨平台构建发布、Android 应用边界，以及 Linux 应用和权限边界。先进行只读审查，随后修复用户提供的 Linux 中文输入／Portal CI 失败。随后按用户要求完善 Android TLS 内核、归并配置测试并调整双端统一发布。尚未修复的问题保留在下文。

Android 与 Linux 独立构建、各自保存依赖锁文件的组织方式清楚。现有代码已有配置校验、原子写入、连接取消、事务补偿和大量协议测试。本轮最值得优先处理的是权限、发布和配置一致性边界；没有证据支持立即合并两端内核或进行大规模重写。

2026-12-05 更新的构建约定：Android 仅支持 arm64-v8a，Linux 为 amd64；默认版本从 `0.1.0` 起步，先沿 `0.x` 开发。两端日常 CI 独立验证并上传测试 artifact，取消 main 自动更新 Beta Release。统一 `release.yml` 通过 `v*` 标签或手动选择已有标签发布，固定同一提交，在独立任务构建两个平台，汇总一个 APK 和一个 Linux 包；发布不重复完整日常回归。Android 暂用临时测试签名。下文四 ABI 和自动 Beta 的内容保留为前期改进记录，当前操作以根 README 和构建文档为准。


2026-12-05 设置与文档整理：Android 删除 SOCKS/HTTP 入站、域名兼容模式（FakeIP）及语言选择，VPN 只生成 TUN 入站与真实 DNS；界面、通知和扫码固定简体中文。相关偏好、备份字段与配置参数一并删除，只验证当前字段集合，不做旧字段读取或迁移。自定义远程规则继续使用私有缓存。项目 README 合并为根目录一份，开发与测试文档集中到 `docs/` 并按主题命名，统一入口为 [文档索引](index.md)。

本次验证：200 项 JVM 测试通过且无跳过，其中 90 份生成配置由同源 Rust 校验器检查；29 组 Kotlin 平台边界检查与 Release lint 通过。Linux xtask 28 项通过，实际 `0.1.0` release 构建、归档、生产程序、临时安装与卸载全部通过。版本/发布流程的 21 项本地模拟和 arm64 打包/导入的 20 项脚本检查通过；签名工具与 DEX 审计在脚本模拟中为替身，不能计作真实 APK 验收。此轮主机未构建 arm64 APK 或运行设备测试，远端构建耗时以 Actions 实测为准。

## 待处理问题

### P1：Linux 文件 capabilities 与权限助手的调用授权范围过宽

触发条件是将应用安装到所有本地用户可执行的位置，例如文档支持的 `/usr/local`，并至少完成一次 TUN 授权。安装器使用 0755；`Service::authorize_tun` 通过 `pkexec setcap` 为程序文件授予长期有效的网络 capabilities。

`--network-privileges-fd` 在普通桌面初始化前进入助手。助手只检查 Unix socket 对端为父进程且 UID 相同；另一个调用程序也能自行创建满足这两个条件的 socketpair。随后 `Nft` 接口接受通用 JSON 输入，`Route` 只限制消息类型，没有把操作限制到应用自有资源。因此，其他能够执行这个已授权文件的本地用户可以使用网络管理能力，无须再次经过本次用户的 polkit 授权。

依据：[授权逻辑](../linux/src/engine.rs)、[助手入口](../linux/src/main.rs)、[通道验证与请求分派](../linux/src/privileges.rs)、[安装器](../linux/scripts/install.sh)。关键位置分别为 `engine.rs:715`、`main.rs:27`、`privileges.rs:442/597`、`install.sh:10`。

建议将助手启动授权与允许使用的用户绑定，并把 RPC 收敛为经校验的应用网络操作。仅验证父子进程关系不能替代授权。这是条件性的本地网络权限问题，本轮通过代码链确认，未修改文件 capabilities 或实际执行系统网络变更，也不声称存在任意 root 代码执行。

## 已修复的数据完整性问题

### Android 损坏的 SRS 下载覆盖可用规则

原 [RuleSetFile.kt](../android/app/src/main/kotlin/com/aerobox/core/geo/RuleSetFile.kt) 仅检查 `SRS` 魔数，四字节的 `SRS + 版本1`、`SRS + 版本255` 都能覆盖有效缓存。现在下载和内置解压先写临时文件，关闭并同步后由 JNI 调用运行时同源的 SRS 解码器和规则编译器，完整验证版本、压缩载荷、结构和正则，再原子替换。失败保留旧文件及版本记录，输入限制为 64 MiB。

启动时在 IO 线程与更新锁内检查完整缓存；即使损坏缓存的版本号较新，也会回退内置资源。三个资源独立处理。界面上的下载状态只检查文件存在，不承担校验，也不会在 Compose 主线程编译规则。复用宿主 `check-config --check-rules` 和既有 JVM 用例验证真实解析器，不另建完整内核测试程序。

### Linux 成功导出自己无法恢复的备份

原 [backup.rs](../linux/src/backup.rs) 导出没有执行恢复入口的容量限制。现在导出和恢复共用 32 MiB 文件上限、订阅与规则集各 5000 项上限，并校验状态及二进制规则内容。合并前也检查合并后的资源数量；超过输出字节上限时，序列化立即失败，避免先分配整份超大文档。

全部检查通过后才原子写入目标。读取使用同一个已打开文件进行类型、大小检查及有界读取。现有备份测试覆盖坏 SRS、无效选择、超大文件、5000/5001 项边界、合并超限及失败后旧备份仍可恢复。

### Android 订阅删除或刷新覆盖用户的新选择

原 [SubscriptionRepository.kt](../android/app/src/main/kotlin/com/aerobox/data/repository/SubscriptionRepository.kt) 删除或刷新订阅时先读选择，异步事务后无条件写入回退节点。现在在节点修改锁内取得快照，事务成功后通过 DataStore 的条件更新修复选择；用户期间的新选择保留。跨订阅删除按固定顺序取得全部修改锁，避免回退节点在修复期间被另一操作删除。

刷新使用实际持久化的 ID，优先保留原节点或匹配节点，否则选择首个新节点，空订阅清除失效选择。数据库提交与选择修复不受页面协程取消打断。VPN 启动时回填默认节点也改为条件更新。回归使用真实 Preferences DataStore 和明确的协程门闩，覆盖并发选择、取消、事务失败及备份恢复后的新选择；未把这些测试视为 Room 或设备级并发验收。

本阶段验收：200 项 JVM 测试通过且无跳过，其中 90 份生成配置经过原生校验，8 项规则文件回归使用真实 SRS 解析器（该类合计约 0.30 秒），3 项选择竞态矩阵使用真实 DataStore。26 项 Android 原生宿主测试与 29 组 Kotlin 平台边界检查通过。Linux 15 项备份测试通过（测试执行约 3.26 秒），`cargo clippy --locked --lib --test backup -- -D warnings` 及双端 Rust 格式、差异检查通过。新增回归复用现有入口，没有新增 CI 构建任务。日志为 `android/build-logs/data-integrity-{native,checker,kotlin}.log` 和 `linux/target/verification/data-integrity-{backup,clippy}.log`。

本机没有安装 Android Rust targets，本阶段未构建 APK、执行新增 JNI 的设备调用或 R8 后 APK 审计，也未运行远端 Actions。JNI 声明、Rust 导出与 DEX 审计清单已静态核对；实际打包审计继续由现有 CI 执行。上方的 Linux 权限助手授权范围问题仍未处理。

## 本轮 Android 与发布改进

- 按用户选择保留 Beta 临时签名，它是测试构建的约定，不作为待修复问题。
- 正式发布统一为 `vMAJOR.MINOR.PATCH`，两端同时构建，五个安装包就绪后由单一任务公开 Release；日常 main/PR 按目录分别检查。Android 更新检测和 Linux 显示/网络 API 版本同步使用统一版本。
- 修复 Android ALPS 与实际 ALPN 不一致的问题，同步 Chrome、QQ、Naive TCP 与 randomized 的 ClientHello 校验。新增三项参数化回归在旧代码均失败，修改后通过，覆盖真实发送字节和 15 组 TLS 1.3 握手；服务器没有协商 ALPS，不能把结果扩展为 ALPS 接受、HRR 或 ECH 对拍通过。
- aerobox-config 的 20 个集成测试入口合并为一个，去掉重复测试并增强转换输出断言；共 65 项保留并通过。生命周期、DNS 取消和文件描述符所有权检查继续保留。修正配置代码格式及 workspace 元数据继承。
- [最近一次 Android CI](https://github.com/imengying/AeroBox/actions/runs/47282900641) 共约 42 分钟，四个 ABI 串行编译 1845 秒，回归测试 310 秒，lint 122 秒，Beta APK 177 秒。耗时主要来自原生构建。现在四个 ABI 分 runner 并行、精确源码缓存复用 JNI 库、按 ABI 保存 Rust 依赖缓存；每个 runner 继续使用单 Cargo 任务和既有内存上限。
- TLS/密码/指纹路径变更自动运行轻量 `tls-options` 回归，普通 Kotlin PR 不增加该编译；正式标签和手动运行也执行该套件。Beta 编译与 lint 使用同一变体，回归、打包和 lint 合并为一次 Gradle 调用；功能分支通过 PR 验证，避免 push 与 PR 重复运行。原生依赖审计、R8 后 JNI 审计和关键行为回归继续保留。远端实际提速尚未测量。

## 后续 Android 前端与内核对齐

继续按一个主代理、两个子代理执行，对照 Linux 的导入与协议转换，检查现有 11 种节点类型的字段链路。完整范围及尚未开放的 Linux 选项见 [字段支持表](android/field-support.md)。本轮没有把两端所有字段视为天然等价，也没有新增旧版本兼容层。

- 修复 gRPC `permit_without_stream` 被转换器读取后丢弃，连接到实际 HTTP/2 PING 行为；保留原有连接所有权和释放方式。轻量 HTTP/2 测试使用本地真实对端，不新增完整内核测试程序。
- 修复 PEM 行数组、TLS 曲线名称、HTTP 传输默认 ALPN 与显式 ALPN 的校验；TLS/REALITY 在公共握手路径检查实际协商结果，Naive 也要求 `h2`。
- 修复 Clash 证书 pin、TUIC 心跳/0-RTT、`udp:false` 的映射，保留重复和空请求头并同步 Host 编辑；复用数值不再悄悄变成默认值。已确认未接入的 Linux 参数给出字段诊断。
- 修复上述审查中的 STARTING 设置不一致：`RuntimeSettingsCoordinator` 在保存前等待启动结果，连接完成后重载，超时/取消不保存。`VpnRepository` 在取得配置锁后才预留 STARTING，避免设置等待与启动准备互相阻塞。用户停止时保留偏好供下次使用，继续保留失败补偿。
- 增加单个跨语言测试矩阵，真实 Kotlin 生成器和 JNI 前置配置准备代码的输出，交给 JNI 同源 `check_details` 验证；复用宿主原生依赖，不为矩阵构建 Android ABI。

单独运行 JVM 任务且未提供宿主校验器时，该矩阵会明确跳过；CI 回归脚本始终构建并传入校验器。HTTP/2/相关传输变更额外运行轻量 `http2-transport`，普通 Kotlin 变更仍跳过两个原生专项套件。

## 继续补齐高级字段

在上述对齐基础上，继续由一个主代理和两个子代理补齐可复用 Linux 实现的高级字段：

- AnyTLS 的客户端元数据真实写入 SETTINGS，禁止换行注入并按 UTF-8 字节数限制长度；禁用复用直接控制原生会话池。
- HTTP 代理支持自动/HTTP1/HTTP2、禁止降级、空闲与 PING 超时；实际 ALPN 决定 HTTP2 或 HTTP1 CONNECT，禁止降级时协商不符会在发送请求前失败。提取原有 HTTP 客户端模块，使轻量测试能够直接编译生产代码。
- TLS 握手超时覆盖 TCP、REALITY、Naive、普通 QUIC 和 TUIC 0-RTT 确认，ECH 准备和重试共用截止时间。证书链 pin 与 Linux 对齐，叶证书/SPKI/证书链采用备选匹配；CA pin 仍验证证书链、域名和时效，TLS 握手签名校验保留。
- Hysteria 2 增加 BBR/Reno 选择、Brutal 丢包补偿控制、随机跳端口间隔上限；Gecko 的后续接入见下文。
- 模型、JSON/Clash/URI 导入、编辑器、配置生成、节点身份和当前备份格式一并维护。Room 当前 schema 3 重新导出为 115 列，新增 10 列；不增加旧库迁移或自动清库逻辑。Clash `fingerprint` 现在按 Linux 转为证书链 pin，`certificate-sha256` 仍是叶证书 pin。

新增测试复用现有宿主和轻量入口，不编译完整内核单元测试程序。证书链用轻量 P-256 夹具执行真实握手；静默对端矩阵从实际 AndroidRuntime 入口验证九种配置在 100ms 握手超时后取消。CI 按实际相关路径选择专项，普通 Kotlin 改动仍跳过原生专项。

## 已修复的 Linux CI 问题

用户提供的失败发生在桌面集成测试阶段。旧版 Ubuntu Weston headless 没有虚拟 seat，GTK Portal 后端无法取得 seat；同时 `--no-install-recommends` 安装缺少 GTK 的 IBus 模块。原内层 shell 还会在 IBus 检查失败后继续运行 GUI，可能掩盖第一个失败。

本轮修改了相关测试脚本和工作流：

- 中文输入和 Portal 检查使用 Sway，泛化原有分数缩放脚本，保留 1.25 倍缩放与安装器检查。
- 使用 wtype 注册虚拟键盘，通过 stdin 门闩等待 GTK 焦点和输入上下文，随后发送真实 Wayland 按键；继续要求预编辑信号及“你好”提交。
- 在启动私有 D-Bus 前清理宿主显示变量，Sway 就绪后只更新私有会话的 Portal 激活环境。
- CI 显式安装 wtype、ibus-gtk3 和 ibus-gtk4；脚本中的检查失败会直接终止验收。

Weston seat 能力的来源见[上游提交](https://github.com/wayland-mirror/weston/commit/0126a5b4fc03c3ac7f023d87303bf09f7d494ac1)。没有关闭 `G_DEBUG=fatal-criticals`，也没有跳过中文输入或 Portal 断言。

## 验证范围

2026-12-05 的后续 CI 定位：提交 `9ac4aee` 的 [Linux 工作流](https://github.com/imengying/AeroBox/actions/runs/47326386572/job/145018497989) 共耗时 44 分 19 秒；所有前置功能检查成功，release 编译也完成，但安装包检查错误地要求 `AeroBox 2.2.1 ·`，而真实 CLI 包含修订号：`AeroBox 2.2.1 (9ac4aee) · Rust / GTK4 / Wayland`。这是打包断言漏验，并非版本注入或编译错误。

已修正为完整版本号、非空修订号与固定尾部校验，保留错版本拒绝。CLI 格式代码由轻量 xtask 回归直接复用；新增两项参数化测试在旧代码复现失败，并提前到安装 GTK／编译应用之前执行，后面的工作区检查跳过这两项。该次 CI 中 workspace 测试步骤为 13 分 18 秒、进程恢复／重载步骤为 12 分 26 秒、权限／DNS 为 4 分 14 秒，release 编译及打包为 5 分 34 秒；公开步骤时间不足以拆分每步内部编译与运行耗时。失败后的 Rust 缓存保存当时被跳过，现已启用 `cache-on-failure`。本次不据此承诺整个 CI 的固定提速比例。

初始审查中，Android 配置与指纹测试 78 项通过、1 项需要独立参考数据的测试忽略；Kotlin 生命周期／网络边界 11 项通过；Linux xtask 26 项通过、376 个生产模块的任务归属检查通过。Linux 工作区格式检查通过，Android 初始格式问题已在后续修复。29 个 Python 文件及 24 个 shell 文件通过语法检查。

修复后已完成 Linux `ui-smoke` 构建，以及完整中文输入、GUI Portal Settings.ReadAll、页面流程和剪贴板验收。1.25 倍缩放、桌面安装、重复启动复用窗口和异常状态恢复窗口检查也通过。故意使输入检查退出 37 时，脚本同样退出 37，且没有启动后续 GUI。构建和验证日志保存在本地 `linux/target/verification/`；截图及桌面日志位于 `linux/target/wayland/`。

本机是 Arch Linux，使用系统 Rust 1.100.1、GTK 4.24.2；并非 GitHub 托管 Ubuntu runner。本轮没有运行 Android APK／真机验收、全部协议互通或远端 GitHub Actions，也没有根据有限检查宣称整个项目不存在其他问题。

后续验证：Android 配置 65 项、TLS 定向 23 项、统一标签更新检查 9 项通过。TLS 的 15 个既有外部 peer/捕获测试继续忽略，未将忽略项计入通过数。更新检查由实际 Gradle/JVM 测试运行；Beta 打包/lint 与预编译 JNI 任务图解析通过。五个工作流通过 actionlint，发布草稿/产物缺失/上传失败顺序及 JNI 导入的提交、构建模式、校验和拒绝路径经过本地模拟。此轮未发布或触发远端 Actions，四 ABI 最终 APK 与 GitHub 耗时仍须由下一次 CI 验证。

统一版本补充验收：以 `AEROBOX_VERSION=9.8.7-ci-check` 重新构建 Linux ui-smoke 二进制，`--version` 确认采用传入版本；新的二进制再次通过完整中文输入和 GUI Portal Settings.ReadAll 检查。xtask 26 项测试通过。日志见 `linux/target/verification/unified-*.log`。

字段对齐补充验收：178 项 JVM 测试全部通过（无跳过），其中跨语言矩阵实际校验 52 份配置，包含预期拒绝的非法配置。Rust 配置 71 项、原生宿主边界 24 项、轻量 HTTP/2 12 项和 TLS 10 项通过；TLS 的 2 项外部 peer 用例仍按原约定忽略。Kotlin 平台边界的 29 组检查通过。Naive 最终 ALPN 修改已重新编译宿主原生运行时，随后完整 JVM 与平台检查通过。日志见 `android/build-logs/field-regression-final.log`（首次汇总及失败定位）、`native-config-checker-final.log` 和 `field-kotlin-final.log`（最终通过）。CI 路径选择的 16 种场景、actionlint、五种语言 XML、shell 语法及差异检查通过。仍未运行四 ABI APK、真机或公网协议互通验证。

高级字段补齐验收：189 项 JVM 测试全部通过（无跳过），其中跨语言矩阵校验 72 份配置；75 项 Rust 配置、25 项原生宿主边界、18 项轻量协议、11 项 TLS 测试通过，TLS 的 2 项既有外部 peer 用例仍忽略。29 组 Kotlin 平台边界检查通过。新增九种握手超时配置在真实 AndroidRuntime 入口完成取消验证；CA pin 拒绝错误域名及无关叶证书附加可信 CA，允许有效备选 pin。最终宿主校验器重新构建通过；KSP 导出当前 schema 3 的 115 列，与模型完全一致。13 种新增/相关路径的 CI 选择、actionlint、格式、XML、shell 和差异检查通过。日志为 `android/build-logs/fields2-{config,native,protocol,tls,checker-final,kotlin-final}.log`。未运行 Android 四 ABI APK、真机、远端 Actions 或公网互通，耗时优化仍以实际 CI 为准。


## Gecko、VLESS encryption 与 kTLS 接通

继续以一个主代理和两个子代理完成：

- Gecko 复用 Linux 的分片、重组、GRO、有界队列与生命周期实现，统一普通 UDP、跳端口、网络切换入口。官方向量和真实回环复用轻量传输套件。
- VLESS encryption 从导入、模型、编辑、身份、备份接到现有原生加密实现。加密 Vision 留在 VLESS 层，允许 WS 等附加传输；传统 Vision 保持外层 TLS/REALITY 规则。新增一次矩阵测试覆盖三种模式、Vision、TCP/WS 和恢复连接，共 24 次真实连接。
- kTLS 增加独立 TX/RX，复用 rustls 的密钥派生和票据管理。精确读取握手记录后才转移所有权，保留半关闭、截断检测和 KeyUpdate。拒绝不适用传输，内核不可用时明确报错。
- 增加三个当前模型字段，仍不增加旧版本迁移。非空 detour 和 VLESS 服务端 decryption 明确拒绝导入，避免错误变成可连接的另一种配置。
- 新测试继续使用既有宿主/轻量二进制；27 项临时仓库模拟验证路径选择，纯 Kotlin 改动不触发 TLS/HTTP2 专项。

实际 kTLS 卸载受宿主内核限制：本机启用 TLS ULP 返回 ENOENT。共用外部记录处理引擎已验证六种版本/密码套件组合的完整传输、密钥更新和半关闭；实际卸载的两项矩阵仍为显式可选测试，未计入通过数。

本阶段验收：195 项 JVM 测试全部通过（无跳过），跨语言矩阵校验 90 份生成配置；78 项 Rust 配置、26 项原生宿主边界、38 项轻量传输、12 项 TLS 测试通过。TLS 的两项既有外部 peer 和两项实际 kTLS 卸载测试显式忽略。29 组 Kotlin 平台边界检查通过。KSP 导出的当前 schema 3 为 118 列，与模型一致；5 个语言资源各 151 项同键。27 项路径选择、actionlint、Rust 格式、shell 和差异检查通过。日志为 `android/build-logs/fields3-{config,native-final,checker,kotlin,tls,record-engine}.log`。本轮没有运行四 ABI APK、真机或远端 Actions；实际内核卸载不可用的原因和手动入口见字段支持表。
