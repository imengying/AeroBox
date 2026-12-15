> 源码目录：[linux](../../linux)。文中的构建命令和源码相对路径以该目录为准。

# 开发

Linux 应用位于 AeroBox 仓库的 `linux/`，拥有自己的 Cargo 工作区、锁文件和工具链配置；Android 在 `android/` 独立构建。以下命令及相对源码路径均以 `linux/` 为起点。

默认应用版本为 `0.1.0`，首个统一发布标签使用 `v0.1.0`；开发阶段先沿 `0.x` 迭代。

```sh
sudo pacman -S --needed rust gcc cmake pkgconf fontconfig libxkbcommon wayland
git clone https://github.com/imengying/AeroBox.git
cd AeroBox/linux
cargo build --release --locked
./target/release/AeroBox
```

Rust 工具链固定为 1.100.0，见 `rust-toolchain.toml`。依赖由 `Cargo.lock` 锁定。桌面和无头检查都使用 Slint 软件渲染，winit 后端仅启用 Wayland。文件对话框通过 `rfd` 调用 XDG Desktop Portal。Ubuntu 构建依赖为 `build-essential cmake pkg-config libfontconfig1-dev libxkbcommon-dev libwayland-dev`。

桌面窗口通过 `vendor/softbuffer` 向 Wayland 提交预乘透明度的 `ARGB8888` 缓冲区。更改窗口尺寸后首帧完整重绘。升级 Slint 或 softbuffer 时，在 Wayland 会话里确认普通窗口和弹窗遮罩保留透明圆角，最大化时四角填满，还原后圆角重新出现。

```sh
cargo xtask test     # 格式、Clippy、单元与集成测试
cargo xtask ui       # Slint 无头界面渲染检查（支持 AEROBOX_TEST_SCALE=1/1.25/2）
cargo xtask package  # 生成 target/packages/*.tar.gz
cargo clean
```

应用的本机代理入口固定为 `127.0.0.1:2080`，设置中不保存监听端口或局域网开关。普通集成测试通过独立服务实例使用临时目录、回环地址和临时端口，验证实际流量、节点与模式切换、回滚、下载、测速和启停，不依赖外部内核，不启动特权 TUN。慢规则下载测试同时持续查询状态，验证在线更新不会被首页轮询打断；传输测试检查分享链接缺省路径、Host 和免认证 SOCKS 的实际请求。

应用与 `src/net/` 共用 Linux Cargo 包；共享加密库 `crates/crypto`、测试辅助库和 `tools/xtask` 属于同一个 Cargo 工作区。四个包的版本统一继承 `linux/Cargo.toml` 的 `[workspace.package]`，构建与测试共用 `linux/Cargo.lock`。`cargo xtask test` 和 Linux CI 也会验证共享库 `../crates/net-common`。单独测试该库可运行 `cargo test --manifest-path ../crates/net-common/Cargo.toml --locked`。Linux 工作区统一使用 `network-fixtures,ui-smoke` 执行工作区 Clippy 与测试，复用同一组开发构建；`cargo test --workspace --features network-fixtures,ui-smoke --locked -- --test-threads=1` 可直接运行这些回归。`scripts/test-protocols.sh --crypto` 只运行密码组件，`--unit` 运行常用协议与密码回归。无需复制锁文件，也不需要 Go、独立协议服务端或内核 kTLS。测试串行运行，避免进程级资源限额与日志配置相互干扰。

`cargo xtask network` 检查网络任务的归属和独立 fuzz 工作区的格式。开发工具的格式、Clippy、Vision 状态机及基准工具测试统一由工作区检查执行一次。CI 在安装本地构建库之前先运行 `cargo test --locked -p aerobox-xtask --bin xtask package::tests::`，直接复用生产程序的版本输出代码检查打包契约；后续工作区测试跳过这些用例，避免重复。CI 的开发检查统一启用 `network-fixtures,ui-smoke`，同一次工作区测试包含进程重载、恢复及进程契约测试；本地不带 feature 的默认测试不会包含这些用例。持续模糊测试、性能对比与连接日志说明见 [网络诊断与验证](network-validation.md)。这些开发工具不随应用安装。`tools/xtask/fuzz` 保持 cargo-fuzz 所需的独立测试工作区和锁文件，引用根工作区的 xtask 状态机库；它不属于应用构建或发布产物。

测试精简依据见 [2026-12-03 维护检查](maintenance-review-2026-12-03.md)；后续实现、TUN 基线入口和上游能力边界见 [2026-12-04 维护改进](maintenance-followup-2026-12-04.md)。


Linux 日常工作流位于仓库根目录的 `.github/workflows/linux-*.yml`。`linux-ci.yml` 和 `linux-protocol-interop.yml` 在 main 推送或 pull request 时，跟踪各自的 Linux 源码、根目录 `crates/**` 和对应工作流文件；单独修改 Android、根 README 或 LICENSE 不触发 Linux 构建。手动运行各工作流也只执行 Linux 任务。`linux-ci.yml` 使用只读仓库权限，验收通过的 amd64 测试包保存为 `linux-ci-amd64` artifact，不发布 Release。`run` 步骤从 `linux/` 执行，缓存和上传等 action 的路径则从仓库根目录解析。

`Linux protocol interoperability` 是独立工作流，除上述路径触发外还支持每周及手动运行。使用 ubuntu-latest、固定 Go 工具链和依赖，以及经过 SHA256 校验的 sing-box 1.14.8、Xray 26.11.9，覆盖 XHTTP、Naive HTTP/2 / HTTP/3、VMess、SS 插件、TUIC、ECH、TLS 与应用协议互通，不重复运行应用单元测试。`linux-ci.yml` 执行 Rust 应用、网络组件、Slint 无头界面渲染和安装包检查，不构建外部 Go 测试服务或运行性能基准工具。参考服务端仅用于开发验证，不打包进 Release；打标签前检查主分支的 Linux CI 和互通工作流。kTLS 和特权 TUN 环境测试仍单独运行。

发布仅由根目录的 `release.yml` 负责。推送统一 `vMAJOR.MINOR.PATCH` 标签时，Android arm64-v8a、Linux amd64 与四种节点服务端产物在独立任务中构建，全部成功后公开同一个 Release；标签版本传入各平台构建并参与产物验收。main、PR 和手动 Linux CI 只提供测试 artifact，不更新 Beta 标签。正式安装包经保留 1 天的临时 artifact 交给统一发布任务，发布说明包含上一个统一标签以来的全部变更。CI 测试包、构建日志、Slint 界面截图、协议互通日志及 fuzz 语料保留 3 天。`scripts/ci-log.sh` 将 shell 输出写入 `target/build-logs/build.log`，保留原命令的失败状态。

Linux 的 Rust 缓存在工作流失败时也会保存可复用的编译结果，避免打包检查等后置失败丢失本轮依赖缓存。版本检查要求完整的版本号、括号中的非空源码修订和固定程序标识；不会把 `2.2.10` 或 `2.2.1-beta` 当作 `2.2.1`。源码修订可为提交号、统一标签或源码归档标识，检查已有安装包时不要求与当前检出的提交相同。

额外测试按需显式运行，测试服务端不属于应用运行依赖：

```sh
# 混合协议订阅、字段保留，以及真实 TLS ClientHello / 会话恢复
cargo test --test subscription_profiles --test tls_profiles
# 隔离命名空间内验证 TUN TCP/UDP/DNS、断网与崩溃恢复、停止清理
cargo test --test tun managed_tun_routes_traffic_and_restores_network_in_namespace -- --ignored
# 与独立 sing-box / Xray 服务端验证协议及 WS/gRPC/HTTP/XHTTP/Vision/REALITY 互通
AEROBOX_TEST_PEER=/path/to/sing-box AEROBOX_TEST_XRAY=/path/to/xray cargo test --test interop -- --ignored
# Naive HTTP/2、HTTP/3 的独立 Go 回显服务端
(cd tests/network/fixtures/naive-peer && go build -o /tmp/aerobox-naive-peer .)
AEROBOX_NAIVE_PEER=/tmp/aerobox-naive-peer cargo test --test naive_interop -- --ignored
# VMess、SS 插件、TUIC 0-RTT/UoT、Naive、ECH 与 TLS 分片：独立 Go 服务互通
scripts/test-protocols.sh
# 还可加入 sing-box、Xray 作为独立服务端
AEROBOX_TEST_PEER=/path/to/sing-box AEROBOX_TEST_XRAY=/path/to/xray scripts/test-protocols.sh
# Linux 6.14+ 且启用 kTLS：增加 ECH/kTLS 组合与 TLS 1.3 密钥更新测试
AEROBOX_TEST_KTLS_REKEY=1 scripts/test-protocols.sh
# 单独验证 kTLS 的密码套件、收发方向、半关闭、异常 EOF 与密钥更新
scripts/test-protocols.sh --ktls
```

独立服务端的传输测试包含 Chrome / Firefox 配置下的 VLESS WebSocket（含 early data）、gRPC、HTTP Upgrade、HTTP/2、Vision、REALITY Vision 和 AnyTLS，检查 TCP 大载荷、回传和 UDP；Vision / REALITY 还验证经 HTTP 和 SOCKS 入口传输的 HTTPS 大载荷，REALITY 额外覆盖空 short-id、显式 ALPN 和 TLS 1.3 密码套件。ECH 测试另外覆盖 Chrome / Firefox、TLS 分片，以及强制 HelloRetryRequest、配置轮换和拒绝早期数据后的重发；kTLS 组合通过 `AEROBOX_TEST_KTLS_REKEY=1` 显式启用，启用后失败不会自动降级。测试使用临时证书与合成凭据。TLS 测试直接检查发出的 ClientHello，并完成混合密钥交换、Brotli 证书解压、握手重试和会话恢复。

设置 `AEROBOX_TEST_PEER` 运行协议脚本时，还验证应用的 DNS 查询经独立 sing-box REALITY 服务端到达本地 DoH 服务，覆盖 Chrome / Firefox 和有无 Vision；递归查询必须成功，原始非递归查询仍保留原标志。这些测试不访问公共 DNS 或真实订阅。

应用传输互通矩阵需要同时提供 sing-box 和 Xray。Trojan / HTTPUpgrade 使用 Xray 验证：sing-box 1.14.6 的 Trojan 服务端把一次短读取判为认证失败，HTTP 升级的缓冲读取会触发该问题；测试仍完整检查 HTTP / SOCKS、上传、UDP 和节点 UDP 策略。

TUN 测试需要 `timeout`、`unshare`、`ip`、`nft` 和 `/dev/net/tun`，使用独立 SOCKS 测试服务端，覆盖 IPv4/IPv6 数据报、UDP/TCP DNS 接管、切换网关、断网恢复与停止，以及强制结束进程后的恢复；所有路由更改均限制在测试命名空间内。

桌面权限隔离可用 `cargo test --locked --features network-fixtures --test desktop_privileges -- --run` 验证，另需安装提供 `setcap` 的 libcap 工具。该测试在私有用户、网络、挂载命名空间中运行：主线程先撤销全部 capabilities，启动普通代理和工作线程，再对临时程序副本执行真实 `setcap`，通过正式 `AeroBox --network-privileges-fd` 内部入口接入权限助手。检查未授权副本不能接入、授权期间原连接保留、GUI 进程与全部线程仍无 capabilities，以及 TUN 的两轮 IPv4/IPv6 TCP/UDP/DNS 和停止清理；不修改原程序的文件权限。不带 `--run` 时只编译，不操作网络。权限进程没有公开监听端口或路径，仅接受父进程继承的 Unix socketpair，描述符通过 SCM_RIGHTS 传递。协议、DNS、状态管理仍在应用进程内；辅助进程只承担网络权限操作。

kTLS 测试显式运行，要求 Linux 6.14+、`CONFIG_TLS` 以及 AES-GCM / ChaCha20-Poly1305 内核算法。模块化内核可先执行 `sudo modprobe tls`；Ubuntu 托管 runner 可能未提供该模块，因此普通 CI 不运行这三项环境测试。`--ktls` 下的错误仍会使测试失败，不会静默跳过。

界面测试通过 Slint 内置的 `MinimalSoftwareWindow` 无头软件渲染执行，不依赖 Weston、Sway 或显示服务器。`cargo xtask ui` 构建启用 `ui-smoke` 的开发程序并运行 `scripts/test-ui.sh`，测试数据、截图逻辑及 `--smoke-test` 入口仅在该选项下编译，正式构建不启用此选项。`AEROBOX_TEST_SCALE=1.25 cargo xtask ui` 验证 1.25 倍缩放，`AEROBOX_TEST_SCALE=2 cargo xtask ui` 验证 2 倍缩放，`AEROBOX_TEST_WIDTH=480 cargo xtask ui` 检查窄窗口，`AEROBOX_TEST_WIDTH=1920 cargo xtask ui` 检查宽屏。截图输出在 `target/ui-smoke/`，覆盖浅色/深色首页、全部 7 个页面、规则编辑器、下拉菜单与启动恢复窗口。可通过 `CARGO_TARGET_DIR` 将生成文件放到仓库外。

`src/runtime.rs` 将订阅边界数据编译为 Rust 配置对象，启动和重载直接传递对象，JSON 只用于导入、持久化和诊断导出。`src/net/` 保存应用内的协议、DNS、路由、TUN 与会话实现，与界面共用 Cargo 包、版本和依赖锁文件。`engine/` 下的 `rules.rs`、`subscriptions.rs` 和 `backup.rs` 分别管理规则、订阅和备份。规则编辑器提交打开时的快照，保存前核对当前记录，避免覆盖后续更新。`engine.rs` 管理连接生命周期和事务回滚，并通过 `watch` 通道经 `slint::invoke_from_event_loop` 唤醒界面线程；会话退出主动触发清理，旧会话的通知不能停止新会话。界面按秒采样流量和运行时长。`protocol/` 严格转换节点参数，`model.rs` 管理数据与原子存储，`ui/` 保存 Slint 声明式界面，`src/ui/` 为 Rust 控制器。`vendor/` 保存带本项目修改的第三方源码，`tests/` 包含集成测试。GitHub Actions 使用 `ubuntu-latest`，仅构建 amd64。

应用自身的 DNS、入口、路由和选择组由 `src/runtime/configuration.rs` 直接构造。节点选择，以及外观、日志、测速选项等非网络设置，复用已验证配置，不重新读取规则源或转换全部节点；网络字段和规则变化仍重新准备配置。普通重载由 Session 完成一次检查和编译，必须停止旧入口的拓扑变更先预检。规则文件回收只发生在成功提交后，保留当前设置、活动会话及离线待用配置引用的文件，并检查缓存租约和逐文件更新锁。

系统代理优先通过 `dconf load` 批量写入，缺少 `dconf` 命令时由 `gsettings` 逐项写入。同一用户共用恢复记录与独占 `flock` 租约，异常退出、部分写入和恢复中断均可重试，检测到用户修改时放弃恢复。TUN 启动恢复与连接启停使用同一把操作锁，按网络命名空间读取应用数据目录下 `network/` 中的记录。窗口大小在 `window.json` 后台合并保存，设置和备份不含窗口字段。首页读取轻量状态，统计复用工作线程池。权限进程使用两条有界私有通道，套接字标记不与路由、防火墙操作排队，等待 IPC 时不持有套接字策略锁。

编辑器加载、保存和订阅自动更新在后台线程执行并通过 `slint::invoke_from_event_loop` 回调界面线程，不使用定时器轮询完成状态。

物理网络监控独立于 TUN，普通代理会话也能感知网络变化。没有默认路由的本地测试环境仍可使用回环连接；已联网后失去路由会暂停并等待恢复。断网期间可验证并保存待用配置、切换有效节点，恢复后再激活。开发 fixture 和应用共用 Session 生命周期，仅保留文件监听和信号适配。

CI 额外执行私有命名空间下的权限助手、带作用域 IPv6 DNS 和普通代理断网恢复测试，以及 1x / 1.25x / 2x 缩放下的 Slint 无头界面回归检查。

## 文件布局

下列源码路径均位于 `linux/` 内；Git 元数据、GitHub Actions 工作流和统一的 `docs/` 开发文档属于仓库根目录。

- `ui/`：Slint 声明式界面（Material 3 浅色/深色主题、通用组件、7 个页面、模态弹窗与恢复窗口）。
- `src/`：AeroBox 的数据、连接管理、协议转换与桌面界面控制器。
- `src/ui/`：Slint 控制器与页面逻辑；`smoke.rs` 负责无头界面渲染与回归检查。
- `resources/icons/`：应用图标。桌面入口由 `platform.rs` 按实际安装路径生成。
- `resources/rules/`：初始规则数据及来源说明。
- `build.rs`：构建时通过 `slint-build` 将 `ui/app.slint` 编译到 Cargo 输出目录。通过 Git 查询实际元数据路径，构建修订只匹配统一 `v*` 标签，正式构建使用 `release.yml` 传入的 `AEROBOX_VERSION`；本地构建默认使用 Cargo 版本。
- `tests/`：应用的集成测试；`network/` 保存协议回归、测试服务端、配置样例和测试辅助库。
- `src/net/`：与应用一起编译的网络实现。来源、版权和依赖说明见根目录的 [docs/linux/network-origin/](network-origin)。
- `tools/xtask/`：统一的 Rust 开发工具：打包、无头 UI 检查、网络基准、任务检查与 Vision 模糊测试。
- `examples/network-bench.rs`：基准测试使用的隔离应用进程，由 `cargo xtask bench` 驱动。
- `crates/crypto/`：应用和第三方传输依赖共用的密码原语、TLS 提供者与 HPKE；不单独发布。
- `vendor/`：第三方源码及对应许可；不保留上游 Docker 环境、交叉编译配置、独立发布和网站构建工具。
- `scripts/`：安装、卸载和无头界面 / 协议验证。
- `target/`：编译产物、安装包和截图，不提交到 Git。

开发说明、协议支持、测试说明和第三方来源统一放在根目录的 `docs/linux/`，入口见 [开发文档索引](../index.md)。

AeroBox 作为一个应用构建、测试和发布；连接管理和界面共用同一份状态，没有独立内核的安装或升级流程。

项目按全新应用维护当前的数据结构和内部接口，不提供历史版本的数据迁移、旧内核 API 或运行文件名回退。配置只定义当前支持的字段和取值；未知字段及不支持的值交给通用校验，不为历史字段增加黑名单、占位字段或专用拒绝分支。会话只接收 Rust 配置对象，网络变化由应用内部监听；订阅导入和诊断导出负责格式转换。规则缓存使用 `.aerobox-update.lock` / `.aerobox-update.tmp`，TUN 归属标记使用 `aerobox:`，开发测试环境变量使用 `AEROBOX_` 前缀。

安装包使用明确的文件清单，只包含正式程序、安装与卸载脚本和图标。许可、使用与开发文档保留在仓库，源码、测试、截图、基准工具及已嵌入程序的规则数据不重复打包。`cargo xtask package` 在 CI 中检查归档内容，并在临时目录验证安装与卸载。

界面参考 [Material 3 色彩角色](https://m3.material.io/styles/color/roles)，使用 Slint 原生声明式组件及系统字体渲染；配色、卡片、选中状态和间距统一在 `ui/theme.slint` 与 `ui/widgets.slint` 管理。

Chrome155 的参考互通测试还覆盖 ALPS、Brotli、独立密钥共享、客户端证书认证、REALITY 认证失败和 TLS 1.2 重协商。`scripts/test-protocols.sh` 构建测试用 Go 服务端并运行生产连接路径。密码组件的完整独立测试可用 `cargo test --locked -p aerobox-crypto` 运行；`crates/crypto/tests/fixtures` 中的 CBC peer，以及上述脚本生成的 `AEROBOX_TLS_PROFILE_PEER` / `AEROBOX_TLS12_RENEGOTIATION_PEER`，用于显式运行对应 ignored 互通测试。TLS 重协商参考服务端的补丁只用于测试，由上游源码哈希和补丁后哈希校验。

协议进程契约测试仍可显式运行：

```sh
cargo test --locked --features network-fixtures --test network_process_contract
```

该选项构建 `aerobox-network-fixture` 测试驱动，用于验证重载、取消和信号处理；正式构建不启用它，也不安装或启动它。默认 `cargo run` 仍启动 AeroBox。网络实现没有独立发布流程。

`cargo xtask test` 和 CI 使用 `network-fixtures,ui-smoke` 的同一组合执行开发检查，workspace 测试已包含进程恢复单元与 `network_process_contract`；不再另行重复执行。带 `--run` 的命名空间检查和默认忽略的网络用例仍显式运行。`cargo xtask package` 继续按默认 features 构建正式包，测试入口不进入发布程序。
