> 源码目录：[linux](../../linux)。文中的构建命令和源码相对路径以该目录为准。

# 测试与维护检查：2026-12-03

本轮先将已验证的桌面、会话和配置整合推送至 `main`（`f9acc8c`），随后清理测试并检查上游。当前应用使用自己的 Rust 网络实现，sing-box 的更新需要逐项核对到对应代码。

测试规模较大有实际原因：协议与传输组合、字节级加解密、半关闭、取消、重载回滚及权限隔离分别有不同的失败方式。本轮发现的浪费主要来自重复执行、无行为断言的测试，以及吞吐基准与正确性测试共用默认入口。不能仅凭测试总数判断冗余。

## 本轮清理

| 清理内容 | 保留的有效覆盖 |
| --- | --- |
| 删除 11 项网络弱测试：无断言构造、仅检查对象存在或固定数组长度、枚举自相等、标准库字节序和异或恒等式、常量重复断言 | 实际 DNS 任务创建、套接字与配额释放、VMess 请求和响应处理、分片、认证长度及篡改拒绝；DNS 背景任务测试改为调用真实 provider 的 `create_handle` |
| 合并 2 项应用层重复测试 | VMess 三种导入格式与密码套件矩阵；订阅准入仍逐项检查节点名称、错误原因和有效节点存活 |
| VLESS 的 31 个重复输入缩为 4 种独特组合 | IPv4/IPv6、不同 short-id、REALITY/Vision、指纹、UDP，以及持久化重开后的节点列表；原测试没有分页或数量阈值断言 |
| 5 处磁盘写入失败场景复用 `BlockStateWrite`，共用空闲端口辅助函数 | 规则、配置和备份失败回滚的全部断言 |
| 35 个每次传输 2 GiB 的吞吐基准标为显式运行 | 保留所有吞吐和校验基准；普通压力测试不再顺带产生约 70 GiB 流量，TUN 基准也必须明确选择 |
| 移除 `xtask network` 重复启动的工具格式、Clippy、单元测试 | 全部由工作区检查执行一次；任务归属及独立 fuzz 工作区格式检查继续保留 |

CI 原来只启用 `network-fixtures` 运行权限助手，没有执行同一 feature 下的进程重载、恢复及进程契约测试。本轮增加明确步骤，只筛选受此 feature 控制的库测试模块；普通会话测试仍由工作区检查执行。这属于补齐实际覆盖，不能与重复测试一并删除。

验证还发现重连测试可能消费前一次 DNS 查询的通知，提前发出关闭信号；SOCKS 就绪辅助函数又将连接切换中的暂态 reset 转成 panic。本轮改为确认本次慢 DNS 查询实际开始后再关闭，并分开就绪重试与实际 CONNECT 的错误返回，保留全部截止时间和取消断言。

完整进程契约检查还暴露了 VLESS 错误方向字段的过时断言：测试仍期待已经删除的专用提示。本轮保留双侧均解析失败、凭证不泄露、不启动监听及端口释放的契约，去掉对专用错误措辞的依赖；没有恢复专用拒绝分支。正常内联证书文件的测试名称也去掉了误导性的 `legacy`。

需要运行吞吐基准时，先选择单个用例并准备该用例的独立服务端；TUN 用例另需网络权限。例如：

```sh
cargo test --locked --features stress-tests --test network_stress benchmarks -- --ignored --list
cargo test --locked --features stress-tests --test network_stress \
  benchmarks::test_vmess_aes_shoes_client_shoes_server_2gb_verified \
  -- --ignored --exact --nocapture
```

## 上游核对

检查时官方最新稳定版为 [sing-box 1.14.7](https://github.com/SagerNet/sing-box/releases/tag/v1.14.7)，预览版为 [1.15.0-alpha.16](https://github.com/SagerNet/sing-box/releases/tag/v1.15.0-alpha.16)，均发布于 2026-12-01。官方 API 的 `v1.14.6...v1.14.7` 对比包含 24 个提交，实际内容比发布页的概括说明更有用。

| 优先级 | 值得跟进的内容 | 本项目对应情况与实施边界 |
| --- | --- | --- |
| 高 | [ALPN/ALPS 一致性修复](https://github.com/SagerNet/sing-box/commit/ac752224f6cadb4c5bf363ea20e279e8931d2c19) | `src/net/rustls_config_util/browser.rs` 无条件为 Chrome 配置 h2 ALPS；`vendor/rustls/rustls/src/client/alps.rs` 只检查 ALPN 非空，没有取交集。显式只声明 `http/1.1` 时仍可能声明 h2 ALPS。应按实际 ALPN 生成扩展，并同步真实 ClientHello 与独立参考样本。此为代码核对确认的缺口，本轮未修改握手实现。 |
| 中 | [DNS 复用连接失效处理](https://github.com/SagerNet/sing-box/commit/c9bad11f35d0dddd82b43d5aebce4841263fcefb)与 [EDNS0 TCP keepalive](https://github.com/SagerNet/sing-box/commit/6a12d5af2305f2864e7b7bc8ce925b67c9506232) | 当前 DNS 已有超时退役、重建和取消隔离，不能直接认定存在上游同一故障。尚未接入服务端声明的 EDNS0 TCP 空闲寿命，可减少复用过期连接后的等待；需覆盖 TCP/DoT 并发、零超时与服务端不支持扩展等场景。 |
| 中 | [Hysteria2 的 Gecko、BBR profile 和 Chrome QUIC 参数](https://sing-box.sagernet.org/configuration/outbound/hysteria2/) | 当前有 Salamander、BBR/Reno、Brutal 与端口跳跃，但没有这些高级选项。先按实际节点需求补参数与对应实现。Chrome TCP TLS 模板不能直接套在 QUIC；需要独立检查传输参数、证书算法、接收窗口和数据包大小。 |
| 中 | 浏览器模板持续更新 | 当前 Chrome155 已接入，Firefox 仍采用 Firefox120 风格布局。更新 Firefox 应核对实际握手能力与独立样本；指纹名称仍按现有 Chrome/Firefox 映射规则处理。 |
| 后续 | [1.15 的 TUN 栈和缓存写缓冲方向](https://sing-box.sagernet.org/changelog/#1150-alpha3)、[缓存缓冲配置](https://sing-box.sagernet.org/configuration/experimental/cache-file/) | 新 TUN 栈的收益需要本机实测。本项目现有 `xtask bench` 测回环 SOCKS，不测 TUN；先补私有命名空间下的 TUN 吞吐、CPU、内存和唤醒基线。Fake IP 已有 256 地址预留、定时快照及未变化跳过，继续优化应集中在快照重写成本，并保留崩溃后不重用地址的保证。 |
| 按需求 | [HTTP/3 CONNECT](https://sing-box.sagernet.org/configuration/outbound/http/)和 MASQUE | HTTP/3 CONNECT 可扩充当前 HTTP 出站；MASQUE 是额外的 IP 代理能力。两者均属功能扩展，优先级低于现有连接正确性和本机性能。 |

上游的[无关网卡变化不重置连接](https://github.com/SagerNet/sing-box/commit/7359b04327751b8f57bee92b72bc5436e3b1ce42)方向已体现在本项目的物理路径快照和对应测试中。AnyTLS 默认不发送 metadata 也已经实现。以上能力应保持验证，不重复添加实现。

本仓互通工作流仍固定使用 sing-box 1.14.6。更新参考服务端至 1.14.7 时，应核验下载摘要并重跑实际互通矩阵；当前记录不声称已通过新版本的全部互通。

## 项目内仍可优化的部分

1. **批量测速**：`src/engine.rs::test_subscription_node` 每个节点克隆完整 State，`src/ui/nodes.rs` 的批次没有取消令牌。可以共享一次批次快照，并在停止或页面失效时取消剩余队列，保留逐个结果立即显示。
2. **慢重载期间的响应**：`src/net/process.rs` 的 actor 在准备和激活路径直接等待，统计与选择命令可能排队。应把准备阶段做成可取消、可轮询的在途任务，同时保留配置提交与回滚边界。
3. **设置保存事务**：`src/engine.rs::save_form/reset_form/restore_backup_form` 先改变登录启动项，再保存应用配置。后者失败已有明确提示，但本机启动项可能已改变；可加入补偿回滚，使失败结果更一致。
4. **测试准备条件**：部分可选 h2mux/TUN/QUIC 场景在入口探测成功后仍固定休眠。应逐步改为明确的就绪信号或有期限的探测，分别验证慢机与快速失败；本轮没有盲删这些等待。

实施以上改进时继续只定义当前支持的配置，未知字段由通用校验处理。性能目标需要测量前后差异，避免把版本号更新或测试数量减少当作性能提升。

## 验证结果

| 检查 | 结果 |
| --- | --- |
| DNS provider、VMess 和受 `network-fixtures` 控制的进程恢复库测试 | 67 项通过，包含修正后的重连取消场景 |
| 本轮修改的 8 组应用层集成测试 | 71 项通过 |
| `network_process_contract` | 首轮 106 项通过、1 项特权场景忽略，1 项过时措辞断言失败；修正后该项定向复测通过，证书用例重命名后也复测通过，共覆盖 107 项 |
| `aerobox-xtask` 测试 | 26 项通过 |
| `cargo xtask network` | 374 个生产模块的任务归属及独立 fuzz 格式检查通过 |
| 工作区 Clippy | `--all-targets --features stress-tests,ui-smoke --locked -D warnings` 通过，包含吞吐基准目标的编译检查 |
| 格式与补丁 | `cargo fmt --all --check`、`git diff --check` 通过 |

35 项吞吐基准均已核对为显式运行，本轮没有执行大流量基准或声称获得性能提升。sing-box 1.14.7 的互通仍需在更新参考服务端后单独验证。
