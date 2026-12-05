> 源码目录：[linux](../../linux)。文中的构建命令和源码相对路径以该目录为准。

# 维护改进：2026-12-04

本次落实 [12 月 3 日检查](maintenance-review-2026-12-03.md) 中的连接正确性、任务取消、事务和性能测量改进。继续只维护当前配置，不添加旧版本迁移、兼容接口或按旧字段名称单独拒绝的逻辑。

## 已实施的改进

- **Chrome ALPN/ALPS 一致性**：TLS 层在序列化 ClientHello 时只保留实际 ALPN 中的 ALPS 协议；交集为空时不发送该扩展。HTTP/1.1 和自定义 ALPN 不再携带 h2 ALPS。沿用现有 Chrome/Firefox 指纹映射。[上游修复依据](https://github.com/SagerNet/sing-box/commit/ac752224f6cadb4c5bf363ea20e279e8931d2c19)。独立 uTLS 参考样本重新生成，实际线格式检查后继续完成握手和数据交换。
- **批量测速**：整个批次只取一次状态快照，复用现有 Tokio 执行器，最多同时探测 4 个节点，结果完成即发送到界面。切页、停止、配置变化和批次释放会取消排队及在途探测；批次身份、会话和订阅版本共同阻止旧结果覆盖新数据。
- **慢重载响应**：保持原有单次配置事务及回滚顺序，在准备和恢复过程中继续回答统计查询、关闭连接及退出请求。变更命令进入有界队列，已取消请求及时丢弃，队列满明确返回忙碌；网络事件也在排队事务之间获得处理机会。
- **设置保存**：保存、重置和恢复备份统一记录登录启动文件的实际字节与权限；应用事务失败时补偿恢复。若检测到启动文件被外部修改，则保留该修改并说明恢复失败。
- **DNS TCP/DoT keepalive**：按 [RFC 7828](https://www.rfc-editor.org/rfc/rfc7828.html) 协商空闲寿命，提前回收空闲连接；零超时停止接受新请求，等待已发送查询完成。缺失、畸形或重复选项撤销先前空闲寿命。取消最后请求会唤醒连接驱动，避免遗留空闲连接；UDP 不携带此选项，转发也不传播上一跳的连接寿命。
- **Hysteria2 Gecko**：接入长头 QUIC 分片、填充和逐片 Salamander 封装，以及 JSON、Clash、分享链接转换。发送队列、重组条目和字节数均有界；物理套接字背压时保留未发送分片，GRO 聚合包按原始数据报拆分后解码。套接字释放时取消驱动和定时器。线格式样本由固定版本的官方实现生成，普通单测无需 Go。
- **TUN 测量入口**：复用桌面权限测试的私有用户、网络、挂载命名空间，测 IPv4/IPv6 上下行数据并核对 BLAKE3。流量生成进程与应用分离，JSON 明确标记应用 CPU、RSS、峰值内存、FD 和上下文切换数的口径；上下文切换不等于精确唤醒次数，权限助手不计入应用进程 CPU。

TUN 基线仅在显式指定时运行；每个方向、每个地址族默认 16 MiB，最多 64 MiB。先检查小样本：

```sh
CARGO_INCREMENTAL=0 cargo test --locked --features network-fixtures \
  --test desktop_privileges -- --bench-tun --bytes=1048576
```

同一构建模式、负载和本机环境下的多轮结果才适合比较。调试构建的小样本不代表正式版性能。

## 上游能力边界

Hysteria2 Gecko 采用[官方线协议](https://github.com/SagerNet/sing-quic/blob/7e0a5869a5f4/hysteria2/gecko.go)，独立服务端测试覆盖 TCP/UDP、自定义填充、端口跳跃及丢包延迟恢复。重组按来源地址隔离并设置过期时间。

互通验证发现 sing-box 1.14.7 自身的大填充接收限制：其 quic-go `v0.61.0-sing-box-mod.16` 在 [`basicConn.ReadPacket`](https://github.com/SagerNet/quic-go/blob/v0.61.0-sing-box-mod.16/sys_conn.go#L152) 中向 Gecko 提供 1452 字节缓冲，[Gecko 将该缓冲直接传给底层接收](https://github.com/SagerNet/sing-quic/blob/ffca1ff8aeb0/hysteria2/gecko.go#L126)。用该版本固定的官方 Gecko/Salamander 源码和真实 UDP 回环探针验证，2048 字节填充在 1452 字节缓冲下重组超时，使用 65536 字节缓冲则完整恢复原始报文。因此真实服务端矩阵验证默认范围与 1024–1400 字节自定义范围；本项目的大填充接收由官方独立线格式和 GRO 测试覆盖，保持最高 2048 字节的配置能力，没有服务端版本识别或静默降级分支。

本轮不添加 BBR profile 的表面参数映射：当前 Quinn 的 BBR 只公开初始窗口，sing-quic 的三档还改变启动增益、退出条件、ACK 聚合等算法行为。Chrome QUIC 参数、Firefox 模板升级、HTTP/3 CONNECT 和 MASQUE 也需要各自的互通和性能验证，不能由 TCP 指纹模板或版本号更新替代。

独立参考服务端更新为 sing-box 1.14.7，下载归档 SHA256 为 `f75e976ec0159c7d4734708d66247303a3f5c923614aa37c5764bfd82e57b97a`，与官方 release digest 核对。参考程序与 Go 抓包工具仅用于开发验证，不进入应用或安装包。

## 本机空间清理

删除旧增量缓存、历史 release 构建和本包的失效 Cargo 构建，保留可复用的依赖缓存；清理 paru 下载归档/打包产物并保留 PKGBUILD/Git 记录。pacman 按 `KeepInstalled` 清理旧版本缓存，另清理超过一天的下载临时目录，没有卸载软件。

清理时根分区可用空间从约 8.1 GiB 恢复到约 46 GiB。后续构建会再次占用一定空间；本轮验证关闭增量编译并单任务构建。

## 验证结果

| 检查 | 结果 |
| --- | --- |
| DNS、会话重载、启动项补偿及 Gecko 库测试 | 254 项通过；DoT 测试改为确认客户端已处理零超时响应后再要求重连，保留原超时与并发断言；Gecko 大填充与 GRO 也通过最终定向复测 |
| 应用集成测试 | 9 组共 83 项通过，覆盖测速、设置与备份回滚、订阅参数、协议准入、Chrome/Firefox 真实握手及 VMess 当前字段校验 |
| `network_process_contract` | 107 项通过，1 项独立特权环境测试按原策略忽略 |
| TLS 独立互通 | 26 项通过，含 ALPS、Chrome155、ECH、TLS 1.2 重协商；应用 ALPN 测试另验证 h2/h1/h2+h1/自定义协议的实际握手 |
| 浏览器配置与 DNS 嵌套 TLS | 8 项通过，含生产 Chrome 握手、REALITY 认证、证书与 TLS 版本限制，以及 DNS 经独立 REALITY/Vision 服务端到本地 DoH 的查询 |
| sing-box 1.14.7 原生 QUIC 矩阵 | 13 项通过，含 Gecko、Salamander、TUIC、TCP/UDP、端口跳跃、丢包恢复、证书与凭证拒绝 |
| 应用到 sing-box 1.14.7 / Xray 26.11.9 | 4 组完整矩阵通过，覆盖协议订阅、TCP/UDP、传输组合、Vision/REALITY、XHTTP |
| 隔离桌面权限 | 两轮 IPv4/IPv6 TCP/UDP/DNS、撤销主线程 capabilities、真实权限助手及停止清理均通过 |
| TUN 基准 | 调试构建，IPv4/IPv6 上下行各 16 MiB，共 64 MiB；BLAKE3 校验和清理全部通过，记录应用 CPU、RSS、FD、上下文切换数 |
| Wayland | 1 倍、2 倍、1.25 倍缩放及本机中文桌面均通过；包含 IBus/libpinyin、Portal、启动项、页面释放与空闲 500 ms 内 0 帧 |
| 任务归属 | 376 个生产模块及独立 fuzz 工作区格式检查通过 |
| 静态检查 | 工作区全部目标 Clippy（`optional-peer-tests,stress-tests,ui-smoke`，`-D warnings`）、工作区格式和补丁检查通过 |

运行日志和 TUN JSON 输出保存在本机构建目录 `target/verification/`。Wayland 测试工具解包到 `target/wayland-tools/`，没有安装系统包或修改本机桌面偏好；中文验收使用固定程序副本，避免并行构建替换正在测试的可执行文件。

完成本轮构建与验证后，根分区仍有约 45 GiB 可用，`target/` 约 9.3 GiB；清理后保留的 paru 缓存约 5.8 MiB、pacman 已安装包缓存约 1.8 GiB。

本轮新增的 Chrome ALPN 回归还发现布局校验仍强制要求线上 h2 ALPS。已同步改为按实际 ALPN 验证；过滤扩展和布局校验共用一致规则，HTTP/1.1 / 自定义 ALPN 握手通过，原有证书与能力限制继续生效。
