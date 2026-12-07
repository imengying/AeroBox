# Shadowsocks 服务层来源与补丁

`server/vendor/shadowsocks-service` 是 `shadowsocks-service 1.25.0` 的 Linux SS2022 服务端子集，来源为 [shadowsocks-rust](https://github.com/shadowsocks/shadowsocks-rust/tree/ab388c7466d21f979430e33cc9ef10e22fb05955/crates/shadowsocks-service)，上游 revision 为 `ab388c7466d21f979430e33cc9ef10e22fb05955`。原始 crate 包 SHA-256 为 `999a4b33e1e211604bf7d8bd67e58d56701ebdf5adfdd2d1141105e61c76d641`；此哈希用于识别原始来源，不代表裁剪后的本地源码。

保留上游 `README.md`、MIT 许可和实际使用的协议服务代码，重写 `Cargo.toml` 以准确表达裁剪后的依赖。上游发布包未附带仓库根目录许可证，本地 `LICENSE` 取自相同 revision，SHA-256 为 `b453481258ecf6dbe1ec0fb2efa621de6035fcddbee0868cb71b8ffc4c0c4782`。保留文件中的其他来源署名，包括 `packet_window.rs` 的 WireGuard MIT 版权。原始上游 README 仅用于保存来源资料，其中描述的完整上游功能不适用于本地子集；项目使用说明统一维护在根 README。

本地只保留 SS2022 TCP/UDP 监听、直连转发、系统 DNS、会话与重放校验及资源清理。已删除客户端、TUN、透明代理、管理器、独立配置解析器、插件子进程、出站代理链、未使用的 ACL/自定义 DNS 入口，以及无人消费的流量统计包装。相关模块、依赖和构建 feature 均已移除。

UDP 服务层还包含三个协议修复：

- 移除 `UdpServer::recv_one_packet` 对 `n == 0` 的丢弃。此处 `n` 是解密并验证协议报文后的 UDP 应用载荷长度，零字节是有效数据包，不能按套接字错误处理。IPv4、IPv6 回包路径直接转发完整载荷，无需修改。
- SS2022 会话表和保活消息使用“已认证用户身份哈希、客户端会话 ID”作为联合键，防止不同用户使用相同会话 ID 时共享 UDP 出站套接字及回包状态。单用户会话的身份部分为空。
- 通过重放窗口校验后才更新回包地址；重复数据包不能改变会话的接收地址，同一用户发送新的有效数据包仍可迁移端点。

`server/Cargo.toml` 通过 `[patch.crates-io]` 使用此源码，版本仍为 `1.25.0`。服务层没有其他功能开关，其 `shadowsocks` 依赖固定关闭默认 feature，只使用 `aead-cipher-2022`：支持 AES-128-GCM、AES-256-GCM、ChaCha20-Poly1305 三种 SS2022 方法，不包含旧加密实现或 ChaCha8 扩展。UDP 仅保留 SS2022 会话转发；TCP 删除旧协议静默丢弃分支，保留 SS2022 认证失败处理。构建仅支持 Linux amd64/arm64 的 glibc 和 musl。

`server/scripts/test-interop.py` 通过独立 sing-box 客户端验证 SS2022 TCP/UDP，包括零字节 UDP 的双向传输。`server/src/runtime_tests.rs` 用 AES-128/256 两种方法验证相同会话 ID 和包 ID 的多用户隔离、重复包拒绝和合法端点迁移。`server/scripts/licenses.py` 将本地源码许可证加入发布包的依赖许可汇总；检查和打包不需要联网。
