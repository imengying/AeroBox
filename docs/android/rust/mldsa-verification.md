> 源码目录：[android/rust](../../../android/rust)。文中的路径以该目录为准。

# ML-DSA 验证

`aerobox-crypto::mldsa` 提供 ML-DSA-44/65/87 的 TLS 1.3 CertificateVerify 与 X.509 签名验证。普通密码提供者同时登记证书链算法和握手签名映射，Chrome155 使用这些真实能力；Naive 仍按自己的固定模板筛选线上签名列表。

实现使用 RustCrypto `vendor/ml-dsa`，检查公钥、签名长度与规范编码，使用空 FIPS204 context，不做 HashML-DSA。WebPKI 要求参数缺省的 AlgorithmIdentifier，拒绝 NULL 参数与错误 OID。TLS 1.2 不接受 ML-DSA 握手签名。本组件不提供 ML-DSA 客户端私钥加载或签名。

基础回归使用独立公开向量，覆盖三套参数、错误消息/公钥/签名、非空 context、OID/NULL/BIT STRING 约束及有界线程栈。生产配置的证书链与真实 TLS 握手使用 [独立参考工具](tests/reference/mldsa-chain-reference.md)，检查普通 TLS 与 Chrome 配置下的证书、域名、有效期和握手签名；Go/OpenSSL 仅用于测试，不进入 App 构建或运行依赖。
