# 内置规则资源

Android 与 Linux 均附带同一份 SagerNet SRS 初始规则，首次启动不依赖下载。Android 将 XZ 压缩后的文件、版本标记与许可放在 [assets/rules](../android/app/src/main/assets/rules/)；Linux 将原始文件与许可放在 [resources/rules](../linux/resources/rules/)。两端独立构建，CI 不查询 GitHub 最新 Release 或下载浮动分支来准备资源。

当前种子取得于 2026-11-11，Android 版本标记为 `20261111`。运行时继续按各平台设置检查并下载更新；已校验的更新缓存优先于种子，失败保留原缓存。版本标记只表示随源码固定的快照日期。

| 原始文件 | 来源提交 | 原始 SRS 的 SHA-256 |
| --- | --- | --- |
| `geoip-cn.srs` | [sing-geoip eb32cd6](https://github.com/SagerNet/sing-geoip/tree/eb32cd6ed4a16fcb3bf9a36ccebf28e45716ae84) | `81ada5cafd9d831adc48776f29cdfe55c9713d9287caeef9de925ef30f66cce4` |
| `geosite-cn.srs` | [sing-geosite 23066e3](https://github.com/SagerNet/sing-geosite/tree/23066e3b0833d1484916637dde2b5bae80178045) | `07ce0fef9aa39d9ed1f10b98e9f7f97afb3ac81ae9ae650acef2f72e67ef1484` |
| `geosite-category-ads-all.srs` | [sing-geosite 23066e3](https://github.com/SagerNet/sing-geosite/tree/23066e3b0833d1484916637dde2b5bae80178045) | `5577fd713d8479b6df9bcfe5832eab9d6d4fd5a34ea5748460618ed30526cb0c` |

两个上游均使用 GPL-3.0-or-later；两端资源目录保留各自的原始许可。

更新种子时，固定上游提交并核对哈希，使用 Android 的宿主 `check-config --check-rules PATH` 或 Linux 的实际 SRS 解码器检查每个文件。Android 的 `*.srs.xz` 解压后必须与对应原始 SRS 完全一致，同时更新相应 `geoip.version.txt` / `geosite.version.txt` 及本页来源。不要把取得旧资源的日期写成上游最新版本。日常构建无需重新生成这些文件。
