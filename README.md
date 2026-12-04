# AeroBox

Android 与 Linux 客户端在同一个仓库中独立维护。两端各自拥有源码、内核、依赖锁文件和构建入口。

| 平台 | 源码与开发说明 | 技术栈 |
| --- | --- | --- |
| Android | [android/](android/README.md) | Kotlin / Jetpack Compose / Rust JNI |
| Linux | [linux/](linux/README.md) | Rust / GTK4 / libadwaita |

## 目录约定

仓库只在根目录维护 `.git/`、`.github/`、`.gitignore` 和 `.gitattributes`。平台目录及内嵌依赖不再保留独立仓库的 GitHub 工作流、模板或 Git 规则文件。

- `.github/workflows/`：两端的 CI 与发布工作流，按平台命名和触发。
- `android/scripts/ci/`：Android 构建辅助脚本；`android/docs/building.md`：构建说明。
- `linux/scripts/`：Linux 构建、安装和验证脚本。
- `android/`、`linux/`：各自的构建配置、依赖锁文件、源码和测试。

两端的 Cargo 配置及第三方源码的许可证、来源记录仍随对应组件保存。忽略规则统一在根文件中按目录限定，保留各平台锁文件和测试夹具的原有跟踪行为。

## 本地构建

Android 使用 JDK 25、Android SDK/NDK 和 Rust Android targets，完整要求见 [Android 构建说明](android/docs/building.md)。在仓库根目录执行：

```sh
cd android
python3 rust/scripts/run-bounded-build.py -- ./gradlew --no-daemon --max-workers=1 :app:testDebugUnitTest :app:lintRelease
python3 rust/scripts/run-bounded-build.py -- ./gradlew --no-daemon --max-workers=1 -PAEROBOX_ABIS=arm64-v8a :app:assembleRelease
```

Linux 的系统依赖见 [Linux 开发说明](linux/README.md)。在仓库根目录执行：

```sh
cd linux
cargo build --release --locked
cargo xtask package
```

没有同时构建两端的根 Gradle 工程或 Cargo workspace。Android 构建输出位于 `android/app/build/`、`android/rust/target/`；Linux 输出位于 `linux/target/`。

## CI 与发布

| 变更或操作 | 执行的平台 |
| --- | --- |
| `main` 提交或 PR 只修改 `android/**` | Android |
| `main` 提交或 PR 只修改 `linux/**` | Linux |
| `main` 提交或 PR 同时修改两端 | 两端分别执行 |
| 只修改根 README、LICENSE | 不构建 |
| 修改某个平台的工作流 | 按该工作流的触发条件执行，不触发另一端 |
| 修改共用发布工作流或脚本 | 两端分别验证 |
| 推送 `v1.2.3` 形式的标签 | 同时构建 Android 和 Linux，汇总到同一个 Release |

工作流位于根目录的 [.github/workflows/](.github/workflows/)，`run` 步骤各自在 `android/` 或 `linux/` 中执行。正式发布由 [release.yml](.github/workflows/release.yml) 调用两端构建，全部通过后上传四个 ABI 的 APK 和 Linux 安装包，最后公开 Release。标签格式为 `vMAJOR.MINOR.PATCH`，可带 `-rc.1` 等预发布后缀；Android 版本号映射要求 MINOR、PATCH 不超过 99。两端显示相同的标签版本。

两端的自动提交构建均限于 `main`，其他分支通过 PR 或手动验证，避免分支推送和 PR 重复构建。两端保留手动构建入口，Linux 互操作与模糊测试保留原有定时任务。

主分支的对应平台变更以及该平台的手动构建发布到 `android-beta` 或 `linux-beta`。Beta 安装包直接上传对应 GitHub Release，Android Beta 继续使用每次生成的临时测试签名。正式发布的安装包经保留 1 天的临时 Artifact 汇总；构建、诊断日志保留 3 天。Beta 更新日志只包含对应平台提交，统一正式发布说明包含两端变更。

Android 四个 ABI 在独立 runner 并行构建，每个 runner 仍按单任务和 5 GiB 内存上限运行；原生源码未变时复用精确匹配的 JNI 缓存，变更时复用 Rust 依赖缓存。打包前检查库的提交、构建类型与 SHA-256，打包后继续检查 R8/JNI 接口。Beta 的编译和 lint 使用同一变体，不再额外编译 release 变体。

新仓库发布 Android 正式版前需要配置 `ANDROID_KEYSTORE_BASE64`、`ANDROID_KEYSTORE_PASSWORD`、`ANDROID_KEY_ALIAS`、`ANDROID_KEY_PASSWORD` 四项签名 secrets。工作流使用仓库自身的 `GITHUB_TOKEN` 上传 Release。

## 源码来源

Android 目录来自 AeroBoxForAndroid 的 `rust` 分支，Linux 目录来自 AeroBoxForLinux。迁移基线提交保留两边原提交为父提交，最新源码继续在各自子目录维护。

许可证和第三方声明分别见 [Android LICENSE](android/LICENSE)、[Linux LICENSE](linux/LICENSE) 及各自 vendor 目录。
