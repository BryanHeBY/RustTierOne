# 发布流程

[English](release.md)

## 打标签前

1. 确认 `main` 上要发布的提交。版本标签必须与仓库根目录 `Cargo.toml` 的版本一致。
2. 确认该提交的 [主 CI](https://github.com/BryanHeBY/RustTierOne/actions/workflows/ci.yml) 已通过。`rusttier-release-assets` 是校验后的候选产物集合，其中 Android APK 尚未正式签名。Apple CI 独立运行，macOS 和 iOS 通过源码构建。
3. 核对英文发布说明与 [下载清单](testing.md#downloads-and-source-revisions)，说明支持的架构、Android 版本选择、包管理器和兼容性限制。

## 审批正式发布

1. 将匹配版本的标签推送到已审核的提交。标签 CI 会重建发布候选，并查询 crates.io 上已有的版本。
2. 核对标签和提交后，在该次运行中批准 `release` 环境。签名任务会给 ARM64 和 x86_64 的标准版、KernelSU 版 APK 使用发布证书。
3. 如果 crates.io 缺少版本，等 Android 签名通过后审批 `crates-io`。该任务通过 GitHub OIDC 获取短期令牌，按依赖顺序上传缺少的版本。已经发布的版本，包括 0.1.0，使用注册表原有归档。

工作流会创建 GitHub Release 并附上签名 APK、KernelSU 模块、各平台安装包、SDK 归档和 `SHA256SUMS`。发布页出现后，将自动生成的正文换成审定的英文稿，标题使用 `RustTierOne v<版本>`。

## 核对公开下载

- 在发布页确认标签、内容和附件。Android 应有四个已签名 APK 和两个 KernelSU 模块 ZIP。其余附件包括 Windows MSI、Linux 安装包和 tarball、OpenWrt 包、C 与 Kotlin SDK ZIP，以及四个 Cargo 归档。GitHub 会额外生成源码下载。
- 用发布页的 `SHA256SUMS` 校验下载文件。在 Linux 上，可将已下载的文件和校验和放在同一目录，再执行 `sha256sum -c --ignore-missing SHA256SUMS`。
- 用 `apksigner verify --verbose --print-certs <apk>` 核对 APK 的证书摘要。升级已安装的应用前参阅 [Android 安装指南](android.zh-CN.md#安装)。
- 确认 crates.io 上可见对应版本，且 Release 的 crate 归档与注册表的 SHA-256 一致。复用旧归档时，其记录的提交可能与新标签不同，工作流会校验归档内容。

环境变量和可信发布者的配置见 [CI 与发布产物](testing.md#downloads-and-source-revisions)。
