<p align="center">
  <img src="docs/assets/rusttierone.svg" width="104" height="104" alt="RustTierOne 图标">
</p>
<h1 align="center">RustTierOne</h1>
<p align="center">兼容 ZeroTier 的 Linux 和 Windows 客户端，以及可嵌入的 Rust SDK。</p>
<p align="center"><a href="README.md">English</a></p>

RustTierOne 使用基于 Tokio 的 Rust 宿主和固定版本的 [ZeroTier One 1.16.2 协议核心](crates/rusttier-sys/vendor/zerotier-one/UPSTREAM.md)。可以直接运行守护进程，由它管理虚拟网卡，也可以把节点嵌入应用，由应用提供传输、状态存储和收发包接口。

| 命令 | 用途 |
| --- | --- |
| `rusttier-one` | 运行节点，管理虚拟网卡，并提供本机管理 API。 |
| `rusttier-cli` | 管理正在运行的节点，支持 `info`、`listpeers`、`listnetworks`、`join` 等命令。 |
| `rusttier-idtool` | 管理 ZeroTier 设备身份、文件签名和签名后的 Moon、Planet 定义。 |
| `rusttier-desktop-ui` | 从 Windows、Linux 和 macOS 的托盘或菜单栏管理服务和网络，并打开 SSO 登录页面。 |

[下载与源码版本](docs/testing.md#downloads-and-source-revisions)列出各平台正式归档、安装程序和开发包的获取方式。

## Linux 快速开始

Linux 构建需要 Rust 工具链、支持 C++17 的编译器、GNU make 和 libclang。创建 TAP 还需要能访问 `/dev/net/tun` 或旧版的 `/dev/tun`，以及 `CAP_NET_ADMIN` 权限。

在仓库根目录构建并以前台模式启动节点。

```sh
cargo build --release --workspace --bins --locked
RUSTTIER_STATE_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/rusttier-quickstart"
install -d -m 700 "$RUSTTIER_STATE_DIR"
sudo ./target/release/rusttier-one --state-dir "$RUSTTIER_STATE_DIR"
```

守护进程默认使用 UDP `9993`，管理 API 默认只监听回环地址。如果端口已被占用，可加 `--port 0` 自动选端口。只需要管理功能时，可加 `--headless`，此模式不创建 TAP。

在同一个仓库目录打开另一个终端，把 `your-16-hex-network-id` 替换成已有 ZeroTier 网络的 16 位十六进制 ID。

```sh
RUSTTIER_STATE_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/rusttier-quickstart"
NETWORK_ID='your-16-hex-network-id'
sudo ./target/release/rusttier-cli -D "$RUSTTIER_STATE_DIR" info
sudo ./target/release/rusttier-cli -D "$RUSTTIER_STATE_DIR" join "$NETWORK_ID"
sudo ./target/release/rusttier-cli -D "$RUSTTIER_STATE_DIR" listnetworks
```

私有网络需要在控制器上授权 `info` 显示的节点地址。如果看到 `AUTHENTICATION_REQUIRED`，打开命令输出中的登录链接。网络进入 `OK` 后，`listnetworks` 会显示 TAP 设备和已分配的地址。在守护进程终端按 **Ctrl+C** 可停止节点。

## 功能与文档

- **Linux 守护进程**支持双栈 overlay、TAP、托管路由、Moon 和 Planet、多链路 bonding、TCP 中继回退、路由器端口映射和控制器 SSO。可迁移已有的 ZeroTier One 客户端状态目录。开启 `allowDNS` 后，可通过 `systemd-resolved` 应用按接口的 split DNS。[运维与迁移指南](docs/daemon.md)
- **OpenWrt 服务包**提供 24.10 的 IPK 和 25.12 的 APK，复用静态 musl 守护进程，由 procd 管理。[安装说明](docs/openwrt.md)
- **Rust 与原生核心的分工**覆盖数据平面、协议控制消息和本地管理面。托管网络的成员授权与配置由外部控制器负责。[架构](docs/architecture.md)
- **嵌入式 SDK**提供异步 `NodeRuntime` 和同步 `Node`。用 `FramePort` 收发二层帧，或用 `IpPort` 接入宿主已持有的 TUN，例如 MeowZ 的设备。C 和 C++ 应用可以使用 [C SDK](docs/embedding.md#c-sdk)。[嵌入指南](docs/embedding.md)
- **Linux x86_64 与 ARM64** 跑原生 CI。SDK 保留 ARMv7、RISC-V 交叉编译路径，以及 Android SDK 和 QEMU/Bionic 验证。[交叉编译](docs/cross-compilation.md)
- **Windows x64** 提供 MSVC 构建的 SDK 和 MSI 安装器，可安装系统服务、CLI、Wintun 和原生托盘。安装签名的 TAP-Windows6 驱动后可选用二层网卡。[Windows 使用指南](docs/windows.md)
- **Apple ARM64** 提供 macOS utun 前台客户端，以及 iOS 真机和 Simulator 的 SDK 构建。[Apple 使用指南](docs/apple.md)
- **Android ARM64** 标准版支持多个网络共享一张 VPN 网卡，KernelSU 版通过本地 socket 管理独立守护进程。[构建与使用](docs/android.zh-CN.md)
- **验证**包括 Cargo 测试、Rustdoc 严格检查、上游原生自测和与官方客户端的互操作验收。[构建与测试](docs/testing.md)

## 许可证

RustTier 原创代码采用 [Apache-2.0](LICENSE)。[随仓库分发的 ZeroTier One 核心](crates/rusttier-sys/vendor/zerotier-one/UPSTREAM.md)沿用 [MPL-2.0](crates/rusttier-sys/vendor/zerotier-one/LICENSE-MPL.txt)，第三方文件保留原有许可和声明。RustTierOne 是独立项目。
