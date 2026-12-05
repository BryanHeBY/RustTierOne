# RustTierOne 桌面端

Windows x64、Linux x64 / ARM64 和 macOS ARM64 共用同一界面。可以同时加入多个网络，在列表中切换查看地址、授权状态与本机路由及 DNS 策略。离开网络会删除这条成员记录及其本机策略。

「对端」展示已发现的节点 ID、可读名称和路径状态。允许不同节点使用相同名称，节点 ID 始终可见。「诊断」提供服务启停、报告导出，以及对所选网络内单个 IP 的连通性测试。导出的报告会隐去登录链接。

服务停止后，仍可在「诊断」页将其启动。Linux 和 Windows 的「开机启动服务」只改变系统服务的启动策略，当前运行状态由启停按钮控制。macOS 显示自启策略并提供手动启停。系统服务开机启动和用户登录后打开托盘是两件事。

```sh
rusttier-cli probe 8056c2e21c000001 192.168.50.20
rusttier-cli --json probe 8056c2e21c000001 192.168.50.20 --tcp-port 443
```

未指定端口时使用 ICMP。带 `--tcp-port` 时只尝试连接该端口。测试会绑定到所选网络的虚拟接口。

## 安装与授权

- **Windows** 安装英文或简体中文 MSI。界面无权访问服务时，在「诊断」中选择「授权桌面访问」，令牌会存入 Windows 凭据管理器。 [安装说明](windows.md)
- **Linux** 安装 `rusttier-desktop` 及其同版本依赖 `rusttier-one`。如果直接下载包文件，将两个文件一起交给 `apt install`、`dnf install` 或 `pacman -U`。管理员可以将桌面用户添加到 `rusttier` 组，重新登录后即可访问本地管理通道。托盘需要桌面环境支持 StatusNotifierItem。
- **macOS** Apple Silicon 开发包会安装桌面 App、CLI 和 launchd 服务。系统管理员可以访问本地管理通道。开发 App 使用临时签名，Developer ID 签名与公证留到正式分发时处理。 [开发包安装和卸载](daemon.md#macos-development-package)

桌面端默认跟随系统语言，也可用 `--language en` 或 `--language zh-CN` 切换。

## 从 ZeroTier 导入

在「诊断」中打开导入功能，预览源节点身份、网络和设置。目标已有不同身份时，导入会先备份。Windows 支持在导入时切换服务。Linux 和 macOS 上应先停止两个守护进程，再应用导入。
