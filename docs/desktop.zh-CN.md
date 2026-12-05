# RustTierOne 桌面端

Windows x64、Linux x64 / ARM64 和 macOS ARM64 共用同一界面。可以同时加入多个网络，在列表中切换查看地址、授权状态与本机路由及 DNS 策略。离开网络会删除这条成员记录及其本机策略。

「对端」展示已发现的节点 ID、可读名称和路径状态。允许不同节点使用相同名称，节点 ID 始终可见。拖动表头分隔线可调整列宽，双击分隔线可按内容适配。「诊断」提供服务启停、报告导出，以及对所选网络内单个 IP 的连通性测试。导出的报告会隐去登录链接。

「诊断」页并排显示「当前运行服务」和「开机启动」。前者立即启停，后者修改 Linux 和 Windows 的开机策略。macOS 显示开机策略并提供手动启停。托盘随桌面登录启动由桌面环境管理。

```sh
rusttier-cli probe 8056c2e21c000001 192.168.50.20
rusttier-cli --json probe 8056c2e21c000001 192.168.50.20 --tcp-port 443
```

未指定端口时使用 ICMP。带 `--tcp-port` 时只尝试连接该端口。测试会绑定到所选网络的虚拟接口。

## 安装与授权

- **Windows** 安装英文或简体中文 MSI。看到权限提示后选择「授权桌面访问」，使用运行 App 的同一管理员账号确认 UAC。令牌保存在该账号的 Windows 凭据管理器。 [安装说明](windows.md)
- **Linux** 安装 `rusttier-desktop` 及同版本的 `rusttier-one`。如果直接下载包文件，将两个文件一起交给 `apt install`、`dnf install` 或 `pacman -U`。在 App 中选择「授权桌面访问」并完成管理员验证，或执行 `sudo usermod -aG rusttier 用户名`。该组可以管理本机所有 RustTier 网络。授权后请注销桌面会话并重新登录。需要立即使用时，彻底退出托盘，在终端运行 `newgrp rusttier`，再从同一终端运行 `rusttier-desktop-ui`。托盘需要桌面环境支持 StatusNotifierItem。
- **macOS** Apple Silicon 开发包会安装桌面 App、CLI 和 launchd 服务。本机 `admin` 组账号可以访问管理 socket。刚变更组归属后请注销并重新登录。开发 App 使用临时签名，Developer ID 签名与公证留到正式分发时处理。 [开发包安装和卸载](daemon.md#macos-development-package)

桌面端默认跟随系统语言，也可用 `--language en` 或 `--language zh-CN` 切换。

## 从 ZeroTier 导入

在「诊断」中打开导入功能，预览源节点身份、网络和设置。目标已有不同身份时，导入会先备份。Windows 支持在导入时切换服务。Linux 和 macOS 上应先停止两个守护进程，再应用导入。
