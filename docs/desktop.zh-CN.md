# RustTierOne 桌面端

Windows x64、Linux x64 / ARM64 和 macOS ARM64 共用同一界面。可以同时加入多个网络，在列表中切换查看地址、授权状态与本机路由及 DNS 策略。离开网络会删除这条成员记录及其本机策略。「启用此网络」可暂停或恢复单个网络，并保留本机策略。保存两个及以上网络时可批量开启或关闭。

「对端」展示已发现的节点 ID、可读名称和路径状态。允许不同节点使用相同名称，节点 ID 始终可见。拖动表头分隔线可调整列宽，双击分隔线可按内容适配。「诊断」提供服务启停、报告导出，以及对所选网络内单个 IP 的连通性测试。导出的报告会隐去登录链接。

对端和 Moon 的测速能力检查仅发送握手消息。桌面端最多保留已确认的结果一分钟，其他结果十秒。刷新时若发现网络授权变化，会清除受影响的结果。缓存过期不会主动发包，需要时可点击「检查支持情况」重试。

「诊断」页的「当前运行服务」开关和旁边的「重启服务」立即操作服务。「设置 → 系统服务」控制本机的开机策略。「设置 → 桌面应用」控制当前账号登录时是否启动托盘，首次打开 App 时也可选。Linux 使用 XDG 自启目录，Windows 使用当前账号的 Startup 快捷方式，macOS 使用登录项，必要时在系统设置中批准。

外观、桌面访问权限和迁移入口位于「设置」。Moon 入轨位于「对端」顶部，「设置」中也有跳转入口。先填写种子节点 ID。Moon ID 留空时使用相同数值，也可填入自定义 Moon ID，或导入信任的已签名 `.moon` 文件。待处理入轨会跨守护进程重启保留。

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

检测到可迁移的 ZeroTier 数据时，App 提供「从 ZeroTier 导入…」入口。在「设置 → 迁移」中也可以查看将导入的节点身份、网络和设置。目标已有不同身份时，导入会先备份。Windows 支持在导入时切换服务。Linux 和 macOS 上应先停止两个守护进程，再应用导入。
