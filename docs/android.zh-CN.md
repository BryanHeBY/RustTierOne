# RustTierOne Android 端

Android App 可在列表或详情页独立启用和暂停网络。保存两个及以上网络时，列表提供「全部开启」和「全部关闭」。至少有一个网络启用时，前台 VPN 服务才运行。所有已连接网络共用一张 Android TUN 和同一个节点身份。「对端」保留节点 ID 和可读名称。「诊断」可复制 JSON 报告，报告会隐去登录链接。

在「设置 → 节点显示名称」可向已认证的 RustTier 对端共享名称。「对端 → 别名」设置仅本机可见的标签。两项设置都会跨 VPN 会话保留。对端卡片显示已知的第一个网络内 IP，点击可查看按网络分组的全部已认证地址。需要主动查证时，使用「查询 IP」并选择已授权网络。「刷新」更新对端列表，并在 VPN 运行期间重新探测已加载 Moon 的端点。

首次连接需要系统 VPN 授权。Android 13 及以上还会询问通知权限，授予后可在前台通知中断开。App 内的网络开关始终可用。网络配置和 Rust 节点身份保存在应用私有目录。Android 按最长目的前缀选择网络。两个网络声明相同的非默认前缀或本地地址时，ID 较小的网络优先，另一个显示冲突。默认路由由 ID 顺序中第一个符合条件的网络提供，控制器 DNS 仅可由这个网络提供，并对整个 VPN 生效。

「设置」提供跟随系统、浅色和深色主题，并提供前往对端页管理 Moon 的入口。Moon 入轨位于「对端」顶部，所有网络共用。先填写种子节点 ID，Moon ID 留空时使用同一个数值。自定义 Moon 可单独填 ID，也可以导入信任的已签名 `.moon`。断开 VPN 时保存的改动会在下次连接时应用。

Moon 默认自动选路。打开端点详情后可以选择「优先使用此端点」。设备会保留选择，在端点通过认证且可达时优先使用，失败后自动尝试其他路径。选择「恢复自动选择」可以清除偏好。

「检查支持情况」在所选的共享授权网络上通过握手确认对端能力。握手期间不会发送测速流量，对端未确认时可以重新检查。「测速」测量当前对端路径的下载、上传和往返延迟。Moon 详情中每个 UDP 或 TCP 端点的最右边都有「测速」入口。客户端先测延迟和抖动，再依次测试下载和上传。若对端未确认支持独立测速操作，请升级对端或重试。Android 切换底层网络时，指定端点的测速会停止。

抖动是连续空闲往返延迟差值的绝对值均值。有效样本少于两项时留空。上传过程显示本地发送速率，完成值使用对端确认接收的数据量。曲线按每次传输的实际经过时间绘制。

Android 支持旧式 HTTPS 授权链接。使用版本 1 OIDC 挑战的网络需要通过桌面客户端登录。

## 安装

在 [GitHub Releases](https://github.com/BryanHeBY/RustTierOne/releases) 选择 ARM64 或 x86_64，并用 `SHA256SUMS` 校验。APK 文件名的 `arm64` 对应 Android 的 `arm64-v8a`。

- **标准版。** 安装以 `-release.apk` 结尾的文件。首次启用网络时授予 Android VPN 权限，支持 Android 7.0（API 24）及以上。
- **KernelSU。** 在设备上安装 `-ksu-release.apk`，在 KernelSU Manager 中安装同架构的 `-kernelsu.zip`，再重启设备以启动守护进程。如果卸载重装了 KSU App，在模块页点击 **Action** 更新允许访问服务的 UID。 [KernelSU 模块指南](../packaging/android-kernelsu/README.md)

升级时用相同包名和签名证书的 APK 覆盖安装，以保留已保存的身份和网络。KSU APK 和守护进程模块应一起更新。

## 构建

准备 Java 17、Android SDK API 36 和 NDK 28.2.13676358 或兼容版本，设置 `ANDROID_HOME` 与 `ANDROID_NDK_HOME`。应用支持 Android API 24 及以上。

```sh
rustup target add aarch64-linux-android
sh apps/android/build-native.sh arm64-v8a
apps/android/gradlew -p apps/android :app:assembleStandardDebug :app:assembleKsuDebug
apps/android/gradlew -p apps/android :app:testStandardDebugUnitTest :app:testKsuDebugUnitTest
```

Gradle 在 `apps/android/app/build/outputs/apk/` 目录下生成两个调试包。

| 版本 | 相对路径 | 运行方式 |
| --- | --- | --- |
| 标准版 | `standard/debug/app-standard-debug.apk` | Android VPN 服务与内置 JNI 库，支持 API 24 及以上 |
| KernelSU 版 | `ksu/debug/app-ksu-debug.apk` | 需另装 KernelSU 模块。应用通过本地 socket 管理模块启动的守护进程。 |

[CI 构建产物](testing.md#downloads-and-source-revisions)按 ARM64 和 x86_64 分开提供标准版 APK、KSU APK 和配套的 KernelSU 模块。构建 x86_64 时，Rust 目标用 `x86_64-linux-android`，原生构建脚本传入 `x86_64`，Gradle 加上 `-PrusttierAbi=x86_64`。标准版另用 x86_64 模拟器验收多网络共享 TUN、单独及批量开关、同 ID 网络替换、身份保留和服务关闭。

### 共用操作

标准版在本地保存网络并通过 JNI 调用运行时。KSU 版通过经过身份校验的 Unix socket 访问守护进程，APK 不带 RustTier JNI。两者共用 UI 接口。

- 删除网络时始终使用用户确认的那一版。KSU 保留 `GET /network` 返回的 `profileRevision`，加双引号后作为 `If-Match` 发给 `DELETE /network/{id}/profile`。缺少条件返回 428，版本过期返回 412。冲突或守护进程重启后需要刷新并重新确认，禁止降级为无条件删除。
- 当 `GET /capabilities` 声明 `moonFileInspection` 时，KSU 将文件内容编码为十六进制，以 `definition` 字段提交给 `POST /moon/inspect`。成功后返回 16 位十六进制 `id`。检查和 JNI 使用同一个解析器，不会更改入轨状态，导入仍需用户确认来源。缺少检查能力时仍可手动填写种子。
- 端口转发草稿与 ETag 绑定，监听数读自当前守护进程回执。保存关闭设置后，只有回执明确报告已停用且监听数为零才显示已关闭。嵌入方还需遵守 [SDK 运行归属约定](android-sdk/README.zh-CN.md)。

## 嵌入

[`RustTierHostedSession` Kotlin 入口](../apps/android/sdk/src/main/java/org/rusttier/android/RustTierHostedSession.kt)使用 Android 路由校验接口，需要 API 33 及以上。按架构下载 [Kotlin SDK ZIP](android-sdk/README.zh-CN.md) 可获得本地 Maven 仓库和匹配的 JNI，也可以通过 `sh apps/android/build-native.sh --hosted arm64-v8a` 自行构建 JNI。标准版和 [C SDK](embedding.md#c-sdk) 的最低版本仍为 API 24。

Kotlin 负责授权、系统 VPN 生命周期、通知和底层网络选择。它将 TUN 文件描述符交给 Rust，并在物理套接字开始传输前调用 `VpnService.protect`。Rust 使用 SDK 的 `IpPort` 收发组网流量。MeowZ 等嵌入方可以用同一个 SDK 接口接入自己持有的 TUN。

### 宿主接入检查

- 先调用 `management()`，再用 `capabilities(scope)` 查询当前会话的能力。按会话、epoch 和返回的 token 匹配 `publishManagement` 回调。token 只代表请求已受理，执行结果以终态回执为准。丢弃已退出会话的观察结果。
- 分别判断对端枚举、IP 查询、普通对端测速、Moon 探测和指定端点测速能力。调用 `requestPeerIps` 后，从新快照读取已验证地址。指定 Moon 端点时，资格确认与测量必须使用同一签名目标和物理网络绑定。最终报告使用接收端确认的计数，缺失值保留为未知。
- 只开放指定 TUN 服务的宿主应在每个进程调用 `RustTierPortDraftStore.inStorage` 时传入 `HostedPortTargetPolicy.tunOnly`。从非阻塞快照提供当前已安装的 IPv4 地址与协议、端口允许名单。无法确认安装状态时返回空地址。默认的 `General` 策略保留通用目标选择。
- 调用 `HostedPortForwardingControl.stop()` 后，用 `awaitRetirement(timeoutMs)` 确认资源退出。返回 false 表示尚未确认，可再次等待，确认后再替换监听。Android VPN、读包器、套接字保护及物理网络绑定仍由宿主管理。

### 分应用策略存储

标准版将 `per_app_routing.json` 保存在 `noBackupFilesDir`。沿用原有无版本号的 UTF-8 对象格式，必填字段为 `mode` 和 `packages`，数组最多包含 4096 个合法包名。`all` 使用空数组，`allow` 和 `exclude` 要求非空数组。可选布尔字段 `includeRoot` 和 `allUsers` 分别默认为 false 和 true。

只有确认文件不存在时才使用首次安装默认值。建立新 VPN 前先处理 `AtomicPerAppStore.read()` 返回的 `Corrupt` 或 `Unavailable`，保留原文件供恢复，重置损坏策略前须由用户明确确认。宿主自行迁移其历史配置。导入名单应先校验再转换，只有用户主动清空时才提交空选择。
