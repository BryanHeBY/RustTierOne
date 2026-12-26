# RustTierOne Android 端

Android App 可在列表或详情页独立启用和暂停网络。保存两个及以上网络时，列表提供「全部开启」和「全部关闭」。至少有一个网络启用时，前台 VPN 服务才运行。所有已连接网络共用一张 Android TUN 和同一个节点身份。「对端」保留节点 ID 和可读名称。「诊断」可复制 JSON 报告，报告会隐去登录链接。

首次连接需要系统 VPN 授权。Android 13 及以上还会询问通知权限，授予后可在前台通知中断开。App 内的网络开关始终可用。网络配置和 Rust 节点身份保存在应用私有目录。Android 按最长目的前缀选择网络。两个网络声明相同的非默认前缀或本地地址时，ID 较小的网络优先，另一个显示冲突。默认路由由 ID 顺序中第一个符合条件的网络提供，控制器 DNS 仅可由这个网络提供，并对整个 VPN 生效。

「设置」提供跟随系统、浅色和深色主题，并提供前往对端页管理 Moon 的入口。Moon 入轨位于「对端」顶部，所有网络共用。先填写种子节点 ID，Moon ID 留空时使用同一个数值。自定义 Moon 可单独填 ID，也可以导入信任的已签名 `.moon`。断开 VPN 时保存的改动会在下次连接时应用。

Moon 默认自动选路。打开端点详情后可以选择「优先使用此端点」。设备会保留选择，在端点通过认证且可达时优先使用，失败后自动尝试其他路径。选择「恢复自动选择」可以清除偏好。

「检查支持情况」在所选的共享授权网络上通过握手确认对端能力。握手期间不会发送测速流量，对端未确认时可以重新检查。「测速」测量当前对端路径的下载、上传和往返延迟。Moon 详情中每个 UDP 或 TCP 端点的最右边都有「测速」入口。客户端先测延迟和抖动，再依次测试下载和上传。若对端未确认支持独立测速操作，请升级对端或重试。Android 切换底层网络时，指定端点的测速会停止。

Android 支持旧式 HTTPS 授权链接。使用版本 1 OIDC 挑战的网络需要通过桌面客户端登录。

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

[CI 构建产物](testing.md#downloads-and-source-revisions)包括两个 ARM64 APK 和 KernelSU 模块。标准版另用 x86-64 模拟器验收多网络共享 TUN、单独及批量开关、身份保留和服务关闭。

## 嵌入

[`RustTierHostedSession` Kotlin 入口](../apps/android/sdk/src/main/java/org/rusttier/android/RustTierHostedSession.kt)使用 Android 路由校验接口，需要 API 33 及以上。其 JNI 库通过 `sh apps/android/build-native.sh --hosted arm64-v8a` 单独构建。标准版和 [C SDK](embedding.md#c-sdk) 的最低版本仍为 API 24。

Kotlin 负责授权、系统 VPN 生命周期、通知和底层网络选择。它将 TUN 文件描述符交给 Rust，并在物理套接字开始传输前调用 `VpnService.protect`。Rust 使用 SDK 的 `IpPort` 收发组网流量。MeowZ 等嵌入方可以用同一个 SDK 接口接入自己持有的 TUN。
