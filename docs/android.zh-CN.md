# RustTierOne Android 端

Android App 可以保存多个网络，每次连接一个。进入网络详情后可以连接、查看节点 ID 和授权状态，或调整本机路由及 DNS 策略。「对端」保留节点 ID 和可读名称。「诊断」可复制 JSON 报告，报告会隐去登录链接。

首次连接需要系统 VPN 授权。Android 13 及以上还会询问通知权限，授予后可在前台通知中断开。App 内的断开按钮始终可用。网络配置和 Rust 节点身份保存在应用私有目录。Android 的 VPN DNS 设置对整个 VPN 生效，只有网络下发了默认路由时，App 才会应用控制器 DNS。

Android 支持旧式 HTTPS 授权链接。使用版本 1 OIDC 挑战的网络需要通过桌面客户端登录。

## 构建

准备 Java 17、Android SDK API 36 和 NDK 28.2.13676358 或兼容版本，设置 `ANDROID_HOME` 与 `ANDROID_NDK_HOME`。应用支持 Android API 24 及以上。

```sh
rustup target add aarch64-linux-android
sh apps/android/build-native.sh arm64-v8a
apps/android/gradlew -p apps/android :app:assembleDebug
```

调试 APK 位于 `apps/android/app/build/outputs/apk/debug/app-debug.apk`。CI 上传 ARM64 APK，使用 x86-64 模拟器验收网络切换、身份保留和服务关闭。

## 嵌入

Kotlin 负责授权、系统 VPN 生命周期、通知和底层网络选择。它将 TUN 文件描述符交给 Rust，并在物理套接字开始传输前调用 `VpnService.protect`。Rust 使用 SDK 的 `IpPort` 收发组网流量。MeowZ 等嵌入方可以用同一个 SDK 接口接入自己持有的 TUN。
