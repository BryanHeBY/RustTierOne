# RustTier Android Kotlin SDK

[English](README.md)

ARM64 手机下载 `rusttier-one-android-sdk-arm64-v8a-v<版本>.zip`，x86_64 设备或模拟器下载 `rusttier-one-android-sdk-x86_64-v<版本>.zip`。每个 ZIP 都可独立使用。先用发布页的 `SHA256SUMS` 校验下载文件，解压至宿主项目的 `vendor/rusttier`，在解压目录执行 `sha256sum -c SHA256SUMS`。版本、源码提交、ABI 和 JNI 摘要见 `manifest.json`。

AAR 最低支持 API 24，Hosted 会话需要 API 33 及以上版本和 VPN 授权。使用 [Android ARM64 C SDK](../embedding.md#android-arm64-c-runtime) 的应用可面向 API 24。

## 接入本地 Maven 仓库

将下面的配置加入 `settings.gradle.kts` 的 `dependencyResolutionManagement.repositories`。保留 Google 和 Maven Central，用于解析 AndroidX、Kotlin 等外部依赖。

```kotlin
exclusiveContent {
    forRepository {
        maven {
            url = uri(settingsDir.resolve("vendor/rusttier/maven"))
            metadataSources { gradleMetadata() }
        }
    }
    filter { includeGroup("org.rusttier") }
}
```

在应用的 `build.gradle.kts` 中按清单填写版本和 ABI。

```kotlin
val sdkVersion = "0.1.0" // 与 manifest.json 保持一致
val sdkAbi = "arm64-v8a"
android {
    defaultConfig {
        ndk.abiFilters += sdkAbi
    }
}
dependencies {
    implementation("org.rusttier:rusttier-android-sdk:$sdkVersion")
    runtimeOnly("org.rusttier:rusttier-android-jni-$sdkAbi:$sdkVersion")
}
```

使用 Compose 时，启用宿主的 Compose 支持，将 `rusttier-android-sdk` 换成 `rusttier-android-sdk-ui`。它会带入 SDK、公共 UI 和分应用策略模块。四个 Kotlin AAR 均配有源码 JAR，只有架构专用的 JNI AAR 携带 `libRustTierOneJNI.so`。改用 AAR 前请移除手动复制的同名库。Android C SDK 使用独立接口。

若一个应用需要同时支持两种 ABI，先确认两个 ZIP 的版本、源码提交相同。只将第二个包中 `maven/org/rusttier/` 下的 JNI 模块目录复制进第一个仓库，同时声明两项 JNI 依赖并允许两种 ABI。两份清单和示例分开保留。

## 已接入宿主的升级步骤

用同一源码提交的产物一起更新 Kotlin 和 JNI 依赖，重新编译宿主适配器。若跨进程传递网络条目或端口状态，同步更新 IPC 消息。

- **网络删除。** 在 `RustTierHost` 实现 `suspend fun removeProfile(profile: Profile, isActive: Boolean): Boolean`。异步等待期间保留用户确认的原条目，停网前重新核对当前选择，删除时把原条目传给 `LocalProfileStore.remove(profile)`。冲突时返回 `false` 并请用户重新确认。自建存储要在每次保存或重新加入时生成并持久化新的 `Profile.revision`，删除时原子校验版本。`Profile.json()` 不含此字段，缺少版本时 UI 会禁用删除。
- **端口状态。** 由宿主生命周期独立维护 `HostedPortForwardingRuntimeBridge.currentOwner`。每次服务启动为 `HostedPortRuntimeOwner` 分配新实例 ID，代号均使用正数。每次尝试安装监听都要更新 `installationGeneration`。记录本次操作的 `owner` 和保存后的 `preferenceRevision`，通过 `HostedPortForwardingRuntimeSnapshot` 原样传回。即使草稿已变更，也从实际安装的配置取得 `activeNetworkId`、`activeConfigurationGeneration` 和 `readback.activeListeners`。撤出期间保留原所有者直到最终回执，失联时发布 `null`。关闭偏好保存后仍可能显示 `Stopping`。只有匹配的 `Withdrawn` 或 `Disabled` 回执带有 `retirementConfirmed = true` 才能确认资源已释放。
- **入口选择。** 页面刷新时复用同一个 `HostedPortForwardingHostAdapter`。关闭转发时用 `saveConfig(summary.config.copy(entranceAddress = address))` 选择地址，再基于返回的配置调用 `copy(enabled = true)` 并保存。请原样传回 `etag`，不要将其解析成配置代号。待选地址保存在适配器内存中，刷新和修改规则时保留，不会开启监听或修改关闭偏好。更换适配器、运行实例、安装代或网络后需重新选择。只有一个可用地址且未指定入口时才自动选择。已选地址失效后，需要手动清除或改选。宿主受理命令时仍需核对安装身份和签名地址。
- **在线切换入口。** 已生效（`Applied`）时，保留 `enabled = true`，仅修改当前配置的 `entranceAddress` 并保存。宿主复用同一个控制器和已安装的 `Transport`，传入当前偏好修订号和递增的新监听序号，调用一次 `enablePersistent`。等待期间保持收发线程运行。SDK 先验证目标，再撤出旧监听，复核授权及归属后安装新入口。切换期间已有连接可能中断。旧回执仍归旧安装代，只有收到新安装代匹配的 `Applied` 回执才能显示成功。若已有操作在途，或等待五秒仍未确认撤出，可能返回 `request_pending`。请刷新状态后再试。超时不会在后台补开新入口，旧入口的偏好可能仍然保存，实际监听可能已经停止。
- **Moon 文件。** API 33 及以上可将 `RustTierHost.inspectMoon` 委托给 `RustTierHostedSession.inspectMoon(bytes)`。它可在 VPN 授权和会话创建前离线返回 16 位十六进制世界 ID 或 `null`。仅当 `RustTierHostedSession.supportsMoonFileImport` 为真且宿主能提交文件时开启 `RustTierHostCapabilities.supportsMoonFileImport`。该开关默认关闭，保留 `supportsMoonManagement` 即可手动添加。检查文件不会建立初始信任。请用户确认来源后，在管理会话就绪时将原字节转成十六进制，作为 `definitionHex` 传给 `applyMoon`。

### Moon 编辑与单项重试

原来的 `applyMoon`、`deorbit` 和 `readMoons` 仍返回可空的请求编号。需要区分受理失败原因时，改用 `submitApplyMoon`、`submitDeorbit` 和 `submitReadMoons`。宿主保留自己的配色、权限和线程调度。

1. 在主线程从 `LocalMoonStore.operationId(id)` 捕获编辑编号，随本次操作保存。离线草稿等待连接。真正提交时调用 `store.markSubmitted(editToken)`，若返回 false 则停止。此时开始一次 30 秒的确认计时。重复通知不会延长期限。
2. 在工作线程发出请求。将 `HostedMoonAdmission.Accepted` 与原会话、管理代、原编辑编号一起保存。串行处理受理和 `publishManagement` 回调，避免漏掉早到的消息。将原会话的回调传入 `accepted.terminal(origin, encoded)`，返回 null 时忽略这条消息。
3. 收到 `HostedMoonEditResult.Applied` 后另发 `submitReadMoons`，按新的管理请求编号关联到同一个本地编辑。收到匹配的 `Readback` 后在主线程调用 `store.confirmEdit(editToken, result.entriesJson)`。退轨必须确认该 Moon 已从列表消失，读回失败不能用空列表代替。
4. 对于受理阶段的 `Refused` 和执行阶段的 `Failed`，在主线程调用 `store.rejectEdit(editToken, MoonEditFailure.fromCode(reason.code))`。支持繁忙、超时、拒绝、取消、管理会话撤销和未确认。超时或取消后仍需刷新实际状态。旧版 JNI 仅返回零时按未确认处理。
5. 详情页可用 `MoonEntry.editFailure` 显示原因，使用 `store.retry(id, entry.editToken)` 只重试选中项。重试会生成新编号，旧回执无法结束新请求。已失败项不会随其他编辑重发。进程中断前已提交但未收到终态的操作会保留为未确认。

## 验证接入

准备 JDK 17、Android SDK 36 和 Gradle 9.4.1，在解压目录执行以下命令。

```sh
gradle -p examples :minimal-host:assembleRelease :compose-host:assembleRelease
```

两个示例均启用 R8 并使用本机调试签名。示例先检查测试 Moon 并拒绝截断的副本。在架构匹配的隔离设备上授予 VPN 权限后，示例会打开会话、提交空配置列表、验证 JNI 回调并关闭会话，不建隧道也不发送网络流量。

宿主管理 TUN、读包器、路由安装、套接字保护和物理网络选择。阻塞式会话应在工作线程执行，使用完毕后关闭。最小回调示例见 `examples/common/HostedProbe.kt`，实际收发包和生命周期约定见 SDK 源码。
