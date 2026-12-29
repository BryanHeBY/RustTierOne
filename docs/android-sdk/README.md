# RustTier Android Kotlin SDK

[简体中文](README.zh-CN.md)

Choose `rusttier-one-android-sdk-arm64-v8a-v<version>.zip` for ARM64 devices or
`rusttier-one-android-sdk-x86_64-v<version>.zip` for x86_64 devices and emulators.
Verify the download against the release's `SHA256SUMS`, extract it into
`vendor/rusttier`, then run `sha256sum -c SHA256SUMS` inside that directory.
`manifest.json` records the source commit, version, ABI and JNI digest.

The AAR baseline is API 24. Hosted sessions need API 33 or later and VPN consent. Apps that embed the [Android ARM64 C SDK](../embedding.md#android-arm64-c-runtime) can target API 24.

## Add the local Maven repository

In `settings.gradle.kts`, add the following to `dependencyResolutionManagement.repositories`.
Keep Google and Maven Central available for AndroidX, Kotlin and other dependencies.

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

In the app's `build.gradle.kts`, use the version and ABI in the manifest.

```kotlin
val sdkVersion = "0.1.0" // Match manifest.json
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

For Compose, use `rusttier-android-sdk-ui` in place of `rusttier-android-sdk` and
enable Compose in the host. It brings in the SDK, shared UI and per-app policy
modules. All four Kotlin AARs include source JARs alongside them. Only the
ABI-specific dependency supplies `libRustTierOneJNI.so`. Remove any manually
copied version of this library before switching to the AARs.

For a dual-ABI app, verify both archives have the same version and source commit.
Copy the second JNI module directory under `maven/org/rusttier/` into the first
repository, add both JNI dependencies and allow both ABIs. Keep each archive's
manifest and examples separate. The Android C SDK uses a separate native API.

## Upgrade an existing host

Update the Kotlin and JNI dependencies together from the same source commit.
Recompile host adapters and update any IPC messages carrying profiles or port status.

- **Network removal.** Implement `suspend fun removeProfile(profile: Profile, isActive: Boolean): Boolean`
  on `RustTierHost`. Keep the confirmed profile across waits. Recheck the active
  selection before stopping and pass that exact profile to `LocalProfileStore.remove(profile)`.
  On conflict, return `false` and ask for confirmation again. A custom store must
  persist a fresh `Profile.revision` on every save or re-add and compare it atomically
  at deletion. `Profile.json()` omits it. The UI disables removal without a revision.
- **Port status.** Expose `HostedPortForwardingRuntimeBridge.currentOwner` independently
  of callbacks. Give `HostedPortRuntimeOwner` a fresh instance ID per service start
  and positive generations. Advance `installationGeneration` for each listener attempt.
  Capture `owner` and the saved `preferenceRevision` for each operation and carry
  them unchanged in `HostedPortForwardingRuntimeSnapshot`.
  Report `activeNetworkId`, `activeConfigurationGeneration` and `readback.activeListeners`
  from that installation, even after draft edits. Keep the retiring owner until
  its final receipt, or publish `null` on disconnect. Saving Off can leave the UI
  in `Stopping`. Only a matching `Withdrawn` or `Disabled` readback with
  `retirementConfirmed` confirms cleanup.
- **Entrance selection.** Keep one `HostedPortForwardingHostAdapter` for the
  current screen lifecycle. While forwarding is off, save the selected address
  via `saveConfig(summary.config.copy(entranceAddress = address))`. Enable from
  the **returned** config with `copy(enabled = true)`. Treat `etag` as opaque.
  The adapter keeps this selection in memory across refreshes and rule edits.
  Selecting an address leaves the saved Off preference and listeners untouched.
  Re-select after replacing the adapter, installation or network. Only a single
  available address can be chosen automatically. Clear or replace a stale
  selection explicitly. The host must recheck the installation and its signed
  addresses when accepting the command.
- **Switching a live entrance.** For an `Applied` mapping, save a copy of the
  current config with the new `entranceAddress` and keep `enabled = true`.
  Forward a single `enablePersistent` call to the same controller with the
  same installed transport, the current preference revision and a strictly
  increasing listener sequence. Keep the packet actor running during the call.
  The SDK checks the target before draining the old listeners, then rechecks
  authorization and ownership before installing the replacement. Existing
  flows can break during this gap. Keep old receipts tied to their original
  installation. Show success only on a matching new `Applied` readback.
  An in-flight operation or unconfirmed cleanup after five seconds can still
  return `request_pending`. Refresh the readback before retrying. A timeout
  does not queue a late restart. The old preference can remain saved even
  when its listeners have already stopped.
- **Moon files.** On API 33+, delegate `RustTierHost.inspectMoon` to
  `RustTierHostedSession.inspectMoon(bytes)`. It returns a 16-digit hex world ID
  or `null` offline, before consent or session creation. Enable
  `RustTierHostCapabilities.supportsMoonFileImport` only when
  `RustTierHostedSession.supportsMoonFileImport` is true and the host can apply
  files. The default is off. Leave `supportsMoonManagement` on for manual entry.
  Ask the user to confirm the source, then pass the same bytes as `definitionHex`
  to `applyMoon` with a ready management scope. Inspection alone grants no trust.

### Moon edits and selective retry

The existing `applyMoon`, `deorbit` and `readMoons` methods still return nullable tokens.
Use `submitApplyMoon`, `submitDeorbit` and `submitReadMoons` to distinguish admission failures.

1. On the main thread, capture the local edit token from `LocalMoonStore.operationId(id)`.
   Keep offline changes queued. At dispatch, call `store.markSubmitted(editToken)` and
   stop if it returns false. The confirmation deadline runs once for 30 seconds.
2. Submit on a worker. Keep the `HostedMoonAdmission.Accepted` handle with the original
   session, epoch and local edit token. Serialize admission and `publishManagement`
   delivery so early callbacks wait for the handle. Pass callbacks from that session
   to `accepted.terminal(origin, encoded)`. Ignore null results.
3. After `HostedMoonEditResult.Applied`, submit a fresh `submitReadMoons` request and
   associate its handle with the same local edit. On its matching `Readback`, call
   `store.confirmEdit(editToken, result.entriesJson)` on the main thread. Removal requires
   confirmed absence. Never substitute an empty list for a failed read.
4. For `Refused` or `Failed`, call
   `store.rejectEdit(editToken, MoonEditFailure.fromCode(reason.code))` on the main thread.
   Codes cover busy, timeout, rejection, cancellation, revoked management and unconfirmed
   outcomes. Refresh after timeout or cancellation to determine what took effect.
   An older JNI library returning zero leaves the change unconfirmed.
5. Show `MoonEntry.editFailure` and retry one change with `store.retry(id, entry.editToken)`.
   Each retry has a new token. Other failed edits stay out of subsequent submissions.
   After a process restart, submitted changes without terminal receipts remain unconfirmed.

## Check the integration

Use JDK 17, Android SDK 36 and Gradle 9.4.1. Run from the extracted directory.

```sh
gradle -p examples :minimal-host:assembleRelease :compose-host:assembleRelease
```

Both examples use R8 and a local debug signing key. They inspect a test Moon
and reject its truncated copy before VPN consent. On an isolated matching
device, grant VPN permission to exercise a native call, a callback and session
close. The samples submit an empty profile list and create no tunnel or traffic.

The host owns the TUN, its reader, route installation, socket protection and
physical network selection. Run the blocking session on a worker
and close it when done. See `examples/common/HostedProbe.kt` for the minimal
callback contract and the SDK sources for real packet I/O and lifecycle rules.
