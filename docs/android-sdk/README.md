# RustTier Android Kotlin SDK

[简体中文](README.zh-CN.md)

Choose `rusttier-one-android-sdk-arm64-v8a-v<version>.zip` for ARM64 devices or
`rusttier-one-android-sdk-x86_64-v<version>.zip` for x86_64 devices and emulators.
Verify the download against the release's `SHA256SUMS`, extract it into
`vendor/rusttier`, then run `sha256sum -c SHA256SUMS` inside that directory.
`manifest.json` records the source commit, version, ABI and JNI digest.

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

## Check the integration

Use JDK 17, Android SDK 36 and Gradle 9.4.1. Run from the extracted directory.

```sh
gradle -p examples :minimal-host:assembleRelease :compose-host:assembleRelease
```

Both examples use R8 and a local debug signing key. On an isolated matching
device, grant VPN permission to exercise a native call, a callback and session
close. The samples submit an empty profile list and create no tunnel or traffic.

The AAR baseline is API 24. `RustTierHostedSession.open` requires API 33 or later
and VPN consent. The host owns the TUN, its reader, route installation, socket
protection and physical network selection. Run the blocking session on a worker
and close it when done. See `examples/common/HostedProbe.kt` for the minimal
callback contract and the SDK sources for real packet I/O and lifecycle rules.
