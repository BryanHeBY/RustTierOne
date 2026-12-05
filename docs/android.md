# Android app

RustTierOne for Android keeps multiple saved networks and connects one at a time. Open a profile to connect, view its node and network status, or change its route policies. The Peers tab shows discovered node IDs and available display names. Diagnostics can copy a JSON report without sign-in links.

Android asks for VPN permission on first connect. On Android 13 and later it also offers optional notification permission for the foreground notification and its disconnect action. You can always disconnect in the app. Network profiles and the Rust node's identity are saved in app-private storage.

Legacy HTTPS sign-in links are supported. A network that sends a version 1 OIDC challenge needs the desktop client for sign-in.

The app can apply controller DNS to a full tunnel. Android's `VpnService` resolver settings apply to the entire VPN. The app exposes this option only when the profile accepts controller default routes.

## Build

Install Java 17, the Android SDK for API 36, and Android NDK 28.2.13676358 or compatible. Set `ANDROID_HOME` and `ANDROID_NDK_HOME` to their installed paths. The Rust native build targets Android API 24.

```sh
rustup target add aarch64-linux-android
sh apps/android/build-native.sh arm64-v8a
apps/android/gradlew -p apps/android :app:assembleDebug
```

The APK is at `apps/android/app/build/outputs/apk/debug/app-debug.apk`. The ARM64 CI job builds the same APK. The x86-64 APK is used for emulator testing of profile switching, identity persistence, and foreground service shutdown.

## Integration

Kotlin owns user consent, system routes, notifications, and selection of the physical Android network. It transfers the established TUN descriptor to `rusttier-android` and supplies `VpnService.protect` before a transport socket can carry traffic. Rust forwards IP packets through the SDK's `IpPort`, with the port's authorization checks applied to received packets. An embedded host such as MeowZ can use that same SDK interface with its own TUN and physical transport.
