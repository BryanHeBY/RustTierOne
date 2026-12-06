# Android app

RustTierOne for Android lets you enable saved networks independently from the list or from network details. With two or more saved networks, the list also offers **Enable all** and **Disable all**. The foreground VPN runs while at least one network is enabled. Active networks share a single Android TUN and the same node identity. The Peers tab shows discovered node IDs and available display names. Diagnostics can copy a JSON report without sign-in links.

Use **Settings → Node display name** to share a name with authenticated RustTier peers. Use **Alias** on a peer to set a private label. The app saves both settings across VPN sessions. In Peers, **Refresh** reloads the lists and retests endpoints of loaded Moon definitions while the VPN runs.

When a controller-certified peer address is known, the peer card shows the first address with an ellipsis if there are more. Tap the address chip to view all known addresses grouped by network ID.

Use **Check support** to verify that a peer supports speed testing on the selected shared authorized network. The handshake sends no measurement traffic. If the peer does not confirm, you can check again. **Speed test** reports download, upload, and round-trip latency over the current peer path. Use the **Speed test** button at the end of a Moon endpoint row to target that UDP or TCP endpoint. The app measures latency and jitter first, then download and upload in that order. If the peer does not confirm support for independent measurement operations, update the peer or retry. The Moon test stops if Android changes the physical network during the measurement.

On peers that accept the newer test plan, the panel first measures idle round-trip latency and jitter, then measures download followed by upload. Jitter is the mean absolute change between consecutive valid idle RTT samples, not one-way packet delay variation; fewer than two samples leave it blank. Up to three authenticated probes use the same peer path (or exact Moon endpoint). Older peers still run the legacy upload-first test and do not report idle jitter. Live upload shows the local send rate; the completed value is based on what the peer confirms it received. The progress lines indicate each transfer's configured duration, not the fraction of total possible connection capacity.

On **Peers**, select **Look up IP** to request a peer's signed address credentials without first sending virtual network traffic. Android queries the only active authorized network when you open the dialog. If several networks are active, select which network to query. Any received controller-certified addresses appear in the dialog and on the peer card.

Android asks for VPN permission on first connect. On Android 13 and later it also offers optional notification permission for the foreground notification and its disconnect action. You can always disconnect in the app. Network profiles and the Rust node's identity are saved in app-private storage.

Legacy HTTPS sign-in links are supported. A network that sends a version 1 OIDC challenge needs the desktop client for sign-in.

Settings offers system, light and dark appearance and links to **Peers → Moon orbits**. Moons are shared across saved VPN profiles. Enter the seed node ID first and leave the Moon ID empty to use the same numeric ID. Enter a custom Moon ID when needed, or import a trusted signed `.moon` file. Changes made while disconnected apply when a VPN session starts.

Selection is automatic by default. Open an endpoint and choose **Prefer this endpoint** to try it first while it remains authenticated and reachable. Android retains the preference across sessions and falls back to other available paths after a failure. Use **Restore automatic selection** to clear the preference.

Android installs the selected networks’ addresses and routes together and forwards by longest destination prefix. If two networks claim the same non-default prefix or local address, the lower network ID takes precedence and the other reports a conflict. The first eligible network by ID owns the default routes and can supply VPN-wide controller DNS.

## Build

Install Java 17, the Android SDK for API 36, and Android NDK 28.2.13676358 or compatible. Set `ANDROID_HOME` and `ANDROID_NDK_HOME` to their installed paths. The Rust native build targets Android API 24.

```sh
rustup target add aarch64-linux-android
sh apps/android/build-native.sh arm64-v8a
apps/android/gradlew -p apps/android :app:assembleDebug
```

The APK is at `apps/android/app/build/outputs/apk/debug/app-debug.apk`. The ARM64 CI job builds the same APK. The x86-64 APK is used for emulator testing of concurrent networks, individual and bulk switches, identity persistence, and foreground service shutdown.

## Integration

Kotlin owns user consent, system routes, notifications, and selection of the physical Android network. It transfers the established TUN descriptor to `rusttier-android` and supplies `VpnService.protect` before a transport socket can carry traffic. Rust forwards IP packets through the SDK's `IpPort`, with the port's authorization checks applied to received packets. An embedded host such as MeowZ can use that same SDK interface with its own TUN and physical transport.
