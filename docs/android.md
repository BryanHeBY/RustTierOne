# Android app

RustTierOne for Android lets you enable saved networks independently from the list or from network details. With two or more saved networks, the list also offers **Enable all** and **Disable all**. The foreground VPN runs while at least one network is enabled. Active networks share a single Android TUN and the same node identity. The Peers tab shows discovered node IDs and available display names. Diagnostics can copy a JSON report without sign-in links.

Use **Settings → Node display name** to share a name with authenticated RustTier peers. Use **Alias** on a peer to set a private label. The app saves both settings across VPN sessions. In Peers, **Refresh** reloads the lists and retests endpoints of loaded Moon definitions while the VPN runs.

When a controller-certified peer address is known, the peer card shows the first address with an ellipsis if there are more. Tap the address chip to view all known addresses grouped by network ID.

Use **Check support** to verify that a peer supports speed testing on the selected shared authorized network. The handshake sends no measurement traffic. If the peer does not confirm, you can check again. **Speed test** reports download, upload, and round-trip latency over the current peer path. Use the **Speed test** button at the end of a Moon endpoint row to target that UDP or TCP endpoint. The app measures latency and jitter first, then download and upload in that order. If the peer does not confirm support for independent measurement operations, update the peer or retry. The Moon test stops if Android changes the physical network during the measurement.

Jitter is the mean absolute difference between consecutive idle round-trip samples. The field stays blank with fewer than two valid samples. Up to three authenticated probes use the same peer path or exact Moon endpoint. Live upload shows the local send rate. The completed value uses the payload count confirmed by the peer. The progress lines track elapsed time for each transfer.

On **Peers**, select **Look up IP** to request a peer's signed address credentials without first sending virtual network traffic. Android queries the only active authorized network when you open the dialog. If several networks are active, select which network to query. Any received controller-certified addresses appear in the dialog and on the peer card.

Android asks for VPN permission on first connect. On Android 13 and later it also offers optional notification permission for the foreground notification and its disconnect action. You can always disconnect in the app. Network profiles and the Rust node's identity are saved in app-private storage.

Legacy HTTPS sign-in links are supported. A network that sends a version 1 OIDC challenge needs the desktop client for sign-in.

Settings offers system, light and dark appearance and links to **Peers → Moon orbits**. Moons are shared across saved VPN profiles. Enter the seed node ID first and leave the Moon ID empty to use the same numeric ID. Enter a custom Moon ID when needed, or import a trusted signed `.moon` file. Changes made while disconnected apply when a VPN session starts.

Selection is automatic by default. Open an endpoint and choose **Prefer this endpoint** to try it first while it remains authenticated and reachable. Android retains the preference across sessions and falls back to other available paths after a failure. Use **Restore automatic selection** to clear the preference.

Android installs the selected networks’ addresses and routes together and forwards by longest destination prefix. If two networks claim the same non-default prefix or local address, the lower network ID takes precedence and the other reports a conflict. The first eligible network by ID owns the default routes and can supply VPN-wide controller DNS.

## Install

Choose ARM64 or x86_64 in [GitHub Releases](https://github.com/BryanHeBY/RustTierOne/releases) and verify the files against `SHA256SUMS`. The APK filename uses `arm64` for the Android ABI `arm64-v8a`.

- **Standard APK.** Install the file ending in `-release.apk` and grant Android VPN permission when enabling your first network. The app supports Android 7.0 (API 24) and later.
- **KernelSU.** Install the `-ksu-release.apk` on the device and the matching `-kernelsu.zip` in KernelSU Manager. Reboot so the module can start the daemon. If the app was uninstalled and reinstalled, use the module's **Action** to refresh its allowed UID. [KernelSU module guide](../packaging/android-kernelsu/README.md)

To retain the saved identity and networks on upgrade, install the new APK over the existing app with the same package ID and signing certificate. Update the KSU APK and its daemon module together.

## Build

Install Java 17, the Android SDK for API 36, and Android NDK 28.2.13676358 or compatible. Set `ANDROID_HOME` and `ANDROID_NDK_HOME` to their installed paths. The Rust native build targets Android API 24.

```sh
rustup target add aarch64-linux-android
sh apps/android/build-native.sh arm64-v8a
apps/android/gradlew -p apps/android :app:assembleStandardDebug :app:assembleKsuDebug
apps/android/gradlew -p apps/android :app:testStandardDebugUnitTest :app:testKsuDebugUnitTest
```

Gradle writes both APKs under `apps/android/app/build/outputs/apk/`.

| Variant | Relative path | Runtime |
| --- | --- | --- |
| Standard | `standard/debug/app-standard-debug.apk` | Android VPN service and bundled JNI library, API 24 or later |
| KernelSU | `ksu/debug/app-ksu-debug.apk` | A separate KernelSU module runs the daemon. The app manages it over the local socket. |

[CI artifacts](testing.md#downloads-and-source-revisions) provide a standard APK, KSU APK and matching KernelSU module separately for ARM64 and x86_64. For an x86_64 build use the Rust target `x86_64-linux-android`, pass `x86_64` to the native build and add `-PrusttierAbi=x86_64` to Gradle. The x86_64 emulator tests concurrent networks, individual and bulk switches, profile replacement, identity persistence and foreground service shutdown in the standard app.

### Shared operations

The standard app stores profiles locally and uses JNI. KSU uses an authenticated Unix socket and ships no RustTier JNI. Both use the same UI contract.

- Confirm removal against the displayed profile. KSU retains the `profileRevision` from `GET /network` and sends it as a quoted `If-Match` on `DELETE /network/{id}/profile`. Missing and stale versions return 428 and 412 respectively. Refresh after a conflict or daemon restart and ask again. Never retry with an unconditional delete.
- When `GET /capabilities` advertises `moonFileInspection`, KSU sends a hex-encoded `definition` to `POST /moon/inspect`. Success returns the 16-digit hex `id`. This uses the same parser as JNI, leaves orbits unchanged and still requires user approval for import. Manual seed entry remains available without inspection.
- For port forwarding, keep the ETag with the draft and read the listener count from the current daemon response. A saved disable remains unconfirmed until the daemon reports inactive listeners and a zero count. Hosted clients should follow the [SDK ownership rules](android-sdk/README.md).

## Integration

The [`RustTierHostedSession` Kotlin entry point](../apps/android/sdk/src/main/java/org/rusttier/android/RustTierHostedSession.kt) requires API 33 or later for Android route verification. Use the [Kotlin SDK ZIP](android-sdk/README.md) for your ABI to get Maven artifacts and matching JNI, or build the library from source with `sh apps/android/build-native.sh --hosted arm64-v8a`. The standard app and the [C SDK](embedding.md#c-sdk) retain their API 24 baseline.

Kotlin owns user consent, system routes, notifications, and selection of the physical Android network. It transfers the established TUN descriptor to `rusttier-android` and supplies `VpnService.protect` before a transport socket can carry traffic. Rust forwards IP packets through the SDK's `IpPort`, with the port's authorization checks applied to received packets. An embedded host such as MeowZ can use that same SDK interface with its own TUN and physical transport.

### Host integration checks

- Query `management()` and then `capabilities(scope)` for the current session. Match each `publishManagement` callback to the session, epoch and returned token. A token confirms admission. Check the terminal receipt for the outcome. Discard observations from retired sessions.
- Treat peer enumeration, IP lookup, peer measurement, Moon probing and fixed-endpoint measurement as separate capabilities. After `requestPeerIps`, read a fresh observation for verified addresses. For a fixed Moon endpoint, keep qualification and measurement on the same signed target and physical binding. Use receiver-confirmed totals for the final report. Leave unavailable counters unknown.
- For a host that only exposes selected TUN services, pass `HostedPortTargetPolicy.tunOnly` to `RustTierPortDraftStore.inStorage` in every process. Supply the currently installed IPv4 address and a protocol/port allowlist from a nonblocking snapshot. Return no address while the installation is uncertain. The default `General` policy retains the general-purpose target choices.
- After `HostedPortForwardingControl.stop()`, call `awaitRetirement(timeoutMs)`. A false result means cleanup is unconfirmed. Wait again before replacing the listener. The host still owns the Android VPN, its reader, socket protection and physical network binding.

### Per-app policy storage

The standard app stores `per_app_routing.json` in `noBackupFilesDir`. The existing unversioned UTF-8 object requires `mode` and a `packages` array of up to 4096 valid package names. Use an empty array for `all` and a nonempty array for `allow` or `exclude`. The optional booleans `includeRoot` and `allUsers` default to false and true respectively.

Only a confirmed missing file gets first-run defaults. Handle `AtomicPerAppStore.read()` results `Corrupt` and `Unavailable` before establishing a new VPN. Retain the file for recovery and require explicit confirmation before resetting a corrupt policy. Hosts own the migration of their old settings. Validate imports before converting a selection, and reserve an empty selection for an intentional clear.
