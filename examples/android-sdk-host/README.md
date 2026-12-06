# Android ARM64 C SDK host

Build the example with NDK r28c or a compatible NDK and the extracted `android-arm64-v8a` SDK ZIP.

```sh
export ANDROID_NDK_HOME=/path/to/ndk
sh examples/android-sdk-host/build.sh path/to/extracted-sdk target/android-sdk-host
```

The output contains `librusttier_sdk_host.so` and `librusttierone.so` under `jniLibs/arm64-v8a/`. Add that directory to the app's `jniLibs` source set. Set the app's minimum SDK to 24 and copy `Smoke.java` into the `org.rusttier.sdk` package. Call `Smoke.nodeId()` with an app-private state directory on a worker. A second call using the same directory should return the same nonzero node ID.

The build links at API 24 and checks the ELF load segments and dynamic dependencies of both libraries. Verify the final APK with `zipalign -c -P 16 4 <apk>` and run the Java entry point on the minimum supported Android version and on a 16 KiB Android system.

For a Rust JNI host, feed `include/RustTierOne.h` to bindgen using the target NDK sysroot, link `dylib=rusttierone` and put the matching shared library in the same APK. The SDK ZIP gives the source commit, ABI version and checksums. The app's own JNI crate controls VPN permissions, routes, DNS, the TUN and physical socket selection.
