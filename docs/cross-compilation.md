# Cross-compilation

The vendored core builds on a Linux host for Linux and Android targets, and on macOS for Apple targets. Linux release targets are x86_64 and ARM64. The ARMv7 and RISC-V recipes below remain available for embedders. Run the commands from the repository root. See the [Apple build guide](apple.md) and [embedding guide](embedding.md).

## ARM64 GNU Linux

To cross-compile for ARM64 GNU Linux from an x86-64 Linux host, install the `aarch64-linux-gnu-` toolchain and its target C library headers. Adjust the sysroot path for your toolchain.

```sh
rustup target add aarch64-unknown-linux-gnu
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
export BINDGEN_EXTRA_CLANG_ARGS_aarch64_unknown_linux_gnu='--sysroot=/usr/aarch64-linux-gnu -isystem /usr/aarch64-linux-gnu/include'
cargo build --workspace --locked --target aarch64-unknown-linux-gnu
```

Set `CROSS_COMPILE` to a different GNU toolchain prefix, including its trailing dash, or set per-target tools such as `CC_aarch64_unknown_linux_gnu` and `CXX_aarch64_unknown_linux_gnu`. To run the Rust tests through QEMU, set `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER='qemu-aarch64 -cpu cortex-a53 -L /usr/aarch64-linux-gnu'` and substitute `cargo test` for `cargo build`.

## Static Linux service archives

Install Zig 0.13.0, cargo-zigbuild 0.23.2, `llvm-ar`, libclang, and `jq`. Set `arch` to `x86_64` or `aarch64`.

```sh
arch=x86_64
target="$arch-unknown-linux-musl"
rustup target add "$target"
bash packaging/linux/build-musl.sh "$target"
python3 packaging/release.py linux "linux-$arch-musl" "target/$target/release" target/linux-musl-tar
```

## ARM64 musl embedding

For MeowZ's static ARM64 musl target, use Zig 0.13.0, cargo-zigbuild 0.23.2, and `llvm-ar`. Build the embedding example with the same toolchain as MeowZ.

```sh
rustup target add aarch64-unknown-linux-musl
export AR_aarch64_unknown_linux_musl=llvm-ar
export CXXSTDLIB_aarch64_unknown_linux_musl=c++
cargo zigbuild --release --locked --target aarch64-unknown-linux-musl -p rusttier --example tun-client
```

To test the SDK with QEMU, run `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUNNER='qemu-aarch64 -cpu cortex-a53' cargo-zigbuild test --locked -p rusttier --target aarch64-unknown-linux-musl` after setting the same variables.

With a musl GCC toolchain, configure its toolchain prefix, linker, and headers as in the GNU Linux example, using the musl target and sysroot. Set `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS='-Clink-arg=-lgcc'` to provide GCC's ARM64 atomic helpers at the final link.

## ARMv7 GNU Linux

For 32-bit ARMv7 hard-float GNU Linux, the Rust target is `armv7-unknown-linux-gnueabihf` and the default native tool prefix is `arm-linux-gnueabihf-`. Set `CARGO_TARGET_ARMV7_UNKNOWN_LINUX_GNUEABIHF_LINKER` to the target GCC and `BINDGEN_EXTRA_CLANG_ARGS_armv7_unknown_linux_gnueabihf` to its sysroot and C include directory as in the ARM64 example. Use `qemu-arm -cpu cortex-a7 -L <sysroot>` as `CARGO_TARGET_ARMV7_UNKNOWN_LINUX_GNUEABIHF_RUNNER` to run the tests.

## ARMv7 musl

For MeowZ's static ARMv7 musl target, the following commands use a musl GCC toolchain. `CROSS_COMPILE` points to the installed toolchain's prefix. [Bootlin ARMv7 toolchains](https://toolchains.bootlin.com/releases_armv7-eabihf.html)

```sh
rustup target add armv7-unknown-linux-musleabihf
export CROSS_COMPILE=/path/to/toolchain/bin/arm-buildroot-linux-musleabihf-
export CARGO_TARGET_ARMV7_UNKNOWN_LINUX_MUSLEABIHF_LINKER="${CROSS_COMPILE}gcc"
sysroot=$("${CROSS_COMPILE}gcc" -print-sysroot)
export BINDGEN_EXTRA_CLANG_ARGS_armv7_unknown_linux_musleabihf="--sysroot=$sysroot -isystem $sysroot/usr/include"
cargo build --release --locked --target armv7-unknown-linux-musleabihf -p rusttier --example tun-client
```

To test with QEMU, set `CARGO_TARGET_ARMV7_UNKNOWN_LINUX_MUSLEABIHF_RUNNER='qemu-arm -cpu cortex-a7'` and run `cargo test --locked --workspace --target armv7-unknown-linux-musleabihf`.

## RISC-V Linux

For MeowZ's RISC-V board target, use the same Zig and cargo-zigbuild versions with the RISC-V Rust target and native tools.

```sh
rustup target add riscv64gc-unknown-linux-musl
export AR_riscv64gc_unknown_linux_musl=llvm-ar
export CXXSTDLIB_riscv64gc_unknown_linux_musl=c++
cargo zigbuild --release --locked --target riscv64gc-unknown-linux-musl -p rusttier --example tun-client
```

Use `CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_MUSL_RUNNER=qemu-riscv64` with `cargo-zigbuild test --locked --workspace --target riscv64gc-unknown-linux-musl` to test without a RISC-V board. The GNU target `riscv64gc-unknown-linux-gnu` uses `riscv64-linux-gnu-` tools by default. Set `CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_GNU_LINKER=riscv64-linux-gnu-gcc` and point `BINDGEN_EXTRA_CLANG_ARGS_riscv64gc_unknown_linux_gnu` at that toolchain's C headers and sysroot.

## Android embedding

Build `rusttier` on Linux with the Android NDK. The native core targets Android API 24, matching MeowZ. Set the Cargo linker for the final Android executable or shared library to the corresponding NDK Clang driver. For `arm64-v8a` with NDK r28c on an x86-64 host, use the following commands.

```sh
rustup target add aarch64-linux-android
export ANDROID_NDK_HOME=/path/to/android-ndk-r28c
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android24-clang"
cargo build --locked -p rusttier --lib --target aarch64-linux-android
```

| Android ABI | Rust target | NDK linker |
| --- | --- | --- |
| `arm64-v8a` | `aarch64-linux-android` | `aarch64-linux-android24-clang` |
| `armeabi-v7a` | `armv7-linux-androideabi` | `armv7a-linux-androideabi24-clang` |
| `x86` | `i686-linux-android` | `i686-linux-android24-clang` |
| `x86_64` | `x86_64-linux-android` | `x86_64-linux-android24-clang` |

The core defaults to the NDK's static libc++ and libc++abi, matching MeowZ's single native library. When embedding in an app that uses shared libc++, set the per-target `CXXSTDLIB` to `c++_shared` and package it with the app. Build the Android library with `-p rusttier --lib`. [NDK build configuration](https://developer.android.com/ndk/guides/other_build_systems) · [NDK C++ runtimes](https://developer.android.com/ndk/guides/cpp-support)

An Android host should protect its underlay UDP sockets with `VpnService.protect` before handing them to `UdpTransport` or its own `WireTransport`. Use `IpPort` with the app's existing TUN read and write paths.

On Linux, use `python3 tests/android-bionic.py /path/to/unpacked-runtime` to run the Android SDK tests with Bionic in a loopback-only network namespace. Set `ANDROID_NDK_HOME` and the Cargo linker for the selected Rust target. The argument points to the extracted AOSP Runtime APEX payload with the target's Bionic linker and libraries. The default target is `x86_64-linux-android`. For example, use the ARM64 payload with `--target aarch64-linux-android --runner qemu-aarch64` to test on an x86-64 host. Android app integration, including `VpnService.protect`, requires an Android environment. [AOSP Runtime APEX prebuilts](https://android.googlesource.com/platform/prebuilts/runtime/+/refs/heads/main/mainline/runtime/apex/)
