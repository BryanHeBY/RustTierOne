#!/usr/bin/env python3
"""Run the Android SDK tests with an unpacked AOSP runtime APEX."""

import argparse
import json
import os
from pathlib import Path
import shlex
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parent.parent
TARGET_SUFFIX = {
    "aarch64-linux-android": "64",
    "armv7-linux-androideabi": "",
    "i686-linux-android": "",
    "x86_64-linux-android": "64",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runtime", type=Path, help="extracted apex_payload.img root")
    parser.add_argument("--target", default="x86_64-linux-android", choices=TARGET_SUFFIX)
    parser.add_argument("--runner", help="optional QEMU user-mode executable for the target")
    parser.add_argument("--c-sdk", type=Path, help="staged or unpacked C SDK to test with the same runtime")
    parser.add_argument("--sdk-host", type=Path, help="build output of the ARM64 JNI loading example")
    parser.add_argument("--daemon", action="store_true", help="also run rusttier-linux and android-ksu daemon unit tests")
    args = parser.parse_args()
    runtime = args.runtime.resolve()
    suffix = TARGET_SUFFIX[args.target]
    linker = runtime / f"bin/linker{suffix}"
    libraries = runtime / f"lib{suffix}/bionic"
    if not os.access(linker, os.X_OK) or not (libraries / "libc.so").is_file():
        parser.error(f"expected a Bionic linker and libc for {args.target} in {runtime}")

    env = dict(os.environ)
    env.setdefault("CARGO_INCREMENTAL", "0")
    result = subprocess.run(
        ["cargo", "test", "--locked", "-p", "rusttier", "-p", "rusttier-android", "--lib", "--no-run",
         "--features", "hosted-service-ports", "--target", args.target, "--message-format=json-render-diagnostics"],
        cwd=ROOT, env=env, stdout=subprocess.PIPE, text=True,
    )
    if result.returncode:
        return result.returncode
    executables = [
        Path(message["executable"]).resolve()
        for message in map(json.loads, result.stdout.splitlines())
        if message.get("reason") == "compiler-artifact"
        and message.get("executable")
        and message["target"]["name"] in {"rusttier", "RustTierOneJNI"}
        and message["profile"]["test"]
    ]
    if len(executables) != 2:
        parser.error(f"expected SDK and Android host test executables, found {len(executables)}")

    runner = [args.runner] if args.runner else []
    with tempfile.TemporaryDirectory(prefix="rusttier-bionic-") as work:
        library_path = str(libraries)
        tests = [(exe, ["--include-ignored", "--test-threads=1"]) for exe in executables]
        if args.daemon:
            for crate, extra in (
                ("rusttier-linux", []),
                ("rusttier-daemon", ["--no-default-features", "--features", "android-ksu"]),
            ):
                daemon_build = subprocess.run(
                    ["cargo", "test", "--locked", "-p", crate, "--lib", "--no-run",
                     "--target", args.target, *extra, "--message-format=json-render-diagnostics"],
                    cwd=ROOT, env=env, stdout=subprocess.PIPE, text=True,
                )
                if daemon_build.returncode:
                    return daemon_build.returncode
                expected = crate.replace("-", "_")
                daemon_exes = [
                    Path(message["executable"]).resolve()
                    for message in map(json.loads, daemon_build.stdout.splitlines())
                    if message.get("reason") == "compiler-artifact"
                    and message.get("executable")
                    and message["target"]["name"] == expected
                    and message["profile"]["test"]
                ]
                if len(daemon_exes) != 1:
                    parser.error(f"expected one {crate} test executable, found {len(daemon_exes)}")
                tests.append((daemon_exes[0], ["--test-threads=1"]))
        if args.c_sdk:
            sdk = args.c_sdk.resolve()
            sdk_libraries = sdk / "lib"
            if args.target == "aarch64-linux-android" and not sdk_libraries.is_dir():
                sdk_libraries = sdk / "jniLibs/arm64-v8a"
            if not (sdk_libraries / "librusttierone.so").is_file():
                parser.error(f"missing librusttierone.so in {sdk_libraries}")
            linker_env = "CARGO_TARGET_" + args.target.upper().replace("-", "_") + "_LINKER"
            if not env.get(linker_env):
                parser.error(f"{linker_env} is required to link the C SDK test")
            for name in ("c-abi", "c-runtime"):
                c_test = Path(work) / name
                subprocess.run([
                    *shlex.split(env[linker_env]), "-std=c17", "-Wall", "-Wextra", "-Werror", "-pthread",
                    "-I", str(sdk / "include"), str(ROOT / "tests" / f"{name}.c"),
                    "-L", str(sdk_libraries), "-lrusttierone", "-o", str(c_test),
                ], cwd=ROOT, check=True)
                tests.append((c_test, []))
            library_path += os.pathsep + str(sdk_libraries)
        if args.sdk_host:
            linker_env = "CARGO_TARGET_" + args.target.upper().replace("-", "_") + "_LINKER"
            loader = Path(work) / "android-sdk-loader"
            subprocess.run([
                *shlex.split(env[linker_env]), "-std=c17", "-Wall", "-Wextra", "-Werror",
                str(ROOT / "tests/android-sdk-loader.c"), "-ldl", "-o", str(loader),
            ], cwd=ROOT, check=True)
            library_path += os.pathsep + str(args.sdk_host.resolve() / "jniLibs/arm64-v8a")
            tests.append((loader, []))
        # Bionic's 32-bit pthread mutex ABI requires process IDs below 65536.
        for executable, test_args in tests:
            status = subprocess.call([
                "unshare", "-Urnpf", "--mount-proc", "--kill-child",
                "sh", "-c", 'ip link set lo up && exec env "$@"', "rusttier-bionic",
                f"LD_LIBRARY_PATH={library_path}", f"TMPDIR={work}", *runner, str(linker), str(executable), *test_args,
            ], cwd=ROOT)
            if status:
                return status
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
