#!/usr/bin/env python3
"""Run the Android SDK tests with an unpacked AOSP runtime APEX."""

import argparse
import json
import os
from pathlib import Path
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
         "--target", args.target, "--message-format=json-render-diagnostics"],
        cwd=ROOT, env=env, stdout=subprocess.PIPE, text=True,
    )
    if result.returncode:
        return result.returncode
    executables = [
        Path(message["executable"]).resolve()
        for message in map(json.loads, result.stdout.splitlines())
        if message.get("reason") == "compiler-artifact"
        and message.get("executable")
        and message["target"]["name"] in {"rusttier", "rusttier_android"}
        and message["profile"]["test"]
    ]
    if len(executables) != 2:
        parser.error(f"expected SDK and Android host test executables, found {len(executables)}")

    runner = [args.runner] if args.runner else []
    with tempfile.TemporaryDirectory(prefix="rusttier-bionic-") as work:
        # Bionic's 32-bit pthread mutex ABI requires process IDs below 65536.
        for executable in executables:
            status = subprocess.call([
                "unshare", "-Urnpf", "--mount-proc", "--kill-child",
                "sh", "-c", 'ip link set lo up && exec env "$@"', "rusttier-bionic",
                f"LD_LIBRARY_PATH={libraries}", f"TMPDIR={work}", *runner, str(linker), str(executable),
                "--include-ignored", "--test-threads=1",
            ], cwd=ROOT)
            if status:
                return status
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
