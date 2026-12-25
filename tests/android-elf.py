#!/usr/bin/env python3
"""Verify Android ELF load alignment and reject unbundled dependencies."""

import argparse
import os
import re
import subprocess
import tempfile
from pathlib import Path
from zipfile import ZipFile


ABI_MACHINES = {
    "arm64-v8a": (r"Machine:\s+AArch64", "ARM64"),
    "x86_64": (r"Machine:\s+Advanced Micro Devices X86-64", "x86_64"),
}


def check(
    path: Path,
    allowed: set[str],
    *,
    abi: str = "arm64-v8a",
    executable: bool = False,
) -> None:
    machine_pattern, label = ABI_MACHINES[abi]
    readelf = os.environ.get("READELF", "readelf")
    report = subprocess.check_output(
        [readelf, "--wide", "--file-header", "--program-headers", "--dynamic", path], text=True
    )
    if not re.search(machine_pattern, report) or not re.search(r"Type:\s+DYN\b", report):
        kind = f"{label} PIE executable" if executable else f"{label} shared library"
        raise ValueError(f"{path}: expected an {kind}")
    loads = [line.split() for line in report.splitlines() if line.lstrip().startswith("LOAD ")]
    if not loads or any(
        int(segment[-1], 0) < 16384 or (int(segment[1], 16) - int(segment[2], 16)) % 16384
        for segment in loads
    ):
        raise ValueError(f"{path}: ELF load segments must be aligned to 16 KiB")
    interpreters = [line for line in report.splitlines() if line.lstrip().startswith("INTERP ")]
    if executable:
        if not interpreters:
            raise ValueError(f"{path}: expected a Bionic dynamic executable with PT_INTERP")
        if not any("/system/bin/linker64" in line for line in interpreters):
            # readelf prints the interpreter path on the following line.
            lines = report.splitlines()
            interp_idx = next(i for i, line in enumerate(lines) if line.lstrip().startswith("INTERP "))
            interp_detail = "\n".join(lines[interp_idx : interp_idx + 2])
            if "/system/bin/linker64" not in interp_detail:
                raise ValueError(f"{path}: expected PT_INTERP /system/bin/linker64")
    elif interpreters:
        raise ValueError(f"{path}: an executable interpreter was unexpectedly embedded")
    if re.search(r"\((?:RPATH|RUNPATH)\)", report):
        raise ValueError(f"{path}: unexpected runtime library search path")
    dependencies = set(re.findall(r"\(NEEDED\).*?\[([^]]+)\]", report))
    unexpected = dependencies - allowed
    if unexpected:
        raise ValueError(f"{path}: unbundled dependencies: {', '.join(sorted(unexpected))}")
    print(f"{path}: {label}, 16 KiB ELF alignment, DT_NEEDED {', '.join(sorted(dependencies))}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("library", type=Path)
    parser.add_argument("--abi", choices=tuple(ABI_MACHINES), default="arm64-v8a")
    parser.add_argument("--needs-rusttier", action="store_true")
    parser.add_argument("--executable", action="store_true", help="verify a Bionic PIE executable")
    parser.add_argument("--apk", action="store_true", help="verify every matching ABI JNI library in an APK")
    args = parser.parse_args()
    if args.executable and (args.apk or args.needs_rusttier):
        parser.error("--executable cannot be combined with --apk or --needs-rusttier")
    allow = {"libc.so", "libdl.so", "libm.so", "liblog.so"}
    if not args.executable:
        allow.add("libandroid.so")
    if args.needs_rusttier:
        allow.add("librusttierone.so")
    if not args.apk:
        check(args.library, allow, abi=args.abi, executable=args.executable)
        return
    pattern = rf"lib/{re.escape(args.abi)}/[^/]+\.so"
    label = ABI_MACHINES[args.abi][1]
    with ZipFile(args.library) as archive, tempfile.TemporaryDirectory(prefix="rusttier-elf-") as work:
        libraries = [name for name in archive.namelist() if re.fullmatch(pattern, name)]
        if not libraries:
            raise ValueError(f"{args.library}: no {label} JNI libraries")
        for name in libraries:
            library = Path(work) / Path(name).name
            library.write_bytes(archive.read(name))
            check(library, allow, abi=args.abi)


if __name__ == "__main__":
    main()
