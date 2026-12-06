#!/usr/bin/env python3
"""Verify ARM64 Android ELF load alignment and reject unbundled dependencies."""

import argparse
import os
import re
import subprocess
import tempfile
from pathlib import Path
from zipfile import ZipFile


def check(path: Path, allowed: set[str]) -> None:
    readelf = os.environ.get("READELF", "readelf")
    report = subprocess.check_output(
        [readelf, "--wide", "--file-header", "--program-headers", "--dynamic", path], text=True
    )
    if not re.search(r"Machine:\s+AArch64", report) or not re.search(r"Type:\s+DYN\b", report):
        raise ValueError(f"{path}: expected an ARM64 shared library")
    loads = [line.split() for line in report.splitlines() if line.lstrip().startswith("LOAD ")]
    if not loads or any(
        int(segment[-1], 0) < 16384 or (int(segment[1], 16) - int(segment[2], 16)) % 16384
        for segment in loads
    ):
        raise ValueError(f"{path}: ELF load segments must be aligned to 16 KiB")
    if any(line.lstrip().startswith("INTERP ") for line in report.splitlines()):
        raise ValueError(f"{path}: an executable interpreter was unexpectedly embedded")
    if re.search(r"\((?:RPATH|RUNPATH)\)", report):
        raise ValueError(f"{path}: unexpected runtime library search path")
    dependencies = set(re.findall(r"\(NEEDED\).*?\[([^]]+)\]", report))
    unexpected = dependencies - allowed
    if unexpected:
        raise ValueError(f"{path}: unbundled dependencies: {', '.join(sorted(unexpected))}")
    print(f"{path}: ARM64, 16 KiB ELF alignment, DT_NEEDED {', '.join(sorted(dependencies))}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("library", type=Path)
    parser.add_argument("--needs-rusttier", action="store_true")
    parser.add_argument("--apk", action="store_true", help="verify every ARM64 JNI library in an APK")
    args = parser.parse_args()
    allow = {"libc.so", "libdl.so", "libm.so", "liblog.so", "libandroid.so"}
    if args.needs_rusttier:
        allow.add("librusttierone.so")
    if not args.apk:
        check(args.library, allow)
        return
    with ZipFile(args.library) as archive, tempfile.TemporaryDirectory(prefix="rusttier-elf-") as work:
        libraries = [name for name in archive.namelist() if re.fullmatch(r"lib/arm64-v8a/[^/]+\.so", name)]
        if not libraries:
            raise ValueError(f"{args.library}: no ARM64 JNI libraries")
        for name in libraries:
            library = Path(work) / Path(name).name
            library.write_bytes(archive.read(name))
            check(library, allow)


if __name__ == "__main__":
    main()
