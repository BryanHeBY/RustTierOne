#!/usr/bin/env python3
"""Create and verify the versioned archives attached to RustTierOne releases."""

import argparse
import hashlib
import json
from pathlib import Path
import re
from shutil import copyfile
import subprocess
import tarfile
import tomllib
from zipfile import ZIP_DEFLATED, ZipFile


ROOT = Path(__file__).resolve().parents[1]
GNU_LINUX_TARGETS = ("linux-x86_64-gnu", "linux-aarch64-gnu")
MUSL_LINUX_TARGETS = ("linux-x86_64-musl", "linux-aarch64-musl")
LINUX_TARGETS = (*GNU_LINUX_TARGETS, *MUSL_LINUX_TARGETS)
OPENWRT_ARCHES = ("x86_64", "aarch64_generic", "aarch64_cortex-a53")
PROGRAMS = ("rusttier-one", "rusttier-cli", "rusttier-idtool")
SDK_LICENSES = ("LICENSE", "LICENSE-MPL.txt", "UPSTREAM.md")
HEADER = "include/RustTierOne.h"
LIBRARIES = {
    **{target: ("lib/librusttierone.so",) for target in GNU_LINUX_TARGETS},
    "android-arm64-v8a": ("jniLibs/arm64-v8a/librusttierone.so",),
    "macos-arm64": ("lib/librusttierone.dylib",),
    "windows-x64-msvc": ("bin/rusttierone.dll", "lib/rusttierone.lib"),
}


def version():
    metadata = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
    value = metadata["workspace"]["package"]["version"]
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", value):
        raise ValueError(f"expected a numeric workspace version, got {value}")
    return value


def revision():
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()


def sdk_name(target):
    return f"rusttier-one-c-sdk-v{version()}-{target}.zip"


def linux_name(target):
    return f"rusttier-one-v{version()}-{target}.tar.gz"


def manifest(target, files):
    header = files[HEADER].decode("utf-8")
    abi_value = int(re.search(r"^#define RT_ABI_VERSION UINT32_C\((0x[0-9a-fA-F]+)\)", header, re.M)[1], 16)
    core_header = (ROOT / "vendor/zerotier-one/version.h").read_text(encoding="utf-8")
    core_version = ".".join(
        re.search(rf"^#define ZEROTIER_ONE_VERSION_{part}\s+([0-9]+)", core_header, re.M)[1]
        for part in ("MAJOR", "MINOR", "REVISION")
    )
    metadata = {
        "version": version(),
        "source_commit": revision(),
        "target": target,
        "c_abi": f"{abi_value >> 16}.{abi_value & 0xffff}",
        "zerotier_core": core_version,
        "sha256": {name: hashlib.sha256(data).hexdigest() for name, data in files.items()},
    }
    if target.startswith("android-"):
        metadata["minimum_android_api"] = 24
        metadata["elf_load_alignment_bytes"] = 16384
    return metadata


def package_sdk(target, staged, output):
    files = {name: (staged / name).read_bytes() for name in (*SDK_LICENSES, HEADER)}
    for name in LIBRARIES[target]:
        source = "lib/librusttierone.so" if target.startswith("android-") else name
        files[name] = (staged / source).read_bytes()
    output.mkdir(parents=True, exist_ok=True)
    with ZipFile(output / sdk_name(target), "w", ZIP_DEFLATED) as archive:
        for name, data in files.items():
            archive.writestr(name, data)
        archive.writestr("manifest.json", json.dumps(manifest(target, files), indent=2) + "\n")


def read_sdk(target, path):
    expected = (*SDK_LICENSES, HEADER, *LIBRARIES[target])
    with ZipFile(path) as archive:
        if sorted(archive.namelist()) != sorted((*expected, "manifest.json")):
            raise ValueError(f"{path.name}: unexpected SDK archive contents")
        files = {name: archive.read(name) for name in expected}
        if json.loads(archive.read("manifest.json")) != manifest(target, files):
            raise ValueError(f"{path.name}: SDK manifest or checksums do not match")
        files["manifest.json"] = archive.read("manifest.json")
    return files


def unpack_sdk(target, directory, output):
    for name, data in read_sdk(target, directory / sdk_name(target)).items():
        destination = output / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(data)


def package_linux(target, binaries, output):
    filename = linux_name(target)
    prefix = filename.removesuffix(".tar.gz")
    static = target in MUSL_LINUX_TARGETS
    programs = ("rusttier-one",) if static else PROGRAMS
    readme = "musl-tarball-readme.txt" if static else "tarball-readme.txt"
    files = {f"bin/{program}": binaries / program for program in programs}
    files.update({
        "README.txt": ROOT / "packaging/linux" / readme,
        "LICENSE": ROOT / "LICENSE",
        "LICENSE-MPL.txt": ROOT / "vendor/zerotier-one/LICENSE-MPL.txt",
        "UPSTREAM.md": ROOT / "vendor/zerotier-one/UPSTREAM.md",
    })
    output.mkdir(parents=True, exist_ok=True)
    with tarfile.open(output / filename, "w:gz") as archive:
        for name, source in files.items():
            with source.open("rb") as stream:
                info = tarfile.TarInfo(f"{prefix}/{name}")
                info.mode = 0o755 if name.startswith("bin/") else 0o644
                info.size = source.stat().st_size
                archive.addfile(info, stream)


def collect(incoming, output, tag):
    if tag is not None and tag != f"v{version()}":
        raise ValueError(f"tag {tag} must match workspace version v{version()}")
    targets = {sdk_name(target): target for target in LIBRARIES}
    package_version = f"{version()}-r1"
    openwrt = {
        name
        for arch in OPENWRT_ARCHES
        for name in (f"rusttier-one_{package_version}_{arch}.ipk", f"rusttier-one-{package_version}-{arch}.apk")
    }
    expected = targets.keys() | {linux_name(target) for target in LINUX_TARGETS} | openwrt
    found = {}
    for path in incoming.rglob("*"):
        if path.is_file():
            if path.name in found:
                raise ValueError(f"duplicate release asset {path.name}")
            found[path.name] = path
    if found.keys() != expected:
        raise ValueError(
            f"release assets differ: missing {sorted(expected - found.keys())}, "
            f"unexpected {sorted(found.keys() - expected)}"
        )

    output.mkdir(parents=True, exist_ok=True)
    checksums = []
    for name in sorted(found):
        if name in targets:
            read_sdk(targets[name], found[name])
        destination = output / name
        copyfile(found[name], destination)
        with destination.open("rb") as stream:
            checksum = hashlib.file_digest(stream, "sha256").hexdigest()
        checksums.append(f"{checksum}  {name}\n")
    (output / "SHA256SUMS").write_text("".join(checksums), encoding="ascii")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for command, targets in (("sdk", LIBRARIES), ("unpack-sdk", LIBRARIES), ("linux", LINUX_TARGETS)):
        entry = commands.add_parser(command)
        entry.add_argument("target", choices=targets)
        entry.add_argument("input", type=Path)
        entry.add_argument("output", type=Path)
    gather = commands.add_parser("collect")
    gather.add_argument("input", type=Path)
    gather.add_argument("output", type=Path)
    gather.add_argument("--tag")
    args = parser.parse_args()
    try:
        if args.command == "collect":
            collect(args.input, args.output, args.tag)
        else:
            actions = {"sdk": package_sdk, "unpack-sdk": unpack_sdk, "linux": package_linux}
            actions[args.command](args.target, args.input, args.output)
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
