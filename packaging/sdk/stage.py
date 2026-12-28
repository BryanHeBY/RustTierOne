#!/usr/bin/env python3
"""Assemble the public C SDK from a platform's Cargo build outputs."""

import argparse
from pathlib import Path
from shutil import copyfile


ROOT = Path(__file__).resolve().parents[2]
LIBRARY = {
    "linux": "librusttierone.so",
    "android": "librusttierone.so",
    "macos": "librusttierone.dylib",
    "windows": "rusttierone.dll",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("platform", choices=LIBRARY)
    parser.add_argument("binaries", type=Path, help="Cargo directory containing the built library")
    parser.add_argument("output", type=Path, help="SDK staging directory")
    args = parser.parse_args()
    library = LIBRARY[args.platform]
    artifacts = {
        ROOT / "crates/rusttier-ffi/include/RustTierOne.h": "include/RustTierOne.h",
        ROOT / "LICENSE": "LICENSE",
        ROOT / "crates/rusttier-sys/vendor/zerotier-one/LICENSE-MPL.txt": "LICENSE-MPL.txt",
        ROOT / "crates/rusttier-sys/vendor/zerotier-one/UPSTREAM.md": "UPSTREAM.md",
        args.binaries / library: f"lib/{library}",
    }
    if args.platform == "windows":
        artifacts[args.binaries / library] = f"bin/{library}"
        artifacts[args.binaries / "rusttierone.dll.lib"] = "lib/rusttierone.lib"
    for source, relative in artifacts.items():
        destination = args.output / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        copyfile(source, destination)


if __name__ == "__main__":
    main()
