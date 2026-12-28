#!/usr/bin/env python3
"""Publish verified Cargo packages and reuse the registry's immutable archives."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory
import time
import tomllib
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from release import RUST_SDK_CRATES, check_crate, revision, version, write_checksums


USER_AGENT = "RustTierOne release (https://github.com/BryanHeBY/RustTierOne)"


def fetch(url):
    request = Request(url, headers={"User-Agent": USER_AGENT, "Cache-Control": "no-cache"})
    return urlopen(request, timeout=20)


def registry_checksum(name):
    # All of the workspace's public crate names share this sparse index prefix.
    try:
        with fetch(f"https://index.crates.io/ru/st/{name}") as index:
            for line in index:
                record = json.loads(line)
                if record["vers"] == version():
                    checksum = record["cksum"]
                    if record["name"] != name or not re.fullmatch(r"[0-9a-f]{64}", checksum):
                        raise ValueError(f"Invalid crates.io index entry for {name} {version()}")
                    return checksum
    except HTTPError as error:
        if error.code != 404:
            raise
    return None


def comparable_package(path, name, source):
    files = check_crate(path, name, source)
    del files[".cargo_vcs_info.json"]
    mode, lock = files["Cargo.lock"]
    lock = tomllib.loads(lock.decode())
    for package in lock["package"]:
        if package["name"] in RUST_SDK_CRATES and package["version"] == version():
            # Repackaging a workspace dependency at a new commit changes its
            # archive checksum even when all of its package contents match.
            package.pop("checksum", None)
    files["Cargo.lock"] = (mode, lock)
    return files


def require_same_package(actual, candidate, name, source):
    if comparable_package(actual, name, None) != comparable_package(candidate, name, source):
        raise ValueError(f"{candidate.name} differs from the verified release source")


def get_published_crate(candidate, name, checksum, directory, source):
    with fetch(f"https://static.crates.io/crates/{name}/{candidate.name}") as response:
        data = response.read()
    if hashlib.sha256(data).hexdigest() != checksum:
        raise ValueError(f"{candidate.name} does not match its crates.io checksum")
    downloaded = directory / candidate.name
    downloaded.write_bytes(data)
    require_same_package(downloaded, candidate, name, source)
    return downloaded


def wait_for_publication(name):
    for _ in range(12):
        if checksum := registry_checksum(name):
            return checksum
        time.sleep(5)
    raise ValueError(f"{name} {version()} is not yet visible on crates.io")


def run(action, bundle):
    source = revision()
    pending = False
    with TemporaryDirectory(prefix="rusttier-crates-") as temporary:
        scratch = Path(temporary)
        for name in RUST_SDK_CRATES:
            candidate = bundle / f"{name}-{version()}.crate"
            checksum = registry_checksum(name)
            if checksum is None:
                pending = True
                if action == "plan":
                    check_crate(candidate, name, source)
                    print(f"{name} {version()} needs publishing")
                    continue
                if action == "sync":
                    raise ValueError(f"{name} {version()} is missing from crates.io")
                options = ["--locked", "--target-dir", str(scratch), "-p", name]
                subprocess.run(["cargo", "package", "--no-verify", *options], check=True)
                rebuilt = scratch / "package" / candidate.name
                require_same_package(rebuilt, candidate, name, source)
                subprocess.run(["cargo", "publish", "--registry", "crates-io", *options], check=True)
                checksum = wait_for_publication(name)
                if hashlib.sha256(rebuilt.read_bytes()).hexdigest() != checksum:
                    raise ValueError(f"{candidate.name} upload differs from the Cargo archive")
            elif action != "sync":
                print(f"Skipping published version {name} {version()}")
            downloaded = get_published_crate(candidate, name, checksum, scratch, source)
            if action == "sync":
                candidate.write_bytes(downloaded.read_bytes())

    if action == "plan" and (output := os.getenv("GITHUB_OUTPUT")):
        with open(output, "a", encoding="ascii") as stream:
            stream.write(f"pending={str(pending).lower()}\n")
    if action == "sync":
        write_checksums(bundle)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("plan", "publish", "sync"))
    parser.add_argument("bundle", type=Path)
    args = parser.parse_args()
    run(args.action, args.bundle)
