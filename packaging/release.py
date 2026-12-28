#!/usr/bin/env python3
"""Create and verify the versioned archives attached to RustTierOne releases."""

import argparse
import gzip
import hashlib
from io import BytesIO
import json
from pathlib import Path, PurePosixPath
import re
from shutil import copyfile
import subprocess
import tarfile
import tomllib
from xml.etree import ElementTree
from zipfile import BadZipFile, ZIP_DEFLATED, ZipFile, ZipInfo


ROOT = Path(__file__).resolve().parents[1]
GNU_LINUX_TARGETS = ("linux-x86_64-gnu", "linux-aarch64-gnu")
MUSL_LINUX_TARGETS = ("linux-x86_64-musl", "linux-aarch64-musl")
LINUX_TARGETS = (*GNU_LINUX_TARGETS, *MUSL_LINUX_TARGETS)
OPENWRT_ARCHES = ("x86_64", "aarch64_generic", "aarch64_cortex-a53")
PROGRAMS = ("rusttier-one", "rusttier-cli", "rusttier-idtool")
SDK_LICENSES = ("LICENSE", "LICENSE-MPL.txt", "UPSTREAM.md")
ANDROID_ABIS = ("arm64-v8a", "x86_64")
ANDROID_ARCHES = ("arm64", "x86_64")
ANDROID_JNI = "libRustTierOneJNI.so"
ANDROID_MODULES = ("sdk", "ui", "perapp", "sdk-ui")
ANDROID_DOCS = ("README.md", "README.zh-CN.md", "THIRD_PARTY_NOTICES")
HEADER = "include/RustTierOne.h"
LIBRARIES = {
    **{target: ("lib/librusttierone.so",) for target in GNU_LINUX_TARGETS},
    "android-arm64-v8a": ("jniLibs/arm64-v8a/librusttierone.so",),
    "macos-arm64": ("lib/librusttierone.dylib",),
    "windows-x64-msvc": ("bin/rusttierone.dll", "lib/rusttierone.lib"),
}
RELEASE_C_SDK_TARGETS = (*GNU_LINUX_TARGETS, "android-arm64-v8a", "windows-x64-msvc")
RUST_SDK_CRATES = ("rusttier-sys", "rusttier-linux", "rusttier", "rusttier-macos")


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


def android_sdk_name(abi):
    return f"rusttier-one-android-sdk-{abi}-v{version()}.zip"


def linux_name(target):
    return f"rusttier-one-v{version()}-{target}.tar.gz"


def header_abi(header):
    match = re.search(rb"^#define RT_ABI_VERSION UINT32_C\((0x[0-9a-fA-F]{1,8})\)", header, re.M)
    if not match:
        raise ValueError("missing or invalid RT_ABI_VERSION in SDK header")
    value = int(match[1], 16)
    return f"{value >> 16}.{value & 0xffff}"


def matches_source_header(header):
    # Cross-platform checkouts can materialize different line endings.
    source = (ROOT / "crates/rusttier-ffi" / HEADER).read_bytes()
    return header.replace(b"\r\n", b"\n") == source.replace(b"\r\n", b"\n")


def require_clean_source(expected):
    if revision() != expected:
        raise ValueError("SDK checkout HEAD does not match the expected source commit")
    # Generated artifacts may be untracked; any staged/unstaged source changes are not allowed.
    if subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=no"], cwd=ROOT):
        raise ValueError("SDK release requires a clean tracked source checkout")


def manifest(target, files, source):
    core_header = (ROOT / "crates/rusttier-sys/vendor/zerotier-one/version.h").read_text(encoding="utf-8")
    core_version = ".".join(
        re.search(rf"^#define ZEROTIER_ONE_VERSION_{part}\s+([0-9]+)", core_header, re.M)[1]
        for part in ("MAJOR", "MINOR", "REVISION")
    )
    metadata = {
        "version": version(),
        "source_commit": source,
        "source_state": "clean",
        "target": target,
        "c_abi": header_abi(files[HEADER]),
        "zerotier_core": core_version,
        "sha256": {name: hashlib.sha256(data).hexdigest() for name, data in files.items()},
    }
    if target.startswith("android-"):
        metadata["minimum_android_api"] = 24
        metadata["elf_load_alignment_bytes"] = 16384
    return metadata


def package_sdk(target, staged, output):
    source_commit = revision()
    require_clean_source(source_commit)
    files = {name: (staged / name).read_bytes() for name in (*SDK_LICENSES, HEADER)}
    for name in LIBRARIES[target]:
        library = "lib/librusttierone.so" if target.startswith("android-") else name
        files[name] = (staged / library).read_bytes()
    if not matches_source_header(files[HEADER]):
        raise ValueError("staged SDK header does not match the clean source checkout")
    metadata = manifest(target, files, source_commit)
    output.mkdir(parents=True, exist_ok=True)
    files["manifest.json"] = (json.dumps(metadata, indent=2) + "\n").encode("utf-8")
    write_zip(output / sdk_name(target), files)


def write_zip(path, files):
    with ZipFile(path, "w") as archive:
        for name, data in sorted(files.items()):
            # ZIP's earliest DOS date is 1980. Supplying both date and Unix mode
            # keeps identical staged inputs independent of local time and host OS.
            entry = ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, data, compress_type=ZIP_DEFLATED)


def read_sdk(target, path, release_source=None):
    expected = (*SDK_LICENSES, HEADER, *LIBRARIES[target])
    with ZipFile(path) as archive:
        if sorted(archive.namelist()) != sorted((*expected, "manifest.json")):
            raise ValueError(f"{path.name}: unexpected SDK archive contents")
        files = {name: archive.read(name) for name in expected}
        raw_manifest = archive.read("manifest.json")
        metadata = json.loads(raw_manifest)
        if not isinstance(metadata, dict):
            raise ValueError(f"{path.name}: invalid SDK manifest")
        hashes = {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}
        if (
            metadata.get("target") != target
            or metadata.get("sha256") != hashes
            or metadata.get("c_abi") != header_abi(files[HEADER])
            or not re.fullmatch(r"[0-9a-f]{40}", str(metadata.get("source_commit")))
            or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", str(metadata.get("version")))
            or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", str(metadata.get("zerotier_core")))
            or (target.startswith("android-") and (
                metadata.get("minimum_android_api") != 24
                or metadata.get("elf_load_alignment_bytes") != 16384
            ))
        ):
            raise ValueError(f"{path.name}: SDK manifest or checksums do not match")
        if release_source is not None and (
            metadata != manifest(target, files, release_source)
            or not matches_source_header(files[HEADER])
        ):
            raise ValueError(f"{path.name}: SDK provenance or header differs from the expected release source")
        files["manifest.json"] = raw_manifest
    return files


def sdk_archive(source, pattern):
    if source.is_dir():
        matches = list(source.glob(pattern))
        if len(matches) != 1:
            raise ValueError(f"{source}: expected exactly one {pattern}; supply a ZIP path")
        source = matches[0]
    return source


def unpack_files(files, output):
    for name, data in files.items():
        destination = output / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(data)


def unpack_sdk(target, source, output):
    path = sdk_archive(source, f"rusttier-one-c-sdk-v*-{target}.zip")
    unpack_files(read_sdk(target, path), output)


def android_sources():
    files = {
        "LICENSE": (ROOT / "LICENSE").read_bytes(),
        "LICENSE-MPL.txt": (ROOT / "crates/rusttier-sys/vendor/zerotier-one/LICENSE-MPL.txt").read_bytes(),
        "UPSTREAM.md": (ROOT / "crates/rusttier-sys/vendor/zerotier-one/UPSTREAM.md").read_bytes(),
    }
    for name in ANDROID_DOCS:
        files[name] = (ROOT / "docs/android-sdk" / name).read_bytes()
    # Never copy a host's local.properties, build outputs or signing material.
    examples = ROOT / "examples/android-kotlin-sdk"
    tracked = subprocess.check_output(["git", "ls-files", "-z", "--", "."], cwd=examples)
    for path in tracked.decode().split("\0"):
        if path:
            files["examples/" + path] = (examples / path).read_bytes()
    return files


def android_modules(ver, abi=None):
    modules = (*ANDROID_MODULES, f"jni-{abi}") if abi else ANDROID_MODULES
    for module in modules:
        artifact = f"rusttier-android-{module}"
        payloads = (".aar",) if module.startswith("jni-") else (".aar", "-sources.jar")
        yield artifact, f"maven/org/rusttier/{artifact}/{ver}/{artifact}-{ver}", payloads


def android_maven_files(ver, abi=None):
    # Versioned releases have no need for mutable maven-metadata.xml snapshots.
    return {
        base + suffix
        for _, base, payloads in android_modules(ver, abi)
        for suffix in (*payloads, ".pom", ".module")
    }


def android_manifest(files, ver, source, abi, hosted=None):
    native_path = f"jni/{abi}/{ANDROID_JNI}"
    library = None
    hashes = {name: hashlib.sha256(files[name]).hexdigest() for name in sorted(files)}
    for artifact, base, payloads in android_modules(ver, abi):
        pom = ElementTree.fromstring(files[base + ".pom"])
        coords = [pom.findtext("{*}" + key) for key in ("groupId", "artifactId", "version", "packaging")]
        module = json.loads(files[base + ".module"])
        component = module["component"]
        if (
            coords != ["org.rusttier", artifact, ver, "aar"]
            or [component.get(k) for k in ("group", "module", "version")] != coords[:3]
        ):
            raise ValueError(f"{artifact}: unexpected Android SDK coordinates")
        # Mixing outputs from different builds of the same version would break Gradle consumers.
        artifacts = {(Path(base + s).name, hashes[base + s]) for s in payloads}
        references = {(f["url"], f["sha256"]) for v in module["variants"] for f in v["files"]}
        if references != artifacts:
            raise ValueError(f"{artifact}: inconsistent Gradle artifact references")
        expected = [native_path] if artifact == f"rusttier-android-jni-{abi}" else []
        with ZipFile(BytesIO(files[base + ".aar"])) as aar:
            if [n for n in aar.namelist() if n.endswith(".so")] != expected:
                raise ValueError(f"{artifact}: unexpected Android SDK native libraries")
            if expected:
                library = aar.read(native_path)
    if not library or (hosted is not None and library != (hosted / abi / ANDROID_JNI).read_bytes()):
        raise ValueError(f"{abi} library missing or differs from the verified Hosted JNI")
    if not all(f"examples/{example}/build.gradle.kts" in files for example in ("minimal-host", "compose-host")):
        raise ValueError("missing Android SDK host examples")
    return {
        "version": ver,
        "source_commit": source,
        "source_state": "clean",
        "target": "android-kotlin",
        "minimum_android_api": 24,
        "minimum_hosted_session_api": 33,
        "abi": abi,
        "jni_sha256": hashlib.sha256(library).hexdigest(),
        "sha256": hashes,
    }


def sdk_checksums(files):
    return "".join(f"{hashlib.sha256(files[name]).hexdigest()}  {name}\n" for name in sorted(files)).encode()


def package_android_sdk(repository, hosted, output):
    source = revision()
    require_clean_source(source)
    ver = version()
    sources = android_sources()
    output.mkdir(parents=True, exist_ok=True)
    for abi in ANDROID_ABIS:
        files = sources.copy()
        for name in android_maven_files(ver, abi):
            files[name] = (repository / name.removeprefix("maven/")).read_bytes()
        metadata = android_manifest(files, ver, source, abi, hosted)
        files["manifest.json"] = (json.dumps(metadata, indent=2) + "\n").encode()
        files["SHA256SUMS"] = sdk_checksums(files)
        write_zip(output / android_sdk_name(abi), files)


def read_android_sdk(path, release_source=None, expected_abi=None):
    with ZipFile(path) as archive:
        raw_manifest = archive.read("manifest.json")
        metadata = json.loads(raw_manifest)
        if not isinstance(metadata, dict):
            raise ValueError(f"{path.name}: invalid Android SDK manifest")
        ver = str(metadata.get("version"))
        source = str(metadata.get("source_commit"))
        abi = metadata.get("abi")
        if abi not in ANDROID_ABIS or (expected_abi is not None and abi != expected_abi):
            raise ValueError(f"{path.name}: unexpected Android SDK ABI")
        if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", ver) or not re.fullmatch(r"[0-9a-f]{40}", source):
            raise ValueError(f"{path.name}: invalid Android SDK version or commit")
        # Unpacking an older SDK works without its checkout. Only extract safe relative paths.
        examples = {n for n in archive.namelist() if re.fullmatch(r"examples/(?:[\w-][\w.-]*/)*[\w-][\w.-]*", n)}
        entries = android_maven_files(ver, abi) | examples | set(SDK_LICENSES + ANDROID_DOCS)
        if sorted(archive.namelist()) != sorted(entries | {"manifest.json", "SHA256SUMS"}):
            raise ValueError(f"{path.name}: unexpected Android SDK archive contents")
        files = {name: archive.read(name) for name in entries}
        if metadata != android_manifest(files, ver, source, abi):
            raise ValueError(f"{path.name}: invalid Android SDK manifest or file hashes")
        if release_source is not None:
            sources = {k: v for k, v in files.items() if not k.startswith("maven/")}
            if source != release_source or ver != version() or sources != android_sources():
                raise ValueError(f"{path.name}: Android SDK provenance differs from the release source")
        files["manifest.json"] = raw_manifest
        if sdk_checksums(files) != archive.read("SHA256SUMS"):
            raise ValueError(f"{path.name}: incorrect SHA256SUMS")
        files["SHA256SUMS"] = archive.read("SHA256SUMS")
        return files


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
        "LICENSE-MPL.txt": ROOT / "crates/rusttier-sys/vendor/zerotier-one/LICENSE-MPL.txt",
        "UPSTREAM.md": ROOT / "crates/rusttier-sys/vendor/zerotier-one/UPSTREAM.md",
    })
    output.mkdir(parents=True, exist_ok=True)
    # TarInfo already uses the epoch. The outer gzip header would otherwise
    # include the wall clock and the original file name on every repack.
    with (
        (output / filename).open("wb") as raw,
        gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=9) as compressed,
        tarfile.open(mode="w", fileobj=compressed) as archive,
    ):
        for name, source in sorted(files.items()):
            with source.open("rb") as stream:
                info = tarfile.TarInfo(f"{prefix}/{name}")
                info.mode = 0o755 if name.startswith("bin/") else 0o644
                info.size = source.stat().st_size
                archive.addfile(info, stream)


def check_crate(path, name, source):
    package = f"{name}-{version()}"
    with tarfile.open(path, "r:gz") as archive:
        files = {}
        for member in archive:
            parts = PurePosixPath(member.name).parts
            if not member.isfile() or len(parts) < 2 or parts[0] != package or ".." in parts:
                raise ValueError(f"{path.name}: invalid crate entry {member.name}")
            relative = "/".join(parts[1:])
            if relative in files:
                raise ValueError(f"{path.name}: duplicate crate entry {relative}")
            files[relative] = member

        required = {"Cargo.toml", ".cargo_vcs_info.json", "LICENSE", "README.md", "src/lib.rs"}
        if name == "rusttier-sys":
            required.update({
                "build.rs", "wrapper.h", "THIRD-PARTY-NOTICES.txt",
                "vendor/zerotier-one/Makefile", "vendor/zerotier-one/objects.mk",
                "vendor/zerotier-one/UPSTREAM.md", "vendor/zerotier-one/LICENSE-MPL.txt",
            })
        if missing := required - files.keys():
            raise ValueError(f"{path.name}: missing crate files {sorted(missing)}")

        metadata = tomllib.loads(archive.extractfile(files["Cargo.toml"]).read().decode())
        vcs = json.load(archive.extractfile(files[".cargo_vcs_info.json"]))
        if (
            metadata["package"]["name"] != name
            or metadata["package"]["version"] != version()
            or not re.fullmatch(r"[0-9a-f]{40}", vcs["git"]["sha1"])
            or (source is not None and vcs["git"]["sha1"] != source)
            or vcs["git"].get("dirty", False)
            or vcs["path_in_vcs"] != f"crates/{name}"
        ):
            raise ValueError(f"{path.name}: invalid crate provenance")
        return {
            relative: (member.mode, archive.extractfile(member).read())
            for relative, member in files.items()
        }


def linux_installer_names(files, release_version):
    version_pattern = re.escape(release_version)
    package_pattern = r"(?P<package>rusttier-(?:one|desktop))"
    formats = {
        "deb": (rf"{package_pattern}_{version_pattern}-[1-9]\d*_(?P<arch>amd64|arm64)\.deb", ("amd64", "arm64")),
        "rpm": (rf"{package_pattern}-{version_pattern}-[1-9]\d*(?:\.[a-zA-Z0-9_]+)*\.(?P<arch>x86_64|aarch64)\.rpm",
                ("x86_64", "aarch64")),
        "pacman": (rf"{package_pattern}-{version_pattern}-[1-9]\d*(?:\.\d+)?-(?P<arch>x86_64|aarch64)\.pkg\.tar\.zst",
                   ("x86_64", "aarch64")),
    }
    installers = set()
    for kind, (pattern, arches) in formats.items():
        found = {}
        for name in files:
            match = re.fullmatch(pattern, name)
            if match:
                key = match["package"], match["arch"]
                if key in found:
                    raise ValueError(f"duplicate Linux {kind} package: {found[key]}, {name}")
                found[key] = name
        required = {(f"rusttier-{component}", arch) for component in ("one", "desktop") for arch in arches}
        if missing := required - found.keys():
            raise ValueError(f"missing Linux {kind} packages: {sorted(missing)}")
        installers.update(found.values())
    return installers


def collect(incoming, output, tag, source, *, unsigned_android=False):
    require_clean_source(source)
    release_version = version()
    if tag is not None and tag != f"v{release_version}":
        raise ValueError(f"tag {tag} must match workspace version v{release_version}")
    targets = {sdk_name(target): target for target in RELEASE_C_SDK_TARGETS}
    package_version = f"{release_version}-r1"
    openwrt = {
        name
        for arch in OPENWRT_ARCHES
        for name in (f"rusttier-one_{package_version}_{arch}.ipk", f"rusttier-one-{package_version}-{arch}.apk")
    }
    android = {android_sdk_name(abi): abi for abi in ANDROID_ABIS}
    crates = {f"{name}-{release_version}.crate": name for name in RUST_SDK_CRATES}
    windows = {f"RustTierOne-{release_version}-x64-{language}.msi" for language in ("en-US", "zh-CN")}
    kernelsu = {f"rusttier-one-v{release_version}-android-{arch}-kernelsu.zip" for arch in ANDROID_ARCHES}
    suffix = "-unsigned.apk" if unsigned_android else ".apk"
    apps = {
        f"rusttier-one-v{release_version}-android-{arch}{flavor}-release{suffix}"
        for arch in ANDROID_ARCHES
        for flavor in ("", "-ksu")
    }
    found = {}
    for path in incoming.rglob("*"):
        if path.is_file():
            if path.name in found:
                raise ValueError(f"duplicate release asset {path.name}")
            found[path.name] = path
    expected = (
        targets.keys() | {linux_name(target) for target in LINUX_TARGETS}
        | openwrt | android.keys() | crates.keys() | windows | kernelsu | apps
        | linux_installer_names(found, release_version)
    )
    if found.keys() != expected:
        raise ValueError(
            f"release assets differ: missing {sorted(expected - found.keys())}, "
            f"unexpected {sorted(found.keys() - expected)}"
        )

    for name, target in targets.items():
        read_sdk(target, found[name], release_source=source)
    for filename, name in crates.items():
        check_crate(found[filename], name, source)
    shared = None
    for name, abi in android.items():
        files = read_android_sdk(found[name], release_source=source, expected_abi=abi)
        common = {path: files[path] for path in android_maven_files(version())}
        if shared is not None and common != shared:
            raise ValueError("Android SDK common modules differ across ABIs")
        shared = common
    output.mkdir(parents=True, exist_ok=True)
    for name in sorted(found):
        copyfile(found[name], output / name)
    write_checksums(output)


def write_checksums(directory):
    checksums = []
    for path in sorted(directory.iterdir()):
        if path.name == "SHA256SUMS":
            continue
        with path.open("rb") as stream:
            checksum = hashlib.file_digest(stream, "sha256").hexdigest()
        checksums.append(f"{checksum}  {path.name}\n")
    (directory / "SHA256SUMS").write_text("".join(checksums), encoding="ascii")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for command, targets in (("sdk", LIBRARIES), ("unpack-sdk", LIBRARIES), ("linux", LINUX_TARGETS)):
        entry = commands.add_parser(command)
        entry.add_argument("target", choices=targets)
        entry.add_argument("input", type=Path)
        entry.add_argument("output", type=Path)
    android = commands.add_parser("android-sdk")
    android.add_argument("repository", type=Path)
    android.add_argument("hosted", type=Path)
    android.add_argument("output", type=Path)
    unpack = commands.add_parser("unpack-android-sdk")
    unpack.add_argument("input", type=Path)
    unpack.add_argument("output", type=Path)
    gather = commands.add_parser("collect")
    gather.add_argument("input", type=Path)
    gather.add_argument("output", type=Path)
    gather.add_argument("--tag")
    gather.add_argument("--source-commit", required=True)
    gather.add_argument("--unsigned-android", action="store_true", help="collect the CI bundle before APK signing")
    args = parser.parse_args()
    try:
        if args.command == "collect":
            collect(args.input, args.output, args.tag, args.source_commit, unsigned_android=args.unsigned_android)
        elif args.command == "android-sdk":
            package_android_sdk(args.repository, args.hosted, args.output)
        elif args.command == "unpack-android-sdk":
            unpack_files(read_android_sdk(args.input), args.output)
        else:
            actions = {"sdk": package_sdk, "unpack-sdk": unpack_sdk, "linux": package_linux}
            actions[args.command](args.target, args.input, args.output)
    except (OSError, ValueError, BadZipFile, tarfile.TarError, ElementTree.ParseError, KeyError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
