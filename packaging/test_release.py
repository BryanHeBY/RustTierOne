"""Focused SDK ZIP regressions using inert synthetic library bytes."""

from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, main, mock
from zipfile import ZipFile
import hashlib
import json
import tarfile

import release


TARGET = "linux-x86_64-gnu"
COMMIT = "a" * 40


class SdkProvenanceTests(TestCase):
    def setUp(self):
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.files = dict.fromkeys(release.SDK_LICENSES, b"license")
        self.header = (release.ROOT / "crates/rusttier-ffi" / release.HEADER).read_bytes()
        self.files[release.HEADER] = self.header
        self.files[release.LIBRARIES[TARGET][0]] = b"inert test fixture"
        self.path = self.root / "rusttier-one-c-sdk-v9.8.7-linux-x86_64-gnu.zip"

    def write_zip(self, metadata):
        with ZipFile(self.path, "w") as archive:
            for name, data in self.files.items():
                archive.writestr(name, data)
            archive.writestr("manifest.json", json.dumps(metadata))

    def test_legacy_other_version_unpacks_without_checkout(self):
        metadata = release.manifest(TARGET, self.files, COMMIT)
        del metadata["source_state"]
        metadata["version"] = "9.8.7"
        self.write_zip(metadata)
        with mock.patch.object(release, "ROOT", self.root / "absent"):
            release.unpack_sdk(TARGET, self.root, self.root / "unpacked")
        self.assertEqual((self.root / "unpacked" / release.HEADER).read_bytes(), self.header)
        with self.assertRaisesRegex(ValueError, "provenance"):
            release.read_sdk(TARGET, self.path, release_source=COMMIT)

    def test_versioned_archive_rejects_wrong_abi_and_tampering(self):
        metadata = release.manifest(TARGET, self.files, COMMIT)
        self.write_zip(dict(metadata, c_abi="999.0"))
        with self.assertRaisesRegex(ValueError, "manifest or checksums"):
            release.read_sdk(TARGET, self.path)
        self.files[release.LIBRARIES[TARGET][0]] = b"changed bytes"
        self.write_zip(metadata)
        with self.assertRaisesRegex(ValueError, "manifest or checksums"):
            release.read_sdk(TARGET, self.path)

    def test_release_checks_pinned_source_and_known_header(self):
        self.write_zip(release.manifest(TARGET, self.files, COMMIT))
        release.read_sdk(TARGET, self.path, release_source=COMMIT)
        with self.assertRaisesRegex(ValueError, "provenance"):
            release.read_sdk(TARGET, self.path, release_source="b" * 40)
        self.files[release.HEADER] = self.header.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
        self.write_zip(release.manifest(TARGET, self.files, COMMIT))
        release.read_sdk(TARGET, self.path, release_source=COMMIT)
        self.files[release.HEADER] += b"// not the expected source header"
        self.write_zip(release.manifest(TARGET, self.files, COMMIT))
        with self.assertRaisesRegex(ValueError, "provenance"):
            release.read_sdk(TARGET, self.path, release_source=COMMIT)

    def test_writer_round_trip_preserves_commit_for_linux_and_android(self):
        staged = self.root / "staged"
        for name, data in self.files.items():
            dest = staged / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
        with (
            mock.patch.object(release, "revision", return_value=COMMIT),
            mock.patch.object(release.subprocess, "check_output", return_value=b""),
        ):
            for target in (TARGET, "android-arm64-v8a"):
                with self.subTest(target=target):
                    release.package_sdk(target, staged, self.root)
                    packaged = release.read_sdk(
                        target, self.root / release.sdk_name(target), release_source=COMMIT
                    )
                    self.assertEqual(json.loads(packaged["manifest.json"])["source_commit"], COMMIT)
                    self.assertEqual(packaged[release.LIBRARIES[target][0]], b"inert test fixture")

    def test_repacking_with_a_different_clock_preserves_bytes_and_modes(self):
        for name, data in self.files.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        for program in release.PROGRAMS:
            (self.root / program).write_bytes(b"inert binary")
        outputs = []
        for stamp in (1_600_000_000, 1_800_000_000):
            dest = self.root / str(stamp)
            with (
                mock.patch("time.time", return_value=stamp),
                mock.patch.object(release, "revision", return_value=COMMIT),
                mock.patch.object(release.subprocess, "check_output", return_value=b""),
            ):
                release.package_sdk(TARGET, self.root, dest)
                release.package_linux(TARGET, self.root, dest)
            sdk = dest / release.sdk_name(TARGET)
            linux = dest / release.linux_name(TARGET)
            outputs.append((sdk.read_bytes(), linux.read_bytes()))
            with ZipFile(sdk) as archive:
                for entry in archive.infolist():
                    self.assertEqual(entry.date_time, (1980, 1, 1, 0, 0, 0))
                    self.assertEqual(entry.external_attr >> 16, 0o100644)
            with tarfile.open(linux) as archive:
                for member in archive:
                    self.assertEqual(member.mode, 0o755 if "/bin/" in member.name else 0o644)
                    if "/bin/" in member.name:
                        self.assertEqual(archive.extractfile(member).read(), b"inert binary")
        self.assertEqual(*outputs)

    def test_requires_pinned_and_clean_checkout(self):
        with mock.patch.object(release, "revision", return_value=COMMIT):
            with self.assertRaisesRegex(ValueError, "HEAD"):
                release.require_clean_source("b" * 40)
            with mock.patch.object(release.subprocess, "check_output", return_value=b" M source"):
                with self.assertRaisesRegex(ValueError, "clean tracked"):
                    release.require_clean_source(COMMIT)


class AndroidSdkReleaseTests(TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.incoming = self.root / "incoming"
        self.ver = release.version()
        self.paths = {
            abi: self.incoming / f"rusttier-one-android-sdk-{abi}-v{self.ver}.zip"
            for abi in ("arm64-v8a", "x86_64")
        }
        self.sources = dict.fromkeys((*release.SDK_LICENSES, *release.ANDROID_DOCS), b"fixture")
        for host in ("minimal-host", "compose-host"):
            self.sources[f"examples/{host}/build.gradle.kts"] = b"example"
        self.enterContext(mock.patch.object(release, "android_sources", side_effect=self.sources.copy))
        self.enterContext(mock.patch.object(release, "require_clean_source"))
        self.enterContext(mock.patch.object(release, "revision", return_value=COMMIT))
        self.hosted = self.root / "jni"
        for abi in release.ANDROID_ABIS:
            (self.hosted / abi).mkdir(parents=True)
            (self.hosted / abi / release.ANDROID_JNI).write_bytes(abi.encode())
        for module in ("sdk", "ui", "sdk-ui", "perapp", "jni-arm64-v8a", "jni-x86_64"):
            name = f"rusttier-android-{module}"
            dest = self.root / "maven/org/rusttier" / name / self.ver / f"{name}-{self.ver}"
            dest.parent.mkdir(parents=True)
            coords = {"group": "org.rusttier", "module": name, "version": self.ver}
            Path(f"{dest}.pom").write_text(
                f"<project><groupId>org.rusttier</groupId><artifactId>{name}</artifactId>"
                f"<version>{self.ver}</version><packaging>aar</packaging></project>"
            )
            with ZipFile(f"{dest}.aar", "w") as aar:
                aar.writestr("classes.jar", b"classes")
                if module.startswith("jni-"):
                    abi = module.removeprefix("jni-")
                    aar.writestr(f"jni/{abi}/{release.ANDROID_JNI}", abi.encode())
                else:
                    Path(f"{dest}-sources.jar").write_bytes(b"sources")
            refs = [
                {"url": path.name, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
                for path in (Path(f"{dest}.aar"), Path(f"{dest}-sources.jar")) if path.exists()
            ]
            Path(f"{dest}.module").write_text(json.dumps({"component": coords, "variants": [{"files": refs}]}))

    def package(self):
        release.package_android_sdk(self.root / "maven", self.hosted, self.incoming)

    def test_reproducible_android_sdk_with_verified_jni_and_checksums(self):
        self.package()
        original = {path: path.read_bytes() for path in self.paths.values()}
        self.package()
        self.assertEqual(set(self.incoming.iterdir()), set(original))
        for abi, path in self.paths.items():
            with self.subTest(abi=abi):
                self.assertEqual(original[path], path.read_bytes())
                files = release.read_android_sdk(path, release_source=COMMIT)
                self.assertEqual(sum(n.endswith(".aar") for n in files), 5)
                self.assertEqual(sum(n.endswith("-sources.jar") for n in files), 4)
                manifest = json.loads(files["manifest.json"])
                self.assertEqual(manifest["abi"], abi)
                self.assertEqual(manifest["jni_sha256"], hashlib.sha256(abi.encode()).hexdigest())
                for line in files["SHA256SUMS"].decode().splitlines():
                    digest, name = line.split("  ")
                    self.assertEqual(digest, hashlib.sha256(files[name]).hexdigest())

    def test_rejects_jni_and_publication_mismatches(self):
        jni = self.hosted / "x86_64" / release.ANDROID_JNI
        jni.write_bytes(b"wrong JNI")
        with self.assertRaisesRegex(ValueError, "Hosted JNI"):
            self.package()
        jni.write_bytes(b"x86_64")
        next(self.root.rglob("*-sources.jar")).write_bytes(b"another build")
        with self.assertRaisesRegex(ValueError, "Gradle artifact"):
            self.package()

    def test_rejects_extra_native_code_even_with_matching_gradle_hashes(self):
        for module in ("sdk", "jni-arm64-v8a"):
            with self.subTest(module=module):
                aar = next(self.root.rglob(f"rusttier-android-{module}-{self.ver}.aar"))
                metadata = aar.with_suffix(".module")
                original = aar.read_bytes(), metadata.read_bytes()
                with ZipFile(aar, "a") as archive:
                    archive.writestr(f"jni/x86_64/{release.ANDROID_JNI}", b"x86_64")
                module_data = json.loads(metadata.read_bytes())
                module_data["variants"][0]["files"][0]["sha256"] = hashlib.sha256(aar.read_bytes()).hexdigest()
                metadata.write_text(json.dumps(module_data))
                with self.assertRaisesRegex(ValueError, "native libraries"):
                    self.package()
                aar.write_bytes(original[0])
                metadata.write_bytes(original[1])

    def test_rejects_modified_incomplete_or_unsafe_zip_before_extraction(self):
        self.package()
        path = self.paths["arm64-v8a"]
        files = release.read_android_sdk(path)
        for name, content in [
            ("examples/../untrusted", b"extra"), ("README.md", b"changed"),
            (next(n for n in files if n.endswith(".aar")), None), ("SHA256SUMS", b"wrong"),
        ]:
            with self.subTest(name=name), self.assertRaises(ValueError):
                changed = dict(files)
                if content is None:
                    del changed[name]
                else:
                    changed[name] = content
                release.write_zip(path, changed)
                release.read_android_sdk(path)

    def test_release_collect_requires_complete_assets_from_the_same_commit(self):
        for name in (*release.SDK_LICENSES, release.HEADER):
            path = self.root / name
            path.parent.mkdir(exist_ok=True)
            path.write_bytes((release.ROOT / "crates/rusttier-ffi" / name).read_bytes()
                             if name == release.HEADER else b"license")
        for target in ("linux-x86_64-gnu", "linux-aarch64-gnu", "android-arm64-v8a", "windows-x64-msvc"):
            for lib in release.LIBRARIES[target]:
                path = self.root / ("lib/librusttierone.so" if target.startswith("android-") else lib)
                path.parent.mkdir(exist_ok=True)
                path.write_bytes(b"library")
            release.package_sdk(target, self.root, self.incoming)
        for target in release.LINUX_TARGETS:
            (self.incoming / release.linux_name(target)).touch()
        for arch in release.OPENWRT_ARCHES:
            (self.incoming / f"rusttier-one_{self.ver}-r1_{arch}.ipk").touch()
            (self.incoming / f"rusttier-one-{self.ver}-r1-{arch}.apk").touch()
        installers = set()
        for component in ("one", "desktop"):
            package = f"rusttier-{component}"
            installers.update(f"{package}_{self.ver}-4_{arch}.deb" for arch in ("amd64", "arm64"))
            for arch in ("x86_64", "aarch64"):
                installers.add(f"{package}-{self.ver}-3.{arch}.rpm")
                installers.add(f"{package}-{self.ver}-3-{arch}.pkg.tar.zst")
        installers.update(f"RustTierOne-{self.ver}-x64-{lang}.msi" for lang in ("en-US", "zh-CN"))
        apps = set()
        for arch in ("arm64", "x86_64"):
            installers.add(f"rusttier-one-v{self.ver}-android-{arch}-kernelsu.zip")
            apps.update(
                f"rusttier-one-v{self.ver}-android-{arch}{suffix}-release.apk"
                for suffix in ("", "-ksu")
            )
        for name in installers | apps:
            (self.incoming / name).touch()
        crate_paths = []
        for name in ("rusttier", "rusttier-sys", "rusttier-linux", "rusttier-macos"):
            package = f"{name}-{self.ver}"
            path = self.incoming / f"{package}.crate"
            files = {
                "Cargo.toml": f'[package]\nname = "{name}"\nversion = "{self.ver}"\n'.encode(),
                ".cargo_vcs_info.json": json.dumps({
                    "git": {"sha1": COMMIT}, "path_in_vcs": f"crates/{name}",
                }).encode(),
                **dict.fromkeys(("LICENSE", "README.md", "src/lib.rs"), b"fixture"),
            }
            if name == "rusttier-sys":
                files.update(dict.fromkeys((
                    "build.rs", "wrapper.h", "THIRD-PARTY-NOTICES.txt",
                    "vendor/zerotier-one/Makefile", "vendor/zerotier-one/objects.mk",
                    "vendor/zerotier-one/LICENSE-MPL.txt", "vendor/zerotier-one/UPSTREAM.md",
                ), b"fixture"))
            with tarfile.open(path, "w:gz") as archive:
                for relative, data in files.items():
                    entry = tarfile.TarInfo(f"{package}/{relative}")
                    entry.size = len(data)
                    archive.addfile(entry, BytesIO(data))
            crate_paths.append(path)
            with self.assertRaisesRegex(ValueError, "crate provenance"):
                release.check_crate(path, name, "b" * 40)
        dist = self.root / "dist"
        with mock.patch.object(release, "revision", return_value="b" * 40):
            self.package()
        with self.assertRaisesRegex(ValueError, "provenance"):
            release.collect(self.incoming, dist, f"v{self.ver}", COMMIT)
        self.package()
        release.collect(self.incoming, dist, f"v{self.ver}", COMMIT)
        self.assertEqual(len(list(dist.iterdir())), 41)  # 40 assets plus SHA256SUMS
        for path in (*self.paths.values(), *crate_paths):
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertIn(f"{digest}  {path.name}\n", (dist / "SHA256SUMS").read_text())
        for name in installers | apps:
            self.assertTrue((dist / name).is_file(), name)

        duplicate = self.incoming / f"rusttier-one_{self.ver}-3_amd64.deb"
        duplicate.touch()
        with self.assertRaisesRegex(ValueError, "duplicate Linux deb"):
            release.collect(self.incoming, dist, f"v{self.ver}", COMMIT)
        duplicate.unlink()

        for name in apps:
            (self.incoming / name).rename(self.incoming / name.replace(".apk", "-unsigned.apk"))
        with self.assertRaisesRegex(ValueError, "unexpected .*release-unsigned.apk"):
            release.collect(self.incoming, dist, f"v{self.ver}", COMMIT)
        candidate = self.root / "candidate"
        release.collect(self.incoming, candidate, f"v{self.ver}", COMMIT, unsigned_android=True)
        self.assertEqual(len(list(candidate.glob("*-release-unsigned.apk"))), 4)
        for name in apps:
            (self.incoming / name.replace(".apk", "-unsigned.apk")).rename(self.incoming / name)

        # macOS SDKs can be packaged locally. They are outside the tagged release.
        macos_lib = self.root / "lib/librusttierone.dylib"
        macos_lib.write_bytes(b"library")
        release.package_sdk("macos-arm64", self.root, self.incoming)
        macos_archive = self.incoming / release.sdk_name("macos-arm64")
        with self.assertRaisesRegex(ValueError, r"unexpected .*macos-arm64\.zip"):
            release.collect(self.incoming, dist, f"v{self.ver}", COMMIT)
        macos_archive.unlink()

        arm, x86 = self.paths.values()
        x86.unlink()
        with self.assertRaisesRegex(ValueError, "missing .*android-sdk-x86_64"):
            release.collect(self.incoming, dist, f"v{self.ver}", COMMIT)
        x86.write_bytes(arm.read_bytes())
        with self.assertRaisesRegex(ValueError, "ABI"):
            release.collect(self.incoming, dist, f"v{self.ver}", COMMIT)
        # Both archives can validate independently but still disagree on Kotlin metadata.
        original = arm.read_bytes()
        pom = next(self.root.rglob("rusttier-android-sdk-*.pom"))
        pom.write_bytes(pom.read_bytes() + b"\n")
        self.package()
        arm.write_bytes(original)
        with self.assertRaisesRegex(ValueError, "common modules"):
            release.collect(self.incoming, dist, f"v{self.ver}", COMMIT)


if __name__ == "__main__":
    main()
