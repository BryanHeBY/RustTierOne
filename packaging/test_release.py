"""Focused SDK ZIP regressions using inert synthetic library bytes."""

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, main, mock
from zipfile import ZipFile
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


if __name__ == "__main__":
    main()
