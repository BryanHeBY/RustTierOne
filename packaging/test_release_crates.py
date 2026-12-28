"""Check registry reuse of crate versions when only release automation changes."""

import hashlib
from io import BytesIO
import json
from pathlib import Path
import tarfile
from tempfile import TemporaryDirectory
from unittest import TestCase, mock
from urllib.error import HTTPError

import publish_crates


NAME = "rusttier"
COMMIT = "1" * 40
PUBLISHED_COMMIT = "2" * 40


class CratePublishingTests(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.version = publish_crates.version()
        self.bundle = self.root / "bundle"
        self.bundle.mkdir()
        self.candidate = self.write_crate(self.bundle, COMMIT)
        self.published = self.write_crate(self.root, PUBLISHED_COMMIT, dependency="b")

    def write_crate(self, directory, commit, *, dependency="a", external="a", source=b"source"):
        prefix = f"{NAME}-{self.version}"
        files = {
            "Cargo.toml": f'[package]\nname = "{NAME}"\nversion = "{self.version}"\n'.encode(),
            "Cargo.lock": f"""
[[package]]
name = "rusttier-sys"
version = "{self.version}"
checksum = "{dependency * 64}"

[[package]]
name = "external"
version = "1.0.0"
checksum = "{external * 64}"
""".encode(),
            ".cargo_vcs_info.json": json.dumps(
                {"git": {"sha1": commit}, "path_in_vcs": f"crates/{NAME}"}
            ).encode(),
            "LICENSE": b"license",
            "README.md": b"readme",
            "src/lib.rs": source,
        }
        path = directory / f"{prefix}.crate"
        with tarfile.open(path, "w:gz") as archive:
            for name, data in files.items():
                info = tarfile.TarInfo(f"{prefix}/{name}")
                info.size = len(data)
                archive.addfile(info, BytesIO(data))
        return path

    def test_same_package_can_reuse_an_earlier_commit_archive(self):
        publish_crates.require_same_package(self.published, self.candidate, NAME, COMMIT)
        for edits in ({"source": b"changed"}, {"external": "b"}):
            with self.subTest(edits=edits):
                self.write_crate(self.root, PUBLISHED_COMMIT, **edits)
                with self.assertRaisesRegex(ValueError, "differs"):
                    publish_crates.require_same_package(self.published, self.candidate, NAME, COMMIT)

    def test_published_version_is_skipped_and_its_bytes_go_into_release(self):
        data = self.write_crate(self.root, PUBLISHED_COMMIT).read_bytes()
        checksum = hashlib.sha256(data).hexdigest()
        output = self.root / "outputs"
        with (
            mock.patch.object(publish_crates, "RUST_SDK_CRATES", (NAME,)),
            mock.patch.object(publish_crates, "revision", return_value=COMMIT),
            mock.patch.dict("os.environ", GITHUB_OUTPUT=str(output)),
            mock.patch.object(publish_crates, "registry_checksum", return_value=checksum),
            mock.patch.object(publish_crates, "fetch", side_effect=lambda url: BytesIO(data)),
            mock.patch.object(publish_crates.subprocess, "run") as cargo,
        ):
            publish_crates.run("plan", self.bundle)
            self.assertEqual(output.read_text(), "pending=false\n")
            publish_crates.run("publish", self.bundle)
            publish_crates.run("sync", self.bundle)
            cargo.assert_not_called()
        self.assertEqual(self.candidate.read_bytes(), data)
        self.assertIn(f"{checksum}  {self.candidate.name}", (self.bundle / "SHA256SUMS").read_text())

    def test_registry_error_does_not_mean_unpublished(self):
        for status in (404, 503):
            error = HTTPError("https://index.crates.io", status, "", {}, None)
            with mock.patch.object(publish_crates, "fetch", side_effect=error):
                if status == 404:
                    self.assertIsNone(publish_crates.registry_checksum(NAME))
                else:
                    with self.assertRaises(HTTPError):
                        publish_crates.registry_checksum(NAME)

    def test_unpublished_version_requires_approval(self):
        output = self.root / "outputs"
        with (
            mock.patch.object(publish_crates, "RUST_SDK_CRATES", (NAME,)),
            mock.patch.object(publish_crates, "revision", return_value=COMMIT),
            mock.patch.dict("os.environ", GITHUB_OUTPUT=str(output)),
            mock.patch.object(publish_crates, "registry_checksum", return_value=None),
            mock.patch.object(publish_crates.subprocess, "run") as cargo,
        ):
            publish_crates.run("plan", self.bundle)
            cargo.assert_not_called()
        self.assertEqual(output.read_text(), "pending=true\n")
