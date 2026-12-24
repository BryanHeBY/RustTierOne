"""Verify deterministic KernelSU module packaging and shell helper behavior."""

from pathlib import Path
import stat
import subprocess
import tarfile
from tempfile import TemporaryDirectory
from unittest import TestCase, main
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
MODULE_DIR = ROOT / "packaging/android-kernelsu"


def make_minimal_aarch64_static_elf() -> bytes:
    """Construct a minimal ELF64 AArch64 header accepted by readelf -h/-lW/-dW."""
    header = bytearray(64)
    header[0:4] = b"\x7fELF"
    header[4] = 2  # ELFCLASS64
    header[5] = 1  # ELFDATA2LSB
    header[6] = 1  # EV_CURRENT
    header[16:18] = (2).to_bytes(2, "little")  # ET_EXEC
    header[18:20] = (183).to_bytes(2, "little")  # EM_AARCH64
    header[20:24] = (1).to_bytes(4, "little")  # EV_CURRENT
    header[52:54] = (64).to_bytes(2, "little")  # e_ehsize
    header[54:56] = (56).to_bytes(2, "little")  # e_phentsize
    header[56:58] = (1).to_bytes(2, "little")  # e_phnum

    phdr = bytearray(56)
    phdr[0:4] = (1).to_bytes(4, "little")  # PT_LOAD
    phdr[4:8] = (5).to_bytes(4, "little")  # PF_R | PF_X
    phdr[32:40] = (64 + 56).to_bytes(8, "little")
    phdr[40:48] = (64 + 56).to_bytes(8, "little")
    phdr[48:56] = (0x10000).to_bytes(8, "little")
    header[32:40] = (64).to_bytes(8, "little")  # e_phoff
    return bytes(header + phdr)


class AndroidKernelSuPackagingTests(TestCase):
    def test_shell_scripts_parse_cleanly(self):
        subprocess.run(["bash", "-n", str(MODULE_DIR / "build.sh")], check=True)
        for name in (
            "customize.sh",
            "common.sh",
            "service.sh",
            "action.sh",
            "uninstall.sh",
            "rusttier-cli",
        ):
            with self.subTest(script=name):
                subprocess.run(["sh", "-n", str(MODULE_DIR / name)], check=True)

    def test_common_helpers_load_safe_config_and_resolve_app_uid(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            conf = root / "ksu.conf"
            conf.write_text(
                "\n".join(
                    [
                        "# comment",
                        "APP_PACKAGE=org.rusttier.android.ksu",
                        "ROUTE_TABLE=242",
                        "ROUTE_RULE_PRIORITY=9100",
                        "SOCKET_PATH=/dev/rt/custom.sock",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            packages = root / "packages.list"
            packages.write_text(
                "com.example.other 10200 0 /data/user/0/com.example.other default\n"
                "org.rusttier.android.ksu 10345 0 /data/user/0/org.rusttier.android.ksu default\n",
                encoding="utf-8",
            )
            script = (
                f'. "{MODULE_DIR / "common.sh"}"\n'
                f'CONF_FILE="{conf}"\n'
                f'PACKAGES_LIST="{packages}"\n'
                "load_config\n"
                'printf "%s|%s|%s|%s\\n" "$APP_PACKAGE" "$ROUTE_TABLE" "$ROUTE_RULE_PRIORITY" "$SOCKET_PATH"\n'
                "resolve_app_uid\n"
            )
            output = subprocess.check_output(["sh", "-eu", "-c", script], text=True)
            lines = output.strip().splitlines()
            self.assertEqual(lines[0], "org.rusttier.android.ksu|242|9100|/dev/rt/custom.sock")
            self.assertEqual(lines[1], "10345")

            # Invalid numeric overrides stay on safe defaults.
            conf.write_text("ROUTE_TABLE=254\nROUTE_RULE_PRIORITY=0\n", encoding="utf-8")
            output = subprocess.check_output(
                [
                    "sh",
                    "-eu",
                    "-c",
                    f'. "{MODULE_DIR / "common.sh"}"\nCONF_FILE="{conf}"\nload_config\n'
                    'printf "%s|%s\\n" "$ROUTE_TABLE" "$ROUTE_RULE_PRIORITY"\n',
                ],
                text=True,
            )
            self.assertEqual(output.strip(), "250|9500")

    def test_build_script_creates_expected_module_zip(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            tarball = root / "rusttier-one-v0.1.0-linux-aarch64-musl.tar.gz"
            elf = make_minimal_aarch64_static_elf()
            bin_path = root / "rusttier-one"
            bin_path.write_bytes(elf)
            with tarfile.open(tarball, "w:gz") as archive:
                info = tarfile.TarInfo("rusttier-one-v0.1.0-linux-aarch64-musl/bin/rusttier-one")
                info.mode = 0o755
                info.size = len(elf)
                with bin_path.open("rb") as stream:
                    archive.addfile(info, stream)

            out_dir = root / "out"
            subprocess.run(
                ["bash", str(MODULE_DIR / "build.sh"), "0.1.0", str(tarball), str(out_dir)],
                check=True,
                stdout=subprocess.DEVNULL,
            )
            module_zip = out_dir / "rusttier-one-v0.1.0-android-arm64-kernelsu.zip"
            self.assertTrue(module_zip.is_file())
            with ZipFile(module_zip) as archive:
                names = set(archive.namelist())
                for required in (
                    "module.prop",
                    "customize.sh",
                    "common.sh",
                    "service.sh",
                    "action.sh",
                    "uninstall.sh",
                    "sepolicy.rule",
                    "bin/rusttier-one",
                    "system/bin/rusttier-cli",
                    "META-INF/com/google/android/update-binary",
                    "META-INF/com/google/android/updater-script",
                ):
                    self.assertIn(required, names)
                prop = archive.read("module.prop").decode("utf-8")
                self.assertIn("id=rusttier-one\n", prop)
                self.assertIn("version=v0.1.0\n", prop)
                self.assertIn("versionCode=100\n", prop)
                bin_mode = stat.S_IMODE(archive.getinfo("bin/rusttier-one").external_attr >> 16)
                self.assertEqual(bin_mode, 0o755)
                self.assertEqual(archive.read("bin/rusttier-one"), elf)
                self.assertIn(b"mlstrustedobject", archive.read("sepolicy.rule"))


if __name__ == "__main__":
    main()
