"""Verify deterministic KernelSU module packaging and shell helper behavior."""

from pathlib import Path
import stat
import struct
import subprocess
from tempfile import TemporaryDirectory
from unittest import TestCase, main
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
MODULE_DIR = ROOT / "packaging/android-kernelsu"


def make_arm64_bionic_elf(
    *,
    interp: bytes | None = b"/system/bin/linker64\x00",
    needed: tuple[bytes, ...] = (b"libc.so\x00", b"libdl.so\x00", b"libm.so\x00"),
    align: int = 16384,
) -> bytes:
    """Construct a minimal ELF64 AArch64 ET_DYN binary accepted or rejected by readelf."""
    phdrs = []
    # Build PT_INTERP, PT_DYNAMIC, and PT_LOAD payload after headers.
    strtab = bytearray(b"\x00")
    dyn_entries = []
    for lib in needed:
        offset = len(strtab)
        strtab.extend(lib)
        dyn_entries.append((1, offset))  # DT_NEEDED
    strtab_len = len(strtab)
    dyn_entries.extend([
        (5, 0),  # DT_STRTAB (filled below)
        (10, strtab_len),  # DT_STRSZ
        (0, 0),  # DT_NULL
    ])

    num_phdrs = 1 + (1 if interp is not None else 0) + (1 if needed else 0)
    ehdr_size = 64
    phdr_size = 56
    data_off = ehdr_size + num_phdrs * phdr_size
    blob = bytearray()

    interp_off = interp_len = 0
    if interp is not None:
        interp_off = data_off + len(blob)
        interp_len = len(interp)
        blob.extend(interp)

    dyn_off = dyn_len = 0
    if needed:
        while (data_off + len(blob)) % 8:
            blob.append(0)
        strtab_off = data_off + len(blob)
        blob.extend(strtab)
        while (data_off + len(blob)) % 8:
            blob.append(0)
        dyn_off = data_off + len(blob)
        for tag, val in dyn_entries:
            if tag == 5:  # DT_STRTAB
                val = strtab_off
            blob.extend(struct.pack("<qQ", tag, val))
        dyn_len = len(dyn_entries) * 16

    file_size = data_off + len(blob)

    # PT_LOAD (align configurable to test 16 KiB check)
    phdrs.append(struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, file_size, file_size, align))
    if interp is not None:
        phdrs.append(
            struct.pack("<IIQQQQQQ", 3, 4, interp_off, interp_off, interp_off, interp_len, interp_len, 1)
        )
    if needed:
        phdrs.append(
            struct.pack("<IIQQQQQQ", 2, 6, dyn_off, dyn_off, dyn_off, dyn_len, dyn_len, 8)
        )

    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        3,  # ET_DYN
        183,  # EM_AARCH64
        1,  # EV_CURRENT
        0,  # e_entry
        ehdr_size,  # e_phoff
        0,  # e_shoff
        0,  # e_flags
        ehdr_size,
        phdr_size,
        len(phdrs),
        0,
        0,
        0,
    )
    return ehdr + b"".join(phdrs) + bytes(blob)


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
            elf = make_arm64_bionic_elf()
            bin_path = root / "rusttier-one"
            bin_path.write_bytes(elf)

            out_dir = root / "out"
            subprocess.run(
                ["bash", str(MODULE_DIR / "build.sh"), "0.1.0", str(bin_path), str(out_dir)],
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
                sepolicy = archive.read("sepolicy.rule")
                self.assertIn(b"mlstrustedobject", sepolicy)
                self.assertIn(b"dnsproxyd_socket", sepolicy)
                self.assertIn(
                    b"SSL_CERT_DIR=/apex/com.android.conscrypt/cacerts:/system/etc/security/cacerts",
                    archive.read("service.sh"),
                )

    def test_build_script_rejects_non_bionic_or_misaligned_binaries(self):
        cases = (
            ("static-musl", make_arm64_bionic_elf(interp=None, needed=())),
            (
                "unbundled-cxx",
                make_arm64_bionic_elf(needed=(b"libc.so\x00", b"libc++_shared.so\x00")),
            ),
            ("unaligned-4k", make_arm64_bionic_elf(align=4096)),
        )
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            for label, payload in cases:
                with self.subTest(case=label):
                    bin_path = root / label
                    bin_path.write_bytes(payload)
                    result = subprocess.run(
                        [
                            "bash",
                            str(MODULE_DIR / "build.sh"),
                            "0.1.0",
                            str(bin_path),
                            str(root / f"out-{label}"),
                        ],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                    self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    main()
