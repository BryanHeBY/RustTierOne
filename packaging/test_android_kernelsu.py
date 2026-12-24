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
                'printf "%s|%s|%s|%s|%s\\n" "$STATE_DIR" "$APP_PACKAGE" "$ROUTE_TABLE" "$ROUTE_RULE_PRIORITY" "$SOCKET_PATH"\n'
                "resolve_app_uid\n"
            )
            output = subprocess.check_output(["sh", "-eu", "-c", script], text=True)
            lines = output.strip().splitlines()
            self.assertEqual(
                lines[0],
                "/data/local/rusttier-one|org.rusttier.android.ksu|242|9100|/dev/rt/custom.sock",
            )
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

    def test_common_selinux_helpers_warn_and_report_status(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            chcon_log = root / "chcon.log"
            chcon_script = fake_bin / "chcon"
            chcon_script.write_text(
                f'#!/bin/sh\nprintf "%s|%s\\n" "$1" "$2" >> "{chcon_log}"\n'
                'if [ "${CHCON_FAIL:-0}" = "1" ]; then exit 13; fi\n',
                encoding="utf-8",
            )
            chcon_script.chmod(0o755)
            getenforce_script = fake_bin / "getenforce"
            getenforce_script.write_text("#!/bin/sh\nprintf 'Enforcing\\n'\n", encoding="utf-8")
            getenforce_script.chmod(0o755)
            sock_dir = root / "sockdir"
            sock_dir.mkdir()
            sock_path = sock_dir / "missing.sock"

            script = (
                f'PATH="{fake_bin}:$PATH"\n'
                f'. "{MODULE_DIR / "common.sh"}"\n'
                f'SOCKET_DIR="{sock_dir}"\n'
                f'SOCKET_PATH="{sock_path}"\n'
                'apply_selinux_label "$SOCKET_DIR"\n'
                "status_line=$(log_selinux_status)\n"
                'printf "%s\\n" "$status_line"\n'
                'CHCON_FAIL=1 apply_selinux_label "$SOCKET_DIR" && exit 99 || true\n'
            )
            result = subprocess.run(
                ["sh", "-eu", "-c", script],
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertIn("rusttier-one selinux: mode=Enforcing domain=", result.stdout)
            self.assertIn("sock=missing", result.stdout)
            self.assertIn("failed (exit 13)", result.stderr)
            self.assertEqual(
                chcon_log.read_text(encoding="utf-8").splitlines(),
                [
                    f"u:object_r:rusttier_sock_file:s0|{sock_dir}",
                    f"u:object_r:rusttier_sock_file:s0|{sock_dir}",
                ],
            )

    def test_common_migrates_legacy_state_dir_safely(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            legacy = root / "legacy"
            target = root / "local" / "rusttier-one"
            legacy.mkdir(mode=0o755)
            (legacy / "identity.secret").write_text("secret", encoding="utf-8")
            (legacy / "ksu.conf").write_text("ROUTE_TABLE=250\n", encoding="utf-8")
            (legacy / "ksu.conf").chmod(0o644)

            migrate_cmd = (
                f'STATE_DIR="{target}" LEGACY_STATE_DIR="{legacy}" '
                f'sh -eu -c \'. "{MODULE_DIR / "common.sh"}" && migrate_legacy_state_dir\''
            )
            subprocess.run(["sh", "-eu", "-c", migrate_cmd], check=True)
            self.assertFalse(legacy.exists())
            self.assertTrue(target.is_dir())
            self.assertEqual((target / "identity.secret").read_text(encoding="utf-8"), "secret")
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE((target / "ksu.conf").stat().st_mode), 0o600)

            # Never overwrite an existing target state directory.
            legacy.mkdir()
            (legacy / "identity.secret").write_text("old-secret", encoding="utf-8")
            subprocess.run(["sh", "-eu", "-c", migrate_cmd], check=True)
            self.assertEqual((target / "identity.secret").read_text(encoding="utf-8"), "secret")
            self.assertTrue((legacy / "identity.secret").is_file())

            # Refuse symlink at legacy or target path.
            symlink_legacy = root / "legacy-link"
            symlink_legacy.symlink_to(target)
            res = subprocess.run(
                [
                    "sh",
                    "-eu",
                    "-c",
                    f'STATE_DIR="{root / "other-target"}" LEGACY_STATE_DIR="{symlink_legacy}" '
                    f'sh -eu -c \'. "{MODULE_DIR / "common.sh"}" && migrate_legacy_state_dir\'',
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res.returncode, 0)

            symlink_target = root / "target-link"
            symlink_target.symlink_to(target)
            res = subprocess.run(
                [
                    "sh",
                    "-eu",
                    "-c",
                    f'STATE_DIR="{symlink_target}" LEGACY_STATE_DIR="{legacy}" '
                    f'sh -eu -c \'. "{MODULE_DIR / "common.sh"}" && migrate_legacy_state_dir\'',
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res.returncode, 0)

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
                sepolicy = archive.read("sepolicy.rule").decode("utf-8")
                self.assertIn("mlstrustedobject", sepolicy)
                self.assertIn("allow rusttier_sock_file tmpfs filesystem { associate }", sepolicy)
                for domain in ("ksu", "su", "magisk"):
                    self.assertIn(
                        f"allow untrusted_app_all {domain} unix_stream_socket {{ connectto }}",
                        sepolicy,
                    )
                    self.assertIn(f"allow {domain} rusttier_sock_file dir {{", sepolicy)
                    self.assertIn(f"allow {domain} rusttier_sock_file sock_file {{", sepolicy)
                    self.assertIn(f"allow {domain} tun_device chr_file {{", sepolicy)
                    self.assertIn(f"allow {domain} {domain} tun_socket {{", sepolicy)
                    self.assertIn(f"allow {domain} dnsproxyd_socket sock_file {{", sepolicy)
                    self.assertIn(f"allow {domain} fwmarkd_socket sock_file {{", sepolicy)
                    self.assertIn(f"allow {domain} system_data_file dir {{", sepolicy)
                    self.assertIn(f"allow {domain} system_data_file file {{", sepolicy)
                    self.assertIn(f"allow {domain} packages_list_file file {{", sepolicy)
                    self.assertIn(f"allow {domain} shell_data_file dir {{", sepolicy)
                    self.assertIn(f"allow {domain} shell_data_file file {{", sepolicy)
                    self.assertIn(
                        f"allow {domain} {domain} netlink_netfilter_socket {{", sepolicy
                    )
                    self.assertIn(f"allow {domain} {domain} rawip_socket {{", sepolicy)
                    self.assertIn(f"allow {domain} proc_net file {{", sepolicy)
                    self.assertIn(f"allow {domain} system_file file {{", sepolicy)
                cli = archive.read("system/bin/rusttier-cli").decode("utf-8")
                self.assertIn("/data/local/rusttier-one", cli)
                self.assertNotIn("/data/adb/rusttier-one", cli)
                for line in sepolicy.splitlines():
                    stripped = line.strip()
                    if stripped.startswith("allow "):
                        tokens = stripped.split("{", 1)[0].split()
                        self.assertGreaterEqual(len(tokens), 4, f"Malformed allow rule: {line}")
                        self.assertFalse(
                            stripped.startswith("allow {") or " { ksu" in stripped.split(" { ")[0],
                            f"Combined domain brace found in rule: {line}",
                        )
                self.assertNotRegex(sepolicy, r"allow\s+\{[^}]*\bksu\b")
                self.assertNotRegex(sepolicy, r"allow\s+\S+\s+\{[^}]*\bksu\b")
                service = archive.read("service.sh").decode("utf-8")
                self.assertIn(
                    "SSL_CERT_DIR=/apex/com.android.conscrypt/cacerts:/system/etc/security/cacerts",
                    service,
                )
                self.assertIn("wait_and_label_socket", service)
                self.assertIn("log_selinux_status", service)
                self.assertIn(
                    '--management-allow-peer-uid 0 --management-allow-peer-uid "$app_uid"',
                    service,
                )
                action = archive.read("action.sh").decode("utf-8")
                self.assertIn("log_selinux_status", action)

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
