"""Verify deterministic KernelSU module packaging and shell helper behavior."""

from pathlib import Path
import json
import os
import signal
import socket
import stat
import struct
import subprocess
import sys
import time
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

    def test_module_abi_must_match_both_binary_and_installer(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            binary = root / "rusttier-one"
            build = ["bash", str(MODULE_DIR / "build.sh"), "0.1.0", str(binary), str(root)]
            for abi, arch, machine, wrong in [
                ("arm64-v8a", "arm64", 183, "x86_64"),
                ("x86_64", "x86_64", 62, "arm64-v8a"),
            ]:
                with self.subTest(abi=abi):
                    elf = bytearray(make_arm64_bionic_elf())
                    struct.pack_into("<H", elf, 18, machine)
                    binary.write_bytes(elf)
                    self.assertNotEqual(subprocess.run([*build, wrong], capture_output=True).returncode, 0)
                    subprocess.run([*build, abi], check=True, capture_output=True)
                    with ZipFile(root / f"rusttier-one-v0.1.0-android-{arch}-kernelsu.zip") as archive:
                        self.assertEqual(archive.read("bin/rusttier-one"), elf)
                        script = archive.read("customize.sh").decode()
                    # Run only the installer's architecture gate, before it touches device state.
                    gate = script.split('MODDIR=', 1)[0]
                    for device in ("arm64", "x64", "x86_64", "arm", "unknown"):
                        result = subprocess.run(["sh", "-c", "abort() { exit 17; }\n" + gate], env={"ARCH": device})
                        ok = device == arch or (device == "x64" and arch == "x86_64")
                        self.assertEqual(result.returncode, 0 if ok else 17)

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
                    "skip_mount",
                    "customize.sh",
                    "common.sh",
                    "service.sh",
                    "action.sh",
                    "uninstall.sh",
                    "sepolicy.rule",
                    "bin/rusttier-one",
                    "bin/rusttier-cli",
                    "META-INF/com/google/android/update-binary",
                    "META-INF/com/google/android/updater-script",
                ):
                    self.assertIn(required, names)
                self.assertEqual(
                    [name for name in names if name == "system" or name.startswith("system/")],
                    [],
                )
                self.assertEqual(archive.read("skip_mount"), b"")
                skip_mode = stat.S_IMODE(archive.getinfo("skip_mount").external_attr >> 16)
                self.assertEqual(skip_mode, 0o644)
                prop = archive.read("module.prop").decode("utf-8")
                self.assertIn("id=rusttier-one\n", prop)
                self.assertIn("version=v0.1.0\n", prop)
                self.assertIn("versionCode=100\n", prop)
                bin_mode = stat.S_IMODE(archive.getinfo("bin/rusttier-one").external_attr >> 16)
                self.assertEqual(bin_mode, 0o755)
                cli_mode = stat.S_IMODE(archive.getinfo("bin/rusttier-cli").external_attr >> 16)
                self.assertEqual(cli_mode, 0o755)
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
                cli = archive.read("bin/rusttier-cli").decode("utf-8")
                self.assertTrue(cli.startswith("#!/system/bin/sh\n"))
                self.assertIn("/data/local/rusttier-one", cli)
                self.assertNotIn("/data/adb/rusttier-one", cli)
                for script_name in ("customize.sh", "common.sh", "service.sh", "action.sh"):
                    script_text = archive.read(script_name).decode("utf-8")
                    self.assertNotIn("mount --bind", script_text)
                    self.assertNotIn("overlay", script_text.lower())
                    self.assertNotIn("/etc/profile", script_text)
                    self.assertNotIn("system/bin/rusttier-cli", script_text)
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

    def test_cli_wrapper_defaults_env_override_and_arg_passthrough(self):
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
            mod_dir = root / "mod" / "bin"
            mod_dir.mkdir(parents=True)
            cli_path = mod_dir / "rusttier-cli"
            with ZipFile(out_dir / "rusttier-one-v0.1.0-android-arm64-kernelsu.zip") as archive:
                cli_path.write_bytes(archive.read("bin/rusttier-cli"))
            cli_path.chmod(0o755)
            stub_daemon = mod_dir / "rusttier-one"
            stub_daemon.write_text(
                f"#!{sys.executable}\n"
                "import sys\n"
                "sys.stdout.buffer.write(b'\\0'.join(a.encode('utf-8') for a in sys.argv[1:]))\n",
                encoding="utf-8",
            )
            stub_daemon.chmod(0o755)

            base_env = os.environ.copy()
            base_env.pop("RUSTTIER_STATE_DIR", None)
            default_res = subprocess.run(
                ["sh", str(cli_path), "info", "--json", "", "arg with spaces", "--", "-x"],
                env=base_env,
                check=True,
                capture_output=True,
            )
            self.assertEqual(
                default_res.stdout.decode("utf-8").split("\0"),
                ["-q", "-D", "/data/local/rusttier-one", "info", "--json", "", "arg with spaces", "--", "-x"],
            )

            override_env = base_env.copy()
            override_env["RUSTTIER_STATE_DIR"] = str(root / "custom state dir")
            override_res = subprocess.run(
                ["sh", str(cli_path), "listnetworks"],
                env=override_env,
                check=True,
                capture_output=True,
            )
            self.assertEqual(
                override_res.stdout.decode("utf-8").split("\0"),
                ["-q", "-D", str(root / "custom state dir"), "listnetworks"],
            )

            # PATH lookup resolves module-local bin/rusttier-cli with no /system mount.
            path_env = base_env.copy()
            path_env["PATH"] = f"{mod_dir}:{path_env.get('PATH', '')}"
            resolved = subprocess.check_output(
                ["sh", "-eu", "-c", "command -v rusttier-cli"],
                env=path_env,
                text=True,
            ).strip()
            self.assertEqual(resolved, str(cli_path))
            path_res = subprocess.run(
                ["sh", resolved, "status"],
                env=path_env,
                check=True,
                capture_output=True,
            )
            self.assertEqual(
                path_res.stdout.decode("utf-8").split("\0"),
                ["-q", "-D", "/data/local/rusttier-one", "status"],
            )

    def test_zero_mount_daemon_startup_and_cli_via_abs_path_and_path(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            elf = make_arm64_bionic_elf()
            bin_path = root / "rusttier-one-elf"
            bin_path.write_bytes(elf)
            out_dir = root / "out"
            subprocess.run(
                ["bash", str(MODULE_DIR / "build.sh"), "0.1.0", str(bin_path), str(out_dir)],
                check=True,
                stdout=subprocess.DEVNULL,
            )

            mod_dir = root / "modules" / "rusttier-one"
            mod_dir.mkdir(parents=True)
            with ZipFile(out_dir / "rusttier-one-v0.1.0-android-arm64-kernelsu.zip") as archive:
                for info in archive.infolist():
                    dest = mod_dir / info.filename
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(archive.read(info.filename))
                    dest.chmod(stat.S_IMODE(info.external_attr >> 16))
            self.assertTrue((mod_dir / "skip_mount").is_file())
            self.assertFalse((mod_dir / "system").exists())

            state_dir = root / "state"
            state_dir.mkdir(mode=0o700)
            sock_dir = root / "sockdir"
            sock_path = sock_dir / "rusttier.sock"
            conf_file = state_dir / "ksu.conf"
            conf_file.write_text(
                f"APP_PACKAGE=org.rusttier.android.ksu\n"
                f"SOCKET_DIR={sock_dir}\n"
                f"SOCKET_PATH={sock_path}\n"
                f"ROUTE_TABLE=250\n"
                f"ROUTE_RULE_PRIORITY=9500\n",
                encoding="utf-8",
            )
            conf_file.chmod(0o600)
            packages = root / "packages.list"
            packages.write_text(
                "org.rusttier.android.ksu 10345 0 /data/user/0/org.rusttier.android.ksu default\n",
                encoding="utf-8",
            )

            fake_bin = root / "fake-bin"
            fake_bin.mkdir()
            (fake_bin / "getprop").write_text("#!/bin/sh\nprintf '1\\n'\n", encoding="utf-8")
            (fake_bin / "getprop").chmod(0o755)
            (fake_bin / "chown").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            (fake_bin / "chown").chmod(0o755)

            mock_bin = mod_dir / "bin" / "rusttier-one"
            mock_bin.write_text(
                f"#!{sys.executable}\n"
                "import json, os, signal, socket, sys\n"
                "from pathlib import Path\n"
                "args = sys.argv[1:]\n"
                "if '-U' in args:\n"
                "    state = Path(args[args.index('-D') + 1])\n"
                "    sock_path = Path(args[args.index('--management-socket') + 1])\n"
                "    ident = state / 'identity.public'\n"
                "    if not ident.exists():\n"
                "        ident.write_text('bdd01dbdee:0:pub\\n', encoding='utf-8')\n"
                "    sock_path.parent.mkdir(parents=True, exist_ok=True)\n"
                "    if sock_path.exists():\n"
                "        sock_path.unlink()\n"
                "    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
                "    srv.bind(str(sock_path))\n"
                "    srv.listen(8)\n"
                "    srv.settimeout(0.2)\n"
                "    running = True\n"
                "    def _stop(_sig, _frame):\n"
                "        global running\n"
                "        running = False\n"
                "    signal.signal(signal.SIGTERM, _stop)\n"
                "    signal.signal(signal.SIGINT, _stop)\n"
                "    payload = json.dumps({'address': 'bdd01dbdee', 'online': True, 'version': '0.1.0'}).encode()\n"
                "    resp = b'HTTP/1.1 200 OK\\r\\nContent-Type: application/json\\r\\nContent-Length: ' + str(len(payload)).encode() + b'\\r\\nConnection: close\\r\\n\\r\\n' + payload\n"
                "    try:\n"
                "        while running:\n"
                "            try:\n"
                "                conn, _ = srv.accept()\n"
                "            except socket.timeout:\n"
                "                continue\n"
                "            with conn:\n"
                "                conn.recv(4096)\n"
                "                conn.sendall(resp)\n"
                "    finally:\n"
                "        srv.close()\n"
                "        if sock_path.exists():\n"
                "            sock_path.unlink()\n"
                "else:\n"
                "    state = Path(args[args.index('-D') + 1])\n"
                "    conf = dict(line.split('=', 1) for line in (state / 'ksu.conf').read_text().splitlines() if '=' in line)\n"
                "    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as cli:\n"
                "        cli.connect(conf['SOCKET_PATH'])\n"
                "        cli.sendall(b'GET /status HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n')\n"
                "        data = b''\n"
                "        while True:\n"
                "            chunk = cli.recv(4096)\n"
                "            if not chunk:\n"
                "                break\n"
                "            data += chunk\n"
                "    body = json.loads(data.split(b'\\r\\n\\r\\n', 1)[1])\n"
                "    status = 'ONLINE' if body['online'] else 'OFFLINE'\n"
                "    print(f\"200 info {body['address']} {body['version']} {status}\")\n",
                encoding="utf-8",
            )
            mock_bin.chmod(0o755)

            env = os.environ.copy()
            env.update(
                {
                    "PATH": f"{fake_bin}:{env.get('PATH', '')}",
                    "MODDIR": str(mod_dir),
                    "LIVE_MODDIR": str(mod_dir),
                    "STATE_DIR": str(state_dir),
                    "LEGACY_STATE_DIR": str(root / "legacy-absent"),
                    "CONF_FILE": str(conf_file),
                    "PACKAGES_LIST": str(packages),
                    "RUSTTIER_STATE_DIR": str(state_dir),
                }
            )
            supervisor = subprocess.Popen(
                ["sh", str(mod_dir / "service.sh")],
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            try:
                deadline = time.monotonic() + 10.0
                while time.monotonic() < deadline:
                    if sock_path.exists() and (state_dir / "rusttier-one.pid").is_file():
                        break
                    if supervisor.poll() is not None:
                        self.fail(f"service.sh exited early: {supervisor.stderr.read().decode()}")
                    time.sleep(0.05)
                log_text = (state_dir / "ksu-daemon.log").read_text() if (state_dir / "ksu-daemon.log").is_file() else ""
                self.assertTrue(sock_path.exists(), f"management socket did not appear; log={log_text!r}")

                cli_abs = str(mod_dir / "bin" / "rusttier-cli")
                out_abs = subprocess.check_output(
                    ["sh", cli_abs, "info"],
                    env=env,
                    text=True,
                ).strip()
                path_env = env.copy()
                path_env["PATH"] = f"{mod_dir / 'bin'}:{env['PATH']}"
                resolved = subprocess.check_output(
                    ["sh", "-eu", "-c", "command -v rusttier-cli"],
                    env=path_env,
                    text=True,
                ).strip()
                self.assertEqual(resolved, cli_abs)
                out_path = subprocess.check_output(
                    ["sh", resolved, "info"],
                    env=path_env,
                    text=True,
                ).strip()
                self.assertEqual(out_abs, "200 info bdd01dbdee 0.1.0 ONLINE")
                self.assertEqual(out_path, out_abs)
            finally:
                if supervisor.poll() is None:
                    supervisor.send_signal(signal.SIGTERM)
                    try:
                        supervisor.wait(timeout=8)
                    except subprocess.TimeoutExpired:
                        supervisor.kill()
                        supervisor.wait(timeout=5)
                pid_file = state_dir / "rusttier-one.pid"
                if pid_file.is_file():
                    try:
                        os.kill(int(pid_file.read_text().strip()), signal.SIGTERM)
                    except (ValueError, ProcessLookupError):
                        pass
                if supervisor.stderr:
                    supervisor.stderr.close()

    def test_upgrade_from_legacy_module_preserves_state_and_cleans_only_rt_wrapper(self):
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

            modules_root = root / "modules"
            live_mod = modules_root / "rusttier-one"
            staged_mod = modules_root / "rusttier-one-staged"
            other_mod_tool = modules_root / "other-mod" / "system" / "bin" / "other-tool"
            other_mod_tool.parent.mkdir(parents=True)
            other_mod_tool.write_text("#!/system/bin/sh\necho ok\n", encoding="utf-8")

            # Seed legacy wrapper on live module.
            legacy_wrapper = live_mod / "system" / "bin" / "rusttier-cli"
            legacy_wrapper.parent.mkdir(parents=True)
            legacy_wrapper.write_text("#!/bin/sh\necho old\n", encoding="utf-8")

            # Seed populated state directory with identity, config, per-app, port forwarding, and network conf.
            state_dir = root / "local" / "rusttier-one"
            (state_dir / "networks.d").mkdir(parents=True)
            expected_files = {
                "identity.public": "bdd01dbdee:0:pub\n",
                "identity.secret": "bdd01dbdee:0:sec\n",
                "authtoken.secret": "tok-123\n",
                "ksu.conf": (
                    "APP_PACKAGE=org.rusttier.android.ksu\n"
                    "SOCKET_DIR=/dev/rusttier-one\n"
                    "SOCKET_PATH=/dev/rusttier-one/rusttier.sock\n"
                    "ROUTE_TABLE=242\n"
                    "ROUTE_RULE_PRIORITY=9100\n"
                ),
                "local.conf": json.dumps(
                    {
                        "settings": {
                            "perAppRouting": {"mode": "allow", "packages": ["com.example.app"]},
                            "portForwarding": {
                                "enabled": True,
                                "rules": [{"protocol": "tcp", "listenPort": 31022, "targetAddress": "127.0.0.1", "targetPort": 22}],
                            },
                        }
                    }
                )
                + "\n",
                "networks.d/8056c2e21c000001.conf": "allowManaged=1\n",
            }
            for rel, content in expected_files.items():
                (state_dir / rel).write_text(content, encoding="utf-8")

            with ZipFile(out_dir / "rusttier-one-v0.1.0-android-arm64-kernelsu.zip") as archive:
                for info in archive.infolist():
                    dest = staged_mod / info.filename
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(archive.read(info.filename))
                    dest.chmod(stat.S_IMODE(info.external_attr >> 16))

            def run_customize(modpath: Path, live_moddir: Path) -> None:
                harness = (
                    "ui_print() { :; }\n"
                    "abort() { echo \"$*\" >&2; exit 1; }\n"
                    "set_perm() { chmod \"$4\" \"$1\"; }\n"
                    "set_perm_recursive() { :; }\n"
                    "chown() { :; }\n"
                    "ARCH=arm64\n"
                    f'MODPATH="{modpath}"\n'
                    f'LIVE_MODDIR="{live_moddir}"\n'
                    f'STATE_DIR="{state_dir}"\n'
                    f'LEGACY_STATE_DIR="{root / "legacy-absent"}"\n'
                    f'CONF_FILE="{state_dir / "ksu.conf"}"\n'
                    f'PACKAGES_LIST="{root / "missing-packages.list"}"\n'
                    f'. "{modpath / "customize.sh"}"\n'
                )
                subprocess.run(["sh", "-eu", "-c", harness], check=True)

            # Staged upgrade: cleans live module's legacy wrapper and empty system/ dir.
            run_customize(staged_mod, live_mod)
            self.assertFalse(legacy_wrapper.exists())
            self.assertFalse((live_mod / "system").exists())
            self.assertTrue((staged_mod / "skip_mount").is_file())
            self.assertTrue((staged_mod / "bin" / "rusttier-cli").is_file())
            self.assertEqual(other_mod_tool.read_text(encoding="utf-8"), "#!/system/bin/sh\necho ok\n")

            # In-place upgrade when system/bin contains another non-RT file preserves that file.
            foreign_file = staged_mod / "system" / "bin" / "custom-user-tool"
            foreign_file.parent.mkdir(parents=True)
            foreign_file.write_text("#!/system/bin/sh\necho keep\n", encoding="utf-8")
            staged_legacy = staged_mod / "system" / "bin" / "rusttier-cli"
            staged_legacy.write_text("#!/bin/sh\necho stale\n", encoding="utf-8")
            run_customize(staged_mod, staged_mod)
            self.assertFalse(staged_legacy.exists())
            self.assertTrue(foreign_file.is_file())
            self.assertEqual(foreign_file.read_text(encoding="utf-8"), "#!/system/bin/sh\necho keep\n")

            # All node identity, config, per-app, port forwarding, and network files remain byte-for-byte intact.
            for rel, content in expected_files.items():
                self.assertEqual((state_dir / rel).read_text(encoding="utf-8"), content)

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


class AndroidDroidUnitPackagingTests(TestCase):
    def test_fixture_split_has_exact_daemon_and_no_native_daemon(self):
        import hashlib
        import tarfile
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            binary = root / "rusttier-one"
            binary.write_bytes(make_arm64_bionic_elf())
            standalone = root / "standalone"
            subprocess.run(["bash", str(MODULE_DIR / "build.sh"), "0.1.0", str(binary), str(standalone)], check=True, stdout=subprocess.DEVNULL)
            normal = standalone / "rusttier-one-v0.1.0-android-arm64-kernelsu.zip"
            out = root / "du"
            args = [sys.executable, str(MODULE_DIR / "du/build_split.py"), "--standalone", str(normal), "--out", str(out), "--version-code", "102", "--key-id", "fixture-rt-ci", "--fixture-key"]
            subprocess.run(args, check=True, stdout=subprocess.DEVNULL)
            with ZipFile(out / "rusttier-one-v0.1.0-android-arm64-du-substrate.zip") as z:
                self.assertNotIn("bin/rusttier-one", z.namelist())
                self.assertIn(b"duManaged=1", z.read("module.prop"))
                self.assertIn(b"id=rusttier-one-du-substrate\n", z.read("module.prop"))
                self.assertEqual(z.read("sepolicy.rule"), (MODULE_DIR / "sepolicy.rule").read_bytes())
                self.assertNotIn(b"stop_daemon", z.read("uninstall.sh"))
            archive=out / "rusttier-one-du-0.1.0+du.3-arm64.du.tar.gz"
            with tarfile.open(archive, "r:gz") as t:
                manifest=json.load(t.extractfile("manifest.json"))
                self.assertEqual(t.extractfile("payload/bin/rusttier-one").read(), binary.read_bytes())
                for entry in manifest["files"]:
                    self.assertEqual(hashlib.sha256(t.extractfile(entry["path"]).read()).hexdigest(),entry["sha256"])
                self.assertTrue(manifest["services"][0]["autostart"])
                self.assertTrue(manifest["services"][0]["require_graceful_stop"])
                self.assertTrue(manifest["services"][0]["inherit_android_runtime"])
                self.assertEqual(manifest["requires_ksu"], [{"id":"rusttier-one-du-substrate","min_version_code":102}])
                self.assertTrue(json.load(t.extractfile("payload/claim.json"))["fixture_only"])
                self.assertNotIn(b"package resolve-executable",t.extractfile("payload/bin/launch-daemon").read())
            self.assertFalse(list(out.glob("*.pem")))
            self.assertEqual(archive.read_bytes()[4:8], b"\x00"*4, "gzip timestamp must be deterministic")
            incomplete=root/"invalid.zip"
            with ZipFile(incomplete,"w") as z:z.writestr("module.prop",b"id=rusttier-one")
            bad_args=args.copy();bad_args[3]=str(incomplete);bad_args[5]=str(root/"bad")
            self.assertNotEqual(subprocess.run(bad_args,capture_output=True).returncode,0)


class ReadinessContractTests(TestCase):
    def test_only_private_or_traverse_only_anchor(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp) / "state"
            root.mkdir(mode=0o700)
            def check(path, uid=os.getuid(), gid=os.getgid()):
                return subprocess.run(
                    ["sh", "-c", '. "$1"; require_du_traversal_root "$2" "$3" "$4"',
                     "fixture", str(MODULE_DIR / "du/du-common.sh"), str(path), str(uid), str(gid)],
                    capture_output=True, timeout=3).returncode
            for mode in (0o700, 0o711):
                root.chmod(mode)
                self.assertEqual(check(root), 0)
            for mode in (0o755, 0o710, 0o713, 0o777):
                root.chmod(mode)
                self.assertNotEqual(check(root), 0)
            root.chmod(0o711)
            self.assertNotEqual(check(root, uid=os.getuid()+1), 0)
            self.assertNotEqual(check(root, gid=os.getgid()+1), 0)
            link = Path(tmp) / "link"
            link.symlink_to(root, target_is_directory=True)
            self.assertNotEqual(check(link), 0)


if __name__ == "__main__":
    main()
