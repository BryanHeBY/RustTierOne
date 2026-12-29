"""Keep the parallel Linux interop jobs equivalent to the full local matrix."""

from contextlib import redirect_stdout
from io import StringIO
import os
from pathlib import Path
import runpy
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


suite = runpy.run_path(str(Path(__file__).with_name("client-suite.py")))
interop = runpy.run_path(str(Path(__file__).with_name("linux-interop.py")))


class InteropShardsTest(unittest.TestCase):
    def setUp(self):
        self.cases = list(suite["interop_cases"]("stock", "proxy", "nobody", "controller"))

    def test_all_commands_run_once_across_three_shards(self):
        shards = [suite["interop_shard"](self.cases, f"{i}/3") for i in range(1, 4)]
        self.assertEqual([len(shard) for shard in shards], [31, 30, 30])
        self.assertEqual(sorted(self.cases), sorted(case for shard in shards for case in shard))
        for _, command in self.cases:
            self.assertNotIn("--isolated", command)  # each fixture must create its own namespaces

    def test_empty_invalid_or_duplicate_shards_cannot_pass(self):
        for spec in ("", "1", "1/2/3", "0/3", "4/3", "1/92"):
            with self.subTest(spec=spec), self.assertRaises(ValueError):
                suite["interop_shard"](self.cases, spec)
        with self.assertRaises(ValueError):
            suite["interop_shard"](self.cases[:1] * 2, "1/1")

    def test_normal_and_post_resume_relay_run_in_different_shards(self):
        shards = [dict(suite["interop_shard"](self.cases, f"{i}/3")) for i in range(1, 4)]
        normal = shards[1]["relay"]
        self.assertEqual(normal[-2:], ["--tcp-relay", "proxy"])
        self.assertNotIn("--relay-resume", normal)
        self.assertEqual(shards[0]["relay-resume"], [*normal, "--relay-resume"])

    def test_failed_case_fails_shard_and_preserves_sibling_results(self):
        cases = [("bad", [sys.executable, "-c", "raise SystemExit(9)"]),
                 ("ok", [sys.executable, "-c", "print('finished')"])]
        with tempfile.TemporaryDirectory() as directory, redirect_stdout(StringIO()) as output:
            logs = Path(directory)
            result = suite["run_checks"]([], cases, logs, {"GITHUB_ACTIONS": "true"}, 2)
            self.assertEqual(result, 1)
            self.assertIn("[bad]", output.getvalue())
            self.assertIn("finished", (logs / "ok.log").read_text())
            self.assertEqual((logs / "failed" / "bad.log").read_text(), (logs / "bad.log").read_text())
            self.assertFalse((logs / "failed" / "ok.log").exists())
            summary = (logs / "summary.tsv").read_text().splitlines()
            self.assertCountEqual([line.split("\t")[:2] for line in summary[1:]], [["ok", "0"], ["bad", "9"]])


class IsolatedRustChecksTest(unittest.TestCase):
    def test_private_fixtures_have_separate_namespaces_and_scoped_inputs(self):
        logs = Path("/tmp/suite with spaces")
        controller = logs / "test-controller"
        checks = dict(suite["isolated_rust_checks"](logs, controller))
        for command in checks.values():
            self.assertEqual(command[:2], ["unshare", "-Urn"])
            for kind in ("user", "net"):
                self.assertIn(f"RTO_OUTER_{kind.upper()}NS={os.readlink('/proc/self/ns/' + kind)}", command)
        general = checks["rust-privileged"]
        for name in ("rust-veth", "signed-moon-opening"):
            specific = checks[name]
            test_filter = specific[specific.index("--lib") + 1]
            self.assertEqual(general[general.index(test_filter) - 1], "--skip")
        self.assertIn(f"RTO_FIXTURE_CONTROLLER={controller}", checks["signed-moon-opening"])
        self.assertIn(f"RTO_FIXTURE_ROOT={logs}", checks["signed-moon-opening"])
        self.assertIn(f"RUSTTIER_SPEED_SEQUENCE_FILE={logs / 'moon.trace'}", checks["signed-moon-opening"])
        for name in ("rust-privileged", "rust-veth"):
            self.assertFalse(any(str(arg).startswith("RUSTTIER_SPEED_SEQUENCE_FILE=") for arg in checks[name]))

    def test_filtered_fixture_rejects_zero_tests_and_failed_command(self):
        command = dict(suite["isolated_rust_checks"](Path("/tmp"), "controller"))["rust-veth"]
        runner = command[command.index("bash"):command.index("cargo")]
        for count, status, expected in [(1, 0, True), (0, 0, False), (1, 2, False)]:
            with self.subTest(count=count, status=status):
                stub = f"echo 'test result: ok. {count} passed; 0 failed'; exit {status}"
                result = subprocess.run([*runner, "sh", "-c", stub], stdout=subprocess.PIPE)
                self.assertEqual(result.returncode == 0, expected)


class ManagementListenerProbeTest(unittest.TestCase):
    def test_only_a_refused_connection_confirms_listener_withdrawal(self):
        probe = interop["tcp_listener_refused"]
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            address = listener.getsockname()
            self.assertTrue(probe(*address))
            listener.listen()
            self.assertFalse(probe(*address))

        with mock.patch.object(socket, "create_connection", side_effect=ConnectionResetError):
            self.assertFalse(probe(*address))
        with mock.patch.object(socket, "create_connection", side_effect=TimeoutError):
            self.assertFalse(probe(*address))
