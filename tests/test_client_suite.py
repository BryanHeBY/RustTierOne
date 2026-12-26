"""Keep the parallel Linux interop jobs equivalent to the full local matrix."""

from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import runpy
import sys
import tempfile
import unittest


suite = runpy.run_path(str(Path(__file__).with_name("client-suite.py")))


class InteropShardsTest(unittest.TestCase):
    def setUp(self):
        self.cases = list(suite["interop_cases"]("stock", "proxy", "nobody", "controller"))

    def test_all_commands_run_once_across_three_shards(self):
        shards = [suite["interop_shard"](self.cases, f"{i}/3") for i in range(1, 4)]
        self.assertEqual([len(shard) for shard in shards], [30, 30, 30])
        self.assertEqual(sorted(self.cases), sorted(case for shard in shards for case in shard))
        for _, command in self.cases:
            self.assertNotIn("--isolated", command)  # each fixture must create its own namespaces

    def test_empty_invalid_or_duplicate_shards_cannot_pass(self):
        for spec in ("", "1", "1/2/3", "0/3", "4/3", "1/91"):
            with self.subTest(spec=spec), self.assertRaises(ValueError):
                suite["interop_shard"](self.cases, spec)
        with self.assertRaises(ValueError):
            suite["interop_shard"](self.cases[:1] * 2, "1/1")

    def test_failed_case_fails_shard_and_preserves_sibling_results(self):
        cases = [("bad", [sys.executable, "-c", "raise SystemExit(9)"]),
                 ("ok", [sys.executable, "-c", "print('finished')"])]
        with tempfile.TemporaryDirectory() as directory, redirect_stdout(StringIO()) as output:
            logs = Path(directory)
            result = suite["run_checks"]([], cases, logs, {"GITHUB_ACTIONS": "true"}, 2)
            self.assertEqual(result, 1)
            self.assertIn("[bad]", output.getvalue())
            self.assertIn("finished", (logs / "ok.log").read_text())
            summary = (logs / "summary.tsv").read_text().splitlines()
            self.assertCountEqual([line.split("\t")[:2] for line in summary[1:]], [["ok", "0"], ["bad", "9"]])
