#!/usr/bin/env python3
"""Check native formatting and analyze the Linux core, C ABI, and test fixtures."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from functools import cache
import io
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile
import tarfile


ROOT = Path(__file__).resolve().parent.parent
VENDOR = Path("crates/rusttier-sys/vendor/zerotier-one")
VENDOR_IMPORT_PATH = Path("vendor/zerotier-one")
VENDOR_IMPORT = "dde240902d663d0dc1d240604875e621683c85e2"
CXX = {".cc", ".cpp", ".cxx"}
SOURCES = {".c", *CXX}
NATIVE = SOURCES | {".h", ".hh", ".hpp", ".hxx"}
ADDED_RANGE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", re.MULTILINE)
WARNING = re.compile(r"^(.+?):(\d+):\d+: warning: .* \[([^\]]+)\]$", re.MULTILINE)


def tool(variable, default):
    """Use an explicit override, then prefer the documented LLVM major."""
    if name := os.environ.get(variable):
        return name
    return shutil.which(f"{default}-23") or shutil.which(f"{default}-20") or default


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT)


def tracked_paths(*args):
    return [Path(os.fsdecode(path)) for path in git(*args).split(b"\0") if path]


def vendor_ranges(path, baseline):
    source = ROOT / path
    original = baseline / path.relative_to(VENDOR)
    if original.is_file():
        if original.read_bytes() == source.read_bytes():
            return
    else:
        original = Path(os.devnull)
    result = subprocess.run(
        ["git", "diff", "--no-index", "--no-ext-diff", "--no-textconv", "-U0", "--", original, source],
        cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace",
    )
    if result.returncode not in (0, 1):
        result.check_returncode()
    for first, count in ADDED_RANGE.findall(result.stdout):
        start = int(first)
        length = int(count or 1)
        if length:
            yield f"--lines={start}:{start + length - 1}"


def check_format(fix):
    formatter = tool("CLANG_FORMAT", "clang-format")
    flags = ["-i"] if fix else ["--dry-run", "--Werror"]
    owned = tracked_paths(
        "ls-files", "--cached", "--others", "--exclude-standard", "-z", "--", "crates", "examples", "packaging", "tests",
    )
    success = True
    for path in sorted(set(owned)):
        if path.suffix in NATIVE and not path.is_relative_to(VENDOR) and (ROOT / path).is_file():
            result = subprocess.run([formatter, *flags, path], cwd=ROOT)
            success &= result.returncode == 0

    # The pinned import is a baseline for RustTier's changes to vendored code.
    # Deletions and untouched upstream lines do not need to be reformatted.
    snapshot = tracked_paths(
        "ls-files", "--cached", "--others", "--exclude-standard", "-z", "--",
        VENDOR, f":(exclude){VENDOR}/ext/**",
    )
    with tempfile.TemporaryDirectory(prefix="rusttier-vendor-import-") as directory:
        archive = git("archive", "--format=tar", VENDOR_IMPORT, "--", VENDOR_IMPORT_PATH)
        with tarfile.open(fileobj=io.BytesIO(archive)) as contents:
            contents.extractall(directory, filter="data")
        baseline = Path(directory) / VENDOR_IMPORT_PATH
        for path in sorted(set(snapshot)):
            if path.suffix in NATIVE and (ROOT / path).is_file() and (ranges := list(vendor_ranges(path, baseline))):
                result = subprocess.run([formatter, *flags, *ranges, path], cwd=ROOT)
                success &= result.returncode == 0
    return success


def core_commands():
    """Read the commands from the same core make target used by Cargo."""
    cc = tool("CLANG", "clang")
    cxx = tool("CLANGXX", "clang++")
    directory = ROOT / VENDOR
    output = subprocess.check_output(
        ["make", "-snB", "ZT_NONFREE=0", "ZT_CONTROLLER=0", f"CC={cc}", f"CXX={cxx}", "core"],
        cwd=directory,
        text=True,
    )
    entries = []
    for line in output.splitlines():
        args = shlex.split(line)
        if args and args[0] in (cc, cxx) and "-c" in args:
            path = Path(args[-1])
            if path.suffix in SOURCES:
                entries.append({"directory": str(directory), "file": str(directory / path), "arguments": args})
    if not entries:
        raise ValueError("the native make dry-run produced no C or C++ compilation commands")
    return entries


def compilation_database():
    entries = core_commands()
    core = ROOT / VENDOR
    for path, language, flags in [
        ("crates/rusttier-sys/wrapper.h", "c", ["-std=c17", "-I", str(core / "include")]),
        ("tests/c-abi.c", "c", ["-std=c17", "-pthread", "-I", str(ROOT / "crates/rusttier-ffi/include")]),
        ("tests/c-runtime.c", "c", ["-std=c17", "-pthread", "-I", str(ROOT / "crates/rusttier-ffi/include")]),
        ("tests/sso-controller.cpp", "c++", ["-std=c++17", "-I", str(core), "-isystem", str(core / "ext")]),
    ]:
        compiler = tool("CLANG", "clang") if language == "c" else tool("CLANGXX", "clang++")
        source = str(ROOT / path)
        args = [compiler, "-x", language, *flags, "-fsyntax-only", source]
        entries.append({"directory": str(ROOT), "file": source, "arguments": args})

    # The local C++ fixture shares internal types with the native core. Keep its
    # compile flags in sync with the core, then re-enable the test assertions.
    node = next(entry for entry in entries if Path(entry["file"]) == core / "node/Node.cpp")
    args = node["arguments"]
    source = str(ROOT / "tests/native-node.cpp")
    args = [*args[:args.index("-c")], "-I", str(core), "-UNDEBUG", "-fsyntax-only", source]
    entries.append({"directory": str(core), "file": source, "arguments": args})
    return entries


@cache
def source_lines(path):
    return path.read_text(encoding="utf-8", errors="replace").splitlines()


def warning_key(directory, file, line, check):
    path = (Path(directory) / file).resolve()
    if not path.is_relative_to(ROOT / VENDOR) or not path.is_file():
        return None
    lines = source_lines(path)
    # Match nearby source rather than a line number so unrelated edits can
    # shift the warning without broadening which diagnostics are accepted.
    index = int(line) - 1
    context = tuple(text.strip() for text in lines[max(0, index - 2):index + 1])
    return (str(path.relative_to(ROOT / VENDOR)), check, context)


def check_lint(jobs):
    analyzer = tool("CLANG_TIDY", "clang-tidy")
    entries = compilation_database()
    baseline = {
        (item["file"], item["check"], tuple(item["context"]))
        for item in json.loads((ROOT / "tests/native-lint-baseline.json").read_text(encoding="utf-8"))
    }
    with tempfile.TemporaryDirectory(prefix="rusttier-native-") as temp:
        (Path(temp) / "compile_commands.json").write_text(json.dumps(entries), encoding="utf-8")

        def analyze(entry):
            # Compiler warnings are handled by the native builds. Tidy gates the
            # selected semantic checks and still reports compiler errors.
            return subprocess.run(
                [analyzer, "-p", temp, "--quiet", "--extra-arg=-Wno-everything", entry["file"]],
                cwd=ROOT,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )

        print(f"Analyzing {len(entries)} native translation units with {analyzer}", flush=True)
        success = True
        known = set()
        with ThreadPoolExecutor(max_workers=jobs) as workers:
            for entry, result in zip(entries, workers.map(analyze, entries)):
                warnings = {
                    warning_key(entry["directory"], file, line, check)
                    for file, line, check in WARNING.findall(result.stdout)
                }
                known.update(warnings & baseline)
                if result.returncode != 0 or warnings - baseline:
                    print(result.stdout, end="")
                    success = False
        for path, check, context in sorted(known):
            print(f"Existing native diagnostic: {VENDOR / path} [{check}] {context[-1]}")
        return success


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--format-only", action="store_true")
    mode.add_argument("--lint-only", action="store_true")
    mode.add_argument("--fix-format", action="store_true")
    parser.add_argument("--jobs", type=int, default=min(os.cpu_count() or 1, 4))
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    success = True
    if not args.lint_only:
        success = check_format(args.fix_format)
    if not (args.format_only or args.fix_format):
        success &= check_lint(args.jobs)
    return 0 if success else 1


if __name__ == "__main__":
    raise SystemExit(main())
