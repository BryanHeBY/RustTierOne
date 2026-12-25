#!/usr/bin/env python3
"""Verify Kotlin external JNI declarations match exported symbols in libRustTierOneJNI.so."""

import argparse
import os
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SDK_SRC = ROOT / "apps/android/sdk/src/main/java"
STANDALONE_SRC = ROOT / "apps/android/app/src/standard/java"

HOSTED_CLASSES = ("RustTierHostedNative", "RustTierServiceForwardingNative")
STANDALONE_CLASSES = ("NativeVpn",)
FORBIDDEN_PATTERNS = (
    re.compile(r"FixtureDns", re.IGNORECASE),
    re.compile(r"rto_private_"),
    re.compile(r"adbd_stopped"),
)


def strip_kotlin_comments(source: str) -> str:
    """Remove // and /* */ comments while preserving string literals."""
    result: list[str] = []
    i = 0
    n = len(source)
    in_string = False
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if in_string:
            result.append(ch)
            if ch == "\\" and i + 1 < n:
                result.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            result.append(ch)
            i += 1
        elif ch == "/" and nxt == "/":
            i = source.find("\n", i + 2)
            if i == -1:
                break
        elif ch == "/" and nxt == "*":
            end = source.find("*/", i + 2)
            if end == -1:
                break
            i = end + 2
        else:
            result.append(ch)
            i += 1
    return "".join(result)


def jni_escape(identifier: str) -> str:
    """Escape a Kotlin/Java identifier fragment for JNI symbol lookup."""
    return identifier.replace("_", "_1").replace("$", "_00024")


def jni_symbol(package: str, class_name: str, method: str) -> str:
    """Build the short JNI exported function name."""
    pkg = "_".join(jni_escape(part) for part in package.split("."))
    return f"Java_{pkg}_{jni_escape(class_name)}_{jni_escape(method)}"


def parse_external_methods(source: str) -> dict[str, set[str]]:
    """Return {class_name: {jni_symbol, ...}} for all external fun declarations."""
    cleaned = strip_kotlin_comments(source)
    pkg_match = re.search(r"^\s*package\s+([A-Za-z0-9_.]+)", cleaned, re.MULTILINE)
    if not pkg_match:
        return {}
    package = pkg_match.group(1)

    token_re = re.compile(
        r"\b(?:object|class)\s+([A-Za-z_][A-Za-z0-9_]*)\b"
        r"|\bexternal\s+fun\s+([A-Za-z_][A-Za-z0-9_]*)\s*\("
        r"|[{}]"
    )
    depth = 0
    scope_stack: list[tuple[int, str]] = []
    pending_class: str | None = None
    found: dict[str, set[str]] = {}

    for match in token_re.finditer(cleaned):
        token = match.group(0)
        cls_name = match.group(1)
        fn_name = match.group(2)
        if cls_name:
            pending_class = cls_name
        elif token == "{":
            depth += 1
            if pending_class is not None:
                scope_stack.append((depth, pending_class))
                pending_class = None
        elif token == "}":
            while scope_stack and scope_stack[-1][0] >= depth:
                scope_stack.pop()
            depth = max(0, depth - 1)
            pending_class = None
        elif fn_name and scope_stack:
            owner = scope_stack[-1][1]
            found.setdefault(owner, set()).add(jni_symbol(package, owner, fn_name))
            pending_class = None
    return found


def collect_declared_symbols(root: Path) -> dict[str, set[str]]:
    """Collect external JNI declarations from all Kotlin files under root."""
    declared: dict[str, set[str]] = {}
    for kt_file in sorted(root.rglob("*.kt")):
        for cls_name, symbols in parse_external_methods(kt_file.read_text(encoding="utf-8")).items():
            declared.setdefault(cls_name, set()).update(symbols)
    return declared


def parse_readelf_dyn_syms(output: str) -> set[str]:
    """Extract defined GLOBAL/WEAK FUNC symbol names from readelf --wide --dyn-syms output."""
    symbols: set[str] = set()
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 8 or not parts[0].endswith(":"):
            continue
        sym_type, bind, ndx, name = parts[3], parts[4], parts[6], parts[7]
        if sym_type == "FUNC" and bind in {"GLOBAL", "WEAK"} and ndx != "UND":
            symbols.add(name.split("@", 1)[0])
    return symbols


def read_exported_symbols(library: Path) -> set[str]:
    """Run readelf on library and return its exported function symbol names."""
    readelf = os.environ.get("READELF", "readelf")
    output = subprocess.check_output(
        [readelf, "--wide", "--dyn-syms", str(library)],
        text=True,
    )
    return parse_readelf_dyn_syms(output)


def verify_symbols(
    exported: set[str],
    declared: dict[str, set[str]],
    mode: str,
) -> list[str]:
    """Verify exported JNI symbols against Kotlin declarations for the requested mode."""
    errors: list[str] = []
    standalone_expected = set().union(*(declared.get(name, set()) for name in STANDALONE_CLASSES))
    hosted_expected = set().union(*(declared.get(name, set()) for name in HOSTED_CLASSES))

    if not standalone_expected:
        errors.append("no standalone NativeVpn external fun declarations found")
    if not hosted_expected:
        errors.append("no hosted external fun declarations found")

    forbidden = sorted(
        sym for sym in exported if any(pattern.search(sym) for pattern in FORBIDDEN_PATTERNS)
    )
    if forbidden:
        errors.append(f"forbidden legacy symbols exported: {', '.join(forbidden)}")

    missing_standalone = sorted(standalone_expected - exported)
    if missing_standalone:
        errors.append(f"missing standalone JNI symbols: {', '.join(missing_standalone)}")

    hosted_prefixes = tuple(f"_{cls}_" for cls in HOSTED_CLASSES)
    exported_hosted = {
        sym for sym in exported if sym.startswith("Java_") and any(p in sym for p in hosted_prefixes)
    }

    if mode == "hosted":
        missing_hosted = sorted(hosted_expected - exported)
        if missing_hosted:
            errors.append(f"missing hosted JNI symbols: {', '.join(missing_hosted)}")
        extra_hosted = sorted(exported_hosted - hosted_expected)
        if extra_hosted:
            errors.append(f"undeclared hosted JNI symbols exported: {', '.join(extra_hosted)}")
    elif mode == "standalone":
        if exported_hosted:
            errors.append(
                f"standalone library unexpectedly exports hosted JNI symbols: {', '.join(sorted(exported_hosted))}"
            )
    else:
        raise ValueError(f"unsupported mode: {mode}")

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("library", type=Path)
    parser.add_argument("--mode", choices=("hosted", "standalone"), required=True)
    parser.add_argument("--sdk-src", type=Path, default=SDK_SRC)
    parser.add_argument("--standalone-src", type=Path, default=STANDALONE_SRC)
    args = parser.parse_args()

    declared = collect_declared_symbols(args.standalone_src)
    for cls_name, symbols in collect_declared_symbols(args.sdk_src).items():
        declared.setdefault(cls_name, set()).update(symbols)

    exported = read_exported_symbols(args.library)
    errors = verify_symbols(exported, declared, args.mode)
    if errors:
        for error in errors:
            print(f"ERROR: {error}")
        return 1

    standalone_count = sum(len(declared.get(name, set())) for name in STANDALONE_CLASSES)
    if args.mode == "hosted":
        hosted_count = sum(len(declared.get(name, set())) for name in HOSTED_CLASSES)
        print(
            f"{args.library}: hosted JNI OK ({hosted_count} hosted + {standalone_count} standalone symbols verified)"
        )
    else:
        print(f"{args.library}: standalone JNI OK ({standalone_count} standalone symbols verified)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
