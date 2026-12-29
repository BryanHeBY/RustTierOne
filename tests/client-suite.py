#!/usr/bin/env python3
"""Run the Linux RustTier client acceptance suite against ZeroTier One 1.16.2."""

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import os
from pathlib import Path
import shlex
from shutil import copyfile
import subprocess
import sys
import tempfile
from time import monotonic


ROOT = Path(__file__).resolve().parent.parent
TARGET = ROOT / "target"
PYTHON = [sys.executable, "-u"]


def loopback(*command):
    return ["unshare", "-Urn", "sh", "-c", 'ip link set lo up && exec "$@"', "rusttier-test", *command]


def isolated_rust_checks(logs, controller):
    # Capture the launcher's namespaces before unshare. Each fixture checks
    # that it has a fresh loopback-only network and its own user namespace.
    outer = [f"RTO_OUTER_{kind.upper()}NS={os.readlink('/proc/self/ns/' + kind)}" for kind in ("net", "user")]
    veth = "real_linux_private_veth"
    moon = "temporary_measurement_real_signed_moon_opening_cut"
    yield "rust-privileged", loopback(
        "env", *outer, "cargo", "test", "--workspace", "--all-features", "--locked", "--",
        "--ignored", "--test-threads=1", "--skip", veth, "--skip", moon,
        "--skip", "system_resolver_applies_and_removes_tap_configuration",
        # The namespace maps only the invoking UID. CI runs the ownership test as real root.
        "--skip", "imported_state_is_accessible_to_the_target_service_account",
    )
    # A renamed test would otherwise produce a successful zero-test result.
    check_one = """ "$@" | awk '{print} /test result: ok[.] 1 passed;/ {passed++} END {exit passed != 1}' """
    yield "rust-veth", loopback(
        "env", *outer, "bash", "-eo", "pipefail", "-c", check_one,
        "rusttier-veth", "cargo", "test", "--locked", "-p", "rusttier-daemon",
        "--lib", veth, "--", "--ignored",
    )
    yield "signed-moon-opening", loopback(
        "env", *outer, f"RTO_FIXTURE_ROOT={logs}", f"RUSTTIER_SPEED_SEQUENCE_FILE={logs / 'moon.trace'}",
        f"RTO_FIXTURE_IDTOOL={TARGET / 'debug/rusttier-idtool'}", f"RTO_FIXTURE_CONTROLLER={controller}",
        "bash", "-eo", "pipefail", "-c", """
for suffix in 1 2 3; do ip addr add "198.18.40.$suffix/32" dev lo; done
test -z "$(ip route show default)"
test -z "$(ip -6 route show default)"
""" + check_one, "rusttier-moon", "cargo", "test", "--locked", "-p", "rusttier",
        "--all-features", "--lib", moon, "--", "--ignored",
    )


def interop_cases(upstream, relay, user, controller):
    base = [*PYTHON, "tests/linux-interop.py", "--upstream", upstream]
    idtool = TARGET / "debug/rusttier-idtool"
    tun = ("--ip-port", TARGET / "debug/examples/tun-client")

    yield "relay-resume", [*base, "--tcp-relay", relay, "--relay-resume"]
    yield "relay", [*base, "--tcp-relay", relay]
    for option in ("bonding-quality", "bonding-loss", "multicore", "nat-rendezvous",
                   "secondary-recovery", "daemon-lifecycle", "bonding", "bonding-custom", "bonding-reload",
                   "bonding-ip-preference"):
        yield option, [*base, f"--{option}"]
    yield "daemon-user", [*base, "--daemon-user", user]
    yield "legacy-tun", ["sh", "tests/linux-legacy-tun.sh", "--upstream", upstream]
    yield "underlay-addresses", [*base, "--underlay-addresses", "--underlay-family", "6"]
    yield "bonding-6", [*base, "--bonding", "--underlay-family", "6"]
    for option in ("bonding-quality", "bonding-loss", "bonding-custom", "bonding-reload"):
        yield f"{option}-6", [*base, f"--{option}", "--underlay-family", "6"]
    for family in ("4", "6"):
        suffix = "" if family == "4" else "-6"
        for policy in ("broadcast", "balance-rr", "balance-xor", "balance-aware"):
            yield f"bonding-{policy}{suffix}", [*base, "--bonding-policy", policy, "--underlay-family", family]
    for protocol in ("nat-pmp", "upnp", "upnp-permanent"):
        yield f"port-mapping-{protocol}", [*base, "--port-mapping", protocol]
    for family in ("4", "6"):
        underlay = [*base, "--underlay-family", family]
        suffix = "" if family == "4" else "-6"
        for option in ("sso-controller", "private-controller", "managed-route-updates", "dns-controller",
                       "bridge-controller", "oidc-controller"):
            yield f"{option}{suffix}", [*underlay, f"--{option}", controller]

        live = [*underlay, *tun, "--ip-port-controller", controller]
        yield f"tun-live{suffix}", live
        yield f"tun-live-host{suffix}", [*live, "--host-addresses"]
        yield f"tun-live-host-offload{suffix}", [*live, "--host-addresses", "--ip-port-offload"]

    for family in ("4", "6"):
        underlay = [*base, "--underlay-family", family]
        yield f"baseline-{family}", [*underlay, "--rusttier-idtool", idtool]
        yield f"planet-updates-{family}", [*underlay, "--planet-updates", "--rusttier-idtool", idtool]
        for option in ("exit-node", "path-policy", "physical-paths", "diagnostics", "state-migration",
                       "cli-compat", "adhoc", "config-api", "local-reload", "underlay-reconnect",
                       "management-api", "web-app", "metrics", "sso-template", "managed-scope"):
            yield f"{option}-{family}", [*underlay, f"--{option}"]
        for name, extra in (
            ("tun", ()),
            ("tun-host", ("--host-addresses",)),
            ("tun-offload", ("--ip-port-offload",)),
            ("tun-exit", ("--exit-node",)),
        ):
            yield f"{name}-{family}", [*underlay, *tun, *extra]


def interop_shard(cases, spec):
    """Round-robin the same ordered case list used by the full local suite."""
    cases = list(cases)
    if len({name for name, _ in cases}) != len(cases):
        raise ValueError("duplicate interop case name would overwrite test evidence")
    try:
        index, total = map(int, spec.split("/"))
    except ValueError as error:
        raise ValueError("--interop-shard must be INDEX/TOTAL, e.g. 1/3") from error
    if not 1 <= index <= total <= len(cases):
        raise ValueError(f"--interop-shard requires 1 <= INDEX <= TOTAL <= {len(cases)}")
    return cases[index - 1::total]


def run_case(name, command, logs, env):
    command = list(map(str, command))
    start = monotonic()
    with (logs / f"{name}.log").open("w", encoding="utf-8") as log:
        print(shlex.join(command), end="\n\n", file=log, flush=True)
        try:
            status = subprocess.run(command, cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT).returncode
        except OSError as error:
            print(error, file=log)
            status = 1
    return name, status, monotonic() - start


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", required=True, type=Path, help="SSO-enabled ZeroTier One 1.16.2 executable")
    parser.add_argument("--source-archive", required=True, type=Path, help="pinned upstream source archive")
    parser.add_argument("--tcp-proxy", required=True, type=Path, help="TCP proxy built from the pinned upstream source")
    parser.add_argument("--daemon-user", required=True, help="an existing non-root account for the credential test")
    parser.add_argument("--interop-shard", metavar="INDEX/TOTAL",
                        help="only run this one-based slice of the interop matrix using prebuilt binaries")
    parser.add_argument("--controller", type=Path, help="prebuilt private controller for --interop-shard")
    parser.add_argument("--openbao", type=Path, help="also run the Vault identity test against this OpenBao executable")
    parser.add_argument("--jobs", type=int, default=4, help="number of test cases to run concurrently")
    parser.add_argument("--offline", action="store_true", help="use the local Cargo cache")
    parser.add_argument("--logs", type=Path, default=TARGET / "client-suite",
                        help="directory in which a new log directory is created per run")
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error("--jobs must be at least 1")
    for path in (args.upstream, args.source_archive, args.tcp_proxy):
        if not path.is_file():
            parser.error(f"file does not exist: {path}")
    if args.openbao is not None and not args.openbao.is_file():
        parser.error(f"file does not exist: {args.openbao}")
    if bool(args.controller) != (args.interop_shard is not None):
        parser.error("--controller and --interop-shard must be provided together")
    if args.controller and args.openbao:
        parser.error("--openbao is only available in the full suite")

    args.logs.mkdir(parents=True, exist_ok=True)
    logs = Path(tempfile.mkdtemp(prefix="run-", dir=args.logs.resolve()))
    print(f"Test logs: {logs}", flush=True)
    env = {**os.environ, "CARGO_TARGET_DIR": str(TARGET)}
    if args.offline:
        env["CARGO_NET_OFFLINE"] = "true"
    if args.controller:
        for binary in (args.controller, args.upstream, args.tcp_proxy, TARGET / "debug/rusttier-one",
                       TARGET / "debug/rusttier-cli", TARGET / "debug/rusttier-idtool",
                       TARGET / "debug/examples/tun-client"):
            if not binary.is_file() or not os.access(binary, os.X_OK):
                parser.error(f"missing or non-executable fixture: {binary}")
        cases = interop_cases(args.upstream.resolve(), args.tcp_proxy.resolve(),
                              args.daemon_user, args.controller.resolve())
        try:
            checks = interop_shard(cases, args.interop_shard)
        except ValueError as error:
            parser.error(str(error))
        if any(name == "multicore" for name, _ in checks) and len(os.sched_getaffinity(0)) < 3:
            parser.error("multicore requires at least three available CPUs to exercise two TAP queues")
        print(f"Interop shard {args.interop_shard}: {len(checks)} cases, {args.jobs} workers", flush=True)
        return run_checks([], checks, logs, env, args.jobs)

    controller = logs / "test-controller"
    setup = [
        ("build", ["cargo", "build", "--workspace", "--bins", "--examples", "--locked"]),
        ("controller-build", ["sh", "tests/build-sso-controller.sh", controller]),
    ]
    checks = [
        ("format", ["cargo", "fmt", "--all", "--", "--check"]),
        ("rust-tests", ["cargo", "test", "--workspace", "--all-features", "--locked"]),
        ("rustdoc", ["env", "RUSTDOCFLAGS=-D warnings", "cargo", "doc", "--workspace",
                     "--all-features", "--no-deps", "--locked"]),
        *isolated_rust_checks(logs, controller),
        ("clippy", ["cargo", "clippy", "--workspace", "--all-targets", "--all-features", "--locked", "--", "-D", "warnings"]),
        ("upstream-selftest", loopback("sh", "tests/upstream-selftest.sh", args.source_archive.resolve())),
        ("idtool", [*PYTHON, "tests/idtool-interop.py", "--upstream", args.upstream.resolve()]),
        ("split-dns", ["sh", "tests/linux-dns.sh"]),
        ("vault-identity", [*PYTHON, "tests/vault-identity.py"]),
    ]
    if args.openbao is not None:
        checks.append(("vault-openbao", [*PYTHON, "tests/vault-identity.py", "--openbao", args.openbao.resolve()]))
    checks.extend(interop_cases(args.upstream.resolve(), args.tcp_proxy.resolve(), args.daemon_user, controller))
    return run_checks(setup, checks, logs, env, args.jobs)


def run_checks(setup, checks, logs, env, jobs):
    with (logs / "summary.tsv").open("w", encoding="utf-8") as summary:
        print("case\texit_status\tseconds", file=summary, flush=True)

        def report(result):
            name, status, elapsed = result
            outcome = "PASS" if status == 0 else f"FAIL ({status})"
            print(f"{name:<28} {outcome:<12} {elapsed:7.1f}s", flush=True)
            print(f"{name}\t{status}\t{elapsed:.1f}", file=summary, flush=True)
            if status:
                path = logs / f"{name}.log"
                print(f"See {path}", flush=True)
                if env.get("GITHUB_ACTIONS") == "true":
                    failed = logs / "failed"
                    failed.mkdir(exist_ok=True)
                    copyfile(path, failed / path.name)
                    with path.open("rb") as output:
                        output.seek(max(0, path.stat().st_size - 4096))
                        for line in output.read().decode(errors="replace").splitlines()[-20:]:
                            print(f"[{name}] {line}", flush=True)
            return status == 0

        for name, command in setup:
            if not report(run_case(name, command, logs, env)):
                return 1
        with ThreadPoolExecutor(max_workers=jobs) as pool:
            pending = [pool.submit(run_case, name, command, logs, env) for name, command in checks]
            passed = sum(report(future.result()) for future in as_completed(pending))
    print(f"{passed}/{len(checks)} checks passed", flush=True)
    return int(passed != len(checks))


if __name__ == "__main__":
    sys.exit(main())
