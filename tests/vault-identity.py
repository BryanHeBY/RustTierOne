#!/usr/bin/env python3
"""Exercise the daemon's Vault startup against an isolated KV v1 endpoint."""

import argparse
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, Request, build_opener


PATH = "/v1/secret/rusttier/identity"
TOKEN = "test-vault-token-for-loopback-only"
CONFIG_TOKEN = "sentinel-token-from-the-local-config"
DAEMON = Path("target/debug/rusttier-one").resolve()
CLI = Path("target/debug/rusttier-cli").resolve()
IDTOOL = Path("target/debug/rusttier-idtool").resolve()


class Vault(HTTPServer):
    record = None
    writes = 0
    reject_read = False
    reject_write = False
    discard_write = False
    hold_read = None


class VaultHandler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, status, value=None):
        data = b"" if value is None else json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if data:
            self.wfile.write(data)

    def permitted(self):
        if self.path != PATH:
            self.reply(400)
            return False
        if self.headers.get("X-Vault-Token") != TOKEN:
            self.reply(403)
            return False
        return True

    def do_GET(self):
        if not self.permitted():
            return
        if self.server.hold_read is not None:
            entered, release = self.server.hold_read
            entered.set()
            release.wait(5)
        if self.server.reject_read:
            self.reply(503)
        elif self.server.record is None:
            self.reply(404)
        else:
            self.reply(200, {"data": self.server.record})

    def do_POST(self):
        if not self.permitted():
            return
        if self.server.reject_write:
            self.reply(503)
            return
        record = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if set(record) != {"public", "secret"}:
            self.reply(400)
            return
        if self.server.discard_write:
            self.reply(204)
            return
        self.server.record = record  # KV v1 replaces the complete record.
        self.server.writes += 1
        self.reply(204)


def create_identity(home):
    subprocess.run([IDTOOL, "generate", home / "identity.secret", home / "identity.public"],
                   check=True, capture_output=True)
    return {name: (home / f"identity.{name}").read_text().strip() for name in ("public", "secret")}


def configure(home, port, *, vault_path="unused/path", token=CONFIG_TOKEN):
    (home / "local.conf").write_text(json.dumps({"settings": {"vault": {
        "vaultURL": f"http://127.0.0.1:{port}",
        "vaultToken": token,
        "vaultPath": vault_path,
    }}}))


def cli(home, *args):
    result = subprocess.run([CLI, "-D", home, *args], check=True, capture_output=True, text=True)
    return json.loads(result.stdout)


@contextmanager
def daemon(home, *, failure=None, token=TOKEN, vault_path=PATH.removeprefix("/v1/"), pin_address=True, initialize=False):
    env = {**os.environ, "VAULT_TOKEN": token}
    for name in ("VAULT_ADDR", "VAULT_PATH"):
        env.pop(name, None)
    if token and pin_address:
        env["VAULT_ADDR"] = json.loads((home / "local.conf").read_text())["settings"]["vault"]["vaultURL"]
    if vault_path is not None:
        env["VAULT_PATH"] = vault_path
    env.update(NO_PROXY="127.0.0.1", no_proxy="127.0.0.1")
    with (home / "daemon.log").open("w+") as log:
        initialization = ["--initialize-identity"] if initialize else []
        process = subprocess.Popen([DAEMON, "--headless", *initialization, "--bind", "127.0.0.1", "-p0", home],
                                   stdout=log, stderr=subprocess.STDOUT, env=env)
        try:
            if failure:
                deadline = time.monotonic() + 10
                while process.poll() is None and not (home / "rusttier-one.port").exists():
                    if time.monotonic() >= deadline:
                        raise RuntimeError(f"daemon did not exit with {failure!r}")
                    time.sleep(0.05)
                if process.returncode in (None, 0) or (home / "rusttier-one.port").exists():
                    raise RuntimeError("daemon published readiness despite an unavailable identity")
                log.seek(0)
                if failure not in log.read():
                    raise RuntimeError(f"daemon did not report {failure!r}")
            else:
                deadline = time.monotonic() + 10
                while not (home / "rusttier-one.port").exists():
                    if process.poll() is not None or time.monotonic() >= deadline:
                        log.seek(0)
                        raise RuntimeError(f"daemon did not start: {log.read()}")
                    time.sleep(0.05)
            yield
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    exited = process.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                    raise
                if exited != 0:
                    raise RuntimeError("daemon failed to shut down gracefully")


def assert_identity(home, identity):
    info = cli(home, "--json", "info")
    if info["publicIdentity"] != identity["public"]:
        raise RuntimeError("daemon selected a different identity")


def test(root, vault):
    cancelled = root / "cancelled-startup"
    cancelled.mkdir()
    configure(cancelled, vault.server_port, vault_path=PATH.removeprefix("/v1/"), token=TOKEN)
    entered, release = threading.Event(), threading.Event()
    vault.hold_read = (entered, release)
    env = {**os.environ, "VAULT_TOKEN": "", "VAULT_ADDR": "", "VAULT_PATH": "",
           "NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"}
    with subprocess.Popen([DAEMON, "-d", "--headless", "--bind", "127.0.0.1", "-p0", cancelled],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env) as launcher:
        try:
            if not entered.wait(5):
                raise RuntimeError("the detached daemon did not reach the Vault read")
            children = Path(f"/proc/{launcher.pid}/task/{launcher.pid}/children").read_text().split()
            child, = map(int, children)
            os.kill(child, signal.SIGTERM)
            _, error = launcher.communicate(timeout=3)
            if (launcher.returncode == 0 or b"startup cancelled" not in error
                or vault.writes or (cancelled / "rusttier-one.port").exists()
                or (cancelled / "rusttier-one.pid").exists()):
                raise RuntimeError("cancelled startup reported readiness or registered an identity")
        finally:
            release.set()
            vault.hold_read = None

    home = root / "migrating"
    home.mkdir()
    configure(home, vault.server_port)
    identity = create_identity(home)
    # The original optional client could leave just the public field on KV v1.
    vault.record = {"public": identity["public"]}
    vault.reject_write = True
    with daemon(home):
        assert_identity(home, identity)
        if not (home / "identity.secret").is_file():
            raise RuntimeError("failed migration removed the local key")

    vault.reject_write = False
    vault.discard_write = True
    with daemon(home, failure="Vault did not retain the complete identity"):
        pass
    if not (home / "identity.secret").is_file():
        raise RuntimeError("the daemon removed its local key before a matching Vault readback")

    vault.discard_write = False
    with daemon(home):
        assert_identity(home, identity)
        if vault.record != identity or vault.writes != 1:
            raise RuntimeError(f"Vault did not receive the identity pair in one write (writes: {vault.writes}). "
                               f"Daemon: {(home / 'daemon.log').read_text()}")
        if any((home / f"identity.{name}").exists() for name in identity):
            raise RuntimeError("verified migration retained the local identity files")
        snapshots = (cli(home, "/config"), cli(home, "--json", "info"), cli(home, "--json", "dump"))
        for snapshot in snapshots:
            serialized = json.dumps(snapshot)
            if TOKEN in serialized or CONFIG_TOKEN in serialized or identity["secret"] in serialized:
                raise RuntimeError("management output disclosed Vault credentials")

    configure(home, vault.server_port, token="")
    with daemon(home, failure="Vault address and token are required", token=""):
        pass
    if any((home / f"identity.{name}").exists() for name in identity):
        raise RuntimeError("missing Vault credentials recreated a local identity")
    configure(home, vault.server_port)
    with daemon(home):
        assert_identity(home, identity)
        if vault.writes != 1:
            raise RuntimeError("restart rewrote a complete Vault identity")

    config = home / "local.conf"
    configure(home, vault.server_port, token=TOKEN, vault_path=PATH.removeprefix("/v1/"))
    with daemon(home, token="", vault_path=None):
        port = (home / "rusttier-one.port").read_text().strip()
        auth = (home / "authtoken.secret").read_text().strip()
        opener = build_opener(ProxyHandler({}))

        def update(settings):
            request = Request(f"http://127.0.0.1:{port}/config/settings", method="PUT",
                              headers={"X-ZT1-Auth": auth, "Content-Type": "application/json"},
                              data=json.dumps(settings).encode())
            try:
                with opener.open(request, timeout=5) as response:
                    return response.status
            except HTTPError as error:
                error.close()
                return error.code

        settings = cli(home, "/config")["settings"]
        if "vaultToken" in settings["vault"] or update(settings) != 200:
            raise RuntimeError("the redacted Vault settings could not round-trip through the management API")
        written = config.read_bytes()
        if json.loads(written)["settings"]["vault"].get("vaultToken") != TOKEN:
            raise RuntimeError("the management API dropped the configured Vault token")
        invalid = {"vault": {**settings["vault"], "vaultToken": ""}}
        if update(invalid) != 400 or config.read_bytes() != written:
            raise RuntimeError("the management API persisted incomplete Vault credentials")
        for changed in (f"https://127.0.0.1:{vault.server_port}", f"http://localhost:{vault.server_port}",
                        f"http://127.0.0.1:{vault.server_port % 65535 + 1}"):
            if update({"vault": {**settings["vault"], "vaultURL": changed}}) != 400 or config.read_bytes() != written:
                raise RuntimeError("the management API reused a token across Vault origins")

        changed = f"http://localhost:{vault.server_port}"
        migrated = {**settings["vault"], "vaultURL": changed, "vaultToken": CONFIG_TOKEN}
        if update({"vault": migrated}) != 200 or json.loads(config.read_bytes())["settings"]["vault"] != migrated:
            raise RuntimeError("the management API did not accept an explicit credential for the new Vault origin")
        if update({"vault": {**settings["vault"], "vaultToken": TOKEN}}) != 200:
            raise RuntimeError("the management API could not restore the test Vault configuration")

        invalid = json.loads(written)
        del invalid["settings"]["vault"]["vaultToken"]
        invalid["settings"]["enableMetrics"] = True
        candidate = config.with_suffix(".next")
        candidate.write_text(json.dumps(invalid))
        # A previous rejected PUT can report the same validation error. Only
        # use a fresh diagnostic to synchronize with the asynchronous reload.
        log = home / "daemon.log"
        offset = log.stat().st_size
        candidate.replace(config)
        deadline = time.monotonic() + 5
        while b"Vault address and token are required" not in log.read_bytes()[offset:]:
            if time.monotonic() >= deadline:
                raise RuntimeError("timed out waiting for the Vault credential rejection during file reload")
            time.sleep(0.05)
        if cli(home, "/config")["settings"] != settings:
            raise RuntimeError("file reload published settings alongside an incomplete Vault configuration")
        assert_identity(home, identity)
        candidate.write_text('{"settings":{"vault":{"vaultToken":' + json.dumps(CONFIG_TOKEN) + '}},"settings":{}}')
        candidate.replace(config)
        report_file = home / "diagnostic.txt"
        subprocess.run([CLI, "-D", home, "dump", "--output", report_file], check=True, capture_output=True)
        if CONFIG_TOKEN in json.dumps(cli(home, "--json", "dump")) or CONFIG_TOKEN in report_file.read_text():
            raise RuntimeError("duplicate JSON keys retained a credential in diagnostic output")
        candidate.write_bytes(written)
        candidate.replace(config)

    with daemon(home, token="", vault_path=None):
        assert_identity(home, identity)
    with daemon(home, token=CONFIG_TOKEN, vault_path=None, pin_address=False):
        assert_identity(home, identity)
    vault.reject_read = True
    with daemon(home, failure="Vault identity read returned"):
        pass
    if (home / "identity.secret").exists():
        raise RuntimeError("Vault read failure created an unexpected local key")

    standby = root / "standby"
    standby.mkdir()
    configure(standby, vault.server_port)
    second = create_identity(standby)
    with daemon(standby):
        assert_identity(standby, second)

    vault.reject_read = False
    with daemon(standby, failure="Vault and local identities differ"):
        pass
    if (standby / "identity.secret").read_text().strip() != second["secret"] or vault.record != identity:
        raise RuntimeError("conflicting startup changed either identity")

    new = root / "new-node"
    new.mkdir()
    configure(new, vault.server_port)
    (new / "identity.secret").touch()
    vault.record = None
    with daemon(new, failure="invalid ZeroTier private identity"):
        pass
    (new / "identity.secret").unlink()
    management_token = "preprovisioned-management-token"
    (new / "authtoken.secret").write_text(management_token)
    (new / "authtoken.secret").chmod(0o600)
    (new / "metricstoken.secret").write_text("preprovisioned-metrics-token")
    vault.reject_write = True
    with daemon(new, failure="Vault identity write returned"):
        pass
    registration = new / "identity.vault.registration"
    candidate = json.loads(registration.read_bytes())[1]
    if (new / "identity.secret").exists():
        raise RuntimeError("pending registration exposed an offline startup identity")
    vault.reject_write = False
    vault.reject_read = True
    with daemon(new, failure="Vault identity read returned"):
        pass
    vault.reject_read = False
    with daemon(new):
        if vault.record is None or vault.writes != 2:
            raise RuntimeError("first startup did not create a complete Vault identity")
        if vault.record["secret"] != candidate or registration.exists():
            raise RuntimeError("first startup did not finish its original registration")
        assert_identity(new, vault.record)
        if (new / "authtoken.secret").read_text() != management_token:
            raise RuntimeError("Vault initialization replaced the preprovisioned management token")
    with daemon(new):
        assert_identity(new, vault.record)
        if vault.writes != 2:
            raise RuntimeError("the generated identity changed after restart")

    # Older RustTier releases removed both local key files after migration and
    # left the daemon credentials, but had no public identity pin.
    original = vault.record
    pin = new / "identity.vault.public"
    pin.unlink()
    vault.record = identity
    with daemon(new, failure="state without a saved identity requires"):
        pass
    saved_config = (new / "local.conf").read_bytes()
    (new / "local.conf").unlink()
    with daemon(new, token="", failure="state without a saved identity requires"):
        pass
    (new / "local.conf").write_bytes(saved_config)
    pin.write_text(original["public"] + "\n")
    with daemon(new, failure="Vault record differs from the pinned identity"):
        pass
    vault.record = original
    with daemon(new):
        assert_identity(new, original)
    (new / "local.conf").unlink()
    (new / "identity.secret").write_text(original["secret"])
    with daemon(new, token=""):
        assert_identity(new, original)
        if pin.exists() or not (new / "identity.local").is_file():
            raise RuntimeError("returning to local storage did not retire the Vault pin")

    # The old daemon could remove the private key before it wrote either token.
    interrupted = root / "legacy-before-readiness"
    interrupted.mkdir()
    (interrupted / ".rusttier.lock").touch()
    with daemon(interrupted, token="", failure="state without a saved identity requires"):
        pass
    configure(interrupted, vault.server_port)
    vault.record = None
    with daemon(interrupted, failure="state without a saved identity requires"):
        pass
    if vault.record is not None or (interrupted / "identity.secret").exists():
        raise RuntimeError("ambiguous startup generated a new key")
    with daemon(interrupted, initialize=True):
        assert_identity(interrupted, vault.record)

    local = root / "local-with-preprovisioned-metrics"
    local.mkdir()
    (local / "metricstoken.secret").write_text("preprovisioned-metrics-token")
    with daemon(local, token=""):
        if not (local / "identity.secret").is_file():
            raise RuntimeError("preprovisioned metrics credential prevented local initialization")

    oversized = root / "oversized"
    oversized.mkdir()
    configure(oversized, vault.server_port)
    secret = oversized / "identity.secret"
    public = oversized / "identity.public"
    padded = identity["secret"].encode().ljust(2048, b" ")
    secret.write_bytes(padded)
    public.write_text(identity["public"])
    vault.record = {"public": identity["public"]}
    with daemon(oversized, failure="local private identity is too large"):
        pass
    if secret.read_bytes() != padded or public.read_text() != identity["public"]:
        raise RuntimeError("the oversized identity was changed on disk")
    if vault.record != {"public": identity["public"]} or vault.writes != 3:
        raise RuntimeError("the oversized identity was written to Vault")

    # Match the files the preceding release left after a failed first enrollment.
    legacy = root / "pending-in-previous-release"
    legacy.mkdir()
    candidate = create_identity(legacy)
    (legacy / "identity.public").unlink()
    (legacy / ".rusttier.lock").touch()
    (legacy / "identity.initializing").write_text("initialize\n")
    (legacy / "local.conf").write_text("{}")
    with daemon(legacy, token="", failure="identity source is ambiguous"):
        pass
    configure(legacy, vault.server_port)
    vault.record = None
    vault.reject_write = True
    with daemon(legacy, failure="Vault identity write returned"):
        pass
    vault.reject_read = True
    with daemon(legacy, failure="Vault identity read returned"):
        pass
    if vault.record is not None or (legacy / "identity.vault.public").exists():
        raise RuntimeError("the unconfirmed legacy identity was pinned")
    vault.reject_read = vault.reject_write = False
    with daemon(legacy):
        assert_identity(legacy, candidate)
        if vault.record != candidate or (legacy / "identity.vault.registration").exists():
            raise RuntimeError("the upgrade did not finish the same registration")

    interrupted_local = root / "local-in-previous-release"
    interrupted_local.mkdir()
    original = create_identity(interrupted_local)
    (interrupted_local / ".rusttier.lock").touch()
    (interrupted_local / "identity.initializing").write_text("initialize\n")
    config = interrupted_local / "local.conf"
    config.write_text("{")
    with daemon(interrupted_local, token="", failure="could not read local.conf"):
        pass
    config.write_text("{}")
    with daemon(interrupted_local, token="", failure="identity source is ambiguous"):
        pass
    pin = interrupted_local / "identity.vault.public"
    pin.write_text(candidate["public"])
    with daemon(interrupted_local, token="", failure="matching local key"):
        pass
    if (interrupted_local / "identity.secret").read_text().strip() != original["secret"]:
        raise RuntimeError("a failed local ownership check changed the original private identity")
    pin.write_text(original["public"])
    for _ in range(2):
        with daemon(interrupted_local, token=""):
            assert_identity(interrupted_local, original)
            if pin.exists() or (interrupted_local / "identity.initializing").exists() or not (
                    interrupted_local / "identity.local").exists():
                raise RuntimeError("the verified local identity did not retain local ownership")


@contextmanager
def openbao_server(root, binary):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    base = f"http://127.0.0.1:{port}"
    opener = build_opener(ProxyHandler({}))

    def api(path, value=None):
        request = Request(base + path, data=None if value is None else json.dumps(value).encode(),
                          headers={"Content-Type": "application/json", "X-Vault-Token": TOKEN})
        with opener.open(request, timeout=2) as response:
            body = response.read()
        return json.loads(body) if body else None

    env = {key: value for key, value in os.environ.items() if not key.startswith(("VAULT_", "BAO_"))}
    with (root / "openbao.log").open("w") as log:
        service = subprocess.Popen([binary, "server", "-dev", "-dev-kv-v1", "-dev-no-store-token",
                                    f"-dev-listen-address=127.0.0.1:{port}", f"-dev-root-token-id={TOKEN}"],
                                   stdout=log, stderr=subprocess.STDOUT, env=env)
        try:
            deadline = time.monotonic() + 10
            while True:
                try:
                    api("/v1/sys/health")
                    break
                except URLError as error:
                    if service.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError("OpenBao did not start on isolated loopback") from error
                    time.sleep(0.05)
            yield port, api
        finally:
            if service.poll() is None:
                service.terminate()
                try:
                    service.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    service.kill()
                    service.wait()


def test_openbao(root, binary):
    with openbao_server(root, binary) as (port, api):
        home = root / "kv-v1"
        home.mkdir()
        configure(home, port)
        identity = create_identity(home)
        public_only = {"public": identity["public"]}
        api(PATH, public_only)
        api("/v1/sys/policies/acl/rusttier-read", {
            "policy": 'path "secret/rusttier/identity" { capabilities = ["read"] }',
        })
        reader = api("/v1/auth/token/create", {
            "policies": ["rusttier-read"], "no_default_policy": True, "ttl": "5m",
        })["auth"]["client_token"]
        with daemon(home, token=reader):
            assert_identity(home, identity)
            if not (home / "identity.secret").is_file() or api(PATH)["data"] != public_only:
                raise RuntimeError("a denied OpenBao write did not preserve both copies")
        with daemon(home):
            assert_identity(home, identity)
            if api(PATH)["data"] != identity or any((home / f"identity.{name}").exists() for name in identity):
                raise RuntimeError("the migrated identity was not stored only in OpenBao")
        with daemon(home, token=reader):
            assert_identity(home, identity)

        fresh = root / "cubbyhole"
        fresh.mkdir()
        configure(fresh, port, vault_path="")
        with daemon(fresh, vault_path=None):
            cubbyhole = api("/v1/cubbyhole/zerotier")["data"]
            assert_identity(fresh, cubbyhole)
            if set(cubbyhole) != {"secret", "public"} or (fresh / "identity.secret").exists():
                raise RuntimeError("first startup did not store the complete cubbyhole identity")
        with daemon(fresh, vault_path=None):
            assert_identity(fresh, cubbyhole)
        api("/v1/sys/policies/acl/rusttier-cubbyhole", {
            "policy": 'path "cubbyhole/*" { capabilities = ["create", "read", "update"] }',
        })
        rotated = api("/v1/auth/token/create", {
            "policies": ["rusttier-cubbyhole"], "ttl": "5m",
        })["auth"]["client_token"]
        with daemon(fresh, token=rotated, vault_path=None, failure="Vault identity record is missing for an initialized node"):
            pass
        with daemon(fresh, vault_path=None):
            assert_identity(fresh, cubbyhole)

        api("/v1/sys/mounts/versioned", {"type": "kv", "options": {"version": "2"}})
        api("/v1/versioned/config", {"cas_required": True})
        path = "versioned/data/rusttier"
        homes = [root / "cas-first", root / "cas-second"]
        for home in homes:
            home.mkdir()
            configure(home, port, vault_path=path)
            config = home / "local.conf"
            settings = json.loads(config.read_bytes())
            settings["settings"]["vault"]["vaultKvVersion"] = 2
            config.write_text(json.dumps(settings))

        def claim(home):
            identity = create_identity(home)
            try:
                with daemon(home, vault_path=None):
                    assert_identity(home, identity)
            except RuntimeError as error:
                if "Vault rejected the conditional identity write" not in str(error) and "Vault and local identities differ" not in str(error):
                    raise
                if (home / "identity.secret").read_text().strip() != identity["secret"]:
                    raise RuntimeError("the losing Vault writer lost its local key") from error
                return None
            return identity

        with ThreadPoolExecutor() as pool:
            claimed = [identity for identity in pool.map(claim, homes) if identity is not None]
        remote = api(f"/v1/{path}")["data"]
        if claimed != [remote["data"]] or remote["metadata"]["version"] != 1:
            raise RuntimeError("more than one node overwrote the initially empty Vault KV v2 record")
    print("OpenBao KV v1 migration, cubbyhole identity pinning, and concurrent KV v2 initialization passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openbao", type=Path, help="verify against this OpenBao executable")
    parser.add_argument("--isolated", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if not args.isolated:
        return subprocess.call(["unshare", "-Urn", "sh", "-c",
                                'ip link set lo up && exec "$@"', "vault-test", sys.executable,
                                __file__, "--isolated", *sys.argv[1:]])
    if args.openbao:
        with tempfile.TemporaryDirectory(prefix="rusttier-openbao-") as directory:
            test_openbao(Path(directory), args.openbao.resolve(strict=True))
        return 0
    with tempfile.TemporaryDirectory(prefix="rusttier-vault-") as directory, Vault(("127.0.0.1", 0), VaultHandler) as vault:
        server = threading.Thread(target=vault.serve_forever)
        server.start()
        try:
            test(Path(directory), vault)
        finally:
            vault.shutdown()
            server.join()
    print("Vault migration, restart, local fallback, identity conflict handling, and secret redaction passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
