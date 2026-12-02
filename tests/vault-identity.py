#!/usr/bin/env python3
"""Exercise the daemon's Vault startup against an isolated KV v1 endpoint."""

import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path


PATH = "/v1/secret/rusttier/identity"
TOKEN = "test-vault-token-for-loopback-only"
CONFIG_TOKEN = "sentinel-token-from-the-local-config"
DAEMON = Path("target/debug/rusttierd").resolve()
CLI = Path("target/debug/rusttierctl").resolve()
IDTOOL = Path("target/debug/rusttier-idtool").resolve()


class Vault(HTTPServer):
    record = None
    writes = 0
    reject_read = False
    reject_write = False
    discard_write = False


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


def configure(home, vault):
    (home / "local.conf").write_text(json.dumps({"settings": {"vault": {
        "vaultURL": f"http://127.0.0.1:{vault.server_port}",
        "vaultToken": CONFIG_TOKEN,
        "vaultPath": "unused/path",
    }}}))


def cli(home, *args):
    result = subprocess.run([CLI, "-D", home, *args], check=True, capture_output=True, text=True)
    return json.loads(result.stdout)


@contextmanager
def daemon(home, *, failure=None):
    env = {**os.environ, "VAULT_TOKEN": TOKEN, "VAULT_PATH": PATH.removeprefix("/v1/")}
    env.pop("VAULT_ADDR", None)
    env.update(NO_PROXY="127.0.0.1", no_proxy="127.0.0.1")
    with (home / "daemon.log").open("w+") as log:
        process = subprocess.Popen([DAEMON, "--headless", "--bind", "127.0.0.1", "-p0", home],
                                   stdout=log, stderr=subprocess.STDOUT, env=env)
        try:
            if failure:
                if process.wait(timeout=10) == 0 or (home / "zerotier-one.port").exists():
                    raise RuntimeError("daemon published readiness despite an unavailable identity")
                log.seek(0)
                if failure not in log.read():
                    raise RuntimeError(f"daemon did not report {failure!r}")
            else:
                deadline = time.monotonic() + 10
                while not (home / "zerotier-one.port").exists():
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
    home = root / "migrating"
    home.mkdir()
    configure(home, vault)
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

    with daemon(home):
        assert_identity(home, identity)
        if vault.writes != 1:
            raise RuntimeError("restart rewrote a complete Vault identity")
    vault.reject_read = True
    with daemon(home, failure="Vault identity read returned"):
        pass
    if (home / "identity.secret").exists():
        raise RuntimeError("Vault read failure created an unexpected local key")

    standby = root / "standby"
    standby.mkdir()
    configure(standby, vault)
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
    configure(new, vault)
    (new / "identity.secret").touch()
    vault.record = None
    with daemon(new):
        if vault.record is None or vault.writes != 2:
            raise RuntimeError("first startup did not create a complete Vault identity")
        assert_identity(new, vault.record)
    with daemon(new):
        assert_identity(new, vault.record)
        if vault.writes != 2:
            raise RuntimeError("the generated identity changed after restart")


def main():
    if len(sys.argv) == 1:
        return subprocess.call(["unshare", "-Urn", "sh", "-c",
                                'ip link set lo up && exec "$@"', "vault-test", sys.executable,
                                __file__, "--isolated"])
    if sys.argv[1:] != ["--isolated"]:
        return 2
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
