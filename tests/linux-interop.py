#!/usr/bin/env python3
"""Exercise RustTierOne and ZeroTier One 1.16.2 in private Linux network namespaces."""

import argparse
from contextlib import ExitStack, closing, contextmanager
import http.client
import ipaddress
from itertools import groupby
import json
import os
from pathlib import Path
import pwd
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time


PORT = "9993"
RUSTTIER_PID_FILE = "rusttier-one.pid"
RUSTTIER_PORT_FILE = "rusttier-one.port"
ZEROTIER_PID_FILE = "zerotier-one.pid"
ZEROTIER_PORT_FILE = "zerotier-one.port"
UPSTREAM_VERSION = "1.16.2"
BOND_POLICY_CASES = ("broadcast", "balance-rr", "balance-xor", "balance-aware")
TRUSTED_PATH_ID = 0xFEDCBA9876543210
BOND_TEST_PAYLOAD = """
import random

PAYLOAD_BASE = 384

def payload(phase, sequence):
    marker = phase.to_bytes(1, 'big') + sequence.to_bytes(2, 'big')
    return marker + random.Random(marker).randbytes(PAYLOAD_BASE + sequence - len(marker))
"""

BOND_UDP_SERVER = BOND_TEST_PAYLOAD + """
import socket
import sys

address, count, phases = sys.argv[1:]
count = int(count)
family = socket.AF_INET6 if ':' in address else socket.AF_INET
with socket.socket(family, socket.SOCK_DGRAM) as server:
    server.bind((address, 0))
    server.settimeout(75)
    print(server.getsockname()[1], flush=True)
    for phase in range(int(phases)):
        received = set()
        while len(received) < count:
            data, _ = server.recvfrom(2048)
            seq = int.from_bytes(data[1:3], 'big')
            if len(data) < 3 or seq >= count or data[0] < phase:
                continue
            if data != payload(phase, seq):
                raise SystemExit(f'corrupted test packet {seq} in phase {phase}')
            received.add(seq)
        print(phase, flush=True)
"""

BOND_UDP_CLIENT = BOND_TEST_PAYLOAD + """
import socket
import sys
import time

address, port, flows, per_flow, phase, base = sys.argv[1:]
port, flows, per_flow, phase = map(int, (port, flows, per_flow, phase))
family = socket.AF_INET6 if ':' in address else socket.AF_INET
wildcard = '::' if family == socket.AF_INET6 else '0.0.0.0'
for flow in range(flows):
    with socket.socket(family, socket.SOCK_DGRAM) as sender:
        sender.bind((wildcard, int(base) + flow))
        for seq in range(flow * per_flow, (flow + 1) * per_flow):
            sender.sendto(payload(phase, seq), (address, port))
            time.sleep(0.001)
"""

BOND_WIRE_CAPTURE = BOND_TEST_PAYLOAD + """
import ipaddress
import json
import socket
import struct
import sys
import time

peer, port, count, duplicate, paths_json, overlay = sys.argv[1:]
peer = bytes.fromhex(peer)
port, count, duplicate = int(port), int(count), bool(int(duplicate))
paths = {interface: ipaddress.ip_address(ip) for interface, ip in json.loads(paths_json).items()}
expected = count * (len(paths) if duplicate else 1)
# Unfragmented FRAME overhead includes the ZeroTier packet header (28),
# the network ID and EtherType (10), and the inner IP and UDP headers.
frame_overhead = 28 + 10 + (40 if ':' in overlay else 20) + 8
seen = set()
observed = []
with socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3)) as capture:
    deadline = time.monotonic() + 20
    print('ready', flush=True)
    while len(seen) < expected:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        capture.settimeout(remaining)
        try:
            packet, address = capture.recvfrom(65535)
        except TimeoutError:
            break
        interface, protocol, direction = address[:3]
        if direction != socket.PACKET_OUTGOING or interface not in paths:
            continue
        remote = paths[interface]
        if (remote.version == 4 and protocol == 0x800 and len(packet) >= 20
                and packet[9] == socket.IPPROTO_UDP and packet[16:20] == remote.packed):
            udp = (packet[0] & 15) * 4
        elif (remote.version == 6 and protocol == 0x86dd and len(packet) >= 40
                and packet[6] == socket.IPPROTO_UDP and packet[24:40] == remote.packed):
            udp = 40
        else:
            continue
        if len(packet) < udp + 8:
            continue
        destination, length = struct.unpack_from('!HH', packet, udp + 2)
        zt = udp + 8
        # The test payloads have unique sizes.
        seq = length - 8 - frame_overhead - PAYLOAD_BASE
        if destination == port and packet[zt+8:zt+13] == peer and 0 <= seq < count:
            seen.add((interface, seq))
            observed.append((interface, seq, packet[zt:zt+8].hex()))
    print(json.dumps(observed), flush=True)
"""

TCP_SERVER = """
import socket
import sys

address, port, *expected_peer = sys.argv[1:]
family = socket.AF_INET6 if ':' in address else socket.AF_INET
with socket.create_server((address, int(port)), family=family) as server:
    server.settimeout(8)
    print(server.getsockname()[1], flush=True)
    connection, _ = server.accept()
    with connection:
        connection.settimeout(8)
        if expected_peer and connection.getpeername()[0] != expected_peer[0]:
            raise SystemExit('unexpected TCP source address')
        with connection.makefile('rb') as stream:
            connection.sendall(stream.read())
"""

TCP_CLIENT = """
import os
import socket
import sys

payload = os.urandom(128 * 1024)
with socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=8) as connection:
    connection.sendall(payload)
    connection.shutdown(socket.SHUT_WR)
    with connection.makefile('rb') as stream:
        if stream.read() != payload:
            raise SystemExit('TCP payload differed after the round trip')
"""

WIRE_MTU_CAPTURE = """
import ipaddress
import socket
import struct
import sys

interface, remote, port, mtu = sys.argv[1:]
remote = ipaddress.ip_address(remote).packed
with socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3)) as capture:
    capture.bind((interface, 3))
    capture.settimeout(8)
    print('ready', flush=True)
    while True:
        packet, address = capture.recvfrom(65535)
        if address[2] != socket.PACKET_OUTGOING:
            continue
        if address[1] == 0x800 and packet[9] == socket.IPPROTO_UDP and packet[16:20] == remote:
            udp = (packet[0] & 15) * 4
        elif address[1] == 0x86dd and packet[6] == socket.IPPROTO_UDP and packet[24:40] == remote:
            udp = 40
        else:
            continue
        destination, length = struct.unpack_from('!HH', packet, udp + 2)
        if destination == int(port) and length == int(mtu) + 8:
            break
"""


def run(*command, check=True, timeout=10, **options):
    return subprocess.run(command, check=check, text=True, capture_output=True, timeout=timeout, **options)


def until(description, query, seconds=25):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if result := query():
            return result
        time.sleep(0.1)
    raise RuntimeError(f"timed out waiting for {description}")


def stop(process):
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def ip(*args):
    run("ip", *args)


def assign_underlay(prefix, name, address):
    ipv6 = ipaddress.ip_address(address).version == 6
    bits = 64 if ipv6 else 24
    options = ["nodad"] if ipv6 else []
    run(*prefix, "ip", "address", "add", f"{address}/{bits}", "dev", name, *options)


class NetworkNamespace:
    def __init__(self, cleanup, label, address=None):
        # Keep the namespace alive with a test-owned process. The PID also serves
        # as the handle accepted by ip link and nsenter.
        process = subprocess.Popen(
            ["unshare", "--net", "sh", "-c", 'echo ready; exec sleep infinity'],
            stdout=subprocess.PIPE,
            text=True,
        )
        cleanup.callback(stop, process)
        with process.stdout as output:
            if not select.select([output], [], [], 5)[0] or output.readline() != "ready\n":
                raise RuntimeError(f"could not create the {label} network namespace")
        self.label = label
        self.pid = process.pid
        self.prefix = ("nsenter", "--net", f"--target={self.pid}", "--")
        run(*self.prefix, "ip", "link", "set", "lo", "up")
        if address is not None:
            self.attach("underlay", address)

    def attach(self, bridge, address, prefix="node", *, index=None):
        host_end = f"{prefix}-{self.label}-br"
        child_end = f"{prefix}-{self.label}"
        if index is None:
            ip("link", "add", host_end, "type", "veth", "peer", "name", child_end)
        else:
            # A veth peer's nested index can be silently ignored. Make the
            # endpoint that must reuse its ifindex the primary link instead.
            ip("link", "add", child_end, "index", str(index), "netns", str(self.pid),
               "type", "veth", "peer", "name", host_end, "netns", str(os.getpid()))
        ip("link", "set", host_end, "master", bridge)
        ip("link", "set", host_end, "up")
        if index is None:
            ip("link", "set", child_end, "netns", str(self.pid))
        assign_underlay(self.prefix, child_end, address)
        run(*self.prefix, "ip", "link", "set", child_end, "up")


class Node:
    def __init__(self, home, cli, prefix=(), rust=False):
        self.home = home
        self.label = home.name
        self.home.mkdir()
        self.cli = cli
        self.prefix = prefix
        self.rust = rust
        if not rust:
            config = {"settings": {
                "allowSecondaryPort": False,
                "allowTcpFallbackRelay": False,
                "portMappingEnabled": False,
            }}
            (home / "local.conf").write_text(json.dumps(config), encoding="utf-8")

    def start(self, cleanup, binary, *, env=None, cpus=(), headless=False):
        args = ["-D", self.home, "--port", PORT] if self.rust else ["-U", f"-p{PORT}", self.home]
        if headless:
            args = ["-U", "--headless", *args]
        affinity = ["taskset", "-c", ",".join(map(str, cpus))] if cpus else []
        log = self.home / "daemon.log"
        with log.open("w") as output:
            self.process = subprocess.Popen(
                [*self.prefix, *affinity, binary, *args], stdout=output, stderr=subprocess.STDOUT, env=env,
            )
        cleanup.callback(stop, self.process)

    def command(self, *args, check=True):
        return run(*self.command_for(self.cli), *args, check=check)

    @property
    def pid_file(self):
        return self.home / (RUSTTIER_PID_FILE if self.rust else ZEROTIER_PID_FILE)

    def command_for(self, cli, *, port=None):
        command = [*self.prefix, cli, f"-D{self.home}"]
        if port is None and cli != self.cli:
            port = PORT
        if port is not None:
            command.append(f"-p{port}")
        return command

    def request(self, *args):
        if self.process.poll() is not None:
            raise RuntimeError(f"{self.home.name} daemon exited with {self.process.returncode}")
        result = self.command("-j", *args, check=False)
        return json.loads(result.stdout) if result.returncode == 0 else None

    def join(self, network):
        self.command("join", network)

        def active_port():
            networks = self.request("listnetworks") or []
            return next((entry for entry in networks if entry["nwid"] == network
                         and entry["status"] == "OK" and entry["portDeviceName"] != "-"), None)

        return until(f"{self.home.name} TAP", active_port)


def install_moon(directory, idtool, root, peers, address, additional_addresses=()):
    secret = root.home / "identity.secret"
    public = root.home / "identity.public"
    run(idtool, "generate", secret, public)
    moon = json.loads(run(idtool, "initmoon", public).stdout)
    moon["roots"][0]["stableEndpoints"] = [f"{ip}/{PORT}" for ip in (address, *additional_addresses)]
    config = directory / "moon.json"
    config.write_text(json.dumps(moon), encoding="utf-8")
    run(idtool, "genmoon", config, cwd=directory)
    name = f"{int(moon['id'], 16):016x}.moon"
    for node in (root, *peers):
        moons = node.home / "moons.d"
        moons.mkdir()
        shutil.copyfile(directory / name, moons / name)
    return moon["id"]


def test_planet_updates(directory, args, cleanup, idtool, root, rust, stock, underlay_addresses):
    root_address, *client_addresses = underlay_addresses
    (rust.home / "local.conf").write_text(json.dumps({"settings": {
        "allowSecondaryPort": False, "allowTcpFallbackRelay": False, "portMappingEnabled": False,
    }}), encoding="utf-8")
    secret = root.home / "identity.secret"
    public = root.home / "identity.public"
    run(idtool, "generate", secret, public)
    initial_key = json.loads(run(idtool, "initmoon", public).stdout)
    next_key = json.loads(run(idtool, "initmoon", public).stdout)
    world_id = int(initial_key["id"], 16)
    template = directory / "planet.json"

    def sign(signer, successor):
        world = {**signer, "worldType": "planet", "updatesMustBeSignedBy": successor["signingKey"]}
        world["roots"] = [{**signer["roots"][0], "stableEndpoints": [f"{root_address}/{PORT}"]}]
        template.write_text(json.dumps(world), encoding="utf-8")
        run(idtool, "genmoon", template, cwd=directory)
        data = (directory / f"{world_id:016x}.moon").read_bytes()
        return int.from_bytes(data[9:17], "big"), data

    initial = sign(initial_key, initial_key)
    premature = sign(next_key, next_key)
    rotation = sign(initial_key, next_key)
    next_revision = sign(next_key, next_key)
    timestamps = [world[0] for world in (initial, premature, rotation, next_revision)]
    if timestamps != sorted(set(timestamps)):
        raise RuntimeError("the signed Planet revisions do not have increasing timestamps")

    clients = ((rust, args.rusttier_one), (stock, args.upstream))
    root_id = initial_key["id"]

    def running_on(node, world):
        status = node.request("info") or {}
        return status.get("planetWorldId") == world_id and status.get("planetWorldTimestamp") == world[0]

    def publish(world):
        if hasattr(root, "process"):
            stop(root.process)
        (root.home / "planet").write_bytes(world[1])
        root.start(cleanup, args.upstream)
        until("root to publish the requested Planet revision", lambda: running_on(root, world))

    def start_clients(expected):
        for node, executable in clients:
            node.start(cleanup, executable)
        for node, _ in clients:
            until(f"{node.label} to authenticate with the Planet root", lambda: preferred_path(node, root_id))
            peers = node.request("listpeers")
            if not any(peer["address"] == root_id and peer["role"] == "PLANET" for peer in peers):
                raise RuntimeError(f"{node.label} did not recognize the configured Planet root")
            until(f"{node.label} to accept Planet revision {expected[0]}", lambda: running_on(node, expected))
            if (node.home / "planet").read_bytes() != expected[1]:
                raise RuntimeError(f"{node.label} did not persist the expected Planet revision")
            if node.request("listmoons") != []:
                raise RuntimeError(f"{node.label} unexpectedly used a Moon")

    for node, _ in clients:
        (node.home / "planet").write_bytes(initial[1])
    publish(initial)
    start_clients(initial)

    network = f"ff0a{root_id}01"
    root.join(network)
    overlays = {node: overlay_addresses(node.join(network)) for node, _ in clients}
    for offered, expected in ((premature, initial), (rotation, rotation), (next_revision, next_revision)):
        for node, _ in clients:
            stop(node.process)
        publish(offered)
        # Each client starts with its own persisted file. Only the root receives the offered revision.
        with ExitStack() as captures:
            offers = []
            if offered is premature:
                # OK(HELLO) carries a packet header, acknowledgement fields,
                # the client's observed InetAddress, and a length-prefixed world.
                address_size = 3 + len(ipaddress.ip_address(root_address).packed)
                payload_size = 28 + 22 + address_size + 2 + len(offered[1])
                offers = [captures.enter_context(capture_udp_payload(root, "underlay", address, payload_size))
                          for address in client_addresses]
            start_clients(expected)
            for capture in offers:
                if capture.wait(timeout=9) != 0:
                    raise RuntimeError("the root did not send the premature Planet revision")
            if offers and not all(running_on(node, initial) for node, _ in clients):
                raise RuntimeError("a client accepted the next signing key before rotation")

    for family in (4, 6):
        for source, target in ((rust, stock), (stock, rust)):
            address = overlays[target][family]
            until(f"{source.label} IPv{family} traffic after Planet key rotation", lambda: ping(source, address))
            tcp_round_trip(source, target, address, expected_peer=overlays[source][family])

    stop(root.process)
    for node, executable in clients:
        stop(node.process)
        node.start(cleanup, executable)
        until(f"{node.label} to restore the accepted Planet while isolated", lambda: running_on(node, next_revision))
    print("Both clients rejected a premature Planet signer, followed the signed key rotation, and restored it offline",
          flush=True)


def preferred_path(node, peer):
    return next((path["address"] for entry in node.request("listpeers") or []
                 if entry["address"] == peer for path in entry["paths"]
                 if path.get("preferred")), None)


def reload_path_settings(node, section, settings):
    config_file = node.home / "local.conf"
    config = json.loads(config_file.read_text(encoding="utf-8"))
    config[section] = settings
    candidate = config_file.with_suffix(".next")
    candidate.write_text(json.dumps(config), encoding="utf-8")
    candidate.replace(config_file)
    until(f"reloaded {section} path settings", lambda: (node.request("/config") or {}).get(section) == settings)


def overlay_addresses(network):
    addresses = map(ipaddress.ip_interface, network["assignedAddresses"])
    return {address.version: str(address.ip) for address in addresses}


def ping(source, destination):
    version = ipaddress.ip_address(destination).version
    return run(*source.prefix, "ping", f"-{version}", "-c1", "-W1", destination, check=False).returncode == 0


def interface_addresses(node, device):
    entries = json.loads(run(*node.prefix, "ip", "-j", "address", "show", "dev", device).stdout)
    return {entry["local"] for link in entries for entry in link.get("addr_info", [])}


def tap_queue_count(node, device):
    count = 0
    for info in Path(f"/proc/{node.process.pid}/fdinfo").iterdir():
        try:
            count += f"iff:\t{device}" in info.read_text().splitlines()
        except FileNotFoundError:
            pass  # The daemon can close unrelated sockets during the scan.
    return count


def test_multicore(node, port, cpus):
    device = port["portDeviceName"]
    if tap_queue_count(node, device) != 2:
        raise RuntimeError("multicore TAP did not create two queues on its device")
    workers = []
    for task in Path(f"/proc/{node.process.pid}/task").iterdir():
        if (task / "comm").read_text().strip() in ("rusttier-tap000", "rusttier-tap001"):
            workers.append(os.sched_getaffinity(int(task.name)))
    if sorted(map(sorted, workers)) != [[cpu] for cpu in cpus[:2]]:
        raise RuntimeError(f"TAP worker affinity was {workers!r}, expected CPUs {cpus[:2]}")
    print(f"The TAP opened two kernel queues and pinned its workers to CPUs {cpus[:2]}", flush=True)


def test_state_migration(args, cleanup, root, migrating, stock, stock_cli, moon_id):
    network = f"ff0a{moon_id}01"
    cased_network = "ff5a005a01000000"
    legacy = "overlay-keep"
    for node in (root, stock):
        until(f"{node.label} management API", lambda: node.request("info"))
    root.join(network)
    stock_port = stock.join(network)
    canonical = stock_port["portDeviceName"]
    peer_ip = overlay_addresses(stock_port)[4]
    peer_id = stock.request("info")["address"]
    peer_cache = migrating.home / "peers.d" / f"{peer_id}.peer"
    devicemap = migrating.home / "devicemap"

    def write_devicemap(*mappings):
        candidate = devicemap.with_suffix(".next")
        candidate.write_text("".join(f"{identifier}={name}\n" for identifier, name in mappings), encoding="ascii")
        candidate.replace(devicemap)

    write_devicemap((network, legacy))
    settings = migrating.home / "networks.d" / f"{network}.local.conf"
    settings.parent.mkdir(exist_ok=True)
    settings_alias = settings.parent / f"{network.upper()}.local.conf"
    network_cache = settings.parent / f"{network}.conf"
    cased_cache = settings.parent / f"{cased_network}.conf"
    cased_alias = settings.parent / f"{cased_network.upper()}.conf"
    cased_settings = settings.parent / f"{cased_network}.local.conf"
    cased_settings_alias = settings.parent / f"{cased_network.upper()}.local.conf"
    moon_cache = migrating.home / "moons.d" / f"{int(moon_id, 16):016x}.moon"
    linked_state = migrating.home / "linked-state"
    linked_state.mkdir()
    moon_cache.rename(linked_state / moon_cache.name)
    (linked_state / network_cache.name).touch()
    (linked_state / settings.name).write_text(
        "allowManaged=10.0.0.0/8\nallowGlobal=0\nallowDefault=0\nallowDNS=0\n", encoding="ascii",
    )
    for entry in (moon_cache, network_cache, settings):
        entry.symlink_to(Path("..") / linked_state.name / entry.name)
    (migrating.home / "local.conf").write_text(json.dumps({"settings": {
        "allowSecondaryPort": False, "allowTcpFallbackRelay": False, "portMappingEnabled": False,
    }}), encoding="utf-8")

    def check_interface(port, name):
        if port["portDeviceName"] != name:
            raise RuntimeError(f"expected the TAP name {name}, got {port['portDeviceName']}")
        assigned = overlay_addresses(port)
        try:
            until(f"allowManaged policy on {name}", lambda: (
                assigned[4] in (addresses := interface_addresses(migrating, name)) and assigned[6] not in addresses
            ))
        except RuntimeError as error:
            actual = interface_addresses(migrating, name)
            policy_file = settings if settings.exists() else settings_alias
            policy = policy_file.read_text(encoding="ascii") if policy_file.exists() else "missing"
            raise RuntimeError(f"expected only assigned {assigned[4]} on {name}, got {actual}; policy {policy!r}") from error

    def restored_port():
        return until("restored ZeroTier membership and TAP", lambda: next((
            port for port in migrating.request("listnetworks") or []
            if port["nwid"] == network and port["status"] == "OK" and port["portDeviceName"] != "-"
        ), None))

    def loaded_moon():
        return next((moon for moon in migrating.request("listmoons") or [] if moon["id"] == moon_cache.stem), None)

    def cased_membership():
        return next((port for port in migrating.request("listnetworks") or []
                     if port["nwid"] == cased_network), None)

    rust_cli = migrating.cli
    migrating.rust, migrating.cli = False, stock_cli
    migrating.start(cleanup, args.upstream)
    original = until("original daemon before migration", lambda: migrating.request("info"))
    original_moon = loaded_moon()
    if not original_moon:
        raise RuntimeError("the original daemon did not restore the linked Moon definition")
    check_interface(restored_port(), legacy)
    cased_device = "overlay-case"
    write_devicemap((network, legacy), (cased_network, cased_device))
    if migrating.join(cased_network)["portDeviceName"] != cased_device:
        raise RuntimeError("the original daemon did not read the live devicemap update")
    print("The original daemon applied an edited devicemap on its next TAP creation", flush=True)
    migrating.command("set", cased_network, "allowManaged=false")
    until("IPv4 traffic before migration", lambda: ping(migrating, peer_ip))
    tcp_round_trip(migrating, stock, peer_ip)
    original_policy = settings.read_bytes()
    stop(migrating.process)
    until("original daemon released its TAP", lambda: run(
        *migrating.prefix, "ip", "link", "show", "dev", legacy, check=False,
    ).returncode != 0)
    if not peer_cache.is_file():
        raise RuntimeError("the original daemon did not leave a peer cache to migrate")
    if not all(entry.is_symlink() for entry in (moon_cache, network_cache, settings)):
        raise RuntimeError("the original daemon did not retain the state links for migration")
    credentials = {}
    for name in ("authtoken.secret", "metricstoken.secret"):
        path = migrating.home / name
        credentials[path] = b" \t" + path.read_bytes() + b" \t\r\n"
        path.write_bytes(credentials[path])
    private_identity = migrating.home / "identity.secret"
    credentials[private_identity] = private_identity.read_bytes()
    for path in credentials:
        path.chmod(0o644)
    settings.rename(settings_alias)
    cased_cache.rename(cased_alias)
    cased_settings.rename(cased_settings_alias)
    for cache in (cased_alias, moon_cache, migrating.home / "planet"):
        # Keep the original payload and pad beyond the native read capacity.
        with cache.open("r+b") as file:
            file.truncate(1024 * 1024)

    expired_files = [peer_cache.parent / name for name in ("123456789a.peer", "123456789b")]
    unrelated = peer_cache.parent / "migration-notes"
    old = time.time() - 31 * 24 * 60 * 60
    for entry in (*expired_files, unrelated):
        entry.write_bytes(b"test fixture")
        os.utime(entry, (old, old))
    migrating.rust, migrating.cli = True, rust_cli
    migrating.start(cleanup, args.rusttier_one)
    until("migrated daemon with padded token files", lambda: migrating.request("info"))
    if local_http(migrating, "GET", "/status", token="metricstoken.secret", carrier="bearer")[0] != 401:
        raise RuntimeError("the migrated metrics token gained management access")
    if local_http(migrating, "GET", "/metrics", token="metricstoken.secret", carrier="bearer")[0] != 200:
        raise RuntimeError("the migrated daemon did not accept the padded metrics token")
    if any(path.read_bytes() != value for path, value in credentials.items()):
        raise RuntimeError("migration rewrote the original private credentials")
    if any(path.stat().st_mode & 0o777 != 0o600 for path in credentials):
        raise RuntimeError("migration did not restrict the original private credentials")
    if any(migrating.request("info")[field] != original[field]
           for field in ("planetWorldId", "planetWorldTimestamp")):
        raise RuntimeError("migration changed the saved Planet")
    until("restored linked Moon definition", lambda: loaded_moon() == original_moon)
    restored_cased = until("restored membership from an uppercase filename", cased_membership)
    if any(entry.exists() for entry in expired_files):
        raise RuntimeError("the migrating daemon kept expired peer cache files")
    if not peer_cache.is_file() or unrelated.read_bytes() != b"test fixture":
        raise RuntimeError("peer cache pruning removed fresh cached state or unrelated files")
    print("Migration recovered the padded network, Moon, and Planet files and pruned expired peer caches", flush=True)
    check_interface(restored_port(), legacy)
    if migrating.request("info")["address"] != original["address"]:
        raise RuntimeError("migration changed the ZeroTier node identity")
    if settings_alias.read_bytes() != original_policy:
        raise RuntimeError("migration changed the original local network policy")
    if restored_cased["allowManaged"]:
        raise RuntimeError("RustTier did not apply the policy from the uppercase filename")
    until("IPv4 traffic after migration", lambda: ping(migrating, peer_ip))
    tcp_round_trip(migrating, stock, peer_ip)
    cased_alias.touch()
    migrating.command("leave", cased_network)
    if any(entry.exists() for entry in (cased_cache, cased_alias, cased_settings, cased_settings_alias)):
        raise RuntimeError("RustTier left alternate membership or policy files behind")
    if cased_membership():
        raise RuntimeError("RustTier kept the departed membership active")
    stop(migrating.process)
    until("Rust daemon released its migrated TAP", lambda: run(
        *migrating.prefix, "ip", "link", "show", "dev", legacy, check=False,
    ).returncode != 0)
    if not peer_cache.is_file() or peer_cache.with_suffix("").exists():
        raise RuntimeError("the migrated daemon used a different peer cache format")

    # A pre-existing persistent TAP with the mapped name must never become a ZeroTier port.
    run(*migrating.prefix, "ip", "tuntap", "add", "dev", legacy, "mode", "tap")
    run(*migrating.prefix, "ip", "link", "set", "dev", legacy, "mtu", "1350", "address", "02:00:00:00:00:01")
    def legacy_link():
        [link] = json.loads(run(*migrating.prefix, "ip", "-j", "link", "show", "dev", legacy).stdout)
        return link["ifindex"], link["address"], link["mtu"]

    original_link = legacy_link()
    migrating.start(cleanup, args.rusttier_one)
    migrated_port = restored_port()
    if cased_membership():
        raise RuntimeError("RustTier rejoined the departed membership after restarting")
    devicemap.unlink()
    devicemap.mkdir()
    rejoined = migrating.join(cased_network)
    if not rejoined["allowManaged"]:
        raise RuntimeError("RustTier restored the old policy on an explicit rejoin")
    if not rejoined["portDeviceName"].startswith("zt"):
        raise RuntimeError("RustTier did not fall back to a canonical name when devicemap was unreadable")
    migrating.command("leave", cased_network)
    devicemap.rmdir()
    check_interface(migrated_port, canonical)
    if legacy_link() != original_link:
        raise RuntimeError("the Rust daemon modified the existing TAP during a name collision")
    tcp_round_trip(migrating, stock, peer_ip)
    print("RustTier migrated the stock identity, linked Moon and membership, peer cache and TAP policy, and skipped an occupied name", flush=True)

    migrating.command("set", network, "allowManaged=false")
    if not settings.is_file() or settings_alias.is_symlink():
        raise RuntimeError("RustTier did not save the updated policy under the lowercase name")
    if (linked_state / settings.name).read_bytes() != original_policy:
        raise RuntimeError("the policy update modified the old symlink target")
    address = overlay_addresses(migrated_port)[4]
    until("RustTier to remove its migrated managed address",
          lambda: address not in interface_addresses(migrating, canonical))
    migrating.command("set", network, "allowManaged=true")
    check_interface(restored_port(), canonical)
    first_port, last_port = 24420, 24421
    new_network = f"ff{first_port:04x}{last_port:04x}000000"
    live_device = "overlay-live"
    with persistent_tcp(migrating, stock, peer_ip) as exchange:
        write_devicemap((network, "overlay-renamed"), (new_network, live_device))
        rust_joined = migrating.join(new_network)
        if rust_joined["portDeviceName"] != live_device:
            raise RuntimeError(f"RustTier used {rust_joined['portDeviceName']!r} instead of the live devicemap name")
        if restored_port()["portDeviceName"] != canonical:
            raise RuntimeError("editing devicemap renamed an existing TAP")
        exchange()
        write_devicemap((network, legacy), (new_network, live_device))
    if not (network_cache.parent / f"{new_network}.conf").is_file():
        raise RuntimeError("RustTier did not persist its new membership")
    stock_v6 = overlay_addresses(stock.join(new_network))[6]
    until("IPv6 traffic on the new RustTier membership", lambda: ping(migrating, stock_v6))
    tcp_round_trip(migrating, stock, stock_v6, port=first_port)
    stop(migrating.process)
    if legacy_link() != original_link:
        raise RuntimeError("RustTier removed or modified the existing TAP on shutdown")
    run(*migrating.prefix, "ip", "tuntap", "del", "dev", legacy, "mode", "tap")

    original_private = (private_identity, migrating.home / "authtoken.secret")
    for path in original_private:
        path.chmod(0o644)
    migrating.rust, migrating.cli = False, stock_cli
    migrating.start(cleanup, args.upstream)
    returned = until("original daemon after rollback", lambda: migrating.request("info"))
    if any(path.stat().st_mode & 0o777 != 0o600 for path in original_private):
        raise RuntimeError("the original daemon did not restore private identity and token modes")
    if returned["address"] != original["address"] or loaded_moon() != original_moon:
        raise RuntimeError("the original daemon did not recover its identity and Moon on rollback")
    check_interface(restored_port(), legacy)
    if cased_membership():
        raise RuntimeError("the original daemon rejoined the departed membership after rollback")

    def restored_membership():
        return next((port for port in migrating.request("listnetworks") or []
                     if port["nwid"] == new_network and port["status"] == "OK" and port["portDeviceName"] != "-"), None)

    joined = until("the original daemon to restore the RustTier membership", restored_membership)
    if joined["assignedAddresses"] != rust_joined["assignedAddresses"] or joined["portDeviceName"] != live_device:
        raise RuntimeError("the original daemon restored different addresses or TAP name after rollback")
    until("IPv4 traffic after migrating back to the original daemon", lambda: ping(migrating, peer_ip))
    tcp_round_trip(migrating, stock, peer_ip)
    until("IPv6 traffic on the restored membership", lambda: ping(migrating, stock_v6))
    tcp_round_trip(migrating, stock, stock_v6, port=first_port)
    print("The original daemon restored the RustTier-written state and carried TCP over both memberships", flush=True)


@contextmanager
def tcp_listener(destination, address, *, port=0, expected_peer=None):
    peer = [expected_peer] if expected_peer else []
    server = subprocess.Popen([*destination.prefix, sys.executable, "-c", TCP_SERVER, address, str(port), *peer],
                              stdout=subprocess.PIPE, text=True)
    try:
        with server.stdout as output:
            if not select.select([output], [], [], 5)[0] or not (bound_port := output.readline().strip()):
                raise RuntimeError(f"{destination.label} TCP listener did not start")
        yield server, bound_port
    finally:
        stop(server)


def tcp_round_trip(source, destination, address, expected_peer=None, *, port=0):
    with tcp_listener(destination, address, port=port, expected_peer=expected_peer) as (server, bound_port):
        run(*source.prefix, sys.executable, "-c", TCP_CLIENT, address, bound_port)
        if server.wait(timeout=5) != 0:
            raise RuntimeError(f"{destination.label} TCP listener failed")


def test_adhoc_network(rust, stock):
    first, last = 24420, 24421
    network = f"ff{first:04x}{last:04x}000000"
    addresses = {}
    for node in (rust, stock):
        port = node.join(network)
        if port["name"] != f"adhoc-{first:04x}-{last:04x}" or port["type"] != "PUBLIC":
            raise RuntimeError(f"{node.label} did not configure the expected public ad-hoc network")
        assigned = [ipaddress.ip_interface(address) for address in port["assignedAddresses"]]
        if len(assigned) != 1 or assigned[0].version != 6 or assigned[0].network.prefixlen != 40:
            raise RuntimeError(f"{node.label} did not receive a single 6plane assignment: {assigned}")
        addresses[node] = str(assigned[0].ip)
        until(f"{node.label} to install its ad-hoc address",
              lambda: addresses[node] in interface_addresses(node, port["portDeviceName"]))

    blocked_connection = """
import socket
import sys

address, port = sys.argv[1:]
try:
    with socket.create_connection((address, int(port)), timeout=1.5):
        raise SystemExit('connected to a blocked port')
except TimeoutError:
    pass
"""
    for source, destination in ((rust, stock), (stock, rust)):
        address = addresses[destination]
        until(f"{source.label} IPv6 ad-hoc connectivity", lambda: ping(source, address))
        for port in (first, last):
            tcp_round_trip(source, destination, address, expected_peer=addresses[source], port=port)
        for port in (first - 1, last + 1):
            with tcp_listener(destination, address, port=port) as (_, bound_port):
                run(*source.prefix, sys.executable, "-c", blocked_connection, address, bound_port)
        tcp_round_trip(source, destination, address, port=first)
    print("The IPv6 ad-hoc network carried ICMP and enforced both TCP port boundaries in both directions",
          flush=True)


def cached_network_config(network, node_id, addresses, default_gateways, *, managed_routes=()):
    # Minimal 1.16.2 local NetworkConfig dictionary. Only the client state in
    # the test namespace uses this fixture; no controller is needed to serve it.
    def encoded_address(address, prefix):
        address = ipaddress.ip_address(address)
        return bytes([address.version]) + address.packed + struct.pack("!H", prefix)

    def escaped(value):
        for raw, replacement in [(b"\\", b"\\\\"), (b"\0", b"\\0"), (b"\r", b"\\r"),
                                 (b"\n", b"\\n"), (b"=", b"\\e")]:
            value = value.replace(raw, replacement)
        return value

    static_ips = b"".join(encoded_address(ip, prefix) for ip, prefix in addresses)
    route_specs = [(target, 0, gateway) for target, gateway in default_gateways]
    route_specs.extend(managed_routes)
    routes = b"".join(
        encoded_address(target, length) + (encoded_address(gateway, 0) if gateway else b"\0")
        + struct.pack("!HH", 0, 45)
        for target, length, gateway in route_specs
    )
    values = {
        "v": b"7", "nwid": network.encode(), "id": node_id.encode(), "r": b"1",
        "ts": f"{time.time_ns() // 1_000_000:x}".encode(), "n": b"Exit-node fixture",
        "t": b"1", "f": b"2", "ml": b"40", "mtu": b"5dc", "I": static_ips,
        "R": b"\x01\x00",  # Accept rule with no arguments.
    }
    if routes:
        values["RT"] = routes
    return b"\n".join(key.encode() + b"=" + escaped(value) for key, value in values.items())


def test_managed_scope(args, cleanup, idtool, rust, stock):
    network = "abcde12345000001"
    local_addresses = {"10.25.42.2": 7, "192.0.2.42": 24, "fd71:32::42": 64}
    public_addresses = {"192.0.0.42": 24, "2001:db8:711::42": 64}
    assigned = {
        **local_addresses, **public_addresses,
        "127.29.0.2": 24, "169.254.77.42": 24, "fe80::42": 64,
    }
    private_routes = {"240.0.0.0/4": "192.0.2.254", "198.18.0.0/15": "192.0.2.254",
                      "198.51.100.0/24": None, "fd71:88::/64": "fd71:32::fe"}
    global_routes = {"192.0.1.0/24": "192.0.2.254", "2001:db8:712::/48": "fd71:32::fe"}
    route_specs = {
        **private_routes, **global_routes,
        "203.0.113.0/24": "192.0.2.42",  # Skip a gateway on the local node.
        "192.0.2.0/24": "192.0.2.254",  # Keep the existing connected route.
        "224.2.0.0/24": "192.0.2.254",
    }
    advertised_routes = []
    for prefix, gateway in route_specs.items():
        target = ipaddress.ip_network(prefix)
        advertised_routes.append((str(target.network_address), target.prefixlen, gateway))
    allowlist_policy = ("allowManaged=10.0.0.0/8,192.0.2.0/24,fd71:32::/64,fd71:88::/64,198.18.0.0/16,240.0.0.0/4\n"
                        "allowGlobal=1\nallowDefault=0\nallowDNS=0\n")

    for node, binary in ((rust, args.rusttier_one), (stock, args.upstream)):
        public = node.home / "identity.public"
        secret = node.home / "identity.secret"
        run(idtool, "generate", secret, public)
        secret.chmod(0o600)
        node_id = public.read_text(encoding="ascii").split(":", 1)[0]
        networks = node.home / "networks.d"
        networks.mkdir()
        (networks / f"{network}.conf").write_bytes(
            cached_network_config(network, node_id, assigned.items(), [], managed_routes=advertised_routes))
        file = networks / f"{network}.local.conf"
        (node.home / "local.conf").write_text(json.dumps({"settings": {
            "allowSecondaryPort": False, "allowTcpFallbackRelay": False, "portMappingEnabled": False,
        }}), encoding="utf-8")
        physical = f"node-{node.label}"
        run(*node.prefix, "ip", "route", "add", "198.18.0.0/15", "dev", physical, "metric", "202")

        def start():
            node.start(cleanup, binary)
            return until(f"{node.label} cached network TAP", lambda: next((
                port["portDeviceName"] for port in node.request("listnetworks") or []
                if port["nwid"] == network and port["status"] == "OK" and port["portDeviceName"] != "-"
            ), None))

        def kernel_state(device):
            links = json.loads(run(*node.prefix, "ip", "-j", "address", "show", "dev", device).stdout)
            addresses = {addr["local"]: addr["prefixlen"] for link in links for addr in link["addr_info"]
                         if addr["local"] in assigned}
            routes = {}
            for family in ("-4", "-6"):
                entries = json.loads(run(*node.prefix, "ip", family, "-j", "route", "show", "dev", device).stdout)
                for route in entries:
                    dst, gateway = route.get("dst"), route.get("gateway")
                    if dst in route_specs and (dst != "192.0.2.0/24" or gateway):
                        routes[dst] = gateway
            return addresses, routes

        def expect(description, device, addresses, routes):
            expected = [(addresses, routes)]
            if not node.rust and "198.51.100.0/24" in routes:
                # A direct IPv4 route in the original client's Linux netlink
                # path can be rejected even when the gateway routes install.
                expected.append((addresses, {dst: gateway for dst, gateway in routes.items()
                                             if dst != "198.51.100.0/24"}))
            try:
                until(f"{node.label} {description}", lambda: kernel_state(device) in expected, seconds=12)
            except RuntimeError as error:
                reported = (node.request("listnetworks") or [{}])[0].get("routes")
                all_routes = [run(*node.prefix, "ip", family, "route", "show", "table", "all").stdout
                              for family in ("-4", "-6")]
                raise RuntimeError(f"{error}: expected {(addresses, routes)!r}, got {kernel_state(device)!r}; "
                                   f"reported routes {reported!r}; kernel {all_routes!r}") from error

        def refresh_after_tap_ready(device):
            if node.rust:
                return
            # The original client's first route pass can run before Linux
            # announces the new TAP and finishes IPv6 address setup.
            def lookup_ready():
                for gateway in ("192.0.2.254", "fd71:32::fe"):
                    result = run(*node.prefix, "ip", "-j", "route", "get", gateway, check=False)
                    if result.returncode != 0 or json.loads(result.stdout)[0]["dev"] != device:
                        return False
                return True

            until(f"stock TAP {device} to reach configured gateways", lookup_ready)
            if local_http(node, "PUT", f"/network/{network}", {})[0] != 200:
                raise RuntimeError("the original client did not refresh managed routes")

        file.write_text("allowManaged=off\n", encoding="ascii")
        device = start()
        if next(port for port in node.request("listnetworks") if port["nwid"] == network)["allowManaged"]:
            raise RuntimeError(f"{node.label} did not honor the saved allowManaged=off policy")
        expect("legacy disabled policy", device, {}, {})
        stop(node.process)
        file.unlink()

        device = start()
        refresh_after_tap_ready(device)
        expect("private routes and addresses", device, local_addresses, private_routes)
        lookup = json.loads(run(*node.prefix, "ip", "-j", "route", "get", "198.18.22.1").stdout)[0]
        if lookup.get("dev") != physical:
            raise RuntimeError(f"{node.label} preferred the overlay over a matching physical LAN route")
        node.command("set", network, "allowGlobal=true")
        expect("opt-in global routes and addresses", device,
               {**local_addresses, **public_addresses}, {**private_routes, **global_routes})
        if not node.rust:
            # The original TAP consults a one-second address cache on delete.
            time.sleep(1.1)
        node.command("set", network, "allowManaged=false")
        expect("all managed routes and addresses removed", device, {}, {})
        stop(node.process)

        file.write_text(allowlist_policy, encoding="ascii")
        device = start()
        refresh_after_tap_ready(device)
        addresses = {ip: length for ip, length in local_addresses.items() if length != 7}
        routes = {prefix: private_routes[prefix] for prefix in ("240.0.0.0/4", "fd71:88::/64")}
        expect("CIDR allowlist with whole-prefix containment", device, addresses, routes)
        if node.rust:
            node.command("set", network, "allowGlobal=false")
            if not file.read_text(encoding="ascii").startswith("allowManaged=10.0.0.0/8,"):
                raise RuntimeError("updating an unrelated setting discarded the allowlist")
            expect("CIDR allowlist after an unrelated settings update", device, addresses, routes)
        else:
            # The original TAP uses a one-second cache when removing an address.
            time.sleep(1.1)
        node.command("set", network, "allowManaged=false")
        expect("CIDR policy disabled", device, {}, {})
        node.command("set", network, "allowManaged=true")
        expect("restricted CIDR policy after toggling", device, addresses, routes)
        if node.rust:
            node.command("set", network, "allowManaged=false")
            expect("CIDR policy disabled before restart", device, {}, {})
            stop(node.process)
            device = start()
            if node.request("network", network)["allowManaged"]:
                raise RuntimeError("restart re-enabled managed networking")
            expect("CIDR policy still disabled after restart", device, {}, {})
            node.command("set", network, "allowManaged=true")
            expect("restricted CIDR policy after restart and re-enable", device, addresses, routes)
            # The original daemon starts from the file RustTier saved on re-enable.
            allowlist_policy = file.read_text(encoding="ascii")
            if not allowlist_policy.startswith("allowManaged=10.0.0.0/8,"):
                raise RuntimeError("the restored allowlist was not saved in the original file format")
            stop(node.process)
            other = "ff5f645f65000000"
            (networks / f"{other}.conf").touch()
            malformed = networks / f"{other}.local.conf"
            original = "allowManaged=fc00::/7,invalid-prefix\n"
            malformed.write_text(original, encoding="ascii")
            device = start()
            expect("valid policy alongside a malformed one", device, addresses, routes)

            def other_port():
                port = node.request("network", other)
                return port if port and port["status"] == "OK" and port["portDeviceName"] != "-" else None

            broken = until("TAP with the malformed saved policy", other_port)
            other_device = broken["portDeviceName"]
            other_address = overlay_addresses(broken)[6]
            if broken["allowManaged"] or other_address in interface_addresses(node, other_device):
                raise RuntimeError("a malformed allowlist enabled managed networking")
            result = node.command("set", other, "allowManaged=true", check=False)
            if result.returncode == 0 or malformed.read_text(encoding="ascii") != original:
                raise RuntimeError("the API overwrote the malformed policy with an unrestricted setting")
            malformed.write_text("allowManaged=fc00::/7\n", encoding="ascii")
            node.command("set", other, "allowManaged=true")
            until("repaired policy to install its managed address",
                  lambda: other_address in interface_addresses(node, other_device))
    print("Both clients matched IPv4 and IPv6 managed scopes, CIDR containment and self-gateway filtering", flush=True)
    print("Toggling kept both clients restricted, and RustTier preserved the allowlist across restart", flush=True)
    print("A malformed policy isolated its managed addresses and recovered after repair without a daemon restart", flush=True)


def install_cached_network(idtool, root, rust, stock, exit_routes=False):
    network = "abcde12345000001"
    for node, host in ((root, 3), (stock, 1), (rust, 2)):
        public = node.home / "identity.public"
        if not public.exists():
            run(idtool, "generate", node.home / "identity.secret", public)
            (node.home / "identity.secret").chmod(0o600)
        node_id = public.read_text(encoding="ascii").split(":", 1)[0]
        addresses = [(f"172.25.59.{host}", 24), (f"fd29:34::{host}", 64)]
        defaults = []
        routes = []
        if exit_routes and node is rust:
            # The IPv4 gateway depends on a separate managed on-link route.
            addresses[0] = (addresses[0][0], 32)
            defaults = [("0.0.0.0", "172.25.59.1"), ("::", "fd29:34::1")]
            routes = [("172.25.59.1", 32, None)]
        networks = node.home / "networks.d"
        networks.mkdir()
        (networks / f"{network}.conf").write_bytes(
            cached_network_config(network, node_id, addresses, defaults, managed_routes=routes))
    return network


def connect_exit_network(cleanup, stock, stock_namespace, *, overlay=("172.25.59.0/24", "fd29:34::/64")):
    destination = NetworkNamespace(cleanup, "destination")
    ip("link", "add", "wan-exit", "type", "veth", "peer", "name", "wan-server")
    ip("link", "set", "wan-exit", "netns", str(stock_namespace.pid))
    ip("link", "set", "wan-server", "netns", str(destination.pid))
    for prefix, device, host in ((stock.prefix, "wan-exit", 1), (destination.prefix, "wan-server", 5)):
        assign_underlay(prefix, device, f"198.51.100.{host}")
        assign_underlay(prefix, device, f"2001:db8:717::{host}")
        run(*prefix, "ip", "link", "set", device, "up")
    run(*stock.prefix, "sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1")
    run(*destination.prefix, "ip", "route", "add", overlay[0], "via", "198.51.100.1")
    run(*destination.prefix, "ip", "-6", "route", "add", overlay[1], "via", "2001:db8:717::1")
    return destination


def test_managed_route_updates(args, cleanup, root, rust, stock, stock_namespace, moon_id, root_address):
    network = f"{moon_id}000006"
    with (root.home / "daemon.log").open("w") as output:
        root.process = subprocess.Popen([args.managed_route_updates, root.home, root_address, moon_id],
                                        stdout=output, stderr=subprocess.STDOUT)
    cleanup.callback(stop, root.process)
    for node, executable in ((stock, args.upstream), (rust, args.rusttier_one)):
        node.start(cleanup, executable)
        until(f"{node.label} management API", lambda: node.request("info"))
    stock_tap = stock.join(network)["portDeviceName"]
    for address in ("172.27.6.11/24", "fd27:6::11/64"):
        run(*stock.prefix, "ip", "address", "add", address, "dev", stock_tap)
    destination = connect_exit_network(cleanup, stock, stock_namespace, overlay=("172.27.6.0/24", "fd27:6::/64"))
    client = rust.join(network)
    device = client["portDeviceName"]
    rust.command("set", network, "allowGlobal=true")
    overlay = overlay_addresses(client)
    targets = (
        (4, "198.51.100.0/24", "198.51.100.5", "172.27.6.1", "172.27.6.11"),
        (6, "2001:db8:717::/64", "2001:db8:717::5", "fd27:6::1", "fd27:6::11"),
    )

    def tap_link():
        links = json.loads(run(*rust.prefix, "ip", "-j", "link", "show", "dev", device).stdout)
        return links[0]

    def gateways(family, prefix):
        entries = json.loads(run(*rust.prefix, "ip", f"-{family}", "-j", "route", "show", "exact", prefix,
                                 "dev", device).stdout)
        return {(entry.get("gateway"), entry.get("metric", 0)) for entry in entries}

    def check_revision(revision, assigned=overlay):
        mtu = 1280 if revision == 2 else 1500

        def active_revision():
            snapshot = rust.request("/network/" + network) or {}
            return (snapshot.get("netconfRevision") == revision and snapshot.get("status") == "OK"
                    and snapshot.get("portDeviceName") == device and snapshot.get("mtu") == mtu
                    and overlay_addresses(snapshot) == assigned)

        until(f"signed managed-route revision {revision}", active_revision)
        until(f"revision {revision} MTU on the TAP", lambda: tap_link()["mtu"] == mtu)
        until(f"revision {revision} assigned addresses on the TAP",
              lambda: set(assigned.values()).issubset(interface_addresses(rust, device)))
        for family, prefix, target, first, second in targets:
            expected = ({(first, 5000)}, {(second, 5000), (first, 5900)}, {(first, 5900)},
                        {(first, 5000), (first, 5900)})[revision - 1]
            until(f"IPv{family} installed routes for revision {revision}",
                  lambda: gateways(family, prefix) == expected)
            chosen = json.loads(run(*rust.prefix, "ip", "-j", "route", "get", target).stdout)[0]
            if chosen.get("dev") != device or chosen.get("gateway") != (second if revision == 2 else first):
                raise RuntimeError(f"IPv{family} selected the wrong gateway for revision {revision}: {chosen}")
            until(f"IPv{family} traffic through the stock router for revision {revision}",
                  lambda: ping(rust, target))
            tcp_round_trip(rust, destination, target, expected_peer=assigned[family])

    index = tap_link()["ifindex"]
    check_revision(1)
    for family, prefix, _, first, _ in targets:
        run(*rust.prefix, "ip", f"-{family}", "route", "add", prefix, "via", first, "dev", device,
            "metric", "5900")
    revision_file = root.home / "route-revision"
    with ExitStack() as connections:
        exchanges = [connections.enter_context(persistent_tcp(rust, destination, target))
                     for _, _, target, _, _ in targets]
        revision_file.write_text("2\n", encoding="ascii")
        check_revision(2)
        for exchange in exchanges:
            exchange()
        for family, prefix, _, _, second in targets:
            run(*rust.prefix, "ip", f"-{family}", "route", "del", prefix, "via", second, "dev", device,
                "metric", "5000")
        check_revision(2)

        revision_file.write_text("3\n", encoding="ascii")
        check_revision(3)
        for exchange in exchanges:
            exchange()

    manual = "10.213.98.10"
    run(*rust.prefix, "ip", "-4", "address", "add", f"{manual}/32", "dev", device)
    revision_file.write_text("4\n", encoding="ascii")
    check_revision(4, {family: str(ipaddress.ip_address(address) + 32) for family, address in overlay.items()})
    if tap_link()["ifindex"] != index:
        raise RuntimeError("the daemon recreated its TAP during signed configuration updates")
    addresses = interface_addresses(rust, device)
    if manual not in addresses or addresses.intersection(overlay.values()):
        raise RuntimeError(f"the TAP did not retain manual addresses and retire replaced assignments: {addresses}")
    print("Signed route and MTU changes preserved open IPv4 and IPv6 TCP sessions", flush=True)
    print("The same TAP recovered missing routes and replaced assigned addresses while preserving manual state", flush=True)


def test_managed_dns(args, cleanup, root, rust, stock, moon_id, root_address):
    network = f"{moon_id}000006"
    (root.home / "serve-managed-dns").touch()
    with (root.home / "daemon.log").open("w") as output:
        root.process = subprocess.Popen([args.dns_controller, root.home, root_address, moon_id],
                                        stdout=output, stderr=subprocess.STDOUT)
    cleanup.callback(stop, root.process)

    with (rust.home / "resolver.log").open("w") as output:
        resolver = subprocess.Popen([*rust.prefix, "sh", "tests/linux-dns.sh", "--serve"],
                                    stdout=subprocess.PIPE, stderr=output, text=True)
    cleanup.callback(stop, resolver)
    if bond_server_line(resolver, "isolated resolver") != "ready":
        raise RuntimeError("could not start the isolated resolver")
    rust.prefix = ("nsenter", f"--target={resolver.pid}", "--net", "--mount", "--")
    bus_address = "unix:path=/run/dbus/rusttier-test"
    rust.start(cleanup, args.rusttier_one, env={**os.environ, "DBUS_SYSTEM_BUS_ADDRESS": bus_address})
    stock.start(cleanup, args.upstream)
    until("stock DNS peer management API", lambda: stock.request("info"))
    stock_device = stock.join(network)["portDeviceName"]
    until("Rust DNS client management API", lambda: rust.request("info"))
    joined = rust.join(network)
    device = joined["portDeviceName"]
    client_addresses = overlay_addresses(joined)
    index = json.loads(run(*rust.prefix, "ip", "-j", "link", "show", "dev", device).stdout)[0]["ifindex"]

    fixture = Path(__file__).with_name("dns-udp-fixture.py").resolve()

    def dns_command(node, mode, tap, endpoint):
        address, domain, answer = endpoint
        return (*node.prefix, sys.executable, fixture, mode, address, tap, f"build.{domain}", answer)

    def selected_source(node, target, tap, *, bind=True):
        selector = ("oif", tap) if bind else ()
        result = run(*node.prefix, "ip", "-j", "route", "get", target, *selector, check=False)
        if result.returncode != 0:
            return None
        [route] = json.loads(result.stdout)
        return route.get("prefsrc") if route.get("dev") == tap else None

    def wait_dns_path(address):
        client = client_addresses[ipaddress.ip_address(address).version]
        # An IPv6 route can already use the TAP while DAD is still running.
        # A ping can succeed with an underlay source, which the device-bound
        # DNS server cannot reply to through this TAP.
        until(f"DNS path with overlay sources {client} and {address}", lambda: (
            selected_source(rust, address, device) == client
            and selected_source(rust, address, device, bind=False) == client
            and selected_source(stock, client, stock_device) == address
            and ping(rust, address)
        ))

    first = ("172.27.6.1", "first.rusttier.example", "192.0.2.10")
    second = ("fd27:6::1", "second.rusttier.example", "192.0.2.20")
    for endpoint in (first, second):
        address = endpoint[0]
        wait_dns_path(address)
        server = subprocess.Popen(dns_command(stock, "serve", stock_device, endpoint),
                                  stdout=subprocess.PIPE, text=True)
        cleanup.callback(stop, server)
        if bond_server_line(server, f"stock DNS server {address}") != "ready":
            raise RuntimeError(f"could not start stock DNS server {address}")

    service = "org.freedesktop.resolve1"
    manager = "/org/freedesktop/resolve1"

    def bus(*command, check=True):
        return run(*rust.prefix, "busctl", f"--address={bus_address}", "--json=short", "--timeout=5",
                   *command, check=check)

    def get_link():
        return bus("call", service, manager, f"{service}.Manager", "GetLink", "i", str(index), check=False)

    link_path = json.loads(until("resolver to discover the TAP",
                                 lambda: result.stdout if (result := get_link()).returncode == 0 else None))["data"][0]

    def prop(name):
        response = bus("get-property", service, link_path, f"{service}.Link", name)
        return json.loads(response.stdout)["data"]

    def wait_policy(expected=None):
        if expected is None:
            until("split DNS cleared on the TAP", lambda: prop("DNS") == [] and prop("Domains") == [])
        else:
            address, domain, _ = expected
            ip = ipaddress.ip_address(address)
            servers = [[socket.AF_INET6 if ip.version == 6 else socket.AF_INET, list(ip.packed)]]
            until(f"split DNS for {domain}",
                  lambda: prop("DNS") == servers and prop("Domains") == [[domain, True]]
                  and prop("DefaultRoute") is False)

    def query(expected):
        _, domain, answer = expected
        result = bus("call", service, manager, f"{service}.Manager", "ResolveHostname",
                     "isit", "0", f"build.{domain}", str(socket.AF_INET), "1")
        addresses, _, _ = json.loads(result.stdout)["data"]
        # The resolver labels returned addresses with a scope. The server's
        # device-bound socket verifies the interface that carried the DNS query.
        records = [(family, data) for _, family, data in addresses]
        if records != [(socket.AF_INET, list(ipaddress.ip_address(answer).packed))]:
            raise RuntimeError(f"resolver did not obtain the stock peer's answer for {domain}: {addresses}")

    def revision(number, expected=None):
        dns = {"domain": "", "servers": []} if expected is None else {"domain": expected[1], "servers": [expected[0]]}

        def applied():
            status = rust.request(f"/network/{network}") or {}
            return (status.get("netconfRevision") == number and status.get("dns") == dns
                    and status.get("portDeviceName") == device)

        until(f"signed DNS configuration revision {number}", applied)

    revision(1, first)
    wait_policy()
    if (rust.request(f"/network/{network}") or {}).get("allowDNS") is not False:
        raise RuntimeError("Linux split DNS was enabled without opting in")
    for endpoint in (first, second):
        run(*dns_command(rust, "query", device, endpoint))
    print("Direct IPv4 and IPv6 UDP DNS reached the stock peer with allowDNS disabled", flush=True)

    rust.command("set", network, "allowDNS=true")
    wait_policy(first)
    query(first)
    rust.command("set", network, "allowDNS=false")
    wait_policy()
    rust.command("set", network, "allowDNS=true")
    wait_policy(first)

    probe = subprocess.Popen(dns_command(rust, "watch", device, second),
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    cleanup.callback(stop, probe)
    if bond_server_line(probe, "IPv6 DNS probe") != "ready":
        raise RuntimeError("could not start direct IPv6 DNS probes before the revision change")

    (root.home / "route-revision").write_text("2\n", encoding="ascii")
    revision(2, second)
    wait_policy(second)

    # The resolver can expose the new DNS policy while either peer is still
    # applying the same revision's TAP MTU. Wait for the link state and then
    # prove the new DNS server is reachable in both directions with a ping.
    def updated_tap_mtu():
        return all(
            json.loads(run(*node.prefix, "ip", "-j", "link", "show", "dev", tap).stdout)[0]["mtu"] == 1280
            for node, tap in ((rust, device), (stock, stock_device))
        )

    until("both DNS TAPs to apply the revision 2 MTU", updated_tap_mtu)
    wait_dns_path(second[0])
    probe_log, _ = probe.communicate(timeout=5)
    if probe.returncode != 0:
        raise RuntimeError(f"direct IPv6 DNS probe failed: {probe_log.strip()}")
    print(probe_log, end="", flush=True)
    run(*dns_command(rust, "query", device, second))
    query(second)
    (root.home / "route-revision").write_text("3\n", encoding="ascii")
    revision(3)
    wait_policy()
    (root.home / "route-revision").write_text("4\n", encoding="ascii")
    revision(4, second)
    wait_policy(second)
    rust.command("leave", network)
    until("resolver to remove the TAP after leaving", lambda: get_link().returncode != 0
          and run(*rust.prefix, "ip", "link", "show", "dev", device, check=False).returncode != 0)
    if resolver.poll() is not None:
        raise RuntimeError("the resolver stopped during the DNS scenario")
    print("Signed split DNS reached stock IPv4 and IPv6 overlay servers and cleared on withdrawal and leave",
          flush=True)


def test_exit_node(cleanup, rust, stock, stock_namespace, network):
    destination = connect_exit_network(cleanup, stock, stock_namespace)
    stock.join(network)
    client_port = rust.join(network)
    client_tap = client_port["portDeviceName"]
    endpoints = [("198.51.100.5", "172.25.59.2"), ("2001:db8:717::5", "fd29:34::2")]

    def uses_tap(target):
        result = run(*rust.prefix, "ip", "-j", "route", "get", target, check=False)
        return result.returncode == 0 and json.loads(result.stdout)[0]["dev"] == client_tap

    if client_port["allowDefault"] or any(uses_tap(target) for target, _ in endpoints):
        raise RuntimeError("the client selected the exit before enabling allowDefault")
    until("on-link IPv4 exit gateway", lambda: uses_tap("172.25.59.1"))
    rust.command("set", network, "allowDefault=true")
    for target, client in endpoints:
        until(f"exit route for {target}", lambda: uses_tap(target))
        until(f"exit connectivity to {target}", lambda: ping(rust, target))
        tcp_round_trip(rust, destination, target, expected_peer=client)
    rust.command("set", network, "allowDefault=false")
    until("exit route cleanup", lambda: not any(uses_tap(target) for target, _ in endpoints))
    if not uses_tap("172.25.59.1"):
        raise RuntimeError("disabling allowDefault removed the on-link gateway route")
    rust.command("set", network, "allowDefault=true")
    until("exit routes restored", lambda: all(uses_tap(target) for target, _ in endpoints))
    rust.command("leave", network)
    until("exit TAP cleanup", lambda: run(*rust.prefix, "ip", "link", "show", "dev", client_tap,
                                         check=False).returncode != 0)
    if any(uses_tap(target) for target, _ in endpoints):
        raise RuntimeError("exit routes remained after leaving")
    print("Stock ZeroTier forwarded IPv4 and IPv6 TCP through the exit routes; disabling allowDefault and leaving both cleaned them up", flush=True)


GROUP_RECEIVER = """
import ipaddress
import socket
import struct
import sys

device, address = sys.argv[1:]
index = socket.if_nametoindex(device)
target = ipaddress.ip_address(address)
family = socket.AF_INET6 if target.version == 6 else socket.AF_INET
with socket.socket(family, socket.SOCK_DGRAM) as receiver:
    receiver.bind(('' if target.is_multicast else address, 0))
    if family == socket.AF_INET6:
        receiver.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, target.packed + struct.pack('=I', index))
    elif target.is_multicast:
        receiver.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                            struct.pack('=4s4si', target.packed, b'\\0' * 4, index))
    print(receiver.getsockname()[1], flush=True)
    while True:
        data, peer = receiver.recvfrom(1200)
        if data == b'rusttier group packet':
            print(peer[0], flush=True)
            break
"""

GROUP_SENDER = """
import ipaddress
import socket
import sys

device, source, address, port = sys.argv[1:]
destination = ipaddress.ip_address(address)
family = socket.AF_INET6 if destination.version == 6 else socket.AF_INET
with socket.socket(family, socket.SOCK_DGRAM) as sender:
    sender.bind((source, 0))
    if family == socket.AF_INET6:
        index = socket.if_nametoindex(device)
        sender.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
        target = (address, int(port), 0, index)
    else:
        if destination.is_multicast:
            sender.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(source))
        else:
            sender.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sender.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device.encode() + b'\\0')
        target = (address, int(port))
    sender.sendto(b'rusttier group packet', target)
"""


def group_round_trip(source, source_device, source_address, destination, device, address):
    with subprocess.Popen([*destination.prefix, sys.executable, "-c", GROUP_RECEIVER, device, address],
                          stdout=subprocess.PIPE, text=True) as receiver:
        try:
            if not select.select([receiver.stdout], [], [], 5)[0]:
                raise RuntimeError(f"{destination.label} did not start receiving at {address}")
            port = receiver.stdout.readline().strip()
            if not port.isdigit():
                raise RuntimeError(f"{destination.label} did not open a socket for {address}")

            def packet_arrived():
                run(*source.prefix, sys.executable, "-c", GROUP_SENDER,
                    source_device, source_address, address, port)
                return select.select([receiver.stdout], [], [], .35)[0]

            until(f"packet to {address} from {source.label} to {destination.label}", packet_arrived)
            peer = receiver.stdout.readline().strip()
            if ipaddress.ip_address(peer) != ipaddress.ip_address(source_address):
                raise RuntimeError(f"packet to {address} arrived from {peer} instead of {source_address}")
        finally:
            stop(receiver)


def exchange_multicast(rust, stock, rust_device, stock_device, rust_addresses, stock_addresses):
    for family, to_rust, to_stock in ((4, "239.192.66.43", "239.192.66.44"), (6, "ff15::1942", "ff15::1943")):
        group_round_trip(stock, stock_device, stock_addresses[family], rust, rust_device, to_rust)
        group_round_trip(rust, rust_device, rust_addresses[family], stock, stock_device, to_stock)


def test_multicast_subscriptions(rust, stock, network, ports, addresses):
    path = f"/network/{network}"
    for node in (rust, stock):
        for snapshot in (ports[node], node.request(path)):
            groups = snapshot.get("multicastSubscriptions")
            if not isinstance(groups, list) or any(set(group) != {"mac", "adi"} for group in groups):
                raise RuntimeError(f"{node.label} omitted the native multicast subscription schema")

    def subscriptions():
        detail = rust.request(path)["multicastSubscriptions"]
        listing = next(entry for entry in rust.request("listnetworks") if entry["nwid"] == network)
        return detail, listing["multicastSubscriptions"]

    arp = {"mac": "ff:ff:ff:ff:ff:ff", "adi": int(ipaddress.IPv4Address(addresses[rust][4]))}
    until("IPv4 address-resolution subscription", lambda: all(arp in groups for groups in subscriptions()))
    device = ports[rust]["portDeviceName"]
    for address, mac in (("239.192.66.77", "01:00:5e:40:42:4d"), ("ff15::1977", "33:33:00:00:19:77")):
        expected = {"mac": mac, "adi": 0}
        with subprocess.Popen([*rust.prefix, sys.executable, "-c", GROUP_RECEIVER, device, address],
                              stdout=subprocess.PIPE, text=True) as receiver:
            try:
                if not select.select([receiver.stdout], [], [], 5)[0] or not receiver.stdout.readline().strip().isdigit():
                    raise RuntimeError(f"the multicast socket for {address} did not start")
                until(f"the API to report the subscription for {address}",
                      lambda: all(expected in groups for groups in subscriptions()))
            finally:
                stop(receiver)
        until(f"the API to remove the subscription for {address}",
              lambda: all(expected not in groups for groups in subscriptions()))
    print("The Rust network API reported live IPv4 and IPv6 multicast changes and the ARP ADI", flush=True)


def overlay_peer_mac(node, device, peer_address):
    def peer_mac():
        neighbors = json.loads(run(*node.prefix, "ip", "-6", "-j", "neigh", "show",
                                   "to", peer_address, "dev", device).stdout)
        return next((entry["lladdr"] for entry in neighbors if "lladdr" in entry), None)

    return until("the original TAP to learn the TUN's MAC", peer_mac)


def peer_link_local(node, device, peer_address):
    mac = bytearray.fromhex(overlay_peer_mac(node, device, peer_address).replace(":", ""))
    mac[0] ^= 2
    return str(ipaddress.IPv6Address(b"\xfe\x80" + bytes(6) + mac[:3] + b"\xff\xfe" + mac[3:]))


def check_tun_neighbor_discovery(stock, device, source, target, peer_ip):
    # Send a normal unicast solicitation with a padded Destination Options header over the stock TAP.
    probe = """
import ipaddress, socket, struct, sys, time

device, source, target, mac = sys.argv[1:]
source = ipaddress.IPv6Address(source).packed
target = ipaddress.IPv6Address(target).packed
remote_mac = bytes.fromhex(mac.replace(':', ''))
ethertype = b'\\x86\\xdd'
with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x86dd)) as tap:
    tap.bind((device, 0x86dd))
    local_mac = tap.getsockname()[4]
    solicitation = b'\\x87' + bytes(7) + target + b'\\x01\\x01' + local_mac
    pseudo_header = struct.pack('!16s16sI3xB', source, target, len(solicitation), 58)
    data = pseudo_header + solicitation
    checksum = sum(struct.unpack(f'!{len(data) // 2}H', data))
    while checksum >> 16:
        checksum = (checksum & 65535) + (checksum >> 16)
    solicitation = solicitation[:2] + struct.pack('!H', ~checksum & 65535) + solicitation[4:]
    extensions = bytes((58, 0, 1, 4, 0, 0, 0, 0))
    ipv6 = struct.pack('!IHBB16s16s', 6 << 28, len(extensions) + len(solicitation), 60, 255, source, target)
    packet = remote_mac + local_mac + ethertype + ipv6 + extensions + solicitation
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        tap.send(packet)
        tap.settimeout(0.25)
        try:
            while time.monotonic() < deadline:
                reply = tap.recv(2048)
                if (reply[:14] == local_mac + remote_mac + ethertype
                    and reply[20:22] == bytes((58, 255)) and reply[22:54] == target + source
                    and reply[54:56] == b'\\x88\\x00' and reply[62:86] == target + b'\\x02\\x01' + remote_mac):
                    sys.exit(0)
        except TimeoutError:
            pass
    sys.exit('no Neighbor Advertisement from the embedded TUN')
"""
    mac = overlay_peer_mac(stock, device, peer_ip)
    result = run(*stock.prefix, sys.executable, "-c", probe, device, source, target, mac, check=False)
    if result.returncode != 0:
        raise RuntimeError(f"the TUN did not handle IPv6 Destination Options in neighbor discovery: {result.stderr}")


def test_tun_neighbor_move(rust, stock, stock_device, root, root_device):
    addresses = {4: ("172.25.59.90", 24), 6: ("fd29:34::90", 64)}
    for family, (address, prefix) in addresses.items():
        assignment = f"{address}/{prefix}"
        flags = ["nodad"] if family == 6 else []
        run(*stock.prefix, "ip", f"-{family}", "address", "add", assignment, "dev", stock_device, *flags)
        until(f"the TUN to resolve the movable IPv{family} address on the first peer", lambda: ping(rust, address))
        tcp_round_trip(rust, stock, address)
        run(*stock.prefix, "ip", f"-{family}", "address", "del", assignment, "dev", stock_device)
        run(*root.prefix, "ip", f"-{family}", "address", "add", assignment, "dev", root_device, *flags)
        until(f"the second peer to answer for the moved IPv{family} address", lambda: ping(stock, address))

    # Both TAP addresses belong to the sender now. A broadcast ARP reply is
    # used here because the stock core scopes broadcast ARP requests by target ADI.
    announce = """
import socket, struct, sys, time

device, ipv4, ipv6 = sys.argv[1:]
v4 = socket.inet_pton(socket.AF_INET, ipv4)
v6 = socket.inet_pton(socket.AF_INET6, ipv6)
all_nodes = socket.inet_pton(socket.AF_INET6, 'ff02::1')
broadcast = bytes([255]) * 6
multicast = bytes((0x33, 0x33, 0, 0, 0, 1))
with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as tap:
    tap.bind((device, 0))
    mac = tap.getsockname()[4]
    arp = struct.pack('!HHBBH6s4s6s4s', 1, 0x0800, 6, 4, 2, mac, v4, broadcast, v4)
    na = struct.pack('!BBHI16sBB6s', 136, 0, 0, 0x20000000, v6, 2, 1, mac)
    pseudo = struct.pack('!16s16sI3xB', v6, all_nodes, len(na), 58) + na
    checksum = sum(struct.unpack(f'!{len(pseudo) // 2}H', pseudo))
    while checksum >> 16:
        checksum = (checksum & 65535) + (checksum >> 16)
    na = na[:2] + struct.pack('!H', ~checksum & 65535) + na[4:]
    header = struct.pack('!IHBB16s16s', 6 << 28, len(na), 58, 255, v6, all_nodes)
    for _ in range(3):
        tap.send(broadcast + mac + struct.pack('!H', 0x0806) + arp)
        tap.send(multicast + mac + struct.pack('!H', 0x86dd) + header + na)
        time.sleep(0.05)
"""
    run(*root.prefix, sys.executable, "-c", announce, root_device, addresses[4][0], addresses[6][0])
    for family, (address, _) in addresses.items():
        until(f"the TUN to resolve the moved IPv{family} address", lambda: ping(rust, address), seconds=10)
        tcp_round_trip(rust, root, address)
    print("The shared TUN resolved moved IPv4 and IPv6 addresses before its old entries expired", flush=True)


def test_ip_port(args, cleanup, rust, stock, root, network, stock_namespace, underlay):
    for node in (root, stock):
        until(f"{node.label} management API", lambda: node.request("info"))
    root_port = root.join(network)
    root_addresses = overlay_addresses(root_port)
    stock_port = stock.join(network)
    stock_addresses = overlay_addresses(stock_port)
    stock_device = stock_port["portDeviceName"]
    stock_link_local = until("the original TAP's link-local address", lambda: next((
        address for address in interface_addresses(stock, stock_device)
        if ":" in address and ipaddress.IPv6Address(address).is_link_local
    ), None))
    device = "rusttier-ip"
    controller_addresses = {4: "172.25.59.2", 6: "fd29:34::2"}
    client_addresses = {4: "172.25.59.22", 6: "fd29:34::22"} if args.host_addresses else controller_addresses
    gateways = [stock_addresses[4], stock_link_local] if args.exit_node else []
    link_local = "fe80::8722"
    local = [f"--local-addresses={client_addresses[4]}/24,{client_addresses[6]}/64,{link_local}/64"] if args.host_addresses else []
    offload = ["--offload"] if args.ip_port_offload else []
    listen = f"[{underlay}]:{PORT}" if ":" in underlay else f"{underlay}:{PORT}"
    log = rust.home / "daemon.log"
    with log.open("w") as output:
        rust.process = subprocess.Popen(
            [*rust.prefix, args.ip_port, rust.home, listen, network, *gateways, *local, *offload],
            stdout=output, stderr=subprocess.STDOUT,
        )
    cleanup.callback(stop, rust.process)

    def ready():
        if rust.process.poll() is not None:
            raise RuntimeError(f"embedded TUN host exited with {rust.process.returncode}")
        link = run(*rust.prefix, "ip", "link", "show", "dev", device, check=False)
        return link.returncode == 0 and set(client_addresses.values()).issubset(interface_addresses(rust, device))

    until("caller-owned TUN assignments", ready)
    if args.host_addresses and set(controller_addresses.values()) & interface_addresses(rust, device):
        raise RuntimeError("the caller-owned TUN also received the controller's assignments")
    link = json.loads(run(*rust.prefix, "ip", "-j", "-d", "link", "show", "dev", device).stdout)[0]
    if link.get("linkinfo", {}).get("info_data", {}).get("type") != "tun":
        raise RuntimeError(f"the embedded client did not use an L3 TUN: {link}")
    for family in (4, 6):
        until(f"L3 IPv{family} to stock", lambda: ping(rust, stock_addresses[family]))
        until(f"L3 IPv{family} to Rust", lambda: ping(stock, client_addresses[family]))
        tcp_round_trip(rust, stock, stock_addresses[family], expected_peer=client_addresses[family])
        tcp_round_trip(stock, rust, client_addresses[family], expected_peer=stock_addresses[family])
    print("A caller-owned TUN exchanged IPv4 and IPv6 with a stock ZeroTier TAP using ARP and NDP", flush=True)
    if args.ip_port_offload:
        if "TUN offload split an outgoing packet" not in log.read_text():
            raise RuntimeError("the offload TUN did not segment an outgoing TCP packet")
        print("The offload TUN segmented outgoing TCP and delivered valid checksums to stock ZeroTier", flush=True)
    if not args.host_addresses:
        link_local = peer_link_local(stock, stock_device, client_addresses[6])
        if link_local not in interface_addresses(rust, device):
            raise RuntimeError(f"the TUN lacks its advertised IPv6 link-local address {link_local}")
    until("stock to the shared TUN's IPv6 link-local address", lambda: ping(stock, f"{link_local}%{stock_device}"))
    until("the shared TUN to the stock IPv6 link-local address", lambda: ping(rust, f"{stock_link_local}%{device}"))
    print("The shared TUN and stock TAP used their IPv6 link-local addresses in both directions", flush=True)
    check_tun_neighbor_discovery(stock, stock_device, stock_link_local, link_local, client_addresses[6])
    print("The TUN answered a stock TAP Neighbor Solicitation carrying IPv6 Destination Options", flush=True)
    exchange_multicast(rust, stock, device, stock_device, client_addresses, stock_addresses)
    print("The shared TUN and stock TAP exchanged IPv4 and IPv6 UDP multicast using kernel socket joins", flush=True)
    for target in ("172.25.59.255", "255.255.255.255"):
        group_round_trip(rust, device, client_addresses[4], stock, stock_device, target)
        group_round_trip(stock, stock_device, stock_addresses[4], rust, device, target)
    print("The shared TUN and stock TAP exchanged directed and limited IPv4 broadcasts", flush=True)
    test_tun_neighbor_move(rust, stock, stock_device, root, root_port["portDeviceName"])

    if args.exit_node:
        run(*stock.prefix, "sysctl", "-qw", "net.ipv4.ip_forward=0", "net.ipv6.conf.all.forwarding=0")
        for family in (4, 6):
            until(f"direct L3 IPv{family} to an overlay peer other than the gateway",
                  lambda: ping(rust, root_addresses[family]))
            tcp_round_trip(rust, root, root_addresses[family], expected_peer=client_addresses[family])
        destination = connect_exit_network(cleanup, stock, stock_namespace)
        for family, target in ((4, "198.51.100.5"), (6, "2001:db8:717::5")):
            route = f"{target}/{'32' if family == 4 else '128'}"
            run(*rust.prefix, "ip", f"-{family}", "route", "add", route, "dev", device)
            until(f"routed L3 IPv{family} through the stock gateway", lambda: ping(rust, target))
            tcp_round_trip(rust, destination, target, expected_peer=client_addresses[family])
        print("The TUN host reached the other overlay peer directly and sent remote traffic through the stock gateway", flush=True)

    stop(rust.process)
    until("caller-owned TUN removed after host exit", lambda: run(
        *rust.prefix, "ip", "link", "show", "dev", device, check=False,
    ).returncode != 0)


def test_ip_port_configuration(args, cleanup, root, rust, stock, moon_id, root_address, underlay):
    network = f"{moon_id}000004"
    with (root.home / "daemon.log").open("w") as output:
        root.process = subprocess.Popen([args.ip_port_controller, root.home, root_address, moon_id],
                                        stdout=output, stderr=subprocess.STDOUT)
    cleanup.callback(stop, root.process)
    stock.start(cleanup, args.upstream)
    until("stock management API", lambda: stock.request("info"))
    stock_device = stock.join(network)["portDeviceName"]

    device = "rusttier-ip"
    host = {4: "172.26.9.22", 6: "fd26:9::22"}
    selected = [f"--local-addresses={host[4]}/24,{host[6]}/64", "--follow-device-addresses"] if args.host_addresses else []
    offload = ["--offload"] if args.ip_port_offload else []
    listen = f"[{underlay}]:{PORT}" if ":" in underlay else f"{underlay}:{PORT}"
    log = rust.home / "daemon.log"
    with log.open("w") as output:
        rust.process = subprocess.Popen(
            [*rust.prefix, args.ip_port, rust.home, listen, network, *selected, *offload],
            stdout=output, stderr=subprocess.STDOUT,
        )
    cleanup.callback(stop, rust.process)

    def link_at(expected_mtu, expected, absent=()):
        if rust.process.poll() is not None:
            raise RuntimeError(f"embedded TUN host exited with {rust.process.returncode}")
        link = run(*rust.prefix, "ip", "-j", "link", "show", "dev", device, check=False)
        if link.returncode != 0:
            return None
        snapshot = json.loads(link.stdout)[0]
        addresses = interface_addresses(rust, device)
        if snapshot["mtu"] == expected_mtu and set(expected) <= addresses and addresses.isdisjoint(absent):
            return snapshot["ifindex"]

    initial = {4: "172.26.1.2", 6: "fd26:1::2"}
    updated = {4: "172.26.2.2", 6: "fd26:2::2"}
    current = host if args.host_addresses else initial
    index = until("initial managed TUN configuration", lambda: link_at(1450, current.values()))
    external = {4: "192.0.2.98", 6: "fd26:a::98"}
    run(*rust.prefix, "ip", "address", "add", f"{external[4]}/24", "dev", device)
    run(*rust.prefix, "ip", "-6", "address", "add", f"{external[6]}/64", "dev", device)
    if args.host_addresses:
        stock_addresses = {4: "172.26.9.1", 6: "fd26:9::1"}
        run(*stock.prefix, "ip", "address", "add", f"{stock_addresses[4]}/24", "dev", stock_device)
        run(*stock.prefix, "ip", "-6", "address", "add", f"{stock_addresses[6]}/64", "dev", stock_device)
    else:
        stock_addresses = {4: "172.26.1.1", 6: "fd26:1::1"}
    for address in stock_addresses.values():
        until(f"initial traffic to {address}", lambda: ping(rust, address))
    managed_link_local = set()
    if not args.host_addresses:
        until("stock to resolve the initial TUN IPv6 address", lambda: ping(stock, initial[6]))
        managed_link_local.add(peer_link_local(stock, stock_device, initial[6]))

    revision = root.home / "tun-revision"
    revision.write_text("2\n", encoding="ascii")
    current = host if args.host_addresses else updated
    absent = {*initial.values(), *updated.values()} if args.host_addresses else set(initial.values())
    expected = {*current.values(), *external.values(), *managed_link_local}
    if until("live TUN address and MTU update", lambda: link_at(2300, expected, absent)) != index:
        raise RuntimeError("the TUN was recreated during a configuration update")
    until("stock daemon accepted signed revision 2", lambda: any(
        entry["nwid"] == network and entry["netconfRevision"] == 2 for entry in stock.request("listnetworks") or []))
    if not args.host_addresses:
        stock_addresses = {4: "172.26.2.1", 6: "fd26:2::1"}

    def large_ping(source, address):
        return run(*source.prefix, "ping", "-n", "-c", "1", "-W", "1", "-M", "do",
                   "-s", "1800", address, check=False).returncode == 0

    for family in (4, 6):
        until(f"larger IPv{family} packet after MTU increase", lambda: large_ping(rust, stock_addresses[family]))
        tcp_round_trip(stock, rust, current[family], expected_peer=stock_addresses[family])
    revision.write_text("3\n", encoding="ascii")
    if until("live TUN MTU decrease", lambda: link_at(1280, expected, absent)) != index:
        raise RuntimeError("the TUN was recreated during an MTU decrease")
    for address in stock_addresses.values():
        until(f"ordinary traffic after MTU decrease to {address}", lambda: ping(rust, address))
        if large_ping(rust, address):
            raise RuntimeError(f"the reduced MTU allowed an oversized packet to {address}")
    print("Signed updates changed the live TUN MTU and preserved the expected managed and host addresses", flush=True)

    if args.host_addresses:
        replacement = {4: "172.26.9.44", 6: "fd26:9::44"}
        for family, length in ((4, 24), (6, 64)):
            run(*rust.prefix, "ip", f"-{family}", "address", "del", f"{host[family]}/{length}", "dev", device)
            run(*rust.prefix, "ip", f"-{family}", "address", "add", f"{replacement[family]}/{length}", "dev", device)
        for family, address in replacement.items():
            until(f"stock to resolve the replacement IPv{family} address", lambda: ping(stock, address))
            tcp_round_trip(rust, stock, stock_addresses[family], expected_peer=address)
            old = host[family]
            run(*stock.prefix, "ip", f"-{family}", "neigh", "del", old, "dev", stock_device, check=False)
            if ping(stock, old):
                raise RuntimeError(f"the TUN still replied on its removed address {old}")
            neighbors = json.loads(run(*stock.prefix, "ip", f"-{family}", "-j", "neigh", "show",
                                       "to", old, "dev", stock_device).stdout)
            if not neighbors:
                raise RuntimeError(f"the stock kernel did not attempt neighbor discovery for {old}")
            if any(entry.get("lladdr") for entry in neighbors):
                raise RuntimeError(f"the port still answered neighbor discovery for {old}")
        remaining = {*replacement.values(), *external.values()}
        absent |= set(host.values())
        if link_at(1280, remaining, absent) != index:
            raise RuntimeError("the host address update changed the TUN device or controller address policy")
        expected = remaining
        current = replacement
        print("The shared TUN replaced host-owned IPv4 and IPv6 addresses and stopped answering for the old ones", flush=True)

    def observed_status(status):
        if rust.process.poll() is not None:
            raise RuntimeError(f"embedded TUN host exited with {rust.process.returncode}")
        return f"TUN network status changed to Some({status})" in log.read_text()

    revision.write_text("4\n", encoding="ascii")
    until("the shared TUN to observe controller denial", lambda: observed_status("AccessDenied"), seconds=90)
    retained = expected if args.host_addresses else set(external.values())
    removed = absent if args.host_addresses else absent | set(current.values()) | managed_link_local
    if until("address policy on the denied TUN", lambda: link_at(1280, retained, removed)) != index:
        raise RuntimeError("controller denial recreated the caller's TUN")
    for family in (4, 6):
        if ping(stock, current[family]) or ping(rust, stock_addresses[family]):
            raise RuntimeError(f"the denied TUN still exchanged IPv{family} traffic")

    revision.write_text("5\n", encoding="ascii")
    until("the shared TUN to observe reauthorization", lambda: observed_status("Ok"))
    if until("addresses on the reauthorized TUN", lambda: link_at(1280, expected, absent)) != index:
        raise RuntimeError("reauthorization recreated the caller's TUN")
    for family in (4, 6):
        until(f"stock to resolve reauthorized IPv{family}", lambda: ping(stock, current[family]))
        tcp_round_trip(rust, stock, stock_addresses[family], expected_peer=current[family])
        tcp_round_trip(stock, rust, current[family], expected_peer=stock_addresses[family])
    for address in managed_link_local:
        until("stock to reach the reauthorized link-local address", lambda: ping(stock, f"{address}%{stock_device}"))
    exchange_multicast(rust, stock, device, stock_device, current, stock_addresses)
    print("Controller denial stopped IPv4 and IPv6 traffic, and the same TUN recovered unicast and multicast", flush=True)


def test_moon_management(directory, rust, stock, stock_cli, moon_id):
    world_id = f"{int(moon_id, 16):016x}"
    expected = next(moon for moon in stock.request("listmoons") if moon["id"] == world_id)
    via_stock_cli = json.loads(run(*rust.command_for(stock_cli), "listmoons").stdout)
    if rust.request("moon", world_id) != expected or via_stock_cli != [expected]:
        raise RuntimeError("Rust and stock ZeroTier reported different Moon definitions")
    run(*rust.command_for(stock_cli), "deorbit", moon_id)
    cache = rust.home / "moons.d" / f"{world_id}.moon"
    if cache.exists() or rust.request("listmoons") != []:
        raise RuntimeError("deorbit did not clear the Moon and its cached definition")

    shutil.copyfile(directory / cache.name, cache)
    if json.loads(rust.command("--json", "orbit", moon_id).stdout) != expected:
        raise RuntimeError("orbit did not load the cached signed definition")
    rust.command("deorbit", world_id)
    pending = json.loads(rust.command("--json", "orbit", moon_id, moon_id).stdout)
    if not pending or pending.get("waiting") is not True:
        raise RuntimeError("orbit did not report the pending seed request")
    # The native core can wait for its next 60-second full HELLO on an existing path.
    until("signed Moon fetched over the wire", lambda: rust.request("moon", world_id) == expected, seconds=75)
    if cache.read_bytes() != (directory / cache.name).read_bytes():
        raise RuntimeError("the fetched Moon differed from the signed definition")
    print("Moon management matched the upstream API and restored the signed definition from its seed", flush=True)


def test_stock_import_from_rusttier_moon(directory, args, cleanup, root, stock, moon_id, root_address):
    world_id = f"{int(moon_id, 16):016x}"
    stock_cache = stock.home / "moons.d" / f"{world_id}.moon"
    previous = stock_cache.read_bytes()

    # Sign a new revision with the original key. The stock client keeps its
    # older record, so it still knows the numeric endpoint and trusts updates.
    update = directory / "moon-update"
    update.mkdir()
    idtool = args.rusttier_idtool or (directory / "zerotier-idtool")
    template = directory / "moon.json"
    if args.rusttier_idtool:
        document = json.loads(template.read_text(encoding="utf-8"))
        host = f"[{root_address}]" if ":" in root_address else root_address
        document["roots"][0]["rusttierEndpoints"] = [f"tcp://{host}:18443"]
        template = update / "moon.json"
        template.write_text(json.dumps(document), encoding="utf-8")
    run(idtool, "genmoon", template, cwd=update)
    definition = (update / stock_cache.name).read_bytes()
    if args.rusttier_idtool:
        if len(definition) <= len(previous):
            raise RuntimeError("the RustTier template did not generate an endpoint attachment")
        # The numeric endpoints and root identities did not change. The last
        # two bytes of the standard World are its empty dictionary length.
        standard = definition[:len(previous) - 2] + b"\0\0"
    else:
        standard = definition
    if int.from_bytes(definition[9:17], "big") <= int.from_bytes(previous[9:17], "big"):
        raise RuntimeError("the replacement Moon did not have a newer timestamp")

    if hasattr(root, "process"):
        stop(root.process)
    stop(stock.process)
    root.rust = True
    root.cli = args.rusttier_cli
    (root.home / "moons.d" / stock_cache.name).write_bytes(definition)
    tcp_host = f"[{root_address}]" if ":" in root_address else root_address
    (root.home / "local.conf").write_text(json.dumps({"settings": {
        "moonTcpListen": [f"{tcp_host}:18443"],
        "allowSecondaryPort": False,
        "allowTcpFallbackRelay": False,
        "portMappingEnabled": False,
    }}), encoding="utf-8")
    root.start(cleanup, args.rusttier_one, headless=True)
    until("RustTier seed to load the newer signed Moon", lambda: root.request("moon", world_id))
    until("the extended Moon TCP listener",
          lambda: run(*root.prefix, "ss", "-H", "-ltn", "sport", "=", ":18443").stdout.strip())
    root_id = (root.home / "identity.public").read_text().split(":", 1)[0]
    stock.start(cleanup, args.upstream)

    until("stock ZeroTier to accept the newer signed Moon from RustTier",
          lambda: stock_cache.read_bytes() == standard, seconds=75)
    until("stock ZeroTier to use the Moon's numeric UDP path",
          lambda: (preferred_path(stock, root_id) or "").startswith(f"{root_address}/"))
    print("Stock ZeroTier accepted the exact signed Moon update over UDP from a RustTier root with TCP enabled", flush=True)


def configure_relay(rust, address, forced, peer):
    config = {"settings": {
        "tcpFallbackRelay": f"{address}/443", "forceTcpRelay": forced, "enableMetrics": True,
        "peerSpecificBonds": {peer: "none"},
    }}
    (rust.home / "local.conf").write_text(json.dumps(config), encoding="utf-8")


def test_tcp_fallback(directory, args, cleanup, rust, stock, root, moon_id, rust_namespace):
    def tunneled():
        status = rust.request("info") or {}
        return status.get("tcpFallbackActive") and status.get("online")

    def assert_network_connectivity():
        rust_addresses = overlay_addresses(rust.join(network))
        for family in (4, 6):
            until(f"relayed IPv{family} ping", lambda: ping(rust, stock_addresses[family]))
        tcp_round_trip(rust, stock, stock_addresses[4])
        tcp_round_trip(stock, rust, rust_addresses[6])

    def update_relay(settings):
        code, _, _ = local_http(rust, "PUT", "/config/settings", settings)
        if code != 200:
            raise RuntimeError(f"the daemon rejected a live TCP relay update: {code}")

    def relay_connections():
        return run(*rust.prefix, "ss", "-Hnt", "state", "established", "dport", "=", ":443").stdout

    def move_relay_source(previous, replacement):
        run(*rust.prefix, "ip", "addr", "del", f"{previous}/24", "dev", "node-rust")
        assign_underlay(rust.prefix, "node-rust", replacement)
        def reconnected():
            # ss can display device-bound sources as address%interface:port.
            sources = {line.split()[-2].rsplit(":", 1)[0].split("%", 1)[0]
                       for line in relay_connections().splitlines()}
            return replacement in sources and previous not in sources and tunneled()

        try:
            until(f"relay TCP connection from {replacement}", reconnected)
            until(f"overlay traffic through the relay at {replacement}",
                  lambda: ping(rust, stock_addresses[4]), seconds=35)
        except RuntimeError as error:
            raise RuntimeError(f"{error}\nTCP sockets {relay_connections()}\n"
                               f"Rust peers {rust.request('listpeers')}\n"
                               f"Stock peers {stock.request('listpeers')}") from error
        print(f"Relay reconnected from {replacement} and restored overlay traffic", flush=True)

    with (directory / "relay.log").open("w") as output:
        relay = subprocess.Popen([args.tcp_relay], stdout=output, stderr=subprocess.STDOUT)
    cleanup.callback(stop, relay)

    for node in (root, stock):
        until(f"{node.label} management API", lambda: node.request("info"))
    network = f"ff0a{moon_id}01"
    root.join(network)
    stock_addresses = overlay_addresses(stock.join(network))

    configure_relay(rust, "192.0.0.1", True, moon_id)
    rust.start(cleanup, args.rusttier_one)
    until("forced TCP relay", tunneled)
    if rust.command("info").stdout.split()[-1] != "TUNNELED":
        raise RuntimeError("the CLI did not report its TCP relay connection")
    if (rust.request("peer", moon_id) or {}).get("tunneled") is not True:
        raise RuntimeError("the peer API did not report the tunnel")
    peer_output = rust.command("peers").stdout.splitlines()
    moon = next((line.split() for line in peer_output if line.startswith(f"{moon_id} ")), [])
    stock_peer_output = run(*rust.command_for(stock.cli), "peers").stdout.splitlines()
    if (moon[4:5] != ["RELAY"] or not stock_peer_output[-1].startswith("NOTE: Currently tunneling through a TCP relay.")
        or peer_output[-1] != stock_peer_output[-1]):
        raise RuntimeError("the peer table did not report the TCP relay")
    if relay.poll() is not None:
        raise RuntimeError("the upstream relay exited unexpectedly")
    assert_network_connectivity()

    def relayed_bytes():
        code, _, data = local_http(rust, "GET", "/metrics", token="metricstoken.secret", carrier="bearer")
        if code == 200:
            counters = data_counters(data, "tcp")
            if counters.get("rx", 0) > 0 and counters.get("tx", 0) > 0:
                return data

    metrics = until("TCP relay traffic counters", relayed_bytes)
    if data_counters(metrics, "udp") != {"rx": 0, "tx": 0}:
        raise RuntimeError("forced TCP relay incorrectly reported UDP traffic")
    print("Forced TCP relay carried IPv4 and IPv6 overlay traffic through the upstream proxy", flush=True)

    # The same pinned proxy also listens on a second address in this namespace.
    assign_underlay((), "underlay", "192.0.0.19")
    update_relay({"tcpFallbackRelay": "192.0.0.19/443"})
    until("active session on the reloaded relay endpoint", lambda: "192.0.0.19:443" in relay_connections()
          and "192.0.0.1:443" not in relay_connections() and tunneled())
    assert_network_connectivity()

    def relay_closed():
        status = rust.request("info") or {}
        return status.get("tcpFallbackActive") is False and not relay_connections()

    config_path = rust.home / "local.conf"
    config = json.loads(config_path.read_text(encoding="utf-8"))
    config_path.write_text(json.dumps({**config, "physical": {"192.0.0.19/32": {"blacklist": True}}}),
                           encoding="utf-8")
    until("physical exclusion to close the established relay", relay_closed)
    config_path.write_text(json.dumps(config), encoding="utf-8")
    until("TCP relay to reconnect after clearing the address exclusion", tunneled)
    update_relay({"interfacePrefixBlacklist": ["node-rust"]})
    until("interface exclusion to close the established relay", relay_closed)
    update_relay({"interfacePrefixBlacklist": []})
    until("TCP relay to reconnect after clearing the interface exclusion", tunneled)
    assert_network_connectivity()
    print("Live address and interface exclusions closed the relay and allowed later recovery", flush=True)

    move_relay_source("192.0.0.2", "192.0.0.22")
    assert_network_connectivity()
    move_relay_source("192.0.0.22", "192.0.0.2")

    update_relay({"forceTcpRelay": False, "allowTcpFallbackRelay": False,
                  "portMappingEnabled": False, "allowSecondaryPort": False})
    until("the previous TCP relay session closed", lambda: not relay_connections())
    until("UDP sockets restored after disabling forced relay", lambda: (
        (status := rust.request("info")) and not status["tcpFallbackActive"]
        and status["config"]["settings"]["listeningOn"] == [f"192.0.0.2/{PORT}"]
    ))
    assert_network_connectivity()
    update_relay({"forceTcpRelay": True, "allowTcpFallbackRelay": True})
    until("forced relay enabled while running", lambda: tunneled() and not (
        rust.request("info")["config"]["settings"]["listeningOn"]
    ))
    assert_network_connectivity()
    print("The running daemon changed relay endpoints and switched between TCP relay and UDP", flush=True)

    stop(rust.process)
    run(*rust_namespace.prefix, "nft", "-f", "-", input="""
    table inet rusttier_test {
        chain input { type filter hook input priority 0; meta l4proto udp drop; }
        chain output { type filter hook output priority 0; meta l4proto udp drop; }
    }
    """)
    configure_relay(rust, "192.0.0.1", False, moon_id)
    rust.start(cleanup, args.rusttier_one)
    starting = until("auto fallback daemon", lambda: rust.request("info"))
    if starting["tcpFallbackActive"]:
        raise RuntimeError("TCP fallback activated before giving UDP a chance")
    if args.relay_resume:
        rust.process.send_signal(signal.SIGSTOP)
        try:
            # Let the original startup grace elapse while the service cannot poll.
            time.sleep(62)
        finally:
            resumed = time.monotonic()
            rust.process.send_signal(signal.SIGCONT)

        def tunneled_after_resume():
            status = rust.request("info") or {}
            if status.get("tcpFallbackActive") and time.monotonic() - resumed < 58:
                raise RuntimeError("automatic TCP fallback reused its grace period from before resume")
            return status.get("tcpFallbackActive") and status.get("online")

        until("automatic TCP fallback after the post-resume UDP grace", tunneled_after_resume, seconds=95)
        print("Automatic fallback gave UDP a new grace period after resume", flush=True)
    else:
        until("automatic TCP fallback after UDP was blocked", tunneled, seconds=95)
    assert_network_connectivity()
    move_relay_source("192.0.0.2", "192.0.0.22")
    assert_network_connectivity()
    print("With UDP blocked, automatic fallback carried traffic through the upstream proxy", flush=True)

    run(*rust_namespace.prefix, "nft", "delete", "table", "inet", "rusttier_test")

    def direct():
        status = rust.request("info") or {}
        return status.get("online") and status.get("tcpFallbackActive") is False

    until("direct UDP recovery", direct, seconds=75)
    assert_network_connectivity()
    print("The TCP connection closed after UDP recovered and overlay traffic kept working", flush=True)


def mapping_lan(namespace):
    ip("link", "add", "gateway-lan", "type", "veth", "peer", "name", "node-rust")
    ip("link", "set", "node-rust", "netns", str(namespace.pid))
    assign_underlay((), "gateway-lan", "10.249.20.1")
    ip("link", "set", "gateway-lan", "up")
    assign_underlay(namespace.prefix, "node-rust", "10.249.20.2")
    run(*namespace.prefix, "ip", "link", "set", "node-rust", "up")
    run(*namespace.prefix, "ip", "route", "add", "default", "via", "10.249.20.1")


def rendezvous_gateway(cleanup, client, label, inside, public, public_port, moon, remote, remote_port):
    gateway = NetworkNamespace(cleanup, label, public)
    wan = f"node-{label}"
    router = str(ipaddress.IPv4Address(inside) - 1)
    run(*gateway.prefix, "ip", "link", "add", "inside", "type", "veth", "peer", "name", "node-link",
        "netns", str(client.pid))
    assign_underlay(gateway.prefix, "inside", router)
    assign_underlay(client.prefix, "node-link", inside)
    run(*gateway.prefix, "ip", "link", "set", "inside", "up")
    run(*client.prefix, "ip", "link", "set", "node-link", "up")
    run(*client.prefix, "ip", "route", "add", "default", "via", router)
    run(*gateway.prefix, "sysctl", "-qw", "net.ipv4.ip_forward=1")
    run(*gateway.prefix, "nft", "-f", "-", input=f"""
    table ip rendezvous {{
        counter probe_in {{ }}
        counter probe_out {{ }}
        chain observe {{
            type filter hook prerouting priority raw;
            iifname "inside" ip daddr {remote} ip ttl 2 udp dport {remote_port} udp length 12 counter name probe_in
        }}
        chain translate {{
            type nat hook postrouting priority srcnat;
            oifname "{wan}" ip saddr {inside} meta l4proto udp snat to {public}:{public_port}
        }}
        chain direct {{
            ip ttl 1 udp dport {remote_port} udp length 12 accept
        }}
        chain forward {{
            type filter hook forward priority filter; policy drop;
            iifname "inside" oifname "{wan}" ip daddr {remote} jump direct
            iifname "inside" oifname "{wan}" ip daddr {remote} drop
            ct state established,related accept
            iifname "inside" oifname "{wan}" ip daddr {moon} meta l4proto udp accept
        }}
        chain translated_probes {{
            type filter hook postrouting priority srcnat + 1;
            oifname "{wan}" ip saddr {public} ip daddr {remote} ip ttl 1 udp sport {public_port} udp dport {remote_port} udp length 12 counter name probe_out
        }}
        chain inbound {{
            type filter hook input priority filter; policy drop;
        }}
    }}
    """)
    return gateway


def test_nat_rendezvous(args, cleanup, root, rust, stock, moon, moon_address, externals, clients):
    ports = [41040, 41041]
    gateways = [
        rendezvous_gateway(cleanup, client, f"nat{idx}", f"10.249.{20 + idx}.2", externals[idx],
                           ports[idx], moon_address, externals[1 - idx], ports[1 - idx])
        for idx, client in enumerate(clients)
    ]
    for node, binary in ((root, args.upstream), (rust, args.rusttier_one), (stock, args.upstream)):
        config = {"settings": {"allowSecondaryPort": False, "allowTcpFallbackRelay": False,
                               "portMappingEnabled": False}}
        (node.home / "local.conf").write_text(json.dumps(config), encoding="utf-8")
        node.start(cleanup, binary)
        until(f"{node.label} NAT test management API", lambda: node.request("info"))

    network = f"ff0a{moon}01"
    root.join(network)
    members = [rust, stock]
    endpoints = [f"{address}/{port}" for address, port in zip(externals, ports)]
    nodes = [node.request("info")["address"] for node in members]
    for node_id, endpoint in zip(nodes, endpoints):
        until(f"Moon sees {endpoint} for {node_id}", lambda: preferred_path(root, node_id) == endpoint)
    networks = [node.join(network) for node in members]
    ips = [overlay_addresses(config) for config in networks]
    # Prepare unicast traffic while the gateways still force ordinary packets through the Moon.
    for idx, node in enumerate(members):
        run(*node.prefix, "ip", "neigh", "replace", ips[1 - idx][4], "lladdr", networks[1 - idx]["mac"],
            "nud", "permanent", "dev", networks[idx]["portDeviceName"])

    def received_probe(gateway, name):
        result = run(*gateway.prefix, "nft", "-j", "list", "counter", "ip", "rendezvous", name)
        return next(entry["counter"]["packets"] for entry in json.loads(result.stdout)["nftables"]
                    if "counter" in entry)

    def paths():
        return [preferred_path(node, nodes[1 - idx]) for idx, node in enumerate(members)]

    def probes():
        return [(received_probe(gateway, "probe_in"), received_probe(gateway, "probe_out"))
                for gateway in gateways]

    def introduced():
        for idx, node in enumerate(members):
            ping(node, ips[1 - idx][4])
        return all(inside and outside for inside, outside in probes())

    try:
        until("Moon introductions and low-TTL probes", introduced, seconds=65)
    except RuntimeError as error:
        raise RuntimeError(f"{error}. Direct paths {paths()!r}, probe counters {probes()!r}") from error
    print("Both NAT gateways recorded the rendezvous probes at TTL 2 inbound and TTL 1 outbound", flush=True)
    for gateway in gateways:
        run(*gateway.prefix, "nft", "add", "rule", "ip", "rendezvous", "direct", "meta", "l4proto", "udp", "accept")

    def discovered():
        for idx, node in enumerate(members):
            ping(node, ips[1 - idx][4])
        return paths() == endpoints[::-1]

    until("direct paths between the two translated WAN endpoints", discovered, seconds=45)
    stop(root.process)
    for idx, node in enumerate(members):
        for family in (4, 6):
            target = ips[1 - idx][family]
            until(f"direct IPv{family} traffic from {node.label}", lambda: ping(node, target))
            tcp_round_trip(node, members[1 - idx], target, expected_peer=ips[idx][family])
    print("Both clients exchanged IPv4 and IPv6 TCP directly between translated ports after the Moon stopped", flush=True)


def test_port_mapping(args, cleanup, rust, stock, root, moon_id, external):
    from threading import Event

    import mapping_gateway

    local = "10.249.20.2"
    secondary, tertiary = 36046, 36047
    public_port = {"nat-pmp": 43123, "upnp-permanent": tertiary + 1}.get(args.port_mapping, tertiary)
    run("sysctl", "-w", "net.ipv4.ip_forward=1")
    run("nft", "-f", "-", input=f"""
    table ip rusttier_test {{
        chain packets {{
            type nat hook prerouting priority dstnat;
            iifname "underlay" ip daddr {external} udp dport {public_port} dnat to {local}:{tertiary}
        }}
        chain forward {{
            type filter hook forward priority filter; policy drop;
            ct state established,related accept
            iifname "underlay" oifname "gateway-lan" ct status dnat udp dport {tertiary} accept
        }}
    }}
    """)
    hold_renewals = Event()
    stop_grants = Event()
    pmp_grants = []
    slow_queries, queried, stall_specific = Event(), Event(), Event()
    igd_mappings = {}
    requests = mapping_gateway.start(cleanup, args.port_mapping, "10.249.20.1", external, public_port,
                                     hold_renewals=hold_renewals, commit_delays=(0, 0.8, 2.2), mappings=igd_mappings,
                                     slow_queries=slow_queries, queried=queried,
                                     specific_lookup=args.port_mapping == "upnp", stall_specific=stall_specific,
                                     pmp_lifetime=2, stop_grants=stop_grants, pmp_grants=pmp_grants)
    config = {"settings": {"secondaryPort": str(secondary), "tertiaryPort": str(tertiary),
                           "allowTcpFallbackRelay": False}}
    (rust.home / "local.conf").write_text(json.dumps(config), encoding="utf-8")
    if args.port_mapping == "nat-pmp":
        historical = {"gateway": "10.249.21.1:80", "control": "/control", "service": mapping_gateway.SERVICE,
                      "local": f"{local}:{tertiary}", "external": public_port, "description": "previous gateway"}
        (rust.home / "upnp-mappings.json").write_text(json.dumps([historical]))
    rust.start(cleanup, args.rusttier_one)

    def runtime_config():
        return (rust.request("info") or {}).get("config", {}).get("settings", {})

    def mapped():
        settings = runtime_config()
        return settings if settings.get("portMappedAddress") == f"{external}/{public_port}" else None

    settings = until(f"{args.port_mapping} public UDP endpoint", mapped,
                     seconds=4 if args.port_mapping == "nat-pmp" else 25)
    listening = {f"{local}/{port}" for port in (PORT, secondary, tertiary)}
    if set(settings["listeningOn"]) != listening:
        raise RuntimeError("daemon did not bind the configured primary, secondary and tertiary ports")
    if args.port_mapping == "nat-pmp":
        until("NAT-PMP renewal", lambda: (tertiary, public_port, 600) in requests)
    elif (local, tertiary, tertiary, 600) not in requests:
        raise RuntimeError("the UPnP gateway did not receive the requested mapping")
    if args.port_mapping == "upnp-permanent" and (local, tertiary, public_port, 0) not in requests:
        raise RuntimeError("the UPnP gateway did not receive a permanent mapping after rejecting the finite lease")
    print(f"{args.port_mapping} negotiated {external}/{public_port} for UDP port {tertiary}", flush=True)

    for node in (root, stock):
        until(f"{node.label} management API", lambda: node.request("info"))
    for node in (rust, stock):
        # The native core chooses one IPv4 endpoint per probe. Each client
        # can establish a path through only one of this Moon's two interfaces.
        until(f"{node.label} path to Moon", lambda: preferred_path(node, moon_id), seconds=60)
    network = f"ff0a{moon_id}01"
    root.join(network)
    rust_status = rust.request("info")
    rust_addresses = overlay_addresses(rust.join(network))
    stock_addresses = overlay_addresses(stock.join(network))
    until("overlay peer discovery", lambda: ping(stock, rust_addresses[4]))
    until("mapped direct path to Rust", lambda: preferred_path(stock, rust_status["address"]) == f"{external}/{public_port}")
    for family in (4, 6):
        until(f"mapped path IPv{family} ping", lambda: ping(stock, rust_addresses[family]))
    tcp_round_trip(stock, rust, rust_addresses[4])
    tcp_round_trip(rust, stock, stock_addresses[6])
    print(f"{args.port_mapping} mapped a distinct UDP port and a stock peer used it for direct traffic", flush=True)

    release = (tertiary, 0, 0) if args.port_mapping == "nat-pmp" else (None, None, public_port, 0)
    run(*rust.prefix, "ip", "route", "delete", "default")
    until("mapping withdrawn when the gateway route disappeared", lambda: runtime_config().get("portMappedAddress", "") is None)
    until("old gateway received mapping removal", lambda: requests.count(release) == 1)
    run(*rust.prefix, "ip", "route", "add", "default", "via", "10.249.20.1")
    until("mapping restored after the gateway route returned", mapped)

    if args.port_mapping == "upnp":
        queried.clear()
        stall_specific.set()
    code, _, _ = local_http(rust, "PUT", "/config/settings", {
        "portMappingEnabled": False, "allowSecondaryPort": False,
    })
    if code != 200:
        raise RuntimeError("could not disable port mapping on the running daemon")
    until("mapping and auxiliary UDP sockets released without restarting", lambda: (
        (current := runtime_config()).get("portMappedAddress", "") is None
        and current["listeningOn"] == [f"{local}/{PORT}"]
    ))
    until("gateway received mapping removal on reload", lambda: requests.count(release) == 2)
    if args.port_mapping == "upnp":
        stall_specific.clear()
        if not queried.is_set():
            raise RuntimeError("a stalled specific mapping lookup did not fall back to enumeration")
    code, _, _ = local_http(rust, "PUT", "/config/settings", {
        "portMappingEnabled": True, "allowSecondaryPort": True, "secondaryPort": secondary + 2,
    })
    if code != 200:
        raise RuntimeError("could not enable port mapping on the running daemon")
    new_listening = {f"{local}/{port}" for port in (PORT, secondary + 2, tertiary)}
    until("mapping restored and auxiliary UDP port changed without restarting", lambda: (
        (current := mapped()) and set(current["listeningOn"]) == new_listening
    ))
    until("peer traffic recovered after the mapped UDP socket was reopened", lambda: ping(stock, rust_addresses[4]))
    tcp_round_trip(stock, rust, rust_addresses[4])

    if args.port_mapping == "nat-pmp":
        renew = (tertiary, public_port, 600)
        hold_renewals.set()
        count = requests.count(renew)
        until("gateway to receive a renewal it will leave unanswered", lambda: requests.count(renew) > count)
    rust.process.terminate()
    if rust.process.wait(timeout=4.5) != 0:
        raise RuntimeError("the daemon failed to finish port mapping cleanup during shutdown")
    until("gateway received explicit mapping removal on shutdown", lambda: requests.count(release) == 3)
    if args.port_mapping == "nat-pmp":
        hold_renewals.clear()
        rust.start(cleanup, args.rusttier_one)
        until("short mapping before withdrawal of grants", mapped, seconds=4)
        stop_grants.set()
        expiry = pmp_grants[-1] + 2
        time.sleep(max(0, expiry + 0.25 - time.monotonic()))
        if mapped():
            raise RuntimeError("the API exposed a NAT-PMP endpoint after its hard expiry")
        stop(rust.process)
    if args.port_mapping == "upnp-permanent":
        hold_renewals.set()
        permanent = (local, tertiary, public_port, 0)
        pending = ("pending", public_port)

        def stop_during_request(commit_first):
            count = requests.count(pending)
            committed = requests.count(permanent)
            rust.start(cleanup, args.rusttier_one)
            until("gateway to receive the permanent mapping request", lambda: requests.count(pending) > count)
            if commit_first:
                until("gateway to commit the request", lambda: requests.count(permanent) > committed)
            rust.process.terminate()
            if rust.process.wait(timeout=4.5) != 0:
                raise RuntimeError("the daemon could not shut down during the pending permanent mapping")
            until("gateway to commit the outstanding request", lambda: requests.count(permanent) > committed)

        stop_during_request(commit_first=True)
        until("gateway to remove the already committed permanent mapping", lambda: requests.count(release) == 4)
        stop_during_request(commit_first=False)
        until("gateway to remove the late permanent mapping", lambda: requests.count(release) == 5)
        stop_during_request(commit_first=False)
        journal = json.loads((rust.home / "upnp-mappings.json").read_text())
        if requests.count(release) != 5 or len(journal) != 1 or journal[0]["external"] != public_port:
            raise RuntimeError("the daemon lost the unconfirmed mapping before restart")
        hold_renewals.clear()
        rust.start(cleanup, args.rusttier_one)
        until("recovery to delete the pending mapping and publish its replacement",
              lambda: requests.count(release) == 6 and mapped())
        if any(request == (None, None, tertiary, 0) for request in requests):
            raise RuntimeError("the daemon deleted the gateway's conflicting port")

        journal_path = rust.home / "upnp-mappings.json"
        confirmed, = json.loads(journal_path.read_bytes())
        if not confirmed["confirmed"]:
            raise RuntimeError("the active UPnP mapping had no confirmed recovery record")
        original = dict(igd_mappings[public_port])
        foreign = {**original, "NewInternalClient": "10.249.20.9", "NewPortMappingDescription": "administrator"}
        igd_mappings[public_port] = foreign
        stop(rust.process)
        if igd_mappings.get(public_port) != foreign or json.loads(journal_path.read_bytes()):
            raise RuntimeError("shutdown removed a mapping reassigned by the gateway administrator")

        del igd_mappings[public_port]
        delayed = {**confirmed, "confirmed": False, "requested_at": int(time.time())}
        old_port = public_port + 10
        journal_path.write_text(json.dumps([{**delayed, "external": old_port}]))
        queried.clear()
        rust.start(cleanup, args.rusttier_one)
        until("healthy UPnP mapping after the initial recovery check", lambda: queried.is_set() and mapped())
        igd_mappings[old_port] = {**original, "NewExternalPort": str(old_port)}
        until("late historical mapping removed alongside the healthy UPnP mapping",
              lambda: old_port not in igd_mappings and public_port in igd_mappings and mapped(), seconds=30)
        stop(rust.process)

        # Recover a late mapping at the end of a slow table while NAT-PMP
        # maintains the current endpoint after the DHCP address changes.
        delayed["requested_at"] = int(time.time())
        journal_path.write_text(json.dumps([delayed]))
        run(*rust.prefix, "ip", "addr", "del", local + "/24", "dev", "node-rust")
        current_local = "10.249.20.3"
        assign_underlay(rust.prefix, "node-rust", current_local)
        run(*rust.prefix, "ip", "route", "replace", "default", "via", "10.249.20.1", "dev", "node-rust")
        with ExitStack() as pmp:
            pmp_requests = mapping_gateway.start(pmp, "nat-pmp", "10.249.20.1", external, public_port, pmp_lifetime=2)
            queried.clear()
            rust.start(cleanup, args.rusttier_one)
            until("short NAT-PMP lease after DHCP changed", mapped, seconds=4)
            if queried.is_set():
                raise RuntimeError("publication of the short NAT-PMP lease waited for UPnP recovery")
            until("initial UPnP check after DHCP changed", queried.is_set)
            foreign_entries = {port: {**foreign, "NewExternalPort": str(port)}
                               for port in range(45000, 45008)}
            igd_mappings.update(foreign_entries)
            slow_queries.set()
            igd_mappings[public_port] = original
            until("old UPnP mapping at the tail of the slow table",
                  lambda: public_port not in igd_mappings and mapped(), seconds=45)
            slow_queries.clear()
            if igd_mappings != foreign_entries:
                raise RuntimeError("historical recovery removed another owner's mapping")
            igd_mappings.clear()
            if any(lifetime == 0 for _, _, lifetime in pmp_requests):
                raise RuntimeError("recovering the old mapping interrupted NAT-PMP")
            stop(rust.process)

        # A complete, empty gateway table can retire an entire legacy journal.
        legacy = {key: value for key, value in confirmed.items() if key not in {"confirmed", "requested_at"}}
        journal_path.write_text(json.dumps([{**legacy, "external": 44000 + index} for index in range(64)]))
        rust.start(cleanup, args.rusttier_one)
        until("a new UPnP allocation after retiring absent historical records", mapped)
        current = json.loads(journal_path.read_bytes())
        if len(current) != 1 or current[0]["local"] != f"10.249.20.3:{tertiary}":
            raise RuntimeError("absent history remained in the UPnP journal")
        stop(rust.process)

        # Recover an owned record at the tail even while a new lease is active.
        history = [{**legacy, "external": 44000 + index} for index in range(64)]
        tail = history[-1]["external"]
        journal_path.write_text(json.dumps(history))
        igd_mappings.update(foreign_entries)
        igd_mappings[tail] = {**original, "NewExternalPort": str(tail)}
        slow_queries.set()
        rust.start(cleanup, args.rusttier_one)
        until("no-lease recovery to reach the slow table tail and publish a mapping",
              lambda: tail not in igd_mappings and mapped(), seconds=45)
        slow_queries.clear()
        if any(igd_mappings.get(port) != entry for port, entry in foreign_entries.items()):
            raise RuntimeError("no-lease recovery deleted another owner's mapping")
        if any(entry["external"] == tail for entry in json.loads(journal_path.read_bytes())):
            raise RuntimeError("no-lease recovery left the deleted mapping in the journal")
        stop(rust.process)
        igd_mappings.clear()

        # A segmented sweep cannot prove that old records simply do not exist.
        # One spare registration must still work without removing any of them.
        journal_path.write_text(json.dumps(history))
        igd_mappings.update(foreign_entries)
        slow_queries.set()
        queried.clear()
        rust.start(cleanup, args.rusttier_one)
        until("a mapping with a full journal and no historical matches", mapped, seconds=20)
        extra_port = max(foreign_entries) + 1
        extra = {**foreign, "NewExternalPort": str(extra_port)}
        queried.clear()
        until("a new slice of the slow table", queried.is_set, seconds=18)
        igd_mappings[extra_port] = extra
        saved = json.loads(journal_path.read_bytes())
        if len(saved) != 65 or not all(entry["external"] in {item["external"] for item in saved} for entry in history):
            raise RuntimeError("the bounded registration lost records without proving absence")
        if any(igd_mappings.get(port) != entry for port, entry in {**foreign_entries, extra_port: extra}.items()):
            raise RuntimeError("a slow recovery scan removed another owner's mapping")
        for new_local in ("10.249.20.4", "10.249.20.5", current_local):
            rust.process.kill()
            rust.process.wait(timeout=5)
            igd_mappings.pop(public_port, None)  # The router lost the old lease.
            run(*rust.prefix, "ip", "addr", "del", current_local + "/24", "dev", "node-rust")
            run(*rust.prefix, "ip", "addr", "add", new_local + "/24", "dev", "node-rust")
            run(*rust.prefix, "ip", "route", "replace", "default", "via", "10.249.20.1", "dev", "node-rust")
            rust.start(cleanup, args.rusttier_one)
            until(f"permanent mapping at {new_local} with 65 saved records", mapped, seconds=20)
            saved = json.loads(journal_path.read_bytes())
            current = [entry for entry in saved if entry["external"] == public_port]
            if len(saved) != 65 or len(current) != 1 or current[0]["local"] != f"{new_local}:{tertiary}":
                raise RuntimeError("the new lease did not supersede only the old address for its port")
            if any(igd_mappings.get(port) != entry for port, entry in {**foreign_entries, extra_port: extra}.items()):
                raise RuntimeError("repeated recovery removed another owner's mapping")
            current_local = new_local
        # Simulate a new ephemeral tertiary port with a disjoint candidate range.
        # The gateway still has the same bounded journal and a slow generic table.
        rust.process.kill()
        rust.process.wait(timeout=5)
        igd_mappings.pop(public_port, None)
        local_config = rust.home / "local.conf"
        original_config = local_config.read_text()
        reselected = json.loads(original_config)
        new_tertiary = 47000
        reselected["settings"]["tertiaryPort"] = new_tertiary
        local_config.write_text(json.dumps(reselected))
        rust.start(cleanup, args.rusttier_one)
        until("the full journal to recover with a disjoint tertiary port", mapped, seconds=20)
        saved = json.loads(journal_path.read_bytes())
        current = [entry for entry in saved if entry["external"] == public_port]
        if len(saved) != 65 or len(current) != 1 or current[0]["local"] != f"{current_local}:{new_tertiary}":
            raise RuntimeError("a new internal port did not reuse the present external slot")
        if any(igd_mappings.get(port) != entry for port, entry in {**foreign_entries, extra_port: extra}.items()):
            raise RuntimeError("using the new internal port removed another owner's mapping")
        print("Full UPnP journal recovered with a disjoint tertiary port", flush=True)
        print("A full UPnP journal recovered three successive address changes without touching foreign mappings", flush=True)
        slow_queries.clear()
        stop(rust.process)
        igd_mappings.clear()

        local_config.write_text(original_config)

        # Four unrelated gateways can fill the legacy journal while the
        # current gateway still has a separate recoverable partition.
        other_gateway = [{**legacy, "gateway": f"10.249.21.{gateway}:12345", "external": 44000 + index,
                          "confirmed": False, "requested_at": 0}
                         for gateway in range(1, 5) for index in range(64)]
        journal_path.write_text(json.dumps(other_gateway))
        rust.start(cleanup, args.rusttier_one)
        until("an UPnP allocation with a different gateway's journal full", mapped)
        partition, = journal_path.with_suffix(".d").glob("*.json")
        entry, = json.loads(partition.read_bytes())
        if not entry["confirmed"] or entry["external"] != public_port:
            raise RuntimeError("the current gateway has no durable mapping record")
        active = igd_mappings[public_port]
        foreign_entries = {
            port: {**foreign, "NewExternalPort": str(port)}
            for port in range(45000, 45008)
        }
        igd_mappings.clear()
        igd_mappings.update({public_port: active, **foreign_entries})
        slow_queries.set()
        stop(rust.process)
        slow_queries.clear()
        if igd_mappings != foreign_entries:
            raise RuntimeError("shutdown failed to retire the early match in the slow gateway table")
        if json.loads(journal_path.read_bytes()) != other_gateway:
            raise RuntimeError("shutdown changed journal entries belonging to the other gateway")
        if partition.exists():
            raise RuntimeError("shutdown did not retire the overflow journal")
    if args.port_mapping == "upnp" and ("lookup", public_port) not in requests:
        raise RuntimeError("the daemon did not query the specific UDP mapping")
    print("The gateway received mapping removal after a live settings change and after shutdown", flush=True)


def test_secondary_recovery(args, cleanup, rust, stock, rust_address, stock_address):
    mapped_port = 10994

    def configure(node, secondary):
        staged = node.home / "local.conf.new"
        staged.write_text(json.dumps({"settings": {
            "allowSecondaryPort": True, "secondaryPort": secondary,
            "portMappingEnabled": True, "tertiaryPort": mapped_port,
            "allowTcpFallbackRelay": False,
        }}), encoding="utf-8")
        staged.replace(node.home / "local.conf")

    def settings(node):
        status = node.request("info")
        if status is None:
            return None
        if status["online"]:
            raise RuntimeError(f"{node.label} unexpectedly reached a root in the isolated LAN")
        return status["config"]["settings"]

    def bound_secondary(node, address):
        current = settings(node)
        if current is None:
            return None
        endpoints = set(current["listeningOn"])
        fixed = {f"{address}/{p}" for p in (PORT, mapped_port)}
        if len(endpoints) == 3 and fixed.issubset(endpoints):
            endpoint, = endpoints - fixed
            host, port = endpoint.rsplit("/", 1)
            if host == address:
                return int(port)

    def pause(*nodes):
        paused = []
        try:
            for node in nodes:
                node.process.send_signal(signal.SIGSTOP)
                paused.append(node)
            # Advance wall time beyond both clients' resume-detection tolerance.
            time.sleep(17)
        finally:
            for node in paused:
                node.process.send_signal(signal.SIGCONT)

    fixtures = [(stock, args.upstream, stock_address), (rust, args.rusttier_one, rust_address)]
    before = {}
    for node, binary, address in fixtures:
        configure(node, 0)
        node.start(cleanup, binary)
        before[node] = until(f"{node.label} three distinct UDP sockets", lambda: bound_secondary(node, address))

    pause(stock, rust)

    check_released = """
import socket
import sys

address, port = sys.argv[1:]
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
    probe.bind((address, int(port)))
"""
    for node, _, address in fixtures:
        def rotated():
            current = bound_secondary(node, address)
            return current is not None and current != before[node]

        until(f"{node.label} to replace its secondary UDP port after resume", rotated)
        until(f"{node.label} to release its old secondary UDP socket",
              lambda: run(*node.prefix, sys.executable, "-c", check_released, address,
                          str(before[node]), check=False).returncode == 0)

    fixed = 10993
    configure(rust, fixed)
    until("live change to a fixed secondary port", lambda: bound_secondary(rust, rust_address) == fixed)
    pause(rust)
    end = time.monotonic() + 6
    while time.monotonic() < end:
        current = bound_secondary(rust, rust_address)
        if current is not None and current != fixed:
            raise RuntimeError("RustTier replaced a fixed secondary port after resume")
        time.sleep(0.1)
    if bound_secondary(rust, rust_address) != fixed:
        raise RuntimeError("RustTier did not keep listening on the fixed secondary port")
    print("Both clients replaced only their automatic secondary UDP socket after a pause, and RustTier retained a fixed port", flush=True)


def test_underlay_addresses(args, cleanup, rust, stock, rust_address, stock_address):
    def listening(node):
        info = node.request("info")
        return info and info["config"]["settings"]["listeningOn"]

    def settings(node, **overrides):
        current = {
            "allowSecondaryPort": False, "portMappingEnabled": False, "allowTcpFallbackRelay": False,
            **overrides,
        }
        staged = node.home / "local.conf.new"
        staged.write_text(json.dumps({"settings": current}), encoding="utf-8")
        staged.replace(node.home / "local.conf")

    temporary = {}
    fixtures = [(stock, args.upstream, stock_address), (rust, args.rusttier_one, rust_address)]
    for node, _, stable in fixtures:
        device = f"node-{node.home.name}"
        run(*node.prefix, "sysctl", "-qw", f"net.ipv6.conf.{device}.use_tempaddr=2")
        run(*node.prefix, "ip", "-6", "addr", "del", f"{stable}/64", "dev", device)
        run(*node.prefix, "ip", "-6", "addr", "add", f"{stable}/64", "dev", device, "mngtmpaddr", "nodad")
        assign_underlay(node.prefix, device, "0.30.40.50")

        def active_temporary():
            observed = json.loads(run(*node.prefix, "ip", "-j", "-6", "addr", "show", "dev", device).stdout)
            return next((addr["local"] for addr in observed[0]["addr_info"]
                         if addr.get("temporary") and not addr.get("tentative")), None)

        temporary[node] = until(f"{node.label} temporary IPv6 address", active_temporary)
        settings(node)

    for node, binary, stable in fixtures:
        node.start(cleanup, binary)
        actual = until(f"{node.label} UDP listeners", lambda: listening(node))
        if actual != [f"{stable}/{PORT}"]:
            raise RuntimeError(f"{node.label} auto-discovered ineligible addresses: {actual}")
    settings(rust, bind=[temporary[rust]])
    until("explicit binding to a temporary address", lambda: listening(rust) == [f"{temporary[rust]}/{PORT}"])
    print("Both clients excluded IPv6 privacy and reserved IPv4 addresses from discovery", flush=True)

    pending = []
    for node, binary, stable in fixtures:
        identity = node.request("info")["address"]
        stop(node.process)
        missing = str(ipaddress.ip_address(stable) + 32)
        settings(node, bind=[missing])
        node.start(cleanup, binary)
        before = until(f"{node.label} API before its configured address exists", lambda: node.request("info"))
        if before["address"] != identity or listening(node) != []:
            raise RuntimeError(f"{node.label} used other addresses while waiting for its configured bind address")
        assign_underlay(node.prefix, f"node-{node.home.name}", missing)
        pending.append((node, missing, identity))
    # The original client polls every 30 seconds. RustTier also listens for the address event.
    for node, missing, identity in reversed(pending):
        until(f"{node.label} bind after the configured address arrives",
              lambda: listening(node) == [f"{missing}/{PORT}"], seconds=8 if node.rust else 40)
        if node.request("info")["address"] != identity:
            raise RuntimeError(f"{node.label} changed identity while acquiring its configured address")
    print("Both clients started with a missing bind address and acquired it without restart", flush=True)


def test_path_policy(args, cleanup, rust, stock, root, moon_id, base, stock_id):
    local, remote, blocked, unlisted, refused = [f"{base}{host}" for host in (2, 3, 22, 23, 24)]
    is_v6 = args.underlay_family == 6
    bits = 128 if is_v6 else 32
    assign_underlay(rust.prefix, "node-rust", blocked)
    assign_underlay(rust.prefix, "node-rust", unlisted)
    run(*rust.prefix, "ip", "link", "add", "denied0", "type", "veth", "peer", "name", "other0")
    assign_underlay(rust.prefix, "denied0", refused)
    run(*rust.prefix, "ip", "link", "set", "denied0", "up")

    hint_address = f"{base}48"
    assign_underlay((), "underlay", hint_address)
    hint = socket.socket(socket.AF_INET6 if is_v6 else socket.AF_INET, socket.SOCK_DGRAM)
    hint.bind((hint_address, 0))
    hint.setblocking(False)
    cleanup.callback(hint.close)
    hint_endpoint = f"{hint_address}/{hint.getsockname()[1]}"
    config = {
        "physical": {f"{blocked}/{bits}": {"blacklist": True}},
        "virtual": {stock_id: {"blacklist": [f"{remote}/{bits}"], "try": [f"{remote}/{PORT}", hint_endpoint]}},
        "settings": {
            "bind": [local, blocked, refused],
            "interfacePrefixBlacklist": ["denied"],
            "allowSecondaryPort": False,
            "portMappingEnabled": False,
            "allowTcpFallbackRelay": False,
        },
    }
    config_file = rust.home / "local.conf"
    config_file.write_text(json.dumps(config), encoding="utf-8")
    rust.start(cleanup, args.rusttier_one)
    info = {node: until(f"{node.label} management API", lambda: node.request("info")) for node in (rust, stock, root)}
    settings = info[rust]["config"]["settings"]
    if settings["listeningOn"] != [f"{local}/{PORT}"]:
        raise RuntimeError(f"unexpected underlay bindings after applying exclusions: {settings['listeningOn']}")
    for node in (rust, stock):
        until(f"{node.label} path to the Moon", lambda: preferred_path(node, moon_id))

    network = f"ff0a{moon_id}01"
    root.join(network)
    rust_port = rust.join(network)
    rust_addresses = overlay_addresses(rust_port)
    device = rust_port["portDeviceName"]
    manual_ip = ipaddress.ip_address(hint_address) + 1
    manual_address = f"{manual_ip}/{bits - 1}"
    group = ({"mac": f"33:33:ff:{manual_ip.packed[-3:].hex(':')}", "adi": 0} if is_v6
             else {"mac": "ff:ff:ff:ff:ff:ff", "adi": int(manual_ip)})

    def reports_manual_address():
        return group in rust.request(f"/network/{network}")["multicastSubscriptions"]

    run(*rust.prefix, "ip", "address", "add", manual_address, "dev", device, "noprefixroute",
        *(["nodad"] if is_v6 else []))
    until("scan of the manual TAP address", reports_manual_address)
    stock_port = stock.join(network)
    stock_addresses = overlay_addresses(stock_port)
    until("Rust through the Moon", lambda: ping(rust, stock_addresses[4]))
    until("stock through the Moon", lambda: ping(stock, rust_addresses[4]))

    def received_hint():
        ping(rust, stock_addresses[4])
        try:
            packet, sender = hint.recvfrom(65536)
        except BlockingIOError:
            return False
        return sender[0] == local and packet[8:13] == bytes.fromhex(stock_id)

    deadline = time.monotonic() + 12
    while time.monotonic() < deadline:
        if received_hint():
            raise RuntimeError("the daemon probed an endpoint within a manually configured TAP prefix")
        time.sleep(0.2)
    run(*rust.prefix, "ip", "address", "del", manual_address, "dev", device)
    until("removal of the manual TAP address", lambda: not reports_manual_address())
    until("native probe to the peer hint after removing the TAP prefix", received_hint, seconds=40)
    print(f"IPv{args.underlay_family} manual TAP prefixes blocked physical probes until removed", flush=True)
    if (preferred_path(rust, stock_id) or "").startswith(f"{remote}/"):
        raise RuntimeError("the node retained a blacklisted direct path")
    tcp_round_trip(rust, stock, stock_addresses[4])
    print(f"IPv{args.underlay_family} interface and prefix filters, peer blacklist, and the native hint probe passed", flush=True)

    peer_policy = config["virtual"]
    stop(rust.process)
    config["virtual"] = {}
    config_file.write_text(json.dumps(config), encoding="utf-8")
    rust.start(cleanup, args.rusttier_one)
    until("restarted daemon", lambda: rust.request("info"))
    until("restored overlay after clearing peer policy", lambda: ping(rust, stock_addresses[4]))
    until("direct path after clearing peer policy",
          lambda: (preferred_path(rust, stock_id) or "").startswith(f"{remote}/"))
    print("Removing the per-peer blacklist restored the direct path", flush=True)

    def has_direct_path():
        return (preferred_path(rust, stock_id) or "").startswith(f"{remote}/")

    physical_policy = config["physical"]
    with persistent_tcp(rust, stock, stock_addresses[4]) as exchange:
        reload_path_settings(rust, "virtual", peer_policy)
        until("retirement of the established direct path after a peer blacklist edit",
              lambda: not has_direct_path(), seconds=8)
        exchange()
        reload_path_settings(rust, "virtual", {})
        until("restoration of the direct path after clearing the peer blacklist", has_direct_path, seconds=15)
        exchange()
        print("The live peer blacklist retired the direct path and preserved TCP through the Moon", flush=True)

        reload_path_settings(rust, "physical", {**physical_policy, f"{remote}/{bits}": {"blacklist": True}})
        until("retirement of the established direct path after a physical blacklist edit",
              lambda: not has_direct_path(), seconds=8)
        # The stock peer can still reply over the direct path whose packets we now drop.
        group_round_trip(rust, device, rust_addresses[4], stock, stock_port["portDeviceName"], stock_addresses[4])
        reload_path_settings(rust, "physical", physical_policy)
        until("restoration of the direct path after clearing the physical blacklist", has_direct_path, seconds=15)
        exchange()
    print("The live physical blacklist sent outbound traffic through the Moon and restored the direct path", flush=True)


def stock_bond_setmtu(node, stock_cli, mtu, interface, remote, *, check=True):
    # ZeroTier 1.16.2 reads setmtu operands at fixed argv positions. Supply
    # exactly -D and -p for both daemons, or it posts /bond/setmtu/<remote>//.
    return run(*node.command_for(stock_cli, port=PORT), "bond", "setmtu", mtu, interface, remote, check=check)


def test_bonding(rust, stock, stock_cli, stock_id, rust_addresses, stock_addresses, paths, family):
    def active_path():
        peer = rust.request("peer", stock_id)
        if not peer or peer.get("bondingPolicyCode") != 1 or peer["numAliveLinks"] < 2:
            return None
        interfaces = {path["ifname"] for path in peer["paths"]
                      if path["eligible"] and path["localPort"] == int(PORT)}
        if interfaces != {"node-rust", "backup-rust"}:
            return None
        if not any(path["bonded"] and path["eligible"] and not path["preferred"] for path in peer["paths"]):
            return None
        return next((path["ifname"] for path in peer["paths"]
                     if path["preferred"] and path["eligible"]), None)

    try:
        first = until("two active-backup links and a preferred path", active_path, seconds=45)
    except RuntimeError as error:
        raise RuntimeError(f"{error}: {rust.request('peer', stock_id)}") from error
    def stock_command(*args, check=True):
        return run(*rust.command_for(stock_cli), *args, check=check)

    stock_bonds = stock_command("bond", "list").stdout
    if stock_id not in stock_bonds or "active-backup" not in stock_bonds:
        raise RuntimeError(f"the original CLI did not show the active bond: {stock_bonds!r}")
    for command in (("bond", "list"), ("listbonds",)):
        bonds = rust.command(*command).stdout
        if bonds != stock_bonds:
            raise RuntimeError(f"bond list text differs from the original CLI: {bonds!r}")
    for details in (json.loads(stock_command("-j", "bond", stock_id, "show").stdout),
                    rust.request("bond", "show", stock_id),
                    json.loads(rust.command("bond", stock_id, "show", "--json").stdout)):
        if details["failoverInterval"] != 5000 or details["bondingPolicyStr"] != "active-backup":
            raise RuntimeError(f"unexpected bond configuration: {details!r}")
        if len(details["paths"]) != 2 or any("relativeQuality" not in path for path in details["paths"]):
            raise RuntimeError(f"missing link metrics: {details!r}")
        if any(type(path[key]) is not int for path in details["paths"] for key in ("bonded", "eligible")):
            raise RuntimeError("bond path flags must be JSON integers")
    reports = [command("bond", stock_id, "show").stdout.splitlines()
               for command in (stock_command, rust.command)]
    if reports[0][:8] != reports[1][:8]:
        raise RuntimeError("bond show summaries differ between the two CLIs")
    for report in reports:
        if (len(report) != 18 or report[10] != "-" * 120 or report[15] != "-" * 120
            or "node-rust" not in "\n".join(report[11:13])
            or "backup-rust" not in "\n".join(report[11:13])
            or any(len(row.split()) != 10 for row in report[16:18])):
            raise RuntimeError(f"bond show omitted path interfaces or quality metrics: {report!r}")
    for action in ("show", "rotate"):
        original = stock_command("bond", "0000000000", action, check=False)
        result = rust.command("bond", "0000000000", action, check=False)
        if (result.returncode, result.stdout, result.stderr) != (1, original.stdout, "") or original.returncode != 1:
            raise RuntimeError(f"bond {action} did not report the original unknown-peer failure")

    second = "backup-rust" if first == "node-rust" else "node-rust"
    for rotate, expected in ((lambda: stock_command("bond", stock_id, "rotate"), second),
                             (lambda: rust.command("bond", stock_id, "rotate"), first)):
        if rotate().stdout != "200 rotate OK\n":
            raise RuntimeError("bond rotate did not report its successful rotation")
        try:
            until(f"manual rotation to {expected}", lambda: active_path() == expected)
        except RuntimeError as error:
            raise RuntimeError(f"{error}: {rust.request('peer', stock_id)}") from error

    remote = paths[first]
    original_mtu = stock_bond_setmtu(rust, stock_cli, "850", first, remote).stdout
    verify_wire_mtu(rust, stock, first, remote, stock_addresses[4], "850")
    if rust.command("bond", "setmtu", "900", first, remote).stdout != original_mtu:
        raise RuntimeError("bond setmtu text differs from the original CLI")
    verify_wire_mtu(rust, stock, first, remote, stock_addresses[4], "900")
    rust.command("bond", "setmtu", "480", first, remote)
    verify_wire_mtu(rust, stock, first, remote, stock_addresses[4], "480")
    rust.command("bond", "setmtu", "900", first, remote)
    unknown = "192.0.2.99" if family == 4 else "2001:db8::99"
    missing = rust.command("bond", "setmtu", "900", first, unknown, check=False)
    if (missing.returncode, missing.stdout, missing.stderr) != (1, "400 Failed to set MTU: Unable to find specified link\n", ""):
        raise RuntimeError("bond setmtu did not report the unknown path")
    for mtu in ("67", "10325", "65536"):
        bad_mtu = rust.command("bond", "setmtu", mtu, first, remote, check=False)
        if (bad_mtu.returncode, bad_mtu.stdout, bad_mtu.stderr) != (1, "400 Failed to set MTU: Specified MTU is not reasonable\n", ""):
            raise RuntimeError(f"bond setmtu did not report the invalid MTU {mtu}")
    verify_wire_mtu(rust, stock, first, remote, stock_addresses[4], "900")
    print("Both CLIs inspected and rotated the bond and changed emitted UDP packet sizes", flush=True)

    run(*rust.prefix, "ip", "link", "set", first, "down")

    def switched_path():
        peer = rust.request("peer", stock_id)
        return peer and any(path["preferred"] and path["eligible"] and path["ifname"] == second
                            for path in peer["paths"])

    until(f"active-backup switching from {first} to {second}", switched_path, seconds=45)
    until("IPv4 over the surviving link", lambda: ping(rust, stock_addresses[4]))
    until("IPv6 over the surviving link", lambda: ping(stock, rust_addresses[6]))
    tcp_round_trip(rust, stock, stock_addresses[4])
    tcp_round_trip(stock, rust, rust_addresses[6])
    print(f"Active-backup switched from {first} to {second} over IPv{family} and preserved stock peer connectivity",
          flush=True)


@contextmanager
def capture_udp_payload(source, interface, remote, size):
    capture = subprocess.Popen(
        [*source.prefix, sys.executable, "-c", WIRE_MTU_CAPTURE, interface, remote, PORT, str(size)],
        stdout=subprocess.PIPE, text=True,
    )
    try:
        with capture.stdout as output:
            if not select.select([output], [], [], 5)[0] or output.readline() != "ready\n":
                raise RuntimeError("could not capture outgoing UDP on the selected interface")
        yield capture
    finally:
        stop(capture)


def verify_wire_mtu(source, destination, interface, remote, overlay, mtu):
    with capture_udp_payload(source, interface, remote, mtu) as capture:
        tcp_round_trip(source, destination, overlay)
        if capture.wait(timeout=9) != 0:
            raise RuntimeError(f"no outgoing UDP datagram with the configured wire MTU {mtu}")


def install_bond_profiles(rust, stock_id, family, *, reload=False):
    settings = {
        "allowSecondaryPort": False,
        "portMappingEnabled": False,
        "defaultBondingPolicy": "steady" if reload else "striped",
        "policies": {
            "striped": {
                "basePolicy": "balance-rr",
                "packetsPerLink": "7",
                "failoverInterval": "2600",
                "linkQuality": {"lat_max": "400", "lat_weight": "0.5", "pdv_weight": 0.5},
            },
            "preferred": {
                "basePolicy": "active-backup",
                "failoverInterval": "1600",
                "upDelay": "100",
                "downDelay": "200",
                "activeReselect": "failure",
                "links": {
                    "node-rust": {
                        "mode": "primary", "failoverTo": "backup-rust",
                        "capacity": "1000", "mtu": "880", "ipvPref": str(family),
                    },
                    "backup-rust": {"mode": "spare", "capacity": 100},
                    "unused-rust": {"mode": "spare", "enabled": "0"},
                },
            },
        },
        "peerSpecificBonds": {stock_id: "preferred"},
    }
    if reload:
        settings["policies"]["steady"] = {
            "basePolicy": "active-backup",
            "activeReselect": "failure",
            "links": {"node-rust": {"mode": "primary"}, "backup-rust": {"mode": "spare"}},
        }
    (rust.home / "local.conf").write_text(json.dumps({"settings": settings}), encoding="utf-8")


def ip_preference_profiles(preference):
    return {"dual-stack": {
        "basePolicy": "balance-rr",
        "links": {"node-rust": {"mode": "primary", "ipvPref": str(preference), "mtu": 880}},
    }}


def test_bond_ip_preference(rust, stock, info, overlays, local, remote):
    rust_id, stock_id = (info[node]["address"] for node in (rust, stock))
    endpoints = {f"{address}/{PORT}": family for family, address in remote.items()}

    def wait_for_paths(eligible, bonded):
        def current():
            details = rust.request("bond", "show", stock_id)
            if not details or details["bondingPolicyStr"] != "balance-rr":
                return False
            paths = {endpoints[path["address"]]: path for path in details["paths"]
                     if path["ifname"] == "node-rust" and path["address"] in endpoints}
            live = {family for family, path in paths.items() if path["eligible"]}
            selected = {family for family, path in paths.items() if path["bonded"]}
            return live == eligible and selected == bonded

        try:
            until(f"eligible families {eligible} and bonded families {bonded}", current, seconds=40)
        except RuntimeError as error:
            raise RuntimeError(f"{error}: {rust.request('bond', 'show', stock_id)}") from error

    def set_preference(preference):
        code, _, data = local_http(rust, "PUT", "/config/settings", {
            "policies": ip_preference_profiles(preference),
        })
        if code != 200:
            raise RuntimeError(f"could not set ipvPref={preference}: {code} {data}")

    wait_for_paths({4, 6}, {6})
    with ExitStack() as connections:
        exchanges = [connections.enter_context(persistent_tcp(rust, stock, overlays[family]))
                     for family in (4, 6)]

        def check_traffic(family):
            with capture_udp_payload(rust, "node-rust", remote[family], 880) as capture:
                for exchange in exchanges:
                    exchange()
                if capture.wait(timeout=9) != 0:
                    raise RuntimeError(f"no traffic used the selected IPv{family} path")

        for preferred, fallback in ((6, 4), (4, 6)):
            if preferred == 4:
                set_preference(46)
                wait_for_paths({4, 6}, {4})
            check_traffic(preferred)
            bits = {4: 24, 6: 64}[preferred]
            run(*rust.prefix, "ip", "address", "del", f"{local[preferred]}/{bits}", "dev", "node-rust")
            wait_for_paths({fallback}, {fallback})
            # The original peer ages its remote paths independently. Leave
            # both TCP streams open while it converges on the remaining path.
            until(f"stock peer returning over IPv{fallback}",
                  lambda: preferred_path(stock, rust_id) == f"{local[fallback]}/{PORT}", seconds=40)
            check_traffic(fallback)
            assign_underlay(rust.prefix, "node-rust", local[preferred])
            wait_for_paths({4, 6}, {preferred})
            check_traffic(preferred)
            print(f"IPv{preferred} preference fell back to IPv{fallback} and recovered", flush=True)

        for family in (4, 6):
            set_preference(family)
            wait_for_paths({family}, {family})
            check_traffic(family)
        set_preference(0)
        wait_for_paths({4, 6}, {4, 6})
        for exchange in exchanges:
            exchange()
    print("Bond family preferences switched and recovered on one physical link without closing either TCP session",
          flush=True)


def test_custom_bonding(rust, stock, other, info, addresses, network, paths, other_paths, family):
    rust_addresses, stock_addresses = addresses[rust], addresses[stock]
    other_address = overlay_addresses(other.join(network))[family]
    until("traffic to the default bonding profile's peer", lambda: ping(rust, other_address))
    stock_id = info[stock]["address"]
    other_id = info[other]["address"]

    def show(peer, policy):
        details = rust.request("bond", "show", peer)
        return details if details and details["bondingPolicyStr"] == policy else None

    def striped_links():
        details = show(other_id, "balance-rr")
        if details and {path["ifname"] for path in details["paths"]
                        if path["bonded"] and path["eligible"]} == other_paths.keys():
            return details
        return None

    striped = until("both links on the named default bond", striped_links, seconds=40)
    if striped["packetsPerLink"] != 7 or striped["failoverInterval"] != 2600:
        raise RuntimeError(f"default profile settings were ignored: {striped!r}")
    count = 84
    server = subprocess.Popen(
        [*other.prefix, sys.executable, "-c", BOND_UDP_SERVER, other_address, str(count), "1"],
        stdout=subprocess.PIPE, text=True,
    )
    try:
        port = bond_server_line(server, "stock receiver on the named default bond")
        capture_bond_traffic(rust, other_id, other_address, port, "balance-rr", other_paths, 1, count, 0,
                             packets_per_link=7)
        if bond_server_line(server, "stock receiver on the named default bond") != "0" or server.wait(timeout=5):
            raise RuntimeError("the named default bond did not deliver every striped payload")
    finally:
        stop(server)

    def manual_links():
        details = show(stock_id, "active-backup")
        if not details or details["numAliveLinks"] != 2:
            return None
        paths = {path["ifname"]: path for path in details["paths"]}
        if not {"node-rust", "backup-rust", "unused-rust"}.issubset(paths):
            return None
        primary, spare, disabled = (paths[name] for name in ("node-rust", "backup-rust", "unused-rust"))
        if not primary["preferred"] or not spare["eligible"] or disabled["eligible"]:
            return None
        if primary["givenLinkSpeed"] != 1000 or spare["givenLinkSpeed"] != 100:
            return None
        return details

    try:
        preferred = until("the peer-specific primary, spare, and disabled links", manual_links, seconds=45)
    except RuntimeError as error:
        raise RuntimeError(f"{error}: {rust.request('peer', stock_id)}") from error
    if (preferred["failoverInterval"], preferred["upDelay"], preferred["downDelay"],
        preferred["linkSelectMethod"]) != (1600, 100, 200, 2):
        raise RuntimeError(f"peer-specific profile settings were ignored: {preferred!r}")
    verify_wire_mtu(rust, stock, "node-rust", paths["node-rust"], stock_addresses[family], "880")
    run(*rust.prefix, "ip", "link", "set", "node-rust", "down")
    until("failover to the configured spare",
          lambda: (preferred_path(rust, stock_id) or "").startswith(f"{paths['backup-rust']}/"), seconds=40)
    until("IPv4 connectivity over the configured spare", lambda: ping(rust, stock_addresses[4]))
    until("IPv6 connectivity over the configured spare", lambda: ping(stock, rust_addresses[6]))
    tcp_round_trip(rust, stock, stock_addresses[4])
    tcp_round_trip(stock, rust, rust_addresses[6])
    print("Named policies selected per peer, honored striping and link settings, and used the configured spare",
          flush=True)


def bond_server_line(process, label):
    if not select.select([process.stdout], [], [], 12)[0] or not (line := process.stdout.readline()):
        raise RuntimeError(f"{label} produced no reply")
    return line.strip()


@contextmanager
def persistent_tcp(source, destination, address):
    server_code = """
import socket, sys
family = socket.AF_INET6 if ':' in sys.argv[1] else socket.AF_INET
with socket.create_server((sys.argv[1], 0), family=family) as server:
    print(server.getsockname()[1], flush=True)
    connection, _ = server.accept()
    with connection, connection.makefile("rb") as stream:
        while data := stream.read(32768):
            connection.sendall(data)
"""
    client_code = """
import os, socket, sys
with socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=10) as connection:
    with connection.makefile("rb") as stream:
        for _ in sys.stdin:
            data = os.urandom(32768)
            connection.sendall(data)
            if stream.read(len(data)) != data:
                raise RuntimeError("TCP echo payload changed")
            print("ok", flush=True)
"""
    with ExitStack() as cleanup:
        server = subprocess.Popen(
            [*destination.prefix, sys.executable, "-c", server_code, address],
            stdout=subprocess.PIPE, text=True,
        )
        cleanup.callback(stop, server)
        port = bond_server_line(server, "TCP echo server")
        client = subprocess.Popen(
            [*source.prefix, sys.executable, "-c", client_code, address, port],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        )
        cleanup.callback(stop, client)

        def exchange():
            client.stdin.write("exchange\n")
            client.stdin.flush()
            if bond_server_line(client, "established TCP connection") != "ok":
                raise RuntimeError("the established TCP connection did not echo its payload")

        exchange()
        yield exchange


def test_bond_reload(rust, stock, other, info, stock_addresses, network, paths, other_underlay, family):
    other_address = overlay_addresses(other.join(network))[family]
    stock_primary, stock_backup = paths["node-rust"], paths["backup-rust"]
    stock_id = info[stock]["address"]
    other_id = info[other]["address"]
    until("traffic to the second stock peer", lambda: ping(rust, other_address))

    def active_link(peer_id, interval=None):
        bond = rust.request("bond", "show", peer_id)
        if not bond or bond["numAliveLinks"] < 2 or bond["bondingPolicyStr"] != "active-backup":
            return None
        if interval is not None and bond["failoverInterval"] != interval:
            return None
        return next((path for path in bond["paths"] if path["preferred"] and path["eligible"]), None)

    def policy(peer_id):
        return (rust.request("peer", peer_id) or {}).get("bondingPolicyCode")

    def relay_allowed():
        return rust.request("info")["config"]["settings"]["allowTcpFallbackRelay"]

    def update(settings, expected=200):
        code, _, _ = local_http(rust, "PUT", "/config/settings", settings)
        if code != expected:
            raise RuntimeError(f"bond configuration returned {code}, expected {expected}")

    until("the original bonded primary", lambda: (active_link(stock_id, 1600) or {}).get("ifname") == "node-rust")
    until("the unchanged peer's primary", lambda: (active_link(other_id) or {}).get("ifname") == "node-rust")
    rust.command("bond", "setmtu", "960", "node-rust", other_underlay)
    verify_wire_mtu(rust, stock, "node-rust", stock_primary, stock_addresses[family], "880")
    verify_wire_mtu(rust, other, "node-rust", other_underlay, other_address, "960")
    if relay_allowed():
        raise RuntimeError("TCP relay was offered while bonding was active")

    with ExitStack() as connections:
        exchanges = [connections.enter_context(persistent_tcp(rust, stock, stock_addresses[version]))
                     for version in (4, 6)]

        def exchange():
            for send in exchanges:
                send()

        reload_path_settings(rust, "virtual", {stock_id: {"blacklist": [str(ipaddress.ip_network(stock_primary))]}})
        until("established bond failover after blacklisting its primary path",
              lambda: (preferred_path(rust, stock_id) or "").startswith(f"{stock_backup}/"), seconds=8)
        exchange()
        verify_wire_mtu(rust, other, "node-rust", other_underlay, other_address, "960")
        reload_path_settings(rust, "virtual", {})
        until("both links available again after clearing the blacklist", lambda: active_link(stock_id, 1600))
        exchange()

        policies = json.loads((rust.home / "local.conf").read_text())["settings"]["policies"]
        preferred = policies["preferred"]
        preferred["failoverInterval"] = "2000"
        preferred["links"]["node-rust"]["mtu"] = "10"
        update({"policies": policies}, expected=400)
        if not active_link(stock_id, 1600):
            raise RuntimeError("invalid edit changed the active profile")
        preferred["links"]["node-rust"]["mtu"] = "920"
        update({"policies": policies})
        until("the live profile on the same primary",
              lambda: (active_link(stock_id, 2000) or {}).get("ifname") == "node-rust")
        exchange()
        verify_wire_mtu(rust, stock, "node-rust", stock_primary, stock_addresses[family], "920")
        verify_wire_mtu(rust, other, "node-rust", other_underlay, other_address, "960")

        update({"peerSpecificBonds": {stock_id: "broadcast", other_id: "none"}})
        until("a replacement broadcast bond and a peer opted out of the default",
              lambda: policy(stock_id) == 2 and policy(other_id) in (None, 0))
        exchange()
        update({"defaultBondingPolicy": "none", "peerSpecificBonds": {other_id: "none"}, "policies": {}})
        until("peer opt-outs alone leave both peers unbonded and TCP relay allowed",
              lambda: policy(stock_id) in (None, 0) and policy(other_id) in (None, 0) and relay_allowed())
        exchange()
        update({"peerSpecificBonds": {stock_id: "active-backup"}})
        try:
            until("bonding re-enabled for just one peer",
                  lambda: active_link(stock_id) and policy(other_id) in (None, 0) and not relay_allowed())
        except RuntimeError as error:
            raise RuntimeError(f"{error}: stock={rust.request('peer', stock_id)!r}, "
                               f"other={rust.request('peer', other_id)!r}, relay={relay_allowed()}") from error
        exchange()
    print("Live path and bonding changes preserved both established TCP sessions and the unaffected peer's wire MTU",
          flush=True)


def capture_bond_traffic(rust, stock_id, overlay, server_port, policy, paths, flows, per_flow, phase,
                         source_port=44000, *, packets_per_link=64, expected_link=None, require_spread=True):
    count = flows * per_flow
    capture = subprocess.Popen(
        [*rust.prefix, sys.executable, "-c", BOND_WIRE_CAPTURE, stock_id, PORT, str(count),
         str(int(policy == "broadcast")), json.dumps(paths), overlay],
        stdout=subprocess.PIPE, text=True,
    )
    try:
        if bond_server_line(capture, "wire capture") != "ready":
            raise RuntimeError("wire capture did not start")
        run(*rust.prefix, sys.executable, "-c", BOND_UDP_CLIENT, overlay, server_port,
            str(flows), str(per_flow), str(phase), str(source_port), timeout=25)
        data, _ = capture.communicate(timeout=25)
        if capture.returncode != 0:
            raise RuntimeError("wire capture failed")
    finally:
        stop(capture)

    frames = [{} for _ in range(count)]
    for interface, seq, packet_id in json.loads(data):
        if interface in frames[seq]:
            raise RuntimeError(f"sequence {seq} appeared twice on {interface}")
        frames[seq][interface] = packet_id
    copies = len(paths) if policy == "broadcast" else 1
    if any(len(frame) != copies for frame in frames):
        totals = {interface: sum(interface in frame for frame in frames) for interface in paths}
        raise RuntimeError(f"{policy} wire packet counts do not match {count} payloads: {totals}")
    if expected_link is not None:
        on_expected = sum(expected_link in frame for frame in frames)
        if on_expected != count:
            totals = {interface: sum(interface in frame for frame in frames) for interface in paths}
            raise RuntimeError(f"{policy} expected all {count} payloads on {expected_link}: {totals}")
        return
    if len(paths) == 1:
        return
    if policy == "broadcast":
        if any(len(set(frame.values())) != 1 for frame in frames):
            raise RuntimeError("broadcast links emitted different ZeroTier packet IDs for the same payload")
        return

    selected = [next(iter(frame)) for frame in frames]
    if require_spread and set(selected) != set(paths):
        raise RuntimeError(f"{policy} sent all test payloads on a single physical link")
    if policy == "balance-rr":
        stripes = [(interface, sum(1 for _ in group)) for interface, group in groupby(selected)]
        complete = {interface for interface, length in stripes[1:-1] if length == packets_per_link}
        if complete != set(paths) or any(length > packets_per_link for _, length in stripes):
            raise RuntimeError(f"expected {packets_per_link}-packet stripes on each round-robin link, got {stripes}")
    elif any(len(set(selected[index:index + per_flow])) != 1 for index in range(0, count, per_flow)):
        raise RuntimeError(f"{policy} split a flow between physical links during steady traffic")
    return set(selected)


def verify_broadcast_fragments(rust, stock, overlay, paths):
    receiver = """
import random, socket, sys
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
    server.bind((sys.argv[1], 0))
    print(server.getsockname()[1], flush=True)
    for phase in range(4):
        original = random.Random(phase).randbytes(1280)
        server.settimeout(5)
        assert server.recv(2048) == original, f'changed payload in phase {phase}'
        server.settimeout(0.25)
        try:
            duplicate = server.recv(2048)
        except TimeoutError:
            pass
        else:
            # A stock receiver can deliver another full packet after freeing
            # its first reassembly entry. Split and single-copy phases still
            # admit exactly one complete set of fragments.
            assert phase == 0 and duplicate == original, f'unexpected duplicate in phase {phase}'
            print('stock delivered both complete copies', file=sys.stderr, flush=True)
        print(phase, flush=True)
"""
    sender = """
import random, socket, sys
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.sendto(random.Random(int(sys.argv[3])).randbytes(1280), (sys.argv[1], int(sys.argv[2])))
"""
    for interface, mtu in [("node-rust", 480), ("backup-rust", 900)]:
        rust.command("bond", "setmtu", str(mtu), interface, paths[interface])
    filter_table = "broadcast_fragments"
    server = subprocess.Popen([*stock.prefix, sys.executable, "-c", receiver, overlay],
                              stdout=subprocess.PIPE, text=True)
    try:
        port = bond_server_line(server, "broadcast fragment receiver")
        for phase in range(4):
            if phase == 3:
                rust.command("bond", "setmtu", "480", "backup-rust", paths["backup-rust"])
            if phase == 1:
                run(*rust.prefix, "tc", "qdisc", "add", "dev", "node-rust", "root", "netem", "delay", "150ms")
            if phase == 2:
                run(*rust.prefix, "tc", "qdisc", "del", "dev", "node-rust", "root")
            if phase:
                run(*stock.prefix, "nft", "delete", "table", "inet", filter_table, check=False)
            if phase in (1, 3):
                # The UDP payload starts after 64 bits. Its thirteenth byte
                # distinguishes continuation fragments from the head packet.
                rules = '''iifname "node-stock" udp dport 9993 @th,168,8 0xff drop
                    iifname "backup-stock" udp dport 9993 udp length > 450 @th,168,8 != 0xff drop'''
            elif phase == 2:
                rules = '''iifname "node-stock" udp dport 9993 @th,168,8 0xff drop
                    iifname "node-stock" udp dport 9993 udp length > 450 drop'''
            else:
                rules = ""
            if rules:
                run(*stock.prefix, "nft", "-f", "-", input=f"""
                    table inet {filter_table} {{
                        chain receive {{ type filter hook input priority 0;
                            {rules}
                        }}
                    }}
                """)
            run(*rust.prefix, sys.executable, "-c", sender, overlay, port, str(phase))
            if bond_server_line(server, "broadcast fragment receiver") != str(phase):
                raise RuntimeError("stock did not reassemble the original broadcast payload")
        if server.wait(timeout=5) != 0:
            raise RuntimeError("broadcast fragment receiver failed")
    finally:
        run(*rust.prefix, "tc", "qdisc", "del", "dev", "node-rust", "root", check=False)
        run(*stock.prefix, "nft", "delete", "table", "inet", filter_table, check=False)
        stop(server)
    for interface, remote in paths.items():
        rust.command("bond", "setmtu", "1200", interface, remote)
    print("Stock reassembled identical broadcast payloads from mixed-MTU links and a surviving copy", flush=True)


def verify_inner_fragment_affinity(rust, stock, stock_id, overlay, paths):
    receiver = """
import random, socket, sys
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
    server.bind((sys.argv[1], 0))
    server.settimeout(8)
    print(server.getsockname()[1], flush=True)
    data, (source, port) = server.recvfrom(2048)
    assert data == expected_payload(port, server.getsockname()[1])
"""
    sender = """
import random, socket, sys
port = int(sys.argv[2])
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind(('0.0.0.0', 44990))
    sock.setsockopt(socket.IPPROTO_IP, 10, 0)  # IP_MTU_DISCOVER / IP_PMTUDISC_DONT
    sock.sendto(expected_payload(sock.getsockname()[1], port), (sys.argv[1], port))
"""
    payload = """
def expected_payload(source, destination):
    data = bytearray(random.Random(17).randbytes(1100))
    # After a 576-byte first fragment, the next one starts 568 bytes into the
    # UDP payload. A classifier reading those bytes as ports would disagree.
    data[569] = (data[569] & ~1) | ((source ^ destination ^ data[571] ^ 1) & 1)
    return data
"""
    capture = """
import ipaddress, json, socket, struct, sys
peer = bytes.fromhex(sys.argv[1])
paths = {name: ipaddress.ip_address(address) for name, address in json.loads(sys.argv[2]).items()}
with socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3)) as wire:
    wire.settimeout(8)
    print('ready', flush=True)
    found = []
    while len(found) < 2:
        packet, (interface, protocol, direction, *_) = wire.recvfrom(4096)
        if direction != socket.PACKET_OUTGOING or interface not in paths:
            continue
        remote = paths[interface]
        if remote.version == 4 and protocol == 0x800 and packet[9] == socket.IPPROTO_UDP and packet[16:20] == remote.packed:
            udp = (packet[0] & 15) * 4
        elif remote.version == 6 and protocol == 0x86dd and packet[6] == socket.IPPROTO_UDP and packet[24:40] == remote.packed:
            udp = 40
        else:
            continue
        port, length = struct.unpack_from('!HH', packet, udp + 2)
        if port == 9993 and length > 500 and packet[udp + 16:udp + 21] == peer:
            found.append(interface)
    print(json.dumps(found), flush=True)
"""
    route = json.loads(run(*rust.prefix, "ip", "-j", "route", "get", overlay).stdout)[0]
    device = route["dev"]
    previous = json.loads(run(*rust.prefix, "ip", "-j", "link", "show", "dev", device).stdout)[0]["mtu"]
    with ExitStack() as cleanup:
        run(*rust.prefix, "ip", "link", "set", "dev", device, "mtu", "600")
        cleanup.callback(run, *rust.prefix, "ip", "link", "set", "dev", device, "mtu", str(previous))
        server = subprocess.Popen([*stock.prefix, sys.executable, "-c", payload + receiver, overlay],
                                  stdout=subprocess.PIPE, text=True)
        cleanup.callback(stop, server)
        port = bond_server_line(server, "inner fragment receiver")
        wire = subprocess.Popen([*rust.prefix, sys.executable, "-c", capture, stock_id, json.dumps(paths)],
                                stdout=subprocess.PIPE, text=True)
        cleanup.callback(stop, wire)
        if bond_server_line(wire, "inner fragment capture") != "ready":
            raise RuntimeError("could not start the inner fragment capture")
        run(*rust.prefix, sys.executable, "-c", payload + sender, overlay, port)
        copies = json.loads(bond_server_line(wire, "inner fragment capture"))
        if len(copies) != 2 or copies[0] != copies[1] or server.wait(timeout=8) != 0:
            raise RuntimeError(f"IPv4 datagram fragments were not delivered along one bonded path: {copies}")
    print("The official peer reassembled an inner IPv4 datagram whose fragments used one XOR link", flush=True)


def test_bond_policy(rust, stock, stock_id, overlay, policy, paths, family):
    def bond_ready(interfaces):
        peer = rust.request("bond", "show", stock_id)
        if not peer or peer.get("bondingPolicyStr") != policy or peer["numAliveLinks"] != len(interfaces):
            return None
        admitted = {path["ifname"] for path in peer["paths"]
                    if path["eligible"] and (policy == "broadcast" or path["bonded"])}
        return admitted == set(interfaces)

    until(f"{policy} to admit both links", lambda: bond_ready(paths), seconds=40)
    if policy == "balance-rr":
        # Allow for a partial stripe at each end and for unrelated packets
        # that consume slots but do not carry the test payload.
        flows, per_flow = 1, 384
    elif policy == "broadcast":
        flows, per_flow = 1, 160
    else:
        flows, per_flow = 32, 5
    server = subprocess.Popen(
        [*stock.prefix, sys.executable, "-c", BOND_UDP_SERVER, overlay, str(flows * per_flow), "2"],
        stdout=subprocess.PIPE, text=True,
    )
    try:
        port = bond_server_line(server, "stock UDP receiver")
        capture_bond_traffic(rust, stock_id, overlay, port, policy, paths, flows, per_flow, 0)
        if bond_server_line(server, "stock UDP receiver") != "0":
            raise RuntimeError("stock peer did not receive all initial payloads")
        # Let the native 15-second nomination trial expire with the stock
        # peer's multipath policy disabled and no overlay traffic in flight.
        time.sleep(16)
        if not bond_ready(paths):
            raise RuntimeError(f"{policy} dropped a healthy link after the nomination trial")
        if policy == "broadcast":
            verify_broadcast_fragments(rust, stock, overlay, paths)
        if policy == "balance-xor":
            verify_inner_fragment_affinity(rust, stock, stock_id, overlay, paths)
        run(*rust.prefix, "ip", "link", "set", "node-rust", "down")
        surviving = {"backup-rust": paths["backup-rust"]}
        until(f"{policy} to remove the retired socket from the bond", lambda: bond_ready(surviving)
              and (rust.request("bond", "show", stock_id) or {}).get("numTotalLinks") == 1, seconds=8)
        capture_bond_traffic(rust, stock_id, overlay, port, policy, surviving, flows, per_flow, 1)
        if bond_server_line(server, "stock UDP receiver") != "1" or server.wait(timeout=5) != 0:
            raise RuntimeError("stock peer did not receive all payloads on the surviving link")
    finally:
        stop(server)
    print(f"{policy} used both IPv{family} physical links and delivered UDP traffic after loss of an interface",
          flush=True)


def install_bond_quality_profile(rust, stock, loss):
    common = {"allowSecondaryPort": False, "portMappingEnabled": False}
    rust_settings = {
        **common,
        "defaultBondingPolicy": "quality-sensitive",
        "policies": {"quality-sensitive": {
            "basePolicy": "balance-aware",
            "failoverInterval": 2400 if loss else 1600,
            # Keep the link eligible across the timeout of an intentionally lost probe.
            "downDelay": 4000 if loss else 0,
            "linkQuality": (
                {"lat_max": 1000, "pdv_max": 1000, "plr_max": "0.20", "plr_weight": 1}
                if loss else {"lat_max": "40", "lat_weight": 1, "plr_max": 0.50}
            ),
        }},
    }
    stock_settings = {**common, "defaultBondingPolicy": "active-backup"}
    for node, settings in ((rust, rust_settings), (stock, stock_settings)):
        (node.home / "local.conf").write_text(json.dumps({"settings": settings}), encoding="utf-8")


def inject_bond_probe_loss(stock, rust_address, stock_address):
    ip_family = "ip" if ipaddress.ip_address(rust_address).version == 4 else "ip6"
    # ZeroTier 1.16.2 sends an empty ECHO probe in a 28-byte packet.
    # Drop alternate probes while keeping overlay payloads visible on both links.
    run(*stock.prefix, "nft", "-f", "-", input=f"""
    table inet bond_loss {{
        counter dropped {{ }}
        counter passed {{ }}
        chain input {{
            type filter hook input priority filter;
            iifname "node-stock" {ip_family} saddr {rust_address} {ip_family} daddr {stock_address} \
                udp sport {PORT} udp dport {PORT} udp length 36 jump probes
        }}
        chain probes {{
            numgen inc mod 2 0 counter name dropped drop
            counter name passed
        }}
    }}
    """)


def test_bond_quality(rust, stock, stock_id, overlay, paths, rust_address, loss):
    primary, backup = "node-rust", "backup-rust"
    flows, per_flow, phases = 16, 10, 6
    metric, bad, recovered = ("packetLossRatio", 0.20, 0.18) if loss else ("latencyMean", 40, 30)
    impairment = "packet loss" if loss else "high latency"

    def link_state():
        peer = rust.request("bond", "show", stock_id)
        if peer and peer["bondingPolicyStr"] == "balance-aware" and peer["numAliveLinks"] == 2:
            usable = {path["ifname"]: path for path in peer["paths"] if path["eligible"] and path["bonded"]}
            if usable.keys() == paths.keys():
                return usable
        return None

    until("both balance-aware links to be eligible", link_state, seconds=45)
    server = subprocess.Popen(
        [*stock.prefix, sys.executable, "-c", BOND_UDP_SERVER, overlay, str(flows * per_flow), str(phases)],
        stdout=subprocess.PIPE, text=True,
    )
    try:
        port = bond_server_line(server, "stock UDP receiver")

        def two_path_batch(phase, initial_port):
            observed = []
            for attempt in range(4):
                base = initial_port + attempt * flows
                selected = capture_bond_traffic(rust, stock_id, overlay, port, "balance-aware", paths,
                                                flows, per_flow, phase, base, require_spread=False)
                if selected == set(paths):
                    return base
                observed.append((base, sorted(selected)))
            raise RuntimeError(f"could not establish two active paths in phase {phase}: {observed}, {link_state()}")

        baseline_ports = two_path_batch(0, 44000)
        if bond_server_line(server, "stock UDP receiver") != "0":
            raise RuntimeError("stock peer did not receive the two-link baseline")
        until("existing flows on both links",
              lambda: (links := link_state()) and all(path["assignedFlowCount"] for path in links.values()),
              seconds=20)
        if loss:
            inject_bond_probe_loss(stock, rust_address, paths[primary])
        else:
            run(*rust.prefix, "tc", "qdisc", "add", "dev", primary, "root", "netem", "delay", "120ms")
            run(*stock.prefix, "tc", "qdisc", "add", "dev", "node-stock", "root", "netem", "delay", "120ms")

        def flows_moved():
            links = link_state()
            if links and links[primary][metric] > bad and links[backup][metric] < bad:
                if links[primary]["assignedFlowCount"] == 0 and links[backup]["assignedFlowCount"] >= flows:
                    return True
            run(*rust.prefix, sys.executable, "-c", BOND_UDP_CLIENT, overlay, port,
                str(flows), str(per_flow), "0", str(baseline_ports))
            return False

        try:
            until(f"existing flows to move away from {impairment}", flows_moved, seconds=55)
        except RuntimeError as error:
            raise RuntimeError(f"{error}: {rust.request('bond', 'show', stock_id)}") from error
        for phase in range(1, phases - 1):
            if phase > 1:
                time.sleep(2)
            # The first batch keeps the original source ports, then new flows
            # are allocated across more than one quality observation window.
            base = baseline_ports if phase == 1 else 44100 + phase * flows
            try:
                capture_bond_traffic(rust, stock_id, overlay, port, "balance-aware", paths,
                                     flows, per_flow, phase, base, expected_link=backup)
            except (RuntimeError, subprocess.SubprocessError) as error:
                raise RuntimeError(f"{impairment} phase {phase}: {error}: "
                                   f"{rust.request('bond', 'show', stock_id)}") from error
            if bond_server_line(server, "stock UDP receiver") != str(phase):
                raise RuntimeError("stock peer did not receive the payloads after quality-based migration")
        if not link_state():
            raise RuntimeError(f"both physical links must stay eligible during {impairment}")
        if loss:
            ruleset = json.loads(run(*stock.prefix, "nft", "-j", "list", "table", "inet", "bond_loss").stdout)
            probes = {counter["name"]: counter["packets"] for entry in ruleset["nftables"]
                      if (counter := entry.get("counter"))}
            if min(probes["dropped"], probes["passed"]) < 3 or abs(probes["dropped"] - probes["passed"]) > 1:
                raise RuntimeError(f"expected alternating probe loss, got {probes}")
            print(f"The primary link passed {probes['passed']} probes and dropped {probes['dropped']}", flush=True)
            run(*stock.prefix, "nft", "delete", "table", "inet", "bond_loss")
        else:
            run(*rust.prefix, "tc", "qdisc", "del", "dev", primary, "root")
            run(*stock.prefix, "tc", "qdisc", "del", "dev", "node-stock", "root")
        try:
            until(f"{metric} to recover on the idle link",
                  lambda: (links := link_state()) and links[primary][metric] < recovered, seconds=65)
        except RuntimeError as error:
            raise RuntimeError(f"{error}: {rust.request('bond', 'show', stock_id)}") from error
        try:
            two_path_batch(phases - 1, 44500)
        except RuntimeError as error:
            raise RuntimeError(f"{error}: {rust.request('bond', 'show', stock_id)}") from error
        if bond_server_line(server, "stock UDP receiver") != str(phases - 1) or server.wait(timeout=5) != 0:
            raise RuntimeError("stock peer did not receive the payloads after link recovery")
    finally:
        stop(server)
    print(f"balance-aware migrated flows away from {impairment} and reused the link after it recovered",
          flush=True)


def test_diagnostics(directory, rust, stock, stock_cli, info, network, port, underlay):
    rust_id, stock_id = (info[node]["address"] for node in (rust, stock))
    source = (rust.home / "local.conf").read_text(encoding="utf-8")
    config = json.loads(source)
    upstream_cli = rust.command_for(stock_cli)
    if json.loads(run(*upstream_cli, "/config").stdout) != config:
        raise RuntimeError("GET /config did not preserve the loaded settings")

    def observed_endpoint():
        status = rust.request("info")
        if status and f"{underlay}/{PORT}" in status["config"]["settings"]["surfaceAddresses"]:
            return status
        return None

    status = until("the Rust node to report its observed UDP endpoint", observed_endpoint, seconds=30)
    stock_status = stock.request("info")
    for key in ("planetWorldId", "planetWorldTimestamp"):
        if not status[key] or status[key] != stock_status[key]:
            raise RuntimeError(f"the Rust and stock clients reported different {key}")
    settings = status["config"]["settings"]
    if settings["homeDir"] != str(rust.home) or settings["primaryPort"] != int(PORT):
        raise RuntimeError(f"incorrect daemon paths or ports in status: {settings!r}")
    if settings["allowSecondaryPort"] or status["config"]["fixture"] != config["fixture"]:
        raise RuntimeError("runtime status lost fields from the loaded local configuration")

    report = json.loads(rust.command("--json", "dump").stdout)
    if report["status"]["address"] != rust_id or json.loads(report["localConfig"]) != config:
        raise RuntimeError("Rust diagnostics did not report the node and its local configuration")
    if network not in {entry["nwid"] for entry in report["networks"]}:
        raise RuntimeError("Rust diagnostics omitted the joined network")
    if stock_id not in {entry["address"] for entry in report["peers"]}:
        raise RuntimeError("Rust diagnostics omitted the original peer")
    interfaces = {interface["name"]: interface for interface in report["interfaces"]}
    if ipaddress.ip_address(underlay) not in {
        ipaddress.ip_interface(address).ip for address in interfaces["node-rust"]["addresses"]
    }:
        raise RuntimeError("diagnostics omitted the underlay address")
    if not interfaces["node-rust"]["mac"] or interfaces["node-rust"]["mtu"] != 1500:
        raise RuntimeError("diagnostics omitted the underlay MAC or MTU")
    if interfaces[port["portDeviceName"]]["mtu"] != port["mtu"]:
        raise RuntimeError("the diagnostics TAP MTU differs from runtime status")

    for flags in ((), ("-j",)):
        original = run(*upstream_cli, *flags, "dump", cwd=directory)
        rust_result = run(*rust.prefix, rust.cli, f"-D{rust.home}", *flags, "dump", cwd=directory)
        if rust_result.stdout != original.stdout:
            raise RuntimeError("the CLIs reported different default dump paths")
        report_path = directory / "zerotier_dump.txt"
        text_report = report_path.read_text(encoding="utf-8")
        fields = (rust_id, stock_id, network, "local.conf\n----------", "Name: node-rust", "platform: Linux")
        if any(field not in text_report for field in fields) or report_path.stat().st_mode & 0o777 != 0o600:
            raise RuntimeError("the default Rust text dump lost diagnostic data or permissions")
    output = directory / "report.json"
    rust.command("--json", "dump", "-o", output)
    if json.loads(output.read_text(encoding="utf-8"))["status"]["address"] != rust_id:
        raise RuntimeError("Rust diagnostics did not save JSON to the requested file")
    token = (rust.home / "authtoken.secret").read_text(encoding="ascii").strip()
    if output.stat().st_mode & 0o777 != 0o600 or token in output.read_text(encoding="utf-8"):
        raise RuntimeError("Rust diagnostic reports must be private and omit the daemon auth token")

    run(*upstream_cli, "dump", cwd=directory)
    stock_dump = (directory / "zerotier_dump.txt").read_text(encoding="utf-8")
    if any(field not in stock_dump for field in (rust_id, stock_id, network, "planetWorldId", "local.conf")):
        raise RuntimeError("the original CLI dump did not collect diagnostics from rusttier-one")
    upstream_report = json.loads(run(*stock.command_for(rust.cli), "--json", "dump").stdout)
    if upstream_report["status"]["address"] != stock_id or network not in {
        entry["nwid"] for entry in upstream_report["networks"]
    }:
        raise RuntimeError("the Rust CLI dump did not collect diagnostics from the original daemon")
    print("Both CLIs exported diagnostics against Rust and stock daemons with the expected status fields",
          flush=True)


def check_cli_auth_discovery(node, clis, expected):
    with tempfile.TemporaryDirectory(prefix="cli-auth-", dir=node.home.parent) as temporary:
        state = Path(temporary) / "state"
        home = Path(temporary) / "home"
        state.mkdir()
        home.mkdir()
        state_token = state / "authtoken.secret"
        home_token = home / ".zeroTierOneAuthToken"
        valid_token = (node.home / "authtoken.secret").read_text(encoding="ascii").strip()
        denied_token = "not-the-daemon-token"
        env = {**os.environ, "HOME": str(home)}
        for cli in clis:
            command = [*node.prefix, cli, f"-D{state}", f"-p{PORT}"]
            home_token.write_text(valid_token, encoding="ascii")
            for state_contents in (None, ""):
                if state_contents is None:
                    state_token.unlink(missing_ok=True)
                else:
                    state_token.write_text(state_contents, encoding="ascii")
                if run(*command, "info", env=env).stdout != expected:
                    raise RuntimeError(f"{Path(cli).name} did not use the copied token for {node.label}")
            state_token.write_text(valid_token, encoding="ascii")
            home_token.write_text(denied_token, encoding="ascii")
            if run(*command, "info", env=env).stdout != expected:
                raise RuntimeError(f"{Path(cli).name} preferred a copied token over {node.label}'s state token")
            if run(*command, f"-T{denied_token}", "info", env=env, check=False).returncode == 0:
                raise RuntimeError(f"{Path(cli).name} replaced an explicitly supplied token for {node.label}")
            state_token.write_text(denied_token, encoding="ascii")
            home_token.write_text(valid_token, encoding="ascii")
            if run(*command, "info", env=env, check=False).returncode == 0:
                raise RuntimeError(f"{Path(cli).name} retried {node.label} with the copied token after HTTP denial")


def check_cli_connection_errors(directory, clis):
    missing = directory / "no-state"
    env = {**os.environ, "HOME": str(missing)}
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reserved:
        # A bound socket that does not listen makes refusal deterministic.
        reserved.bind(("127.0.0.1", 0))
        port = reserved.getsockname()[1]
        for cli in clis:
            for options in ((), (f"-p{port}",)):
                result = run(cli, f"-D{missing}", *options, "/status", check=False, env=env)
                if result.returncode != 2 or result.stdout or not result.stderr:
                    raise RuntimeError(f"{Path(cli).name} misreported missing port or token discovery")
            for command in (("/status",), ("join", "1234567890abcdef")):
                result = run(cli, f"-p{port}", "-Tfixture-token", *command, check=False, env=env)
                refused = tuple(f"0 {command[0]} connection failed{suffix}\n" for suffix in ("", " (2)"))
                if result.returncode != 1 or result.stdout not in refused or result.stderr:
                    raise RuntimeError(f"{Path(cli).name} misreported a refused {command[0]} connection: {result.stdout!r}")


def check_cli_versions(directory, args, stock_cli):
    expected = run(stock_cli, "-v").stdout
    if expected != UPSTREAM_VERSION + "\n":
        raise RuntimeError("the original CLI did not identify the pinned ZeroTier release")
    missing = directory / "version-without-state"
    for executable, name in ((args.rusttier_cli, "rusttier-cli"), (args.rusttier_one, "rusttier-one")):
        if run(executable, f"-D{missing}", "-v").stdout != expected:
            raise RuntimeError(f"{name} did not report the pinned ZeroTier version offline")
        if not run(executable, "--version").stdout.startswith(name + " "):
            raise RuntimeError(f"{name} did not report its RustTier version")
    if missing.exists():
        raise RuntimeError("a version query created a state directory")


def test_cli_compat(rust, stock, stock_cli, network, ports, info, moon_id):
    peer_shapes = {}
    for node, remote in ((rust, stock), (stock, rust)):
        native = node.command_for(stock_cli)
        rust_cli = node.command_for(rust.cli)
        for command in ("info", "status", "listnetworks"):
            if run(*rust_cli, command).stdout != run(*native, command).stdout:
                raise RuntimeError(f"{node.label} {command} text differs between the clients")
        for command in ("listnetworks", "listmoons"):
            if run(*rust_cli, "-j", command).stdout != run(*native, "-j", command).stdout:
                raise RuntimeError(f"{node.label} {command} JSON formatting differs between the clients")
        for command in ("join", "leave"):
            for arguments in ((), ("123",)):
                original, result = (run(*cli, command, *arguments, check=False) for cli in (native, rust_cli))
                if (result.returncode, result.stdout, result.stderr) != (original.returncode, original.stdout, original.stderr):
                    raise RuntimeError(f"{node.label} {command} differed on a malformed network ID")
        for command in (("bond", "list"), ("listbonds",)):
            if run(*rust_cli, *command).stdout != run(*native, *command).stdout:
                raise RuntimeError(f"{node.label} empty bond list differs between the clients")
        original = stock_bond_setmtu(node, stock_cli, "900", "lo", "127.0.0.1", check=False)
        result = run(*rust_cli, "bond", "setmtu", "900", "lo", "127.0.0.1", check=False)
        message = "Bonding layer isn't active yet"
        # The stock CLI prints the raw response. RustTier serves a JSON string.
        raw_message = json.dumps(message) if node.rust else message
        if ((original.returncode, original.stdout, original.stderr) != (1, f"400 Failed to set MTU: {raw_message}\n", "")
            or (result.returncode, result.stdout, result.stderr) != (1, f"400 Failed to set MTU: {message}\n", "")):
            raise RuntimeError(f"{node.label} CLI did not report that bonding is disabled")
        check_cli_auth_discovery(node, (stock_cli, rust.cli), run(*native, "info").stdout)
        for command in (
            ("info",), ("status",), ("listpeers",), ("peers",), ("listnetworks",),
            ("get", network, "mtu"), ("listmoons",), ("bond", "list"), ("listbonds",),
            ("join", network), ("leave", network), ("set", network, "allowManaged=false"),
            ("orbit", moon_id, moon_id), ("deorbit", moon_id),
        ):
            cli_args = ("-Tinvalid-fixture-token", *command)
            original = run(*native, *cli_args, check=False)
            result = run(*rust_cli, *cli_args, check=False)
            if (original.returncode != 1 or not original.stdout.startswith(f"401 {command[0]} ")
                or (result.returncode, result.stdout, result.stderr) != (1, original.stdout, "")):
                raise RuntimeError(f"{node.label} {command[0]} CLI differed on an authentication failure: "
                                   f"stock={original.stdout!r}, RustTier={result.stdout!r} {result.stderr!r}")

        # The daemon listens on PORT in these private namespaces. Port 1 has no listener.
        for port, args in ((1, ("info",)), (1, ("status",)), (1, ("listpeers",)),
                           (1, ("bond", "list")), (1, ("listbonds",)),
                           (1, ("dump",)), (None, ("-Tinvalid-fixture-token", "dump"))):
            original = run(*node.command_for(stock_cli, port=port), *args, check=False, cwd=node.home)
            result = run(*node.command_for(rust.cli, port=port), *args, check=False, cwd=node.home)
            if (original.returncode != 1 or not original.stdout.startswith("Error connecting to the ZeroTier service:")
                or (result.returncode, result.stdout, result.stderr) != (1, original.stdout, "")):
                raise RuntimeError(f"{node.label} {args[-1]} CLI differed on a connection error: "
                                   f"stock={original.stdout!r}, RustTier={result.stdout!r} {result.stderr!r}")
        if any((node.home / name).exists() for name in ("zerotier_dump.txt", "rusttier_dump.txt")):
            raise RuntimeError(f"{node.label} CLI wrote a report after a failed request")

        peer_id = info[remote]["address"]
        path = until(f"{node.label} direct peer path", lambda: preferred_path(node, peer_id))
        peer = json.loads(run(*native, f"/peer/{peer_id}").stdout)
        direct = next(link for link in peer["paths"] if link["address"] == path)
        peer_shapes[node.label] = (
            {key: type(value) for key, value in peer.items()},
            {key: type(value) for key, value in direct.items()},
        )
        for command, prefix in (("listpeers", "200 listpeers "), ("peers", "")):
            native_text = run(*native, command).stdout.splitlines()
            rust_text = run(*rust_cli, command).stdout.splitlines()
            start = 1 if prefix else 2
            if not native_text or rust_text[:start] != native_text[:start]:
                raise RuntimeError(f"{node.label} {command} text header differs between clients")
            peer_rows = []
            for text in (native_text, rust_text):
                row = next((line.split() for line in text[start:] if line.startswith(f"{prefix}{peer_id} ")), [])
                if not row:
                    raise RuntimeError(f"{node.label} {command} omitted peer {peer_id}")
                if prefix:
                    endpoint, tx_age, rx_age = row[3].split(";")
                    latency = row[4]
                    comparable = [*row[:3], endpoint, *row[5:]]
                else:
                    link, tx_age, rx_age, endpoint = row[4:]
                    if link != "DIRECT":
                        raise RuntimeError(f"{node.label} {command} did not report a direct path")
                    latency = row[3]
                    comparable = [*row[:3], link, endpoint]
                if endpoint != path or min(int(tx_age), int(rx_age), int(latency)) < -1:
                    raise RuntimeError(f"{node.label} {command} reported a wrong path, age, or latency")
                peer_rows.append(comparable)
            if peer_rows[0] != peer_rows[1]:
                raise RuntimeError(f"{node.label} {command} peer details differ between clients")
            snapshot = json.loads(run(*rust_cli, "-j", command).stdout)
            if not any(peer["address"] == peer_id and peer["paths"] for peer in snapshot):
                raise RuntimeError(f"{node.label} {command} no longer provides the peer and its JSON paths")

        port = ports[node]
        assigned = [address.split("/", 1)[0] for address in port["assignedAddresses"]]
        by_family = {4: [], 6: []}
        for address in assigned:
            by_family[ipaddress.ip_address(address).version].append(address)
        sixplane = [address for address in assigned if address.startswith("fc")]
        expectations = {
            "ip": assigned,
            "ip4": by_family[4],
            "ip6": by_family[6],
            "ip6plane": sixplane,
            "ip6prefix": [address[:24] for address in sixplane],
        }
        for property, value in expectations.items():
            native_result = run(*native, "get", network, property).stdout.strip().splitlines()
            rust_result = run(*rust_cli, "get", network, property).stdout.strip().splitlines()
            rust_json = json.loads(run(*rust_cli, "get", network, property, "--json").stdout)
            if native_result != value or rust_result != value or rust_json != value:
                raise RuntimeError(f"{node.label} {property} CLI values differ from its assigned addresses")
        expected_mtu = str(port["mtu"])
        for cli in (native, rust_cli):
            if run(*cli, "get", network, "mtu").stdout.strip() != expected_mtu:
                raise RuntimeError(f"{node.label} CLI did not return its MTU as a network property")
        for property in ("name", "assignedAddresses", "nonexistent-property"):
            commands = [run(*cli, "get", network, property) for cli in (native, rust_cli)]
            legacy_json = run(*rust_cli, "-j", "get", network, property)
            if len({(result.stdout, result.stderr) for result in (*commands, legacy_json)}) != 1:
                raise RuntimeError(f"{node.label} CLI output differs for property {property}")
        unjoined = "0000000000000001"
        for cli in (native, rust_cli):
            result = run(*cli, "get", unjoined, "mtu")
            if result.stdout or result.stderr != "unknown network ID, check that you are a member of the network\n":
                raise RuntimeError(f"{node.label} CLI did not report the missing network")
        structured = json.loads(run(*rust_cli, "get", network, "assignedAddresses", "--json").stdout)
        if structured != port["assignedAddresses"]:
            raise RuntimeError(f"{node.label} CLI lost the structured property in JSON mode")

        for invalid in (("allowManaged",), ("allowManaged=true", "false"), ("allowManaged", "maybe")):
            if run(*rust_cli, "set", network, *invalid, check=False).returncode == 0:
                raise RuntimeError(f"accepted invalid set syntax: {invalid!r}")
        run(*rust_cli, "set", network, "allowManaged", "false")
        device = port["portDeviceName"]
        until(f"{node.label} to remove managed addresses",
              lambda: set(assigned).isdisjoint(interface_addresses(node, device)))
        for cli in (native, rust_cli):
            if run(*cli, "get", network, "allowManaged").stdout != "0\n":
                raise RuntimeError(f"{node.label} CLI did not report the disabled setting as 0")
        if json.loads(run(*rust_cli, "get", network, "allowManaged", "--json").stdout) is not False:
            raise RuntimeError(f"{node.label} CLI lost the boolean property in JSON mode")
        if not node.rust:
            # The pinned Linux TAP caches the old address list for one second.
            time.sleep(1.1)
        run(*rust_cli, "set", network, "allowManaged=true")
        for cli in (native, rust_cli):
            if run(*cli, "get", network, "allowManaged").stdout != "1\n":
                raise RuntimeError(f"{node.label} CLI did not report the enabled setting as 1")
        try:
            until(f"{node.label} to restore managed addresses",
                  lambda: set(assigned).issubset(interface_addresses(node, device)))
        except RuntimeError as error:
            raise RuntimeError(f"{error}: expected {assigned}, assigned {interface_addresses(node, device)}") from error
        path = f"/network/{network}"
        responses = []
        revisions = set()
        for cli in (rust_cli, native):
            raw = run(*cli, "set", network, "allowManaged=true").stdout
            if node.rust:
                # Even an idempotent edit invalidates old deletion confirmations.
                # Verify each CLI against its own unmodified HTTP snapshot before
                # comparing the two responses with only the revision normalized.
                code, _, snapshot = local_http(node, "GET", path)
                if code != 200 or raw != snapshot:
                    raise RuntimeError(f"{node.label} CLI did not preserve the network-setting response")
                revision = json.loads(snapshot)["profileRevision"]
                if (len(revision) != 32 or any(c not in "0123456789abcdef" for c in revision)
                        or revision in revisions):
                    raise RuntimeError(f"{node.label} network-setting edit did not issue a fresh profile revision")
                revisions.add(revision)
                raw = raw.replace(json.dumps(revision), '""', 1)
            responses.append(raw)
        if responses[0] != responses[1]:
            raise RuntimeError(f"{node.label} CLI reformatted the network-setting response")

        # Some management clients send an edited network snapshot back in full.
        for method, enabled in (("POST", True), ("PUT", False)):
            snapshot = {
                **port, "allowDNS": enabled, "allowManaged": "not a boolean",
                "futureExtension": {"value": 1},
            }
            if method == "PUT":
                snapshot["multicastSubscriptions"] = [
                    {"mac": "ff:ff:ff:ff:ff:ff", "adi": index} for index in range(128)
                ]
            code, _, data = local_http(node, method, path, snapshot)
            if code != 200:
                raise RuntimeError(f"{node.label} rejected a network snapshot with {method}: {code} {data}")
            updated = json.loads(data)
            if (updated["allowDNS"] is not enabled or updated["allowManaged"] is not True
                    or updated["nwid"] != network
                    or updated["assignedAddresses"] != port["assignedAddresses"]):
                raise RuntimeError(f"{node.label} applied the wrong settings from a {method} network snapshot")
            code, _, data = local_http(node, "GET", path)
            if code != 200 or json.loads(data)["allowDNS"] is not enabled:
                raise RuntimeError(f"{node.label} did not publish the updated DNS policy")

    if peer_shapes[rust.label] != peer_shapes[stock.label]:
        raise RuntimeError(f"unbonded peer JSON differs: {peer_shapes!r}")
    for node in (rust, stock):
        native = node.command_for(stock_cli)
        rust_cli = node.command_for(rust.cli)
        for command in ("join", "leave"):
            if run(*rust_cli, command, network).stdout != run(*native, command, network).stdout:
                raise RuntimeError(f"{node.label} {command} text differs between clients")
        world_id = f"{int(moon_id, 16):016x}"
        moon = json.loads(run(*native, f"/moon/{moon_id}").stdout)
        if moon.get("id") != world_id or json.loads(run(*rust_cli, "moon", world_id).stdout) != moon:
            raise RuntimeError(f"{node.label} did not resolve the padded Moon ID")
        if run(*rust_cli, "orbit", world_id, moon_id).stdout != run(*native, "orbit", moon_id, moon_id).stdout:
            raise RuntimeError(f"{node.label} orbit text differs between clients")
        if run(*rust_cli, "-j", "orbit", world_id, moon_id).stdout != run(*native, "-j", "orbit", moon_id, moon_id).stdout:
            raise RuntimeError(f"{node.label} orbit -j output differs between clients")
        if json.loads(run(*rust_cli, "--json", "orbit", world_id, moon_id).stdout) != moon:
            raise RuntimeError(f"{node.label} did not return the Moon definition in JSON mode")
        unused_moon = "0123456789" if moon_id != "0123456789" else "0123456788"
        if run(*rust_cli, "deorbit", f"000000{unused_moon}").stdout != run(*native, "deorbit", unused_moon).stdout:
            raise RuntimeError(f"{node.label} deorbit text differs between clients")
        if run(*rust_cli, "-j", "deorbit", unused_moon).stdout != run(*native, "-j", "deorbit", unused_moon).stdout:
            raise RuntimeError(f"{node.label} deorbit -j output differs between clients")
    print("Both CLIs matched peer, status, network, and membership text against Rust and stock daemons", flush=True)
    print("Both CLIs used the copied home token only when the state token was missing or empty", flush=True)
    print("Address selectors and both setting forms worked against Rust and stock daemons", flush=True)


def tcp_listener_refused(host, port):
    """Require a refusal of a fresh connection, independently of HTTP."""
    try:
        with socket.create_connection((host, int(port)), timeout=1):
            return False
    except ConnectionRefusedError:
        return True
    except (ConnectionResetError, TimeoutError):
        # A queued connection can reset during withdrawal. A timeout also
        # leaves the listener's state unknown. Wait for an explicit refusal.
        return False


def local_http(node, method, path, body=None, token="authtoken.secret", carrier="header", response_header="Content-Type",
               *, host="127.0.0.1", source_prefix=None, extra_headers=None):
    script = """
import http.client
import json
from pathlib import Path
import sys
from urllib.parse import urlencode

home, host, port, method, path, body, token_file, carrier, response_header, extra_headers = sys.argv[1:]
headers = {"Content-Type": "application/json", **json.loads(extra_headers)}
if token_file:
    token = (Path(home) / token_file).read_text().strip()
    if carrier == "bearer":
        headers["Authorization"] = f"Bearer {token}"
    elif carrier == "query":
        path += ("&" if "?" in path else "?") + urlencode({"auth": token})
    else:
        headers["x-zt1-auth"] = token
connection = http.client.HTTPConnection(host, int(port), timeout=5)
try:
    connection.request(method, path, body or None, headers)
    response = connection.getresponse()
    print(json.dumps([response.status, response.getheader(response_header), response.read().decode()]))
except ConnectionRefusedError:
    print(json.dumps([None, None, ""]))
"""
    prefix = node.prefix if source_prefix is None else source_prefix
    try:
        result = run(*prefix, sys.executable, "-c", script, node.home, host, PORT, method, path,
                     json.dumps(body) if body is not None else "", token or "", carrier, response_header,
                     json.dumps(extra_headers or {}))
    except subprocess.CalledProcessError as error:
        diagnostic = (error.stderr or "").strip().splitlines()
        detail = diagnostic[-1] if diagnostic else f"exit status {error.returncode}"
        raise RuntimeError(f"{node.label} {method} {path} at {host}:{PORT}: {detail}") from None
    return json.loads(result.stdout)


def explicit_cli(executable, node, host, source_prefix, *arguments, token="authtoken.secret"):
    script = """
import subprocess
from pathlib import Path
import sys

executable, home, host, port, token_file, *args = sys.argv[1:]
home = Path(home)
token = (home / token_file).read_text().strip()
result = subprocess.run([executable, f'-H{host}', f'-p{port}', f'-T{token}', f'-D{home / "no-discovery"}', *args],
                        check=False, capture_output=True)
sys.stdout.buffer.write(result.stdout)
sys.stderr.buffer.write(result.stderr)
sys.exit(result.returncode)
"""
    return run(*source_prefix, sys.executable, "-c", script, executable, node.home, host, PORT, token,
               *arguments, check=False)


def become_child_subreaper():
    import ctypes

    # Reap background children once their launcher exits.
    PR_SET_CHILD_SUBREAPER = 36
    if ctypes.CDLL(None, use_errno=True).prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "could not become a child subreaper")


def track_background_daemon(cleanup, node):
    path = node.pid_file
    pid = until(f"{node.label} background PID", lambda: path.exists() and int(path.read_text()))
    descriptor = os.pidfd_open(pid)
    cleanup.callback(os.close, descriptor)

    def finish(sig=signal.SIGTERM):
        try:
            signal.pidfd_send_signal(descriptor, sig)
        except ProcessLookupError:
            pass
        if not select.select([descriptor], [], [], 10)[0]:
            signal.pidfd_send_signal(descriptor, signal.SIGKILL)
            os.waitpid(pid, 0)
            raise RuntimeError(f"{node.label} background process did not stop")
        try:
            return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
        except ChildProcessError:
            return None

    cleanup.callback(finish)
    return pid, finish


def test_daemon_lifecycle(args, cleanup, rust, stock):
    become_child_subreaper()

    def metadata(node, name):
        if name == "port":
            path = node.home / (RUSTTIER_PORT_FILE if node.rust else ZEROTIER_PORT_FILE)
        else:
            path = node.pid_file
        return int(path.read_text()) if path.exists() else None

    def info(node):
        return json.loads(node.command("-j", "info").stdout)

    def daemon_tools(node, binary):
        version = run(*node.prefix, binary, "-q", "-v").stdout.strip()
        if version != UPSTREAM_VERSION:
            raise RuntimeError(f"{node.label} daemon CLI reported version {version!r}")
        status = json.loads(run(*node.prefix, binary, "-q", f"-D{node.home}", "-j", "info").stdout)
        if status["address"] != info(node)["address"]:
            raise RuntimeError(f"{node.label} daemon CLI reported a different identity")
        secret = node.home / "identity.secret"
        public = run(*node.prefix, binary, "-i", "getpublic", secret).stdout.strip()
        if public != (node.home / "identity.public").read_text(encoding="ascii").strip():
            raise RuntimeError(f"{node.label} daemon identity tool returned a different public key")
        missing = run(*node.prefix, binary, "-i", "validate", node.home / "missing.public", check=False)
        if missing.returncode == 0:
            raise RuntimeError(f"{node.label} daemon identity tool accepted a missing identity")

    def diagnostic_signals(node, pid):
        for sig in (signal.SIGHUP, signal.SIGUSR1, signal.SIGUSR2, signal.SIGIO):
            before = info(node)["address"]
            os.kill(pid, sig)
            if info(node)["address"] != before or metadata(node, "pid") != pid:
                raise RuntimeError(f"{node.label} stopped or changed identity after {sig.name}")

    (stock.home / "local.conf").write_bytes(b"")
    with (stock.home / "daemon.log").open("w") as logfile:
        launch = subprocess.Popen(
            [*stock.prefix, args.upstream, "-U", "-d", f"-p{PORT}", stock.home],
            stdout=logfile, stderr=subprocess.STDOUT,
        )
        cleanup.callback(stop, launch)
        if launch.wait(timeout=8) != 0:
            raise RuntimeError("the original background launcher failed")
    stock_pid, stock_stop = track_background_daemon(cleanup, stock)
    until("stock background management", lambda: stock.command("-j", "info", check=False).returncode == 0)
    stock_id = info(stock)["address"]
    refused = run(*stock.prefix, args.rusttier_one, "--headless", "--port", "0", stock.home, check=False)
    if refused.returncode == 0 or f"ZeroTier One process {stock_pid}" not in refused.stderr:
        raise RuntimeError(f"RustTier did not detect the running original client: {refused.stderr}")
    if metadata(stock, "pid") != stock_pid or metadata(stock, "port") != int(PORT) or info(stock)["address"] != stock_id:
        raise RuntimeError("the refused migration touched the running original client's state")
    daemon_tools(stock, args.upstream)
    diagnostic_signals(stock, stock_pid)
    launch_args = (args.rusttier_one, "-U", "-d", "--headless", "--bind", "127.0.0.1", "-p0", rust.home)
    result = run(*rust.prefix, *launch_args, "--user", "root", check=False)
    if result.returncode != 2 or "cannot be used with" not in result.stderr:
        raise RuntimeError(f"the daemon did not reject conflicting launch credentials: {result.stderr}")
    config = rust.home / "local.conf"
    config.write_text("{")
    # A reused live PID from a different state directory is stale here.
    (rust.home / ZEROTIER_PID_FILE).write_text(str(stock_pid))
    (rust.home / ZEROTIER_PORT_FILE).write_text(PORT)
    result = run(*rust.prefix, *launch_args, check=False)
    if result.returncode == 0 or "could not read local.conf" not in result.stderr:
        raise RuntimeError(f"the background launcher hid the startup failure: {result.stderr}")
    if (metadata(rust, "pid") is not None or metadata(rust, "port") is not None
            or any((rust.home / name).exists() for name in (ZEROTIER_PID_FILE, ZEROTIER_PORT_FILE))):
        raise RuntimeError("a failed startup published PID or port metadata")
    # The stock process is a fixture for live migration and CLI checks.
    # ZeroTier 1.16.2 can skip joining a stopped HTTP thread in its destructor,
    # aborting before PID cleanup. RustTier's graceful shutdown is tested below.
    stock_status = stock_stop(signal.SIGKILL)
    if stock_status != -signal.SIGKILL:
        raise RuntimeError(f"stock migration fixture exited unexpectedly: {stock_status}")
    config.write_text(json.dumps({"settings": {
        "allowSecondaryPort": False, "portMappingEnabled": False, "allowTcpFallbackRelay": False,
    }}))

    invalid_home = rust.home / "invalid-identity"
    invalid_home.mkdir()
    invalid_secret = invalid_home / "identity.secret"
    invalid_public = invalid_home / "identity.public"
    run(args.rusttier_one, "-i", "generate", invalid_secret, invalid_public)
    public_only = invalid_public.read_bytes()
    invalid_secret.write_bytes(public_only)
    for mode in ((), ("-d",)):
        result = run(*rust.prefix, args.rusttier_one, *mode, "--headless", "-p0", invalid_home, check=False)
        if (result.returncode != 1
                or f"invalid ZeroTier private identity in {invalid_secret}" not in result.stderr):
            raise RuntimeError(f"invalid identity startup diagnostic was {result.stderr!r}")
        if invalid_secret.read_bytes() != public_only or invalid_public.read_bytes() != public_only:
            raise RuntimeError("a failed identity startup rewrote the original files")
        if any((invalid_home / name).exists() for name in (RUSTTIER_PID_FILE, RUSTTIER_PORT_FILE)):
            raise RuntimeError("invalid identity startup published readiness")

    def start():
        read_fd, write_fd = os.pipe()
        with os.fdopen(read_fd, "rb", buffering=0) as inherited:
            with os.fdopen(write_fd, "wb") as writer:
                run(*rust.prefix, *launch_args, pass_fds=(writer.fileno(),))
            # The launcher must not succeed before discovery and the management API are available.
            pid, finish = track_background_daemon(cleanup, rust)
            if not select.select([inherited], [], [], 1)[0] or inherited.read(1):
                raise RuntimeError("the background daemon kept an unrelated inherited pipe open")
        port = metadata(rust, "port")
        status = info(rust)
        if os.getsid(pid) != pid or not port or not status["address"]:
            raise RuntimeError("the daemon did not detach and publish its address")
        return pid, port, status, finish

    # Leave two TCP candidates available. A UDP listener blocks one, and only
    # the other can serve both protocols. Use the daemon's private namespace.
    occupied_ports = """
import socket, sys
from contextlib import ExitStack
from pathlib import Path

port_range = Path('/proc/sys/net/ipv4/ip_local_port_range')
previous = port_range.read_text()
try:
    port_range.write_text('42000 42031')
    with ExitStack() as sockets:
        for port in range(42000, 42030):
            tcp = sockets.enter_context(socket.socket())
            tcp.bind(('127.0.0.1', port))
            tcp.listen()
        udp = sockets.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        udp.bind(('127.0.0.1', 42030))
        print('ready', flush=True)
        sys.stdin.read(1)
finally:
    port_range.write_text(previous)
"""
    occupied = subprocess.Popen(
        [*rust.prefix, sys.executable, "-c", occupied_ports],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    cleanup.callback(stop, occupied)
    try:
        if not select.select([occupied.stdout], [], [], 8)[0] or occupied.stdout.readline().strip() != "ready":
            raise RuntimeError("could not reserve the conflicting TCP and UDP ports")
        for port in (42000, 42030):
            fixed = (*launch_args[:-2], f"-p{port}", rust.home)
            result = run(*rust.prefix, *fixed, check=False)
            if result.returncode == 0 or "Address already in use" not in result.stderr:
                raise RuntimeError(f"the daemon did not report a fixed-port conflict: {result.stderr}")
            if metadata(rust, "pid") is not None or metadata(rust, "port") is not None:
                raise RuntimeError("a port conflict left discovery files")
        _, port, status, finish = start()
        if port != 42031 or f"127.0.0.1/{port}" not in status["config"]["settings"]["listeningOn"]:
            raise RuntimeError("automatic startup did not reserve a shared UDP and management port")
        if finish() != 0:
            raise RuntimeError("the automatic-port daemon did not stop cleanly")
    finally:
        _, error = occupied.communicate(input="\n", timeout=5)
        if occupied.returncode != 0:
            raise RuntimeError(f"the port conflict fixture failed: {error}")
    print("Automatic startup found the shared TCP and UDP port and fixed ports reported conflicts", flush=True)

    config.write_bytes(b"")
    pid, port, status, finish = start()
    node_id = status["address"]
    if json.loads(rust.command("/config").stdout) != {}:
        raise RuntimeError("an empty local.conf at startup did not use defaults")
    credentials = dict(line.split(":", 1) for line in Path(f"/proc/{pid}/status").read_text().splitlines())
    if tuple(map(int, credentials["Uid"].split()[:3])) != os.getresuid() or (
        tuple(map(int, credentials["Gid"].split()[:3])) != os.getresgid()
    ):
        raise RuntimeError("-U did not preserve the daemon launcher's credentials")
    for name in (RUSTTIER_PID_FILE, RUSTTIER_PORT_FILE, "rusttierd.log"):
        if (rust.home / name).stat().st_mode & 0o777 != 0o600:
            raise RuntimeError(f"the daemon did not create private {name}")
    if any((rust.home / name).exists() for name in (ZEROTIER_PID_FILE, ZEROTIER_PORT_FILE)):
        raise RuntimeError("RustTier published the original daemon's discovery files")
    preview = json.loads(run(
        *rust.prefix, args.rusttier_one, "migrate", "zerotier", "-D", rust.home.parent / "import",
        "--from", rust.home, "--dry-run", "--json",
    ).stdout)
    if not preview["source_running"]:
        raise RuntimeError("the importer did not detect the live RustTier source")
    result = run(*rust.prefix, *launch_args, check=False)
    if result.returncode == 0 or "could not acquire state directory" not in result.stderr:
        raise RuntimeError(f"the second Rust process did not respect the state lock: {result.stderr}")
    if (metadata(rust, "pid"), metadata(rust, "port"), info(rust)["address"]) != (pid, port, node_id):
        raise RuntimeError("the rejected Rust process changed the active discovery files")
    if finish(signal.SIGKILL) != -signal.SIGKILL:
        raise RuntimeError("could not reproduce a crash with discovery files on disk")
    if (metadata(rust, "pid"), metadata(rust, "port")) != (pid, port):
        raise RuntimeError("the crash did not leave stale discovery files for the restart test")
    next_pid, _, status, finish = start()
    if next_pid == pid or status["address"] != node_id:
        raise RuntimeError("restart did not recover the original identity and a live PID")
    if finish(signal.SIGQUIT) != 0 or metadata(rust, "pid") is not None or metadata(rust, "port") is not None:
        raise RuntimeError("SIGQUIT did not clean up Rust discovery files")

    _, port, _, finish = start()
    pending_request = """
import socket, sys
from pathlib import Path

home, port = sys.argv[1:]
token = (Path(home) / "authtoken.secret").read_text().strip()
headers = (
    "POST /config/settings HTTP/1.1\\r\\nHost: localhost\\r\\n"
    f"X-ZT1-Auth: {token}\\r\\nContent-Type: application/json\\r\\n"
    "Content-Length: 32\\r\\nExpect: 100-continue\\r\\n\\r\\n"
)
with socket.create_connection(("127.0.0.1", int(port)), timeout=14) as client:
    with client.makefile("rb") as response:
        client.sendall(headers.encode())
        if not response.readline().startswith(b"HTTP/1.1 100") or response.readline() != b"\\r\\n":
            raise RuntimeError("daemon did not start reading the unfinished request")
        print("ready", flush=True)
        idle_timeout = sys.stdin.read(1) == "i"
        try:
            status = response.readline()
            if status and not (idle_timeout and status.startswith((b"HTTP/1.1 400 ", b"HTTP/1.1 408 "))):
                raise RuntimeError(f"unfinished request received an unexpected response: {status!r}")
        except ConnectionResetError:
            pass
"""
    def stall_request():
        process = subprocess.Popen(
            [*rust.prefix, sys.executable, "-c", pending_request, rust.home, str(port)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        cleanup.callback(stop, process)
        if not select.select([process.stdout], [], [], 8)[0] or process.stdout.readline().strip() != "ready":
            raise RuntimeError("the unfinished HTTP request did not reach the daemon")
        return process

    before = config.read_bytes()
    started = time.monotonic()
    idle = stall_request()
    _, error = idle.communicate(input="i", timeout=15)
    if (idle.returncode != 0 or time.monotonic() - started < 8
            or config.read_bytes() != before or info(rust)["address"] != node_id):
        raise RuntimeError(f"the daemon did not time out an idle request body: {error}")

    blocked = stall_request()
    started = time.monotonic()
    if finish() != 0 or time.monotonic() - started > 6.5:
        raise RuntimeError("the unfinished HTTP request held up SIGTERM")
    _, error = blocked.communicate(input="\n", timeout=3)
    if blocked.returncode != 0 or config.read_bytes() != before:
        raise RuntimeError(f"the daemon did not cancel the unfinished configuration update: {error}")
    if metadata(rust, "pid") is not None or metadata(rust, "port") is not None:
        raise RuntimeError("the bounded SIGTERM shutdown left discovery files")

    with (rust.home / "daemon.log").open("w") as logfile:
        foreground = subprocess.Popen(
            [*rust.prefix, args.rusttier_one, "-U", "--port", "0", "-D", rust.home],
            stdout=logfile, stderr=subprocess.STDOUT,
        )
        rust.process = foreground
        cleanup.callback(stop, foreground)
    until("foreground discovery file", lambda: metadata(rust, "port"))
    if metadata(rust, "pid") != foreground.pid or info(rust)["address"] != node_id:
        raise RuntimeError("foreground startup did not publish its identity and PID")
    daemon_tools(rust, args.rusttier_one)
    diagnostic_signals(rust, foreground.pid)
    tap = rust.join("ff0a010203000001")["portDeviceName"]
    run(*rust.prefix, "ip", "link", "show", "dev", tap)
    foreground.send_signal(signal.SIGINT)
    if foreground.wait(timeout=10) != 0 or metadata(rust, "pid") is not None or metadata(rust, "port") is not None:
        raise RuntimeError("foreground SIGINT did not clean up discovery files")
    if run(*rust.prefix, "ip", "link", "show", "dev", tap, check=False).returncode == 0:
        raise RuntimeError("foreground SIGINT left a live TAP interface")
    print("Background startup closed inherited pipes, reported readiness and errors, and recovered from stale discovery files",
          flush=True)
    print("Both daemon binaries dispatched management and identity commands through -q and -i", flush=True)
    print("The daemons handled Unix lifecycle signals and RustTier canceled a stalled HTTP request on shutdown",
          flush=True)


def test_daemon_user(args, cleanup, directory, rust, stock, root, moon):
    become_child_subreaper()
    account = pwd.getpwnam(args.daemon_user)
    if account.pw_uid == 0:
        raise RuntimeError("--daemon-user requires a non-root test account")
    public = rust.home / "identity.public"
    secret = rust.home / "identity.secret"
    run(directory / "zerotier-idtool", "generate", secret, public)
    secret.chmod(0o644)
    (rust.home / "local.conf").write_text(json.dumps({"settings": {
        "allowSecondaryPort": False, "portMappingEnabled": False, "allowTcpFallbackRelay": False,
    }}), encoding="utf-8")
    saved_identity = public.read_text().split(":", 1)[0]
    saved_public = public.read_bytes()
    # Only prepare the temporary RustTier fixture. Identities and the signed
    # Moon are already present when the account runs the client.
    directory.chmod(0o711)
    os.chown(rust.home, account.pw_uid, account.pw_gid)
    rust.home.chmod(0o700)
    for path in rust.home.rglob("*"):
        os.chown(path, account.pw_uid, account.pw_gid, follow_symlinks=False)

    rejected = run(*rust.prefix, args.rusttier_one, "-d", "--user", "root", "--headless", rust.home, check=False)
    if rejected.returncode == 0 or "must have a non-root UID" not in rejected.stderr:
        raise RuntimeError(f"the launcher did not reject a root service account: {rejected.stderr}")

    def credentials(pid):
        return dict(line.split(":", 1) for line in Path(f"/proc/{pid}/status").read_text().splitlines())

    allowed = sum(1 << capability for capability in (10, 12, 13))  # NET_BIND_SERVICE, NET_ADMIN, NET_RAW
    expected = int(credentials(os.getpid())["CapPrm"], 16) & allowed

    def launch(*options, prefix=()):
        run(*rust.prefix, *prefix, args.rusttier_one, "-d", *options, f"-p{PORT}", rust.home)
        pid, finish = track_background_daemon(cleanup, rust)
        for thread in (Path(f"/proc/{pid}/task")).iterdir():
            status = credentials(thread.name)
            if list(map(int, status["Uid"].split())) != [account.pw_uid] * 4:
                raise RuntimeError("a daemon thread retained a different UID")
            if list(map(int, status["Gid"].split())) != [account.pw_gid] * 4 or status["Groups"].strip():
                raise RuntimeError("a daemon thread retained different or supplementary groups")
            retained = {key: int(status[key], 16) for key in ("CapPrm", "CapEff")}
            if retained != {"CapPrm": expected, "CapEff": expected}:
                raise RuntimeError(f"unexpected capabilities for {status['Name'].strip()}: {retained}, expected {expected:#x}")
            if status["NoNewPrivs"].strip() != "1" or any(int(status[key], 16) for key in ("CapInh", "CapAmb")):
                raise RuntimeError("a daemon thread can gain privileges through a subsequent exec")
        for name in ("identity.secret", "authtoken.secret", "rusttierd.log"):
            stat = (rust.home / name).stat()
            if stat.st_uid != account.pw_uid or stat.st_gid != account.pw_gid or stat.st_mode & 0o777 != 0o600:
                raise RuntimeError(f"the daemon did not create private service-account state in {name}")
        return finish, json.loads(rust.command("-j", "info").stdout)["address"]

    for node in (root, stock):
        until(f"{node.label} management API", lambda: node.request("info"))
    finish, identity = launch("--user", account.pw_name)
    if identity != saved_identity:
        raise RuntimeError("the service-account daemon did not load the existing identity")
    network = f"ff0a{moon}01"
    root.join(network)
    stock_addresses = overlay_addresses(stock.join(network))
    rust.command("join", network)

    def port():
        networks = json.loads(rust.command("-j", "listnetworks").stdout)
        return next((entry for entry in networks if entry["nwid"] == network and entry["status"] == "OK"
                     and entry["portDeviceName"] != "-"), None)

    first = until("service-account TAP", port)
    addresses = overlay_addresses(first)
    private_config = directory / "private-diagnostics"
    private_config.mkdir(mode=0o700)
    (private_config / "local.conf").write_text("{}", encoding="utf-8")
    token = (rust.home / "authtoken.secret").read_text(encoding="ascii").strip()
    # The mapped service UID cannot necessarily traverse the runner's checkout.
    # Give it only the CLI executable in this test's disposable directory.
    delegated_cli = directory / "rusttier-cli"
    shutil.copyfile(rust.cli, delegated_cli)
    delegated_cli.chmod(0o755)
    delegated_dump = run(
        *rust.prefix, "setpriv", f"--reuid={account.pw_uid}", f"--regid={account.pw_gid}", "--clear-groups",
        delegated_cli, "-H127.0.0.1", f"-p{PORT}", f"-T{token}", f"-D{private_config}", "--json", "dump",
    )
    report = json.loads(delegated_dump.stdout)
    if (report["status"]["address"] != identity or network not in {entry["nwid"] for entry in report["networks"]}
            or "Permission denied" not in report["localConfig"]):
        raise RuntimeError("the delegated diagnostic report did not retain API data after a local permission error")
    for family in (4, 6):
        until(f"service account sent IPv{family} to stock", lambda: ping(rust, stock_addresses[family]))
        tcp_round_trip(stock, rust, addresses[family], expected_peer=stock_addresses[family])
    if finish() != 0:
        raise RuntimeError("the service-account daemon did not exit cleanly")

    network_cache = rust.home / "networks.d" / f"{network}.conf"
    stock_id = stock.request("info")["address"]
    peer_cache = rust.home / "peers.d" / f"{stock_id}.peer"
    for cache in (network_cache, peer_cache):
        cache.chmod(0)
    public.chmod(0)
    peer_cache.parent.chmod(0o500)

    passwd = Path("/etc/passwd").read_text(encoding="utf-8")
    account_file = directory / "service-passwd"

    def service_prefix(name):
        entries = [line for line in passwd.splitlines()
                   if line.split(":", 1)[0] not in {"rusttier-one", "zerotier-one"}]
        entries.append(f"{name}:x:{account.pw_uid}:{account.pw_gid}::/:/usr/bin/nologin")
        account_file.write_text("\n".join(entries) + "\n", encoding="utf-8")
        return (
            "unshare", "--mount", "--propagation", "private", "sh", "-c",
            'mount --bind "$1" /etc/passwd && shift && exec "$@"', "service-account", account_file,
        )

    finish, restarted_identity = launch(prefix=service_prefix("zerotier-one"))
    if restarted_identity != identity or overlay_addresses(until("restored service-account TAP", port)) != addresses:
        raise RuntimeError("the service-account daemon did not restore its identity and network membership")
    if public.read_bytes() != saved_public or public.stat().st_mode & 0o777 != 0o600:
        raise RuntimeError("the service-account daemon did not restore the inaccessible public identity")
    for family in (4, 6):
        try:
            until(f"stock reached the restarted service account over IPv{family}", lambda: ping(stock, addresses[family]))
            until(f"service account recovered IPv{family} connectivity", lambda: ping(rust, stock_addresses[family]))
        except RuntimeError as error:
            log = (rust.home / "rusttierd.log").read_text(encoding="utf-8")
            peers = rust.command("-j", "listpeers", check=False).stdout
            raise RuntimeError(f"{error}\npeer state: {peers}\ndaemon log:\n{log}") from error
    if finish() != 0:
        raise RuntimeError("the restarted service-account daemon did not exit cleanly")
    if network_cache.stat().st_mode & 0o777 != 0o600 or peer_cache.stat().st_mode & 0o777 != 0:
        raise RuntimeError("the daemon did not repair the network cache or leave the inaccessible peer cache in place")
    log = (rust.home / "rusttierd.log").read_text(encoding="utf-8")
    if "could not write peer cache batch" not in log:
        raise RuntimeError("the read-only directory did not exercise a failed peer cache write")
    peer_cache.parent.chmod(0o700)

    prefix = service_prefix("rusttier-one")
    finish, restarted_identity = launch(prefix=prefix)
    if restarted_identity != identity or finish() != 0:
        raise RuntimeError("startup with the RustTier service account did not restore the identity")

    run(*rust.prefix, *prefix, args.rusttier_one, "-d", "-U", f"-p{PORT}", rust.home)
    pid, finish = track_background_daemon(cleanup, rust)
    if list(map(int, credentials(pid)["Uid"].split())) != [0] * 4 or finish() != 0:
        raise RuntimeError("-U did not preserve the credentials of the root launcher")
    if rust.home.stat().st_uid != account.pw_uid or secret.stat().st_uid != account.pw_uid:
        raise RuntimeError("starting with -U changed ownership of existing service-account state")

    root_owned = Node(directory / "root-owned", args.rusttier_cli, rust.prefix, rust=True)
    run(*root_owned.prefix, *prefix, args.rusttier_one, "-d", "--headless", "-p0", root_owned.home)
    pid, finish = track_background_daemon(cleanup, root_owned)
    if list(map(int, credentials(pid)["Uid"].split())) != [0] * 4 or finish() != 0:
        raise RuntimeError("an unrelated root-owned state directory was switched to the service account")
    if root_owned.home.stat().st_uid != 0:
        raise RuntimeError("startup changed ownership of the root-owned state directory")
    print("A non-root RustTier service account recovered its membership and traffic from unreadable network and peer caches",
          flush=True)
    print("Both dedicated account names selected non-root startup and -U kept the root launcher", flush=True)


def test_web_app(args, cleanup, rust, stock, rust_address, stock_address, root_address):
    for node, binary, address in ((rust, args.rusttier_one, rust_address), (stock, args.upstream, stock_address)):
        file = node.home / "local.conf"
        settings = {
            "allowSecondaryPort": False, "portMappingEnabled": False,
            "allowManagementFrom": [f"{root_address}/{32 if args.underlay_family == 4 else 128}"],
        }
        file.write_text(json.dumps({"settings": settings}), encoding="utf-8")

        def start():
            node.start(cleanup, binary)
            until(f"{node.label} management ready", lambda: node.request("info"))

        def request(path, method="GET", *, header="Content-Type", headers=None, host="127.0.0.1", source=None):
            return local_http(node, method, path, token=None, response_header=header,
                              extra_headers=headers, host=host, source_prefix=source)

        def check(path, expected, **options):
            actual = request(path, **options)
            if actual != expected:
                raise RuntimeError(f"{node.label} {path}: expected {expected!r}, got {actual!r}")

        start()
        app = node.home / "app"
        check("/app/", [404, None, ""])
        if app.exists():
            raise RuntimeError(f"{node.label} created the app directory with the feature disabled")
        if local_http(node, "PUT", "/config/settings", {"enableWebServer": True})[0] != 200:
            raise RuntimeError(f"{node.label} did not persist enableWebServer")
        check("/app/", [404, None, ""])
        stop(node.process)
        start()
        if not app.is_dir():
            raise RuntimeError(f"{node.label} did not create the enabled app directory")

        (app / "demo").mkdir()
        for name, content in {
            "index.html": "root",
            "demo/index.html": "dashboard",
            "demo/chunk.js": "0123456789",
            "demo/site.css": "body {}",
            "flat.html": "flat",
            "a name.txt": "spaces",
        }.items():
            (app / name).write_text(content, encoding="ascii")
        for host in ("127.0.0.1", "::1"):
            check("/app", [200, "text/html", "root"], host=host)
            check("/app/", [200, "text/html", "root"], host=host)
            check("/app/demo", [301, "/app/demo/", ""], host=host, header="Location")
            check("/app/demo/settings?tab=2", [301, "/app/demo/settings/", ""], host=host, header="Location")
            check("/app/demo/settings/", [200, "text/html", "dashboard"], host=host)
            check("/app/demo/settings/?jsonp=dashboard.ready", [200, "text/html", "dashboard"], host=host)
            check("/app/demo/chunk.js", [200, "text/javascript", "0123456789"], host=host)
            check("/app/demo/site.css", [200, "text/css", "body {}"], host=host)
            check("/app/flat", [200, "text/html", "flat"], host=host)
            check("/app/a%20name.txt", [200, "text/plain", "spaces"], host=host)
            check("/app/unavailable/", [500, None, ""], host=host)
            check("/app/demo/not-found.js", [404, None, ""], host=host)
        large = "0123456789abcdef" * 12000
        (app / "large.txt").write_text(large, encoding="ascii")
        if request("/app/large.txt") != [200, "text/plain", large]:
            raise RuntimeError(f"{node.label} did not send the entire multi-chunk file")
        check("/app/demo/chunk.js", [200, "10", ""], method="HEAD", header="Content-Length")
        check("/app/demo/chunk.js", [404, None, ""], method="POST")
        check("/app/demo/chunk.js", [206, "bytes 3-5/10", "345"],
              header="Content-Range", headers={"Range": "bytes=3-5"})
        check("/app/demo/chunk.js", [206, "bytes 8-9/10", "89"],
              header="Content-Range", headers={"Range": "bytes=-2"})
        for invalid in ("bytes=30-50", "bytes=8-10", "bytes=5-7,0-1", "bytes=0-5,1-6,2-7,3-8"):
            if request("/app/demo/chunk.js", headers={"Range": invalid})[0] != 416:
                raise RuntimeError(f"{node.label} accepted an invalid range {invalid}")
        for ranges, first, second in (
            ("bytes=0-1,4-5", "bytes 0-1/10\r\n\r\n01", "bytes 4-5/10\r\n\r\n45"),
            ("bytes=0-3,2-5", "bytes 0-3/10\r\n\r\n0123", "bytes 2-5/10\r\n\r\n2345"),
        ):
            code, content_type, content = request("/app/demo/chunk.js", headers={"Range": ranges})
            media, _, boundary = (content_type or "").partition("; boundary=")
            if (code, media) != (206, "multipart/byteranges") or not boundary:
                raise RuntimeError(f"{node.label} returned an invalid multipart range")
            parts = content.split(f"--{boundary}")
            if len(parts) != 4 or first not in parts[1] or second not in parts[2] or parts[3].rstrip("\r\n") != "--":
                raise RuntimeError(f"{node.label} returned incorrect multipart file data: {parts!r}")
        if request("/status")[0] != 401 or local_http(node, "GET", "/status")[0] != 200:
            raise RuntimeError(f"{node.label} exposed management status without a token")
        check("/app/demo/", [200, "text/html", "dashboard"], host=address, source=())
        if node.rust:
            (node.home / "outside.txt").write_text("outside the app", encoding="ascii")
            (app / "outside.txt").symlink_to(node.home / "outside.txt")
            (app / "link").symlink_to(node.home, target_is_directory=True)
            os.mkfifo(app / "pipe.txt")
            for path in ("/app/%2e%2e/outside.txt", "/app/outside.txt", "/app/link/outside.txt", "/app/pipe.txt"):
                check(path, [404, None, ""])
            if local_http(node, "PUT", "/config/settings", {"allowManagementFrom": []})[0] != 200:
                raise RuntimeError("could not revoke remote management access on rusttier-one")
            until("remote app access revoked", lambda: request("/app/demo/", host=address, source=())[0] in (401, None))
            check("/app/demo/", [200, "text/html", "dashboard"])
    print("Both daemons served opted-in apps over IPv4 and IPv6 with SPA routing and byte ranges", flush=True)


def test_config_api(args, cleanup, rust, stock, info):
    def request(node, method, path, body=None, authenticated=True):
        status, _, data = local_http(node, method, path, body, "authtoken.secret" if authenticated else None)
        return [status, json.loads(data) if data else None]

    def listen_ports(node):
        status = node.request("info")
        if status:
            return {endpoint.rsplit("/", 1)[-1] for endpoint in status["config"]["settings"]["listeningOn"]}
        return set()

    policy_id = "1234567890abc123"
    policy_endpoint = f"/network/{policy_id}"
    for node in (rust, stock):
        directory = node.home / "networks.d"
        directory.mkdir(exist_ok=True)
        (directory / f"{policy_id}.local.conf").write_text("allowDNS=1\nallowManaged=0:0:0:0:0:0:0:0/0\n")
        status, settings = request(node, "POST", policy_endpoint, {})
        if status != 200 or not settings["allowDNS"] or not settings["allowManaged"]:
            raise RuntimeError(f"{node.label} ignored the policy installed before first join")
    status, settings = request(rust, "POST", policy_endpoint, {"allowDNS": False})
    if status != 200 or settings["allowDNS"] or not settings["allowManaged"]:
        raise RuntimeError("the Rust update changed the effective IPv6 allowlist")
    saved = (rust.home / "networks.d" / f"{policy_id}.local.conf").read_text()
    request(stock, "DELETE", policy_endpoint)
    (stock.home / "networks.d" / f"{policy_id}.local.conf").write_text(saved)
    status, handed_off = request(stock, "POST", policy_endpoint, {})
    if status != 200 or not handed_off["allowManaged"] or handed_off["allowDNS"]:
        raise RuntimeError("the official client could not read the saved IPv6 allowlist")
    for node in (rust, stock):
        request(node, "DELETE", policy_endpoint)

    path = "/config/settings"
    for node, binary in ((stock, args.upstream), (rust, args.rusttier_one)):
        until(f"{node.label} second UDP port", lambda: listen_ports(node) == {PORT, "10993"})
        if node.rust:
            [address, _] = node.request("info")["config"]["settings"]["listeningOn"][0].split("/")
            hold_port = """
import signal, socket, sys
address = sys.argv[1]
with socket.socket(socket.AF_INET6 if ':' in address else socket.AF_INET, socket.SOCK_DGRAM) as held:
    held.bind((address, 12993))
    print('ready', flush=True)
    signal.pause()
"""
            hold = subprocess.Popen([*node.prefix, sys.executable, "-c", hold_port, address],
                                    stdout=subprocess.PIPE, text=True)
            try:
                with hold.stdout as output:
                    if not select.select([output], [], [], 5)[0] or output.readline() != "ready\n":
                        raise RuntimeError("could not reserve the conflicting UDP port")
                if request(node, "PUT", path, {"secondaryPort": "12993"}) != [200, {}]:
                    raise RuntimeError("could not persist the port change")
                until("conflicting UDP port detected", lambda: "12993" in (node.home / "daemon.log").read_text())
                if listen_ports(node) != {PORT, "10993"}:
                    raise RuntimeError("a conflicting UDP port displaced the active sockets")
            finally:
                stop(hold)
            until("saved port update applied after the conflict cleared", lambda: listen_ports(node) == {PORT, "12993"})
            if request(node, "PUT", path, {"secondaryPort": "10993"}) != [200, {}]:
                raise RuntimeError("could not restore the previous secondary port")
            until("restored secondary UDP port", lambda: listen_ports(node) == {PORT, "10993"})
        code, health = request(node, "GET", "/health", authenticated=False)
        if code != 200 or set(health) != {"online", "versionMajor", "versionMinor", "versionRev",
                                          "versionBuild", "version", "clock"}:
            raise RuntimeError(f"{node.label} returned unexpected unauthenticated health: {code}, {health}")
        if health["version"] != UPSTREAM_VERSION or type(health["online"]) is not bool or health["clock"] <= 0:
            raise RuntimeError(f"{node.label} returned invalid health values: {health}")
        if request(node, "POST", path, {"allowSecondaryPort": False}, authenticated=False)[0] != 401:
            raise RuntimeError(f"{node.label} accepted an unauthenticated configuration update")
        status, config = request(node, "GET", "/config")
        if status != 200 or config["settings"]["allowSecondaryPort"] != "True":
            raise RuntimeError(f"{node.label} lost its initial config")
        file = node.home / "local.conf"
        file.write_bytes(b"")
        posted = {"allowSecondaryPort": 0, "extension": {"alpha": 1, "beta": 2}}
        assignments = {f"{0x1234567800 + index:010x}": "none" for index in range(512)}
        put = {"extension": {"beta": 3}, "peerSpecificBonds": assignments}
        for method, body in (("POST", posted), ("PUT", put)):
            status, _, response = local_http(node, method, path, body)
            if status != 200 or json.loads(response) != {}:
                raise RuntimeError(f"{node.label} failed the settings {method}: HTTP {status}")
        config["settings"].update(posted)
        config["settings"].update(put)
        if request(node, "GET", "/config") != [200, config] or json.loads(file.read_text()) != config:
            raise RuntimeError(f"{node.label} returned a different settings merge from its file")
        if node.rust and file.stat().st_mode & 0o777 != 0o600:
            raise RuntimeError("rusttier-one did not write local.conf privately")
        if node.rust:
            until("running daemon released its secondary port", lambda: listen_ports(node) == {PORT})
        stop(node.process)
        node.start(cleanup, binary)
        until(f"{node.label} to restart with one UDP port", lambda: listen_ports(node) == {PORT})
        status = node.request("info")
        if request(node, "GET", "/config") != [200, config] or status["address"] != info[node]["address"]:
            raise RuntimeError(f"{node.label} lost its settings or identity on restart")
        if status["config"]["settings"]["allowTcpFallbackRelay"] is not True:
            raise RuntimeError(f"{node.label} disabled TCP fallback with only peer opt-outs configured")
    print("Configuration API persisted on both daemons, and Rust retried a conflicting live UDP port change", flush=True)


def test_local_reload(rust, stock, peer_id, local, alias, remote, overlay):
    file = rust.home / "local.conf"
    config = json.loads(file.read_text(encoding="utf-8"))

    def replace_file(source):
        staged = file.with_suffix(".next")
        staged.write_text(json.dumps(source), encoding="utf-8")
        staged.replace(file)

    def listening():
        return set(rust.request("info")["config"]["settings"]["listeningOn"])

    def read_config():
        code, _, data = local_http(rust, "GET", "/config")
        return json.loads(data) if code == 200 else None

    def metrics():
        code, _, data = local_http(rust, "GET", "/metrics", token="metricstoken.secret", carrier="bearer")
        if code != 200:
            raise RuntimeError("could not read authenticated metrics")
        return data

    def patch(settings):
        if local_http(rust, "PUT", "/config/settings", settings)[0] != 200:
            raise RuntimeError("the daemon rejected a valid local settings update")

    original = f"{local}/{PORT}"
    extra = f"{alias}/{PORT}"
    until("direct path before live reload", lambda: preferred_path(rust, peer_id) == f"{remote}/{PORT}")
    until("initial configured UDP binding", lambda: listening() == {original})
    prefix = str(ipaddress.ip_network(remote))
    config["physical"] = {prefix: {"mtu": "880"}}
    config["ownerData"] = {"keep": True}
    replace_file(config)
    binding_update = {"bind": [local, f"{alias}/12993"], "enableMetrics": True}
    patch(binding_update)
    config["settings"].update(binding_update)
    until("both UDP sockets after live reload", lambda: listening() == {original, extra})
    until("Prometheus metrics after live reload", lambda: "# TYPE zt_data counter" in metrics())
    if read_config() != config:
        raise RuntimeError("the API update did not preserve the external edit")
    verify_wire_mtu(rust, stock, "node-rust", remote, overlay, "880")

    busy_port = "12993"
    patch({"bind": [local]})
    until("only the old source bound before the disjoint change", lambda: listening() == {original})
    hold = subprocess.Popen([*rust.prefix, sys.executable, "-c", """
import signal, socket, sys
address, port = sys.argv[1:]
with socket.socket(socket.AF_INET6 if ':' in address else socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind((address, int(port)))
    print("ready", flush=True)
    signal.pause()
""", alias, busy_port], stdout=subprocess.PIPE, text=True)
    try:
        with hold.stdout as output:
            if not select.select([output], [], [], 5)[0] or output.readline() != "ready\n":
                raise RuntimeError("could not reserve the secondary port on the allowed source")
        patch({"bind": [alias], "allowSecondaryPort": True, "secondaryPort": busy_port})
        until("excluded source retired despite the conflicting new port", lambda: listening() == {extra})
    finally:
        stop(hold)
    until("secondary port takes effect when it becomes available",
          lambda: listening() == {extra, f"{alias}/{busy_port}"})
    until("traffic over the only permitted source", lambda: ping(rust, overlay))
    replace_file(config)
    until("original source policy restored", lambda: listening() == {original, extra})

    # Wait for this particular invalid edit, not a prior binding error or a
    # generic reload message. Then verify the active settings and sockets.
    log = rust.home / "daemon.log"
    offset = log.stat().st_size
    replace_file({"physical": {"not-a-prefix": {"mtu": 900}}, "settings": {"bind": [alias]}})
    until("invalid physical prefix rejected", lambda: b"not-a-prefix" in log.read_bytes()[offset:])
    if read_config() != config or listening() != {original, extra}:
        raise RuntimeError("an invalid reload changed the active settings")
    verify_wire_mtu(rust, stock, "node-rust", remote, overlay, "880")

    config["physical"] = {str(ipaddress.ip_network(alias)): {"blacklist": "True"}}
    config["settings"].update({"enableMetrics": 0, "encryptedHelloEnabled": True, "lowBandwidthMode": True})
    replace_file(config)
    until("blacklisted UDP binding removed", lambda: listening() == {original})
    until("live metrics disabled", lambda: not metrics())
    if read_config() != config:
        raise RuntimeError("the daemon did not load the corrected config")
    until("traffic after blacklisting the alternative source", lambda: ping(rust, overlay), seconds=45)
    verify_wire_mtu(rust, stock, "node-rust", remote, overlay, "1432")

    def trust_id():
        peer = rust.request("peer", peer_id) or {}
        return next((path["trustedPathId"] for path in peer.get("paths", [])
                     if path["address"] == f"{remote}/{PORT}"), None)

    trust = rust.home / "trustedpaths"
    file.write_bytes(b"")
    trust.write_text(f"{TRUSTED_PATH_ID:x}={prefix}\n", encoding="ascii")
    until("legacy trusted path activated", lambda: trust_id() == TRUSTED_PATH_ID)
    if read_config() != config or listening() != {original}:
        raise RuntimeError("truncating local.conf discarded the active settings")
    file.unlink()
    trust.unlink()
    until("removed legacy trusted path cleared", lambda: trust_id() == 0)
    if read_config() != config or listening() != {original}:
        raise RuntimeError("removing local.conf discarded the active settings")
    tcp_round_trip(rust, stock, overlay)
    print("Running daemon reloaded UDP bindings, MTUs, trusted paths and metrics and kept its config when the file was empty or absent", flush=True)


def test_underlay_reconnect(rust, stock, namespace, peer_id, local, remote, overlays):
    interface = "node-rust"
    endpoint = f"{remote}/{PORT}"

    def interface_index():
        [link] = json.loads(run(*rust.prefix, "ip", "-j", "link", "show", "dev", interface).stdout)
        return link["ifindex"]

    def preferred_socket(previous=None):
        paths = (rust.request("peer", peer_id) or {}).get("paths", [])
        if previous is not None and any(path["localSocket"] == previous for path in paths):
            return None
        return next(((path["localSocket"],) for path in paths
                     if path["active"] and path["preferred"] and path["address"] == endpoint), None)

    def check_reconnected(previous):
        try:
            return until("new UDP socket and direct path to the original peer",
                         lambda: preferred_socket(previous), seconds=12)[0]
        except RuntimeError as error:
            listening = rust.request("info")["config"]["settings"]["listeningOn"]
            raise RuntimeError(f"{error}: listening={listening!r}, peer={rust.request('peer', peer_id)!r}") from error

    def drop_interface():
        run(*rust.prefix, "ip", "link", "del", interface)

    index = interface_index()
    first = until("initial direct path", preferred_socket)[0]
    with persistent_tcp(rust, stock, overlays[4]) as exchange:
        drop_interface()
        namespace.attach("underlay", local, index=index)
        recreated = interface_index()
        if recreated != index:
            raise RuntimeError(f"the recreated interface got index {recreated}, expected {index}")
        current = check_reconnected(first)
        exchange()

        prefix = 24 if ipaddress.ip_address(local).version == 4 else 64
        run(*rust.prefix, "ip", "address", "del", f"{local}/{prefix}", "dev", interface)
        assign_underlay(rust.prefix, interface, local)
        current = check_reconnected(current)
        exchange()

        drop_interface()
        until("retired UDP endpoint unadvertised after losing the interface", lambda: (
            not rust.request("info")["config"]["settings"]["listeningOn"]
        ), seconds=3)
        namespace.attach("underlay", local)
        if interface_index() == index:
            raise RuntimeError("the final interface did not get a different Linux index")
        check_reconnected(current)
        exchange()
    tcp_round_trip(rust, stock, overlays[6])
    print("Replacing the physical link and reusing its IP restored direct paths for open TCP traffic", flush=True)


def check_management_jsonp(node, rust_cli, stock_cli, address):
    callback = "dashboard.$ready_2"
    query = f"?jsonp={callback}"

    def script(path, *, method="GET", status=200, host=address, source=(), **options):
        code, media, body = local_http(node, method, path + query, host=host, source_prefix=source, **options)
        if code != status or media != "application/javascript" or not body.startswith(callback + "(") or not body.endswith(");"):
            raise RuntimeError(f"{node.label} JSONP returned {code}, {media}, {body[:80]!r} for {path}")
        return json.loads(body[len(callback) + 1:-2])

    for host in ("127.0.0.1", "::1"):
        if script("/health", host=host, source=node.prefix, token=None)["version"] != UPSTREAM_VERSION:
            raise RuntimeError(f"{node.label} wrapped incorrect health output over {host}")
        code, media, body = local_http(node, "HEAD", "/health" + query, host=host, token=None)
        if (code, media, body) != (200, "application/javascript", ""):
            raise RuntimeError(f"{node.label} did not return JSONP HEAD metadata over {host}: {(code, media, body)}")
        _, length, _ = local_http(node, "HEAD", "/health" + query, host=host, token=None, response_header="Content-Length")
        if not length or int(length) <= len(callback) + 3:
            raise RuntimeError(f"{node.label} did not report the size of the JSONP HEAD response")
    expected = node.request("info")["address"]
    for carrier in ("header", "bearer", "query"):
        if script("/status", carrier=carrier)["address"] != expected:
            raise RuntimeError(f"{node.label} JSONP returned a different node ID via {carrier}")
    if script("/status", token=None, status=401) != {} or script("/status", token="metricstoken.secret", status=401) != {}:
        raise RuntimeError(f"{node.label} did not return the expected authorization envelope")
    if script("/metrics", token=None, status=401) != {}:
        raise RuntimeError(f"{node.label} did not wrap its metrics authorization error")
    for metrics_query in (query, "?jsonp=two%20words"):
        code, media, _ = local_http(node, "GET", "/metrics" + metrics_query, token="metricstoken.secret")
        if code != 200 or not (media or "").startswith("text/plain"):
            raise RuntimeError(f"{node.label} altered the Prometheus representation")

    if script("/network") != [] or script("/peer/1234567890") != {} or script("/moon/1234567890") != {}:
        raise RuntimeError(f"{node.label} JSONP changed an empty collection or object")
    if (script("/network/1234567890abcdef", status=404) is not None
        or script("/bond/show/1234567890", status=400) is not None
        or script("/bond/rotate/1234567890", method="PUT", status=400) is not None):
        raise RuntimeError(f"{node.label} JSONP did not preserve null error bodies")
    code, media, body = local_http(node, "GET", "/network/not-a-network" + query)
    if (code, media, body) != (404, None, ""):
        raise RuntimeError(f"{node.label} wrapped a route that did not produce JSON")

    marker = "<sample>\u2028\u2029"
    if script("/config/settings", method="PUT", body={"jsonpFixture": marker}) != {}:
        raise RuntimeError(f"{node.label} JSONP settings update returned an unexpected acknowledgement")
    if script("/config")["settings"]["jsonpFixture"] != marker:
        raise RuntimeError(f"{node.label} JSONP settings update did not persist the value")
    _, _, raw = local_http(node, "GET", "/config" + query, host=address, source_prefix=())
    for executable in (rust_cli, stock_cli):
        result = explicit_cli(executable, node, address, (), "/config" + query, "-j")
        if result.returncode != 0 or result.stdout != raw:
            raise RuntimeError(f"{executable.name} changed {node.label}'s raw JSONP response")
    if node.rust:
        if script("/bond/setmtu/900/lo/127.0.0.1", method="PUT", status=400) != "Bonding layer isn't active yet":
            raise RuntimeError("the Rust daemon did not encode the bonding diagnostic as a string")
        if marker in raw or "\\u003c" not in raw or "\\u2028" not in raw or "\\u2029" not in raw:
            raise RuntimeError("the Rust daemon did not escape script-sensitive JSON characters")
        for invalid in ("", "dashboard..ready", "two%20words", "123name", "one&jsonp=two"):
            code, media, body = local_http(
                node, "PUT", f"/config/settings?jsonp={invalid}", {"invalidCallbackFixture": True},
            )
            if (code, media, body) != (400, None, ""):
                raise RuntimeError(f"the Rust daemon accepted invalid callback name {invalid!r}")
        if "invalidCallbackFixture" in script("/config")["settings"]:
            raise RuntimeError("a rejected JSONP request persisted configuration changes")
        if local_http(node, "GET", "/health?jsonp=two%20words", token=None)[0] != 400:
            raise RuntimeError("the Rust daemon emitted health output for an invalid callback name")


def test_management_api(args, cleanup, rust, stock, root_address, rust_address, stock_address):
    allowed = str(ipaddress.ip_network(root_address))
    management = "authtoken.secret"
    metrics = "metricstoken.secret"
    alternate = "fd18:195::" if args.underlay_family == 4 else "192.168.195."
    alternate_source, alternate_target = f"{alternate}1", f"{alternate}2"
    assign_underlay((), "underlay", alternate_source)
    assign_underlay(rust.prefix, "node-rust", alternate_target)

    def update_sources(node, sources):
        return local_http(node, "PUT", "/config/settings", {"allowManagementFrom": sources})[0]

    @contextmanager
    def occupy_management_port(node, address):
        hold_listener = """
import signal, socket, sys
address, port = sys.argv[1:]
with socket.socket(socket.AF_INET6 if ':' in address else socket.AF_INET, socket.SOCK_STREAM) as held:
    held.bind((address, int(port)))
    held.listen()
    print('ready', flush=True)
    signal.pause()
"""
        hold = subprocess.Popen([*node.prefix, sys.executable, "-c", hold_listener, address, PORT],
                                stdout=subprocess.PIPE, text=True)
        try:
            with hold.stdout as output:
                if not select.select([output], [], [], 5)[0] or output.readline() != "ready\n":
                    raise RuntimeError(f"could not reserve management address {address}")
            yield
        finally:
            stop(hold)

    def enable_while_running(node, address):
        with occupy_management_port(node, address):
            if update_sources(node, [allowed]) != 200:
                raise RuntimeError("rusttier-one rejected a valid management CIDR")
            until("management listener conflict reported", lambda: "could not update a management listener" in (
                node.home / "daemon.log"
            ).read_text())
            if local_http(node, "GET", "/status")[0] != 200:
                raise RuntimeError("a conflicting remote listener prevented loopback management")
        until("remote management listener bound after the conflict cleared", lambda: local_http(
            node, "GET", "/status", host=address, source_prefix=(),
        )[0] == 200)

    def revoke_while_running(node, address):
        auth = (node.home / management).read_text(encoding="ascii").strip()
        with closing(http.client.HTTPConnection(address, int(PORT), timeout=3)) as connection:
            def status():
                connection.request("GET", "/status", headers={"X-ZT1-Auth": auth})
                response = connection.getresponse()
                response.read()
                return response.status

            if status() != 200:
                raise RuntimeError("could not open an authorized persistent connection")
            original = connection.sock
            if original is None:
                raise RuntimeError("the authorized connection did not remain open")

            file = node.home / "local.conf"
            source = json.loads(file.read_text(encoding="utf-8"))
            source["settings"]["allowManagementFrom"] = [stock_address, alternate_source]
            candidate = file.with_suffix(".next")
            candidate.write_text(json.dumps(source), encoding="utf-8")
            candidate.replace(file)
            until("edited CIDR revoked an already-open HTTP connection", lambda: status() == 401)
            if connection.sock is not original:
                raise RuntimeError("the revoked request did not reuse the original TCP connection")
            until("bare IP authorized the replacement source", lambda: local_http(
                node, "GET", "/status", host=address, source_prefix=stock.prefix,
            )[0] == 200)
            until("both address families enabled remotely", lambda: local_http(
                node, "GET", "/status", host=alternate_target, source_prefix=(),
            )[0] == 200)
            if update_sources(node, [alternate_source]) != 200:
                raise RuntimeError("rusttier-one rejected removing just one remote address family")
            until(f"remote management at {address}:{PORT} to refuse a new connection",
                  lambda: tcp_listener_refused(address, PORT))
            if status() != 401 or connection.sock is not original:
                raise RuntimeError("closing the listener failed to deny a request on its original connection")
            if local_http(node, "GET", "/status", host=alternate_target, source_prefix=())[0] != 200:
                raise RuntimeError("the other remote address family was affected by the listener change")
            if update_sources(node, None) != 200:
                raise RuntimeError("rusttier-one did not accept null to restore loopback-only access")
            until(f"remote management at {alternate_target}:{PORT} to refuse a new connection",
                  lambda: tcp_listener_refused(alternate_target, PORT))
        for loopback in ("127.0.0.1", "::1"):
            if local_http(node, "GET", "/status", host=loopback)[0] != 200:
                raise RuntimeError(f"restoring loopback management lost {loopback}")
    for node, binary, address, other in (
        (rust, args.rusttier_one, rust_address, stock),
        (stock, args.upstream, stock_address, rust),
    ):
        if node.rust:
            with occupy_management_port(node, "::1"):
                node.start(cleanup, binary)
                before = until("IPv4 management during the IPv6 port conflict", lambda: node.request("info"))
            until("IPv6 loopback management to recover after a startup conflict", lambda: local_http(
                node, "GET", "/status", host="::1",
            )[0] == 200, seconds=8)
            if node.request("info")["address"] != before["address"]:
                raise RuntimeError("the node identity changed while recovering IPv6 loopback management")
        else:
            node.start(cleanup, binary)
            until(f"{node.label} management API", lambda: node.request("info"))

        def request(path, status, *, source=(), token=management, headers=None):
            code, _, _ = local_http(node, "GET", path, token=token, host=address,
                                     source_prefix=source, extra_headers=headers)
            if code != status:
                raise RuntimeError(f"{node.label} remote {path} returned {code}, expected {status}")

        default = None if node.rust else 401
        request("/status", default)
        if node.rust and local_http(node, "PUT", "/config/settings", {"allowManagementFrom": ["invalid"]})[0] != 400:
            raise RuntimeError("rusttier-one accepted an invalid management CIDR")
        if node.rust:
            enable_while_running(node, address)
        else:
            if update_sources(node, [allowed]) != 200:
                raise RuntimeError(f"{node.label} rejected a valid management CIDR")
            stop(node.process)
            node.start(cleanup, binary)
            until(f"{node.label} management API after restart", lambda: node.request("info"))

        for address_family in ("127.0.0.1", "::1"):
            if local_http(node, "GET", "/status", host=address_family)[0] != 200:
                raise RuntimeError(f"{node.label} did not listen on loopback {address_family}")
        request("/health", 200, token=None)
        request("/status", 401, token=None)
        request("/status", 200)
        request("/status", 401, token=metrics)
        request("/metrics", 200, token=metrics)
        check_management_jsonp(node, rust.cli, stock.cli, address)
        expected = node.request("info")["address"]
        path = "/config?fixture=raw%20path"
        code, _, raw = local_http(node, "GET", path, host=address, source_prefix=())
        if code != 200:
            raise RuntimeError(f"{node.label} rejected the raw configuration query")
        for executable in (rust.cli, stock.cli):
            status = explicit_cli(executable, node, address, (), "info", "-j")
            if status.returncode != 0 or json.loads(status.stdout)["address"] != expected:
                raise RuntimeError(f"{executable.name} did not query {node.label} using explicit connection flags")
            config = explicit_cli(executable, node, address, (), path, "-j")
            if config.returncode != 0 or config.stdout != raw:
                raise RuntimeError(f"{executable.name} changed {node.label}'s raw configuration response")
        diagnostic = explicit_cli(rust.cli, node, address, (), "dump", "--json")
        if diagnostic.returncode != 0 or json.loads(diagnostic.stdout)["status"]["address"] != expected:
            raise RuntimeError(f"the Rust CLI dump did not query remote node {node.label}")
        membership = "123456789a000001"
        joined = explicit_cli(rust.cli, node, address, (), "join", membership, "-j")
        if joined.returncode != 0 or json.loads(joined.stdout)["nwid"] != membership:
            raise RuntimeError(f"the Rust CLI could not join a network on remote node {node.label}")
        if explicit_cli(rust.cli, node, address, (), "leave", membership).returncode != 0:
            raise RuntimeError(f"the Rust CLI could not leave a network on remote node {node.label}")
        request(f"/network/{membership}", 404)
        failures = ((f"/network/{membership}?jsonp=dashboard.ready", management, 404), ("/status", metrics, 401))
        for endpoint, token, expected_status in failures:
            code, _, body = local_http(node, "GET", endpoint, token=token, host=address, source_prefix=())
            if code != expected_status:
                raise RuntimeError(f"unexpected HTTP status {code} for {node.label} {endpoint}")
            for cli in (rust.cli, stock.cli):
                result = explicit_cli(cli, node, address, (), endpoint, token=token)
                if (result.returncode, result.stdout, result.stderr) != (1, f"{code} {endpoint} {body}\n", ""):
                    raise RuntimeError(f"{Path(cli).name} changed {node.label}'s raw HTTP error for {endpoint}")
        forged_source = {"X-Forwarded-For": root_address, "Forwarded": f'for="{root_address}"'}
        request("/status", 401, source=other.prefix, headers=forged_source)
        request("/health", 401, source=other.prefix, token=None)
        if node.rust:
            request("/metrics", 401, source=other.prefix, token=metrics)
            revoke_while_running(node, address)
    print(f"Both daemons enforced IPv{args.underlay_family} source CIDRs and token scopes; Rust applied them live", flush=True)


def data_counters(data, protocol):
    counters = {}
    for line in data.splitlines():
        if line.startswith("zt_data{"):
            labels, value = line.removeprefix("zt_data{").split("}", 1)
            labels = dict(label.split("=") for label in labels.split(","))
            if labels["protocol"].strip('"') == protocol:
                counters[labels["direction"].strip('"')] = float(value)
    return counters


def test_metrics(args, cleanup, root, rust, stock, info, network, addresses):
    token = "metricstoken.secret"
    code, _, data = local_http(root, "GET", "/metrics", token=token)
    if code != 200 or data:
        raise RuntimeError("the upstream client unexpectedly exports metrics by default")

    def scrape(node, carrier="bearer"):
        code, content_type, data = local_http(node, "GET", "/metrics", token=token, carrier=carrier)
        if code != 200 or not content_type.startswith("text/plain"):
            raise RuntimeError(f"{node.label} returned {code} and {content_type!r} for metrics")
        return data

    for node, peer in ((rust, stock), (stock, rust)):
        if local_http(node, "GET", "/metrics", token=None)[0] != 401:
            raise RuntimeError(f"{node.label} returned metrics without credentials")
        for carrier in ("header", "bearer", "query"):
            if local_http(node, "GET", "/status", token=token, carrier=carrier)[0] != 401:
                raise RuntimeError(f"{node.label} accepted the metrics token for management")
            if local_http(node, "GET", "/status", carrier=carrier)[0] != 200:
                raise RuntimeError(f"{node.label} rejected management authentication via {carrier}")
            if not scrape(node, carrier):
                raise RuntimeError(f"{node.label} returned an empty metrics snapshot")
        if local_http(node, "GET", "/metrics", carrier="bearer")[0] != 200:
            raise RuntimeError(f"{node.label} rejected the management token for metrics")

        before = data_counters(scrape(node), "udp")
        if set(before) != {"rx", "tx"}:
            raise RuntimeError(f"{node.label} omitted the UDP transfer counters")
        if not ping(node, addresses[peer][4]):
            raise RuntimeError(f"{node.label} lost its network before the traffic measurement")

        def updated():
            data = scrape(node)
            after = data_counters(data, "udp")
            if all(after[direction] > value for direction, value in before.items()):
                return data

        data = until(f"{node.label} to publish new UDP traffic counters", updated)
        families = {line.split()[2] for line in data.splitlines() if line.startswith("# TYPE zt_")}
        required = {"zt_packet", "zt_packet_error", "zt_data", "zt_num_networks", "zt_network_packets",
                    "zt_network_multicast_groups_subscribed", "zt_peer_latency", "zt_peer_path_count",
                    "zt_peer_packets", "zt_peer_packet_errors"}
        if not required.issubset(families) or f'network_id="{network}"' not in data or (
            f'node_id="{info[peer]["address"]}"' not in data
        ):
            raise RuntimeError(f"{node.label} omitted client metrics: {required - families}")
        file = node.home / "metrics.prom"
        if not file.exists() or "# TYPE zt_data counter" not in file.read_text():
            raise RuntimeError(f"{node.label} did not write its Prometheus snapshot to disk")
        raw = explicit_cli(rust.cli, node, "::1", node.prefix, "/metrics", token=token)
        if raw.returncode != 0 or "# TYPE zt_data counter" not in raw.stdout or not raw.stdout.endswith("\n"):
            raise RuntimeError(f"the Rust CLI did not preserve {node.label}'s plain-text metrics response")

    if local_http(rust, "PUT", "/config/settings", {"enableMetrics": False})[0] != 200:
        raise RuntimeError("failed to disable Rust metrics through the management API")
    stop(rust.process)
    rust.start(cleanup, args.rusttier_one)
    until("Rust management API after disabling metrics", lambda: rust.request("info"))
    if scrape(rust) or (rust.home / "metrics.prom").read_bytes():
        raise RuntimeError("rusttier-one retained its old metrics after disabling metrics and restarting")
    print("Both daemons exported authenticated Prometheus metrics with live traffic counters", flush=True)


def test_private_network(args, cleanup, root, rust, stock, moon_id, root_address, stock_address):
    network = f"{moon_id}000005"
    omit_ips = args.peer_speed_test and ":" in stock_address
    if omit_ips:
        (root.home / "omit-private-ips").touch()
    with (root.home / "daemon.log").open("w") as output:
        root.process = subprocess.Popen([args.private_controller, root.home, root_address, moon_id],
                                        stdout=output, stderr=subprocess.STDOUT)
    cleanup.callback(stop, root.process)

    stock.start(cleanup, args.rusttier_one if stock.rust else args.upstream, headless=args.peer_speed_test)
    stock_id = until("remote private client management API", lambda: stock.request("info"))["address"]
    if args.peer_speed_test:
        stock.command("join", network)
        stock_port = until("headless remote private membership", lambda: next((
            entry for entry in stock.request("listnetworks") or []
            if entry["nwid"] == network and entry["status"] == "OK"
        ), None))
    else:
        stock_port = stock.join(network)
    stock_addresses = {} if omit_ips else overlay_addresses(stock_port)
    if stock_port["type"] != "PRIVATE":
        raise RuntimeError("the original client was not in a private network")

    deny = root.home / "deny-private-member"
    deny.touch()
    rust.start(cleanup, args.rusttier_one, headless=args.peer_speed_test)
    info = until("Rust private client management API", lambda: rust.request("info"))
    rust.command("join", network)

    def snapshot():
        return next((entry for entry in rust.request("listnetworks") or []
                     if entry["nwid"] == network), {})

    def status(expected):
        port = snapshot()
        return port if port.get("status") == expected else None

    def active():
        port = status("OK") or {}
        return port if port.get("portDeviceName", "-") != "-" else None

    def known_peer_ips():
        response = rust.command("--json", "peer", stock_id, check=False)
        peer = json.loads(response.stdout) if response.returncode == 0 else {}
        return {entry["address"] for entry in peer.get("networkIps", []) if entry["networkId"] == network}

    denied = until("initial private membership denial", lambda: status("ACCESS_DENIED"))
    if denied["portDeviceName"] != "-":
        raise RuntimeError("the Rust client created an interface without authorization")
    deny.unlink()

    def assert_private_traffic(phase):
        try:
            until(f"controller configuration after {phase}", lambda: status("OK"), seconds=45)
            port = until(f"private TAP after {phase}", active)
        except RuntimeError as error:
            raise RuntimeError(f"{error}. Network {snapshot()!r}. Controller path {preferred_path(rust, moon_id)!r}") from error
        if port["type"] != "PRIVATE":
            raise RuntimeError("the Rust client was not in a private network")
        addresses = overlay_addresses(port)
        for family in (4, 6):
            until(f"private IPv{family} traffic to the original client",
                  lambda: ping(rust, stock_addresses[family]))
            until(f"private IPv{family} address ready for incoming traffic",
                  lambda: ping(stock, addresses[family]))
            tcp_round_trip(stock, rust, addresses[family], expected_peer=stock_addresses[family])
        return port["portDeviceName"], addresses

    def receives_ipv4(source, source_ip, destination, destination_ip):
        listener = """
import socket
import sys

address, expected_source = sys.argv[1:]
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
    receiver.bind((address, 0))
    receiver.settimeout(2)
    print(receiver.getsockname()[1], flush=True)
    try:
        payload, (source, _) = receiver.recvfrom(128)
    except TimeoutError:
        sys.exit(1)
    if payload != b'rusttier-flow-rule-test' or source != expected_source:
        sys.exit(2)
"""
        sender = """
import socket
import sys

source, destination, port = sys.argv[1:]
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
    udp.bind((source, 0))
    for _ in range(3):
        udp.sendto(b'rusttier-flow-rule-test', (destination, int(port)))
"""
        process = subprocess.Popen(
            [*destination.prefix, sys.executable, "-c", listener, destination_ip, source_ip],
            stdout=subprocess.PIPE, text=True,
        )
        try:
            with process.stdout as output:
                if not select.select([output], [], [], 5)[0] or not (port := output.readline().strip()):
                    raise RuntimeError("private flow rule UDP listener did not start")
            run(*source.prefix, sys.executable, "-c", sender, source_ip, destination_ip, port)
            result = process.wait(timeout=4)
            if result not in (0, 1):
                raise RuntimeError("private flow rule probe received the wrong payload or source")
            return result == 0
        finally:
            stop(process)

    if args.peer_speed_test:
        rust_port = until("headless private membership", lambda: status("OK"))
        if omit_ips and (stock_port["assignedAddresses"] or rust_port["assignedAddresses"]):
            raise RuntimeError("the speed test fixture unexpectedly assigned virtual IP addresses")
        if known_peer_ips():
            raise RuntimeError("the headless peers exchanged address credentials before the first request")
        test_exact_moon_speed(args.rusttier_idtool, rust, stock, stock_id, network, stock_address)
        if not omit_ips:
            until("on-demand signed IPv4 and IPv6 learned without a TAP",
                  lambda: known_peer_ips() == set(stock_addresses.values()))
            print("A credential request learned both controller-certified IPs without virtual network traffic", flush=True)
        rust.command("disable", network)
        def rejected():
            disabled = rust.command("--json", "speed-test", stock_id, "--network", network, check=False)
            outcome = json.loads(disabled.stdout)["outcome"]
            if outcome == "busy":
                return False
            if disabled.returncode != 1 or outcome != "unauthorized":
                raise RuntimeError(f"unexpected test result for a paused membership: {disabled.stdout}")
            return True

        until("a test to be rejected after pausing its network", rejected, seconds=5)
        print("Both RustTier nodes completed bounded send and receive tests and rejected a paused network", flush=True)
        return
    device, addresses = assert_private_traffic("initial authorization")
    until("controller-certified IPv4 and IPv6 on the remote peer",
          lambda: known_peer_ips() == set(stock_addresses.values()))
    print("RustTier reported both controller-certified addresses of the remote peer", flush=True)
    if args.peer_network_ips_only:
        support = rust.command("--json", "speed-test-support", stock_id, "--network", network, check=False)
        if support.returncode != 1 or json.loads(support.stdout) != {"status": "unconfirmed"}:
            raise RuntimeError(f"stock ZeroTier incorrectly confirmed RustTier speed support: {support.stdout}")
        rust.command("disable", network)
        if known_peer_ips():
            raise RuntimeError("the peer view kept addresses from a paused network")
        print("Pausing the network removed both addresses from the peer view", flush=True)
        return
    rust.command("set", network, "allowDNS=true")
    print("The original and Rust clients exchanged dual-stack traffic using signed private memberships", flush=True)

    def check_flow_rules(revision, allow_ipv4):
        (root.home / "private-revision").write_text(str(revision), encoding="ascii")

        def updated_port():
            port = active()
            return port if port and port["netconfRevision"] == revision else None

        port = until(f"private flow rules revision {revision}", updated_port)
        if port["portDeviceName"] != device or overlay_addresses(port) != addresses:
            raise RuntimeError("a flow rule change altered the TAP or its addresses")
        for source, source_ip, destination, destination_ip in (
            (stock, stock_addresses[4], rust, addresses[4]),
            (rust, addresses[4], stock, stock_addresses[4]),
        ):
            if receives_ipv4(source, source_ip, destination, destination_ip) != allow_ipv4:
                raise RuntimeError(f"private flow rule {revision} did not apply to {source.label} → {destination.label}")
        tcp_round_trip(stock, rust, addresses[6], expected_peer=stock_addresses[6])

    check_flow_rules(2, False)
    check_flow_rules(3, True)
    print("Signed live flow rules blocked and restored IPv4 in both directions while IPv6 stayed available", flush=True)
    sender = """
import socket, sys, time
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
    udp.setblocking(False)
    print('ready', flush=True)
    while True:
        try:
            udp.sendto(b'private traffic during authorization change', (sys.argv[1], 29871))
        except OSError:
            pass
        time.sleep(0.00025)
"""
    traffic = subprocess.Popen([*rust.prefix, sys.executable, "-c", sender, stock_addresses[4]],
                               stdout=subprocess.PIPE, text=True)
    try:
        if bond_server_line(traffic, "authorization change traffic") != "ready":
            raise RuntimeError("the authorization change traffic did not start")
        deny.touch()
        denied = until("controller denial after the automatic configuration refresh",
                       lambda: status("ACCESS_DENIED"), seconds=90)
        if known_peer_ips():
            raise RuntimeError("the peer view kept addresses from a locally revoked network")
        if denied["portDeviceName"] != "-" or not denied["allowDNS"]:
            raise RuntimeError("authorization loss did not hide the TAP or retain local policy")
    finally:
        stop(traffic)

    def tap_removed(name):
        try:
            result = run(*rust.prefix, "ip", "link", "show", "dev", name, check=False, timeout=2)
            return result.returncode != 0 and "does not exist" in result.stderr
        except subprocess.TimeoutExpired:
            return False

    until("kernel TAP removed on denial", lambda: tap_removed(device))
    if "frame authorization is unavailable" in (rust.home / "daemon.log").read_text(encoding="utf-8"):
        raise RuntimeError("authorization loss was incorrectly reported as a TAP worker failure")
    for family in (4, 6):
        if ping(stock, addresses[family]):
            raise RuntimeError(f"the denied client still answered in IPv{family}")

    def restart_blocked(expected, controller_flag):
        root.process.send_signal(signal.SIGSTOP)
        try:
            stop(rust.process)
            rust.start(cleanup, args.rusttier_one)
            until("Rust management after restarting offline", lambda: rust.request("info"))
            blocked = until(f"cached {expected} after restart", lambda: status(expected))
            if blocked["portDeviceName"] != "-" or not blocked["allowDNS"] or not tap_removed(device):
                raise RuntimeError(f"{expected} restored a TAP or lost local policy after restart")
            if expected == "AUTHENTICATION_REQUIRED" and blocked.get("authenticationURL"):
                raise RuntimeError("the daemon restored a stale controller login URL")
            controller_flag.unlink()
        finally:
            root.process.send_signal(signal.SIGCONT)
        _, restored = assert_private_traffic(expected)
        if restored != addresses or rust.request("info")["address"] != info["address"]:
            raise RuntimeError("reauthorization changed the client identity or assigned addresses")
        print(f"{expected} survived an offline restart and fresh authorization restored dual-stack traffic", flush=True)

    restart_blocked("ACCESS_DENIED", deny)
    flag, expected = (("challenge-private-member", "AUTHENTICATION_REQUIRED") if args.underlay_family == 4
                      else ("remove-private-network", "NOT_FOUND"))
    controller_flag = root.home / flag
    controller_flag.touch()
    blocked = until(f"controller {expected} after configuration refresh", lambda: status(expected), seconds=90)
    if expected == "AUTHENTICATION_REQUIRED" and not blocked.get("authenticationURL"):
        raise RuntimeError("the online challenge did not publish the controller login URL")
    restart_blocked(expected, controller_flag)


def test_ethernet_bridge(args, cleanup, root, rust, stock, moon_id, root_address):
    network = f"{moon_id}000005"
    policy = rust.home / "networks.d" / f"{network}.local.conf"
    policy.parent.mkdir(exist_ok=True)
    policy.write_text("allowManaged=0\n", encoding="ascii")
    with (root.home / "daemon.log").open("w") as output:
        root.process = subprocess.Popen([args.bridge_controller, root.home, root_address, moon_id],
                                        stdout=output, stderr=subprocess.STDOUT)
    cleanup.callback(stop, root.process)

    for node, binary in ((stock, args.upstream), (rust, args.rusttier_one)):
        node.start(cleanup, binary)
        until(f"{node.label} bridge test management API", lambda: node.request("info"))
    stock_port = stock.join(network)
    rust_port = rust.join(network)
    device = rust_port["portDeviceName"]
    if rust_port["allowManaged"] or interface_addresses(rust, device) & set(overlay_addresses(rust_port).values()):
        raise RuntimeError("the bridge TAP already has controller-assigned addresses")

    lan = NetworkNamespace(cleanup, "bridge-lan")
    lan_addresses = {4: "172.28.5.50", 6: "fd28:5::50"}
    lan_octet = "06" if rust_port["mac"].startswith("02:") else "02"
    lan_mac = f"{lan_octet}:42:00:00:05:50"
    bridge = "overlay-lan"
    run(*rust.prefix, "ip", "link", "add", bridge, "address", rust_port["mac"],
        "type", "bridge", "stp_state", "0", "mcast_snooping", "0")
    run(*rust.prefix, "ip", "link", "add", "bridge-port", "type", "veth",
        "peer", "name", "lan-host", "netns", str(lan.pid))
    for member in (device, "bridge-port"):
        run(*rust.prefix, "ip", "link", "set", member, "master", bridge)
        run(*rust.prefix, "ip", "link", "set", member, "up")
    run(*rust.prefix, "ip", "link", "set", bridge, "up")
    run(*lan.prefix, "ip", "link", "set", "lan-host", "address", lan_mac, "up")
    for address in lan_addresses.values():
        assign_underlay(lan.prefix, "lan-host", address)
    rust_addresses = overlay_addresses(rust_port)
    stock_addresses = overlay_addresses(stock_port)
    # The local bridge owns the Rust member's addresses. Pin the two members'
    # known MACs for control pings, leaving the LAN host to use ARP and NDP.
    for family, address in rust_addresses.items():
        assign_underlay(rust.prefix, bridge, address)
        for node, target, mac, interface in (
            (stock, address, rust_port["mac"], stock_port["portDeviceName"]),
            (rust, stock_addresses[family], stock_port["mac"], bridge),
        ):
            run(*node.prefix, "ip", f"-{family}", "neigh", "replace", target,
                "lladdr", mac, "nud", "permanent", "dev", interface)
        until(f"ordinary ZeroTier traffic to the bridge member at {address}", lambda: ping(stock, address))

    def check_bridge(revision, enabled):
        if revision > 1:
            (root.home / "private-revision").write_text(str(revision), encoding="ascii")
        for node in (stock, rust):
            port = until(f"{node.label} bridge configuration revision {revision}", lambda: next((
                config for config in node.request("listnetworks") or []
                if config["nwid"] == network and config["netconfRevision"] == revision
                and config["status"] == "OK"
            ), None))
            expected_device = stock_port["portDeviceName"] if node is stock else device
            if port["bridge"] != (enabled and node is rust) or port["portDeviceName"] != expected_device:
                raise RuntimeError(f"{node.label} bridge authorization or TAP did not match revision {revision}")

        for family, address in lan_addresses.items():
            if enabled:
                until(f"IPv{family} reachability of the LAN host", lambda: ping(stock, address))
                tcp_round_trip(stock, lan, address, expected_peer=stock_addresses[family])
                tcp_round_trip(lan, stock, stock_addresses[family], expected_peer=address)
                neighbors = json.loads(run(*stock.prefix, "ip", "-j", "neigh", "show", "to", address,
                                           "dev", stock_port["portDeviceName"]).stdout)
                if not any(neighbor.get("lladdr") == lan_mac for neighbor in neighbors):
                    raise RuntimeError(f"IPv{family} did not resolve the LAN host's own MAC through the bridge")
            else:
                if ping(lan, stock_addresses[family]) or ping(stock, address):
                    raise RuntimeError(f"IPv{family} LAN traffic crossed the unauthorized Ethernet bridge")
                until(f"IPv{family} still reaches the Rust member itself", lambda: ping(stock, rust_addresses[family]))

    check_bridge(1, False)
    check_bridge(4, True)
    print("Stock ARP and NDP discovered the bridged LAN MAC and both sides exchanged IPv4 and IPv6 TCP", flush=True)
    check_bridge(5, False)
    check_bridge(6, True)
    print("Signed bridge revocation and reauthorization changed LAN forwarding on the same TAP", flush=True)


def test_sso_challenges(args, cleanup, root, rust, stock, moon, root_address):
    with (root.home / "daemon.log").open("w") as output:
        root.process = subprocess.Popen([args.sso_controller, root.home, root_address, moon],
                                        stdout=output, stderr=subprocess.STDOUT)
    cleanup.callback(stop, root.process)

    def wait_for_network(node, network, status):
        def check():
            code, _, data = local_http(node, "GET", f"/network/{network}")
            if code == 200 and (snapshot := json.loads(data))["status"] == status:
                return snapshot
        return until(f"{node.label} network {network} to report {status}", check)

    login = "https://login.example.invalid/start?mode=legacy"
    for node, binary in ((rust, args.rusttier_one), (stock, args.upstream)):
        node.start(cleanup, binary)
        until(f"{node.label} management API", lambda: node.request("info"))
        until(f"{node.label} path to SSO fixture", lambda: preferred_path(node, moon))
        legacy, modern, authorized = [f"{moon}00000{index}" for index in (1, 2, 3)]
        for network in (legacy, modern, authorized):
            node.command("join", network)
        pending = wait_for_network(node, legacy, "AUTHENTICATION_REQUIRED")
        if pending["ssoEnabled"] is not True or pending["authenticationURL"] != login or pending["authenticationExpiryTime"] != 0:
            raise RuntimeError(f"{node.label} lost the controller's browser login URL")
        pending = wait_for_network(node, modern, "AUTHENTICATION_REQUIRED")
        if pending["ssoEnabled"] is not True or pending["authenticationExpiryTime"] != 0:
            raise RuntimeError(f"{node.label} did not report the OIDC challenge")
        if any(value in json.dumps(pending) for value in ("fixture-nonce", "fixture-state", "rusttier-test")):
            raise RuntimeError(f"{node.label} exposed the native OIDC challenge in its management response")
        granted = wait_for_network(node, authorized, "OK")
        if granted["ssoEnabled"] is not True or type(granted["authenticationExpiryTime"]) is not int:
            raise RuntimeError(f"{node.label} omitted SSO metadata for an authorized network")
        if node.rust and (granted["authenticationURL"] != login or granted["authenticationExpiryTime"] <= time.time() * 1000):
            raise RuntimeError("rusttier-one lost the controller's signed legacy SSO configuration")

        cli = run(*node.command_for(rust.cli), "listnetworks").stdout
        if f"AUTH EXPIRED, URL: {login}" not in cli or (node.rust and "AUTH OK, expires in:" not in cli):
            raise RuntimeError(f"the Rust CLI omitted SSO status from {node.label}")
    print("Both daemons reported authenticated SSO challenges from the isolated controller", flush=True)


def test_sso_template(args, cleanup, rust, stock):
    path = "/sso?error=access_denied&error_description=Try+again"
    for node, binary, expected in ((rust, args.rusttier_one, 400), (stock, args.upstream, 500)):
        node.start(cleanup, binary)
        until(f"{node.label} management API", lambda: node.request("info"))
        base = local_http(node, "GET", path, token=None)
        if base[0] != expected:
            raise RuntimeError(f"{node.label} callback is unavailable. Use the SSO-enabled upstream package.")

        template = node.home / "sso-auth.template.html"
        template.write_text(
            '{% if false %}wrong{% else if isError %}<main>Rejected</main>{% endif %}'
            '\n## if isError and not exists("networkId")\n<p>{{ messageText }}</p>\n## endif\n',
            encoding="utf-8",
        )
        status, media, body = local_http(node, "GET", path, token=None)
        if status != expected or not (media or "").startswith("text/html") or "<main>Rejected</main>" not in body:
            raise RuntimeError(f"{node.label} did not render the customized SSO callback: {status}, {body!r}")
        if '<p>' not in body or "messageText" in body or "## if" in body or "wrong" in body:
            raise RuntimeError(f"{node.label} SSO template did not evaluate its line statements or message")
        if local_http(node, "GET", "/status", token=None)[0] != 401:
            raise RuntimeError("serving the browser callback affected management authentication")
    print("Both daemons rendered the configured SSO callback template with the error and message fields", flush=True)


def test_oidc_login(directory, args, cleanup, root, rust, moon, root_address):
    import http.client
    import os
    import ssl
    from urllib.parse import parse_qs, urlencode, urlsplit

    import oidc_provider

    provider = oidc_provider.start(cleanup, root_address, directory, root.home / "oidc-authorized",
                                   f"http://localhost:{PORT}/sso")
    with (root.home / "daemon.log").open("w") as output:
        root.process = subprocess.Popen([args.oidc_controller, root.home, root_address, moon, provider.issuer],
                                        stdout=output, stderr=subprocess.STDOUT)
    cleanup.callback(stop, root.process)
    rust.start(cleanup, args.rusttier_one, env={**os.environ, "SSL_CERT_FILE": str(provider.certificate),
                                           "NO_PROXY": root_address, "no_proxy": root_address})
    until("Rust management API", lambda: rust.request("info"))
    until("Rust path to OIDC controller", lambda: preferred_path(rust, moon))
    network = f"{moon}000002"
    rust.command("join", network)

    def snapshot():
        code, _, data = local_http(rust, "GET", f"/network/{network}")
        return json.loads(data) if code == 200 else {}

    def login_url():
        config = snapshot()
        if config.get("status") == "AUTHENTICATION_REQUIRED":
            return config.get("authenticationURL")

    url = until("controller challenge to expose a browser link", login_url)
    report = json.loads(rust.command("--json", "dump").stdout)
    pending = next(port for port in report["networks"] if port["nwid"] == network)
    if pending.get("authenticationURL") or url in json.dumps(report) or login_url() != url:
        raise RuntimeError("diagnostic output retained the SSO ticket or invalidated the management login link")
    tls = ssl.create_default_context(cafile=provider.certificate)

    def authorization_location():
        code, authorize, body = local_http(rust, "GET", urlsplit(url).path, token=None, response_header="Location")
        if code != 303 or not authorize or not authorize.startswith(provider.issuer + "/authorize?"):
            raise RuntimeError(f"unexpected RustTier browser redirect: {code}, {body}")
        return urlsplit(authorize)

    def browser_redirect():
        parsed = authorization_location()
        connection = http.client.HTTPSConnection(parsed.hostname, parsed.port, context=tls, timeout=5)
        connection.request("GET", parsed.path + "?" + parsed.query)
        response = connection.getresponse()
        if response.status != 303:
            raise RuntimeError(f"the provider rejected its authorization request: {response.status}")
        redirect = urlsplit(response.getheader("Location"))
        response.read()
        connection.close()
        return redirect.path + "?" + redirect.query

    invalid = browser_redirect()
    if local_http(rust, "GET", "/sso?code=rejected&state=wrong", token=None)[0] != 400 or provider.token_requests:
        raise RuntimeError("a mismatched browser state reached the token endpoint")
    template = rust.home / "sso-auth.template.html"
    template.write_text("{% if %}", encoding="utf-8")
    status, _, body = local_http(rust, "GET", "/sso?state=wrong", token=None)
    if status != 400 or "login link or callback has expired" not in body:
        raise RuntimeError("the malformed template displaced the default page")
    template.write_text(
        '<main data-network="{{ default(networkId, "") }}">{% if isError %}Failed{% else %}Authorized{% endif %}'
        ' <p>{{ messageText }}</p></main>',
        encoding="utf-8",
    )
    code, _, body = local_http(rust, "GET", invalid, token=None)
    if code != 502 or f'<main data-network="{network}">Failed' not in body or provider.central_requests:
        raise RuntimeError("a mismatched ID token nonce reached the authorization service")
    if local_http(rust, "GET", invalid, token=None)[0] != 400:
        raise RuntimeError("the invalid callback remained usable after its first submission")
    state = parse_qs(authorization_location().query)["state"][0]
    denied = "/sso?" + urlencode({"state": state, "error": "access_denied", "error_description": "<b>provider text</b>"})
    code, _, body = local_http(rust, "GET", denied, token=None)
    if (code != 400 or f'<main data-network="{network}">Failed' not in body
        or "identity provider declined" not in body or "provider text" in body):
        raise RuntimeError("the declined callback did not report its matched network and safe error message")
    tampered = browser_redirect()
    if local_http(rust, "GET", tampered, token=None)[0] != 502 or provider.central_requests:
        raise RuntimeError("an ID token with an invalid signature reached the authorization service")

    valid = browser_redirect()
    code, cache, body = local_http(rust, "GET", valid, token=None, response_header="Cache-Control")
    if (code != 200 or cache != "no-store" or f'<main data-network="{network}">Authorized' not in body
        or "Sign-in complete" not in body or provider.central_requests[:1] != ["fixture-state"]):
        raise RuntimeError(f"the verified token did not authorize network membership: {code}, {body}")
    code, referrer, body = local_http(rust, "GET", valid, token=None, response_header="Referrer-Policy")
    if code != 400 or referrer != "no-referrer" or '<main data-network="">Failed' not in body:
        raise RuntimeError("a replayed callback returned context from the completed login")

    def renewed():
        config = snapshot()
        return (config.get("status") == "OK" and config.get("portDeviceName") != "-"
                and provider.refreshed_expiry and config.get("authenticationExpiryTime") == provider.refreshed_expiry * 1000)

    until("refreshed SSO lease and TAP configuration", renewed, seconds=52)
    if provider.jwks_requests < provider.jwks_requests_at_refresh + 5:
        raise RuntimeError("renewal did not continue checking JWKS after the old lease expired")
    if (provider.central_requests != ["fixture-state", "fixture-state", "refresh", "refresh"]
        or len(set(provider.refresh_submissions)) != 1 or provider.token_requests != [
        "authorization_code", "authorization_code", "authorization_code", "refresh_token", "refresh_token"
    ]):
        raise RuntimeError("the client did not perform the expected token exchange and refresh")
    for name, advised_at, delay in provider.backoffs:
        subsequent = next((when for endpoint, when in provider.request_times if endpoint == name and when > advised_at), None)
        if subsequent is None or subsequent - advised_at < delay - 0.025:
            raise RuntimeError(f"{name} retried before the provider's {delay}s deadline")
    rust.command("leave", network)
    if local_http(rust, "GET", urlsplit(url).path, token=None)[0] != 400:
        raise RuntimeError("the old SSO browser login link still works after leaving")
    print("RustTier completed PKCE login, rejected invalid callbacks, and renewed authorization with the isolated provider", flush=True)


def configure_physical_paths(rust, stock, rust_address, stock_address):
    rust_prefix = str(ipaddress.ip_network(rust_address))
    stock_prefix = str(ipaddress.ip_network(stock_address))
    (rust.home / "trustedpaths").write_text(f"{TRUSTED_PATH_ID:x}={stock_prefix}\n", encoding="ascii")
    for node, prefix, options in (
        (rust, stock_prefix, {"mtu": "880"}),
        (stock, rust_prefix, {"mtu": "920", "trustedPathId": str(TRUSTED_PATH_ID)}),
    ):
        config = {"physical": {prefix: options}, "settings": {
            "allowSecondaryPort": False, "portMappingEnabled": False, "allowTcpFallbackRelay": False,
        }}
        (node.home / "local.conf").write_text(json.dumps(config), encoding="utf-8")


def test_physical_paths(rust, stock, info, addresses, rust_address, stock_address, family):
    for source, destination, interface, remote, mtu in (
        (rust, stock, "node-rust", stock_address, 880),
        (stock, rust, "node-stock", rust_address, 920),
    ):
        peer = info[destination]["address"]

        def trusted_direct_path():
            paths = [path for entry in source.request("listpeers") or [] if entry["address"] == peer
                     for path in entry["paths"] if path.get("preferred")]
            return any(path["address"] == f"{remote}/{PORT}" and path["trustedPathId"] == TRUSTED_PATH_ID
                       for path in paths)

        until(f"{source.label} to select the configured trusted path", trusted_direct_path)
        verify_wire_mtu(source, destination, interface, remote, addresses[destination][family], str(mtu))
    print(f"Both daemons used the configured trust ID and per-prefix MTUs on the IPv{family} underlay", flush=True)


def test_moon_endpoints(directory, args, cleanup, nodes):
    ip("link", "add", "underlay", "type", "bridge")
    ip("link", "set", "underlay", "up")
    for label, ipv4, ipv6 in (("mr", "198.18.0.10", "fd42:100::10"),
                             ("mc", "198.18.0.20", "fd42:100::20")):
        namespace = NetworkNamespace(cleanup, label, ipv4)
        assign_underlay(namespace.prefix, f"node-{label}", ipv6)
        nodes.append(Node(directory / label, args.rusttier_cli, namespace.prefix, rust=True))
    root, client = nodes
    # The only endpoint in the signed definition is intentionally unreachable.
    world = int(install_moon(directory, args.rusttier_idtool, root, [client], "198.18.0.240"), 16)
    root_id = (root.home / "identity.public").read_text().split(":", 1)[0]

    def endpoints(*values):
        return {f"{world:016x}": {root_id: list(values)}}

    def update(node, method, settings):
        code, _, body = local_http(node, method, "/config/settings", settings)
        if code != 200:
            raise RuntimeError(f"{node.label} rejected live settings with {code}: {body}")

    common = {"allowSecondaryPort": False, "allowTcpFallbackRelay": False, "portMappingEnabled": False}
    settings = (
        {**common, "displayName": "Moon root", "moonTcpListen": ["198.18.0.10:18443", "[fd42:100::10]:18443"]},
        {**common, "displayName": "Moon client", "moonEndpoints": endpoints("tcp://[fd42:100::10]:18443")},
    )
    for node, config in zip(nodes, settings, strict=True):
        (node.home / "local.conf").write_text(json.dumps({"settings": config}), encoding="utf-8")
        node.start(cleanup, args.rusttier_one, headless=True)

    def preferred(address, tcp):
        peer = client.request("peer", root_id) or {}
        return any(path["address"] == address and path["preferred"] and path["active"]
                   and (path["localSocket"] >= (1 << 62)) == tcp for path in peer.get("paths", []))

    def has_name(node, peer_id, name, source):
        peer = json.loads(node.command("peer", peer_id).stdout)
        return peer.get("address") == peer_id and peer.get("displayName") == name and peer.get("displayNameSource") == source

    client_id = until("client identity", lambda: (client.request("info") or {}).get("address"))
    until("authenticated IPv6 TCP Moon path", lambda: preferred("fd42:100::10/18443", True))
    until("root name reported over TCP", lambda: has_name(client, root_id, "Moon root", "peerReported"))
    until("client name reported over TCP", lambda: has_name(root, client_id, "Moon client", "peerReported"))
    for options, expected in (((), True), (("--names",), True), (("--no-names",), False)):
        if ("Moon root" in client.command("peers", *options).stdout) != expected:
            raise RuntimeError(f"peers {options} did not honor the display name mode")
    if "Moon root" in client.command("listpeers").stdout:
        raise RuntimeError("listpeers exposed the extended display name")

    update(client, "POST", {"moonEndpoints": endpoints("tcp://198.18.0.10:18443")})
    until("authenticated IPv4 TCP Moon path after reload", lambda: preferred("198.18.0.10/18443", True))
    update(client, "PUT", {
        "moonEndpoints": endpoints("tcp://198.18.0.10:18443", "udp://198.18.0.10:9993"),
        "peerAliases": {root_id: "Local override"},
    })
    until("UDP preference while TCP remains configured", lambda: preferred("198.18.0.10/9993", False))
    until("local alias after reload", lambda: has_name(client, root_id, "Local override", "localAlias"))
    if not has_name(root, client_id, "Moon client", "peerReported"):
        raise RuntimeError("client alias changed the name received by the root")

    def probe(*flags):
        return json.loads(client.command("--json", "probe-moon", f"{world:016x}", *flags).stdout)

    initial = {item["endpoint"]: item for item in probe()}
    for endpoint in ("tcp://198.18.0.10:18443", "udp://198.18.0.10:9993"):
        if initial[endpoint]["outcome"] != "verified":
            raise RuntimeError(f"Moon probe did not receive an authenticated reply on {endpoint}: {initial}")
    if not preferred("198.18.0.10/9993", False):
        raise RuntimeError("probing an alternate TCP path displaced the active UDP path")

    with tcp_listener(root, "198.18.0.10") as (_, port):
        echo_endpoint = f"tcp://198.18.0.10:{port}"
        update(client, "POST", {"moonEndpoints": endpoints(
            "tcp://198.18.0.10:18443", "udp://198.18.0.10:9993", echo_endpoint,
        )})

        def probe_echo():
            code, _, body = local_http(client, "POST", f"/moon/{world:016x}/probe", {"endpoint": echo_endpoint})
            if code == 400 and "no matching Moon endpoints" in body:
                return None
            if code != 200:
                raise RuntimeError(f"the echo endpoint returned HTTP {code}: {body}")
            return json.loads(body)

        results = until("the echo endpoint to load for diagnostics", probe_echo, seconds=8)
        if len(results) != 1 or results[0]["outcome"] != "unverified" or not results[0]["tcpConnected"]:
            raise RuntimeError(f"an unrelated TCP listener was not reported as unverified: {results}")

    # Publish a newer signed definition. The existing client must learn the attachment
    # through its previously trusted root and use it over legacy local.conf values.
    template = directory / "moon.json"
    moon = json.loads(template.read_text(encoding="utf-8"))
    moon["roots"][0]["rusttierEndpoints"] = [
        "tcp://[fd42:100::10]:18443", "tcp://198.18.0.10:18442", "udp://198.18.0.10:9993",
    ]
    template.write_text(json.dumps(moon), encoding="utf-8")
    update_dir = directory / "moon-ext-update"
    update_dir.mkdir()
    run(args.rusttier_idtool, "genmoon", template, cwd=update_dir)
    filename = f"{world:016x}.moon"
    shutil.copyfile(update_dir / filename, root.home / "moons.d" / filename)
    root.command("reload-moon", f"{world:016x}")

    def learned_attachment():
        defined = json.loads(client.command("moon", f"{world:016x}", "--managed").stdout)
        return "tcp://[fd42:100::10]:18443" in defined["rusttierEndpoints"].get(root_id, [])

    until("signed Moon endpoint update over the existing UDP path", learned_attachment, seconds=75)
    tcp_checks = {item["endpoint"]: item for item in probe("--transport", "tcp")}
    if tcp_checks["tcp://[fd42:100::10]:18443"]["outcome"] != "verified":
        raise RuntimeError(f"the new IPv6 TCP endpoint failed authentication: {tcp_checks}")
    if tcp_checks["tcp://198.18.0.10:18442"]["outcome"] != "refused":
        raise RuntimeError(f"the closed TCP port was not distinguished from the listening Moon: {tcp_checks}")
    if "tcp://198.18.0.10:18443" in tcp_checks:
        raise RuntimeError(f"a legacy candidate overrode the signed endpoint list: {tcp_checks}")
    refused = run(*client.command_for(args.rusttier_cli), "--json", "probe-moon", f"{world:016x}",
                  "--endpoint", "tcp://198.18.0.10:18442", check=False)
    if refused.returncode != 1 or [item["outcome"] for item in json.loads(refused.stdout)] != ["refused"]:
        raise RuntimeError("a single failed endpoint did not return the documented diagnostic exit code")

    def preference(*flags):
        return json.loads(client.command("--json", "moon-preference", f"{world:016x}", *flags).stdout)

    rejected = run(*client.command_for(args.rusttier_cli), "moon-preference", f"{world:016x}",
                   "--root", root_id, "--endpoint", "tcp://198.18.0.10:18443", check=False)
    if rejected.returncode == 0 or preference() is not None:
        raise RuntimeError("an endpoint removed by the signed definition was preferred")

    selected_endpoint = "tcp://[fd42:100::10]:18443"
    selected = preference("--root", root_id, "--endpoint", selected_endpoint)
    if selected != {"root": root_id, "endpoint": selected_endpoint} or preference() != selected:
        raise RuntimeError(f"unexpected saved Moon preference: {selected}")
    until("configured TCP preference over the live UDP endpoint",
          lambda: preferred("fd42:100::10/18443", True))

    update(root, "POST", {"moonTcpListen": []})
    until("automatic UDP fallback after preferred TCP disconnects",
          lambda: preferred("198.18.0.10/9993", False))
    if preference() != selected:
        raise RuntimeError("a failed connection erased the saved preference")

    update(root, "POST", {"moonTcpListen": ["[fd42:100::10]:18443"]})
    until("recovery of the preferred TCP endpoint", lambda: preferred("fd42:100::10/18443", True))
    if preference("--auto") is not None or preference() is not None:
        raise RuntimeError("automatic Moon selection did not clear the local choice")
    until("automatic UDP selection after clearing the TCP preference",
          lambda: preferred("198.18.0.10/9993", False))
    print("Moon UDP and TCP probes, signed endpoint updates, preference fallback and recovery, and peer names passed", flush=True)


def test_peer_speed(node, peer, network, *, capped=True):
    limits = ("--max-bytes-per-second", "131072", "--max-bytes-per-direction", "65536") if capped else ()

    def complete():
        result = node.command("--json", "speed-test", peer, "--network", network,
                              "--duration-ms", "500", *limits, check=False)
        data = json.loads(result.stdout) if result.stdout else {}
        if data.get("outcome") == "busy":
            return False
        if result.returncode != 0 or data.get("outcome") != "complete":
            raise RuntimeError(f"{node.label} peer speed test failed: {data} {result.stderr}")
        verify_speed_measurement(node, data["report"], peer, network, capped=capped)
        return True

    until("successful peer speed test", complete, seconds=8)


def verify_speed_measurement(node, report, peer, network, *, capped, receiver_owned_download=False):
    if report["peerId"] != peer or report["networkId"] != network or report["rttMs"] <= 0:
        raise RuntimeError(f"{node.label} peer speed test returned invalid identity or timing: {report}")
    for direction in ("upload", "download"):
        transfer = report[direction]
        if direction == "download" and receiver_owned_download:
            # Uncapped exact Moon TCP is settled by the client without a sender report.
            # A zero sent count is unknown, not an estimate based on received bytes.
            valid_transfer = (transfer["bytesSent"] == 0 and transfer["bytesReceived"] > 0
                              and transfer["durationMs"] == 500 and transfer["bitsPerSecond"] > 0)
        else:
            valid_transfer = (0 < transfer["bytesReceived"] <= transfer["bytesSent"]
                              and 0 < transfer["durationMs"] <= 500 and transfer["bitsPerSecond"] > 0)
        within_caps = transfer["bytesSent"] <= 65536 and transfer["bitsPerSecond"] <= 131072 * 8
        if not valid_transfer or (capped and not within_caps):
            raise RuntimeError(f"{node.label} peer speed test returned invalid {direction}: {transfer}")


def test_exact_moon_speed(idtool, client, moon, root_id, network, root_address):
    fixture = moon.home / "speed-fixture"
    fixture.mkdir()
    template = json.loads(run(idtool, "initmoon", moon.home / "identity.public").stdout)
    host = f"[{root_address}]" if ":" in root_address else root_address
    udp = f"udp://{host}:{PORT}"
    listen = f"{host}:18443"
    tcp = f"tcp://{listen}"
    hostname = "moon-speed-test.example"
    tcp_name = f"tcp://{hostname}:18443"
    udp_name = f"udp://{hostname}:{PORT}"
    # The enclosing mount namespace is private to the test. The earlier
    # address sorts first and has no TCP listener on the selected port.
    unserved = str(ipaddress.ip_address(root_address) - 1)
    unserved_host = f"[{unserved}]" if ":" in unserved else unserved
    hosts = fixture / "hosts"
    hosts.write_text(f"{Path('/etc/hosts').read_text()}\n{unserved} {hostname}\n{root_address} {hostname}\n")
    run("mount", "-n", "--bind", hosts, "/etc/hosts")
    template["roots"][0]["stableEndpoints"] = [f"{root_address}/{PORT}"]
    template["roots"][0]["rusttierEndpoints"] = [tcp, tcp_name, udp_name]
    path = fixture / "moon.json"
    path.write_text(json.dumps(template), encoding="utf-8")
    run(idtool, "genmoon", path, cwd=fixture)
    world = f"{int(template['id'], 16):016x}"
    signed = (fixture / f"{world}.moon").read_bytes()
    for node in (moon, client):
        code, _, body = local_http(node, "POST", "/moon/managed", {"definition": signed.hex()})
        if code != 200:
            raise RuntimeError(f"{node.label} could not install the speed test Moon: {code} {body}")

    def listen_on(addresses):
        code, _, body = local_http(moon, "POST", "/config/settings", {"moonTcpListen": addresses})
        if code != 200:
            raise RuntimeError(f"Moon rejected live TCP listener settings: {code} {body}")

    def probe_endpoint(endpoint):
        result = client.command("--json", "probe-moon", world, "--root", root_id, "--endpoint", endpoint, check=False)
        return (json.loads(result.stdout) or [{}])[0].get("outcome") if result.stdout.strip() else None

    def measure(endpoint, *extras, capped=True):
        limits = ("--max-bytes-per-second", "131072", "--max-bytes-per-direction", "65536") if capped else ()
        result = client.command("--json", "speed-test-moon", world, "--root", root_id,
                                "--endpoint", endpoint,
                                "--duration-ms", "500", *limits, *extras, check=False)
        return result.returncode, json.loads(result.stdout) if result.stdout.strip() else {}

    def assert_test(endpoint, address, *extras, capped=True):
        def complete():
            status, data = measure(endpoint, *extras, capped=capped)
            if data.get("outcome") == "busy":
                return False
            if status != 0 or data.get("outcome") != "complete":
                raise RuntimeError(f"exact Moon speed test failed for {endpoint}: {status} {data}")
            report = data["report"]
            verify_speed_measurement(client, report, root_id, network, capped=capped,
                                     receiver_owned_download=not capped and endpoint.startswith("tcp://"))
            if report.get("moonEndpoint") != {"moonId": world, "endpoint": endpoint, "address": address}:
                raise RuntimeError(f"exact Moon speed test reported a different physical path: {report}")
            if endpoint.startswith("udp://"):
                diagnostics = data["diagnostics"]
                selected = diagnostics["selectedPath"]
                if not (diagnostics["reason"] == "complete"
                        and 0 < diagnostics["attemptedCount"] <= min(8, diagnostics["candidateCount"])
                        and selected == diagnostics["attemptedPath"]
                        and selected["remote"] == address and selected["socketId"] >= 0
                        and int(selected["local"].rsplit(":", 1)[1]) > 0):
                    raise RuntimeError(f"exact UDP measurement lacked a pinned path: {diagnostics}")
            return True

        until(f"successful exact speed test on {endpoint}", complete, seconds=8)

    def interrupt_udp():
        # Run inside the client's private namespace. Cut only the synthetic
        # root's host route, after a live download sample proves data arrived.
        script = """
import http.client
import json
from pathlib import Path
import subprocess
import sys

home, port, world, request, target = sys.argv[1:]
headers = {"X-ZT1-Auth": (Path(home) / "authtoken.secret").read_text().strip(),
           "Content-Type": "application/json", "Accept": "application/x-ndjson"}
conn = http.client.HTTPConnection("127.0.0.1", int(port), timeout=8)
conn.request("POST", f"/moon/{world}/measurement", request, headers)
response = conn.getresponse()
if response.status != 200 or response.getheader("Content-Type") != headers["Accept"]:
    raise RuntimeError("expected a Moon measurement progress stream")
cut = False
results = []
try:
    for line in response:
        event = json.loads(line)
        if event["event"] == "progress":
            sample = event["sample"]
            if not cut and sample["phase"] == "download" and (sample["bitsPerSecond"] or 0) > 0:
                subprocess.run(["ip", "route", "add", "blackhole", target], check=True)
                cut = True
        else:
            results.append(event)
finally:
    if cut:
        subprocess.run(["ip", "route", "del", "blackhole", target], check=True)
    conn.close()
print(json.dumps([cut, results]))
"""
        request = {"mode": "download", "request": {
            "root": root_id, "endpoint": udp,
            "options": {"networkId": network, "durationMs": 3000, "maxBytesPerSecond": 131072},
        }}
        target = ipaddress.ip_network(root_address)
        result = run(*client.prefix, sys.executable, "-c", script, client.home, PORT,
                     world, json.dumps(request), str(target), timeout=15)
        cut, events = json.loads(result.stdout)
        if len(events) != 1 or events[0]["event"] != "result":
            raise RuntimeError(f"expected exactly one terminal Moon measurement: {events}")
        terminal = events[0]
        if not cut and terminal["reply"]["outcome"] == "busy":
            return False
        diagnostics = terminal.get("diagnostics") or {}
        if not (cut and terminal["reply"] == {"outcome": "unavailable"}
                and terminal.get("confirmed") is None and diagnostics.get("reason") == "path-changed"
                and diagnostics["stage"] == "download" and diagnostics["selectedPath"]["remote"] == f"{host}:{PORT}"):
            raise RuntimeError(f"Moon UDP route loss did not abort a live download: {terminal}")
        return True

    listen_on([listen])
    until("exact speed test TCP listener authenticates on its dedicated port",
          lambda: probe_endpoint(tcp) == "verified")
    until("known root has a working UDP endpoint", lambda: probe_endpoint(udp) == "verified")
    # The peers have no TAPs. Rotate which operation
    # starts before any overlay traffic has exchanged their credentials.
    if ":" in root_address:
        assert_test(tcp, listen)
    test_peer_speed(client, root_id, network)
    test_peer_speed(client, root_id, network, capped=False)
    support = client.command("--json", "speed-test-support", root_id, "--network", network, check=False)
    if support.returncode or json.loads(support.stdout) != {"status": "confirmed", "moonEndpoint": True}:
        raise RuntimeError(f"RustTier responder did not confirm both test modes: {support.stdout} {support.stderr}")
    print("Headless peers exchanged membership credentials and measured throughput", flush=True)
    assert_test(udp, f"{host}:{PORT}")
    assert_test(udp_name, f"{host}:{PORT}")
    assert_test(udp_name, f"{host}:{PORT}", "--address", f"{host}:{PORT}")
    status, data = measure(udp_name, "--address", f"{unserved_host}:{PORT}")
    if status != 1 or data.get("outcome") != "unavailable" or data["diagnostics"]["selectedPath"] is not None:
        raise RuntimeError(f"an unauthenticated UDP address fell back to another path: {status} {data}")
    assert_test(tcp, listen, "--network", network, "--address", listen)
    assert_test(tcp_name, listen)
    assert_test(udp, f"{host}:{PORT}", "--network", network, capped=False)
    assert_test(tcp, listen, "--network", network, "--address", listen, capped=False)
    status, data = measure(tcp_name, "--address", f"{unserved_host}:18443")
    if status != 1 or data.get("outcome") != "unavailable":
        raise RuntimeError(f"the explicitly pinned DNS address unexpectedly fell back: {status} {data}")
    listen_on([])
    until("the tested TCP port to close", lambda: probe_endpoint(tcp) == "refused")
    status, data = measure(tcp, "--address", listen)
    if status != 1 or data.get("outcome") != "unavailable":
        raise RuntimeError(f"the closed TCP endpoint did not fail independently: {status} {data}")
    until("Moon UDP path loss during live transfer", interrupt_udp, seconds=8)
    assert_test(udp, f"{host}:{PORT}")
    print("Moon UDP reported path-changed during download and a fresh measurement completed after route restoration", flush=True)
    print("Exact Moon UDP and TCP tests measured their selected ports, and closing TCP did not fall back", flush=True)


def test(directory, args, cleanup, nodes):
    # Require a fresh parent namespace even if the private command-line flag was supplied manually.
    links = json.loads(run("ip", "-j", "link", "show").stdout)
    if [link["ifname"] for link in links] != ["lo"]:
        raise RuntimeError("interop requires a fresh Linux network namespace")
    if args.moon_endpoints:
        return test_moon_endpoints(directory, args, cleanup, nodes)
    if run(args.upstream, "-v").stdout.strip() != UPSTREAM_VERSION:
        raise RuntimeError(f"expected a ZeroTier One {UPSTREAM_VERSION} binary")
    stock_cli = directory / "zerotier-cli"
    idtool = directory / "zerotier-idtool"
    stock_cli.symlink_to(args.upstream)
    idtool.symlink_to(args.upstream)

    # The native core treats this IETF special-use prefix as global, which is
    # needed to exercise its fallback policy without using public networking.
    base = "192.0.0." if args.tcp_relay else ("fd18:194::" if args.underlay_family == 6 else "192.168.194.")
    root_address, rust_address, stock_address = [f"{base}{host}" for host in (1, 2, 3)]

    ip("link", "set", "lo", "up")
    if args.cli_compat:
        check_cli_versions(directory, args, stock_cli)
        check_cli_connection_errors(directory, (stock_cli, args.rusttier_cli))
    ip("link", "add", "underlay", "type", "bridge")
    assign_underlay((), "underlay", root_address)
    ip("link", "set", "underlay", "up")
    rust_namespace = NetworkNamespace(cleanup, "rust", None if args.port_mapping or args.nat_rendezvous else rust_address)
    stock_namespace = NetworkNamespace(cleanup, "stock", None if args.nat_rendezvous else stock_address)
    if args.port_mapping:
        mapping_lan(rust_namespace)
    root = Node(directory / "moon", stock_cli)
    rust = Node(directory / "rust", args.rusttier_cli, rust_namespace.prefix, rust=True)
    stock = Node(directory / ("remote" if args.peer_speed_test else "stock"),
                 args.rusttier_cli if args.peer_speed_test else stock_cli,
                 stock_namespace.prefix, rust=args.peer_speed_test)
    nodes.extend([root, rust, stock])

    if args.management_api:
        test_management_api(args, cleanup, rust, stock, root_address, rust_address, stock_address)
        return
    if args.web_app:
        test_web_app(args, cleanup, rust, stock, rust_address, stock_address, root_address)
        return
    if args.managed_scope:
        test_managed_scope(args, cleanup, idtool, rust, stock)
        return
    if args.underlay_addresses:
        test_underlay_addresses(args, cleanup, rust, stock, rust_address, stock_address)
        return
    if args.secondary_recovery:
        test_secondary_recovery(args, cleanup, rust, stock, rust_address, stock_address)
        return
    if args.daemon_lifecycle:
        test_daemon_lifecycle(args, cleanup, rust, stock)
        return
    if args.sso_template:
        test_sso_template(args, cleanup, rust, stock)
        return

    if args.physical_paths:
        configure_physical_paths(rust, stock, rust_address, stock_address)

    if args.local_reload:
        reload_alias = f"{base}19"
        assign_underlay(rust.prefix, "node-rust", reload_alias)
        (rust.home / "local.conf").write_text(json.dumps({"settings": {
            "bind": [rust_address], "allowSecondaryPort": False,
            "portMappingEnabled": False, "allowTcpFallbackRelay": False,
        }}), encoding="utf-8")
    if args.underlay_reconnect:
        (rust.home / "local.conf").write_text(json.dumps({"settings": {
            "bind": [rust_address], "allowSecondaryPort": False,
            "portMappingEnabled": False, "allowTcpFallbackRelay": False,
        }}), encoding="utf-8")

    if args.metrics:
        for node in (rust, stock):
            (node.home / "local.conf").write_text(json.dumps({"settings": {
                "enableMetrics": True,
                "allowSecondaryPort": False,
                "portMappingEnabled": False,
            }}), encoding="utf-8")

    if args.config_api:
        for node, address in ((rust, rust_address), (stock, stock_address)):
            (node.home / "local.conf").write_text(json.dumps({
                "settings": {"bind": [f"{address}/31993"], "allowSecondaryPort": "True",
                             "secondaryPort": "10993", "portMappingEnabled": 0},
                "fixture": {"case": "configuration"},
            }), encoding="utf-8")

    if args.diagnostics:
        (rust.home / "local.conf").write_text(json.dumps({
            "settings": {"allowSecondaryPort": False, "portMappingEnabled": False},
            "fixture": {"case": "diagnostics"},
        }), encoding="utf-8")

    other = None
    additional_addresses = ("10.249.20.1",) if args.port_mapping else ()
    if args.bonding_ip_preference:
        other_family = 6 if args.underlay_family == 4 else 4
        second_base = "fd18:194::" if other_family == 6 else "192.168.194."
        other_root, other_rust, other_stock = [f"{second_base}{host}" for host in (1, 2, 3)]
        assign_underlay((), "underlay", other_root)
        assign_underlay(rust.prefix, "node-rust", other_rust)
        assign_underlay(stock.prefix, "node-stock", other_stock)
        additional_addresses = (other_root,)
        preference_local = {args.underlay_family: rust_address, other_family: other_rust}
        preference_remote = {args.underlay_family: stock_address, other_family: other_stock}
        for node, settings in ((rust, {
            "defaultBondingPolicy": "dual-stack", "policies": ip_preference_profiles(64),
        }), (stock, {})):
            (node.home / "local.conf").write_text(json.dumps({"settings": {
                "allowSecondaryPort": False, "portMappingEnabled": False, **settings,
            }}), encoding="utf-8")
    backup_base = "fd18:195::" if args.underlay_family == 6 else "192.168.195."
    bond_paths = {"node-rust": stock_address, "backup-rust": f"{backup_base}3"}
    if (args.bonding or args.bonding_custom or args.bonding_reload
        or args.bonding_policy or args.bonding_quality or args.bonding_loss):
        ip("link", "add", "backup", "type", "bridge")
        ip("link", "set", "backup", "up")
        rust_namespace.attach("backup", f"{backup_base}2", "backup")
        stock_namespace.attach("backup", bond_paths["backup-rust"], "backup")
    if args.bonding or args.bonding_policy:
        (rust.home / "local.conf").write_text(json.dumps({"settings": {
            "allowSecondaryPort": False,
            "portMappingEnabled": False,
            "defaultBondingPolicy": args.bonding_policy or "active-backup",
        }}), encoding="utf-8")
    if args.bonding_quality or args.bonding_loss:
        install_bond_quality_profile(rust, stock, loss=args.bonding_loss)
    if args.bonding_custom or args.bonding_reload:
        other_underlay = f"{base}4"
        other_paths = {"node-rust": other_underlay, "backup-rust": f"{backup_base}4"}
        other_namespace = NetworkNamespace(cleanup, "other", other_underlay)
        other_namespace.attach("backup", other_paths["backup-rust"], "backup")
        other = Node(directory / "other", stock_cli, other_namespace.prefix)
        nodes.append(other)
        ip("link", "add", "unused", "type", "bridge")
        ip("link", "set", "unused", "up")
        unused_base = "fd18:196::" if args.underlay_family == 6 else "192.168.196."
        rust_namespace.attach("unused", f"{unused_base}2", "unused")
        stock_namespace.attach("unused", f"{unused_base}3", "unused")

    if args.planet_updates:
        test_planet_updates(directory, args, cleanup, args.rusttier_idtool or idtool, root, rust, stock,
                            (root_address, rust_address, stock_address))
        return
    moon_id = install_moon(directory, args.rusttier_idtool or idtool, root,
                           (node for node in nodes if node is not root), root_address, additional_addresses)
    if args.stock_moon_seed:
        stock.start(cleanup, args.upstream)
        until("stock ZeroTier to load the initial signed Moon", lambda: stock.request("listmoons"))
        test_stock_import_from_rusttier_moon(directory, args, cleanup, root, stock, moon_id, root_address)
        return
    if args.nat_rendezvous:
        test_nat_rendezvous(args, cleanup, root, rust, stock, moon_id, root_address,
                            (rust_address, stock_address), (rust_namespace, stock_namespace))
        return
    if args.sso_controller:
        test_sso_challenges(args, cleanup, root, rust, stock, moon_id, root_address)
        return
    if args.private_controller:
        test_private_network(args, cleanup, root, rust, stock, moon_id, root_address, stock_address)
        return
    if args.managed_route_updates:
        test_managed_route_updates(args, cleanup, root, rust, stock, stock_namespace, moon_id, root_address)
        return
    if args.dns_controller:
        test_managed_dns(args, cleanup, root, rust, stock, moon_id, root_address)
        return
    if args.bridge_controller:
        test_ethernet_bridge(args, cleanup, root, rust, stock, moon_id, root_address)
        return
    if args.oidc_controller:
        test_oidc_login(directory, args, cleanup, root, rust, moon_id, root_address)
        return
    if args.ip_port_controller:
        test_ip_port_configuration(args, cleanup, root, rust, stock, moon_id, root_address, rust_address)
        return
    if args.path_policy or args.bonding_custom or args.bonding_reload:
        public = stock.home / "identity.public"
        secret = stock.home / "identity.secret"
        run(idtool, "generate", secret, public)
        secret.chmod(0o600)
        stock_id = public.read_text(encoding="ascii").split(":", 1)[0]
        if args.bonding_custom or args.bonding_reload:
            install_bond_profiles(rust, stock_id, args.underlay_family, reload=args.bonding_reload)
    cached_network = (
        install_cached_network(idtool, root, rust, stock, exit_routes=args.exit_node and not args.ip_port)
        if args.exit_node or args.ip_port else None
    )
    root.start(cleanup, args.upstream)
    stock.start(cleanup, args.upstream)
    if args.daemon_user:
        test_daemon_user(args, cleanup, directory, rust, stock, root, moon_id)
        return
    if other:
        other.start(cleanup, args.upstream)
    if args.tcp_relay:
        test_tcp_fallback(directory, args, cleanup, rust, stock, root, moon_id, rust_namespace)
        return
    if args.port_mapping:
        test_port_mapping(args, cleanup, rust, stock, root, moon_id, root_address)
        return
    if args.ip_port:
        test_ip_port(args, cleanup, rust, stock, root, cached_network, stock_namespace, rust_address)
        return
    if args.path_policy:
        test_path_policy(args, cleanup, rust, stock, root, moon_id, base, stock_id)
        return
    if args.state_migration:
        test_state_migration(args, cleanup, root, rust, stock, stock_cli, moon_id)
        return
    cpus = ()
    if args.multicore:
        available = sorted(os.sched_getaffinity(0))
        if len(available) < 3:
            raise RuntimeError("--multicore requires at least three available CPUs")
        cpus = available[-3:]
        (rust.home / "local.conf").write_text(json.dumps({"settings": {
            "multicoreEnabled": True, "concurrency": "2", "cpuPinningEnabled": True,
        }}), encoding="utf-8")
    if args.underlay_reconnect:
        # Exercise zero-interface startup before hot-plugging the physical underlay.
        run(*rust.prefix, "ip", "link", "del", "node-rust")
    rust.start(cleanup, args.rusttier_one, cpus=cpus)
    info = {node: until(f"{node.home.name} management API", lambda: node.request("info"))
            for node in nodes}
    if args.underlay_reconnect:
        if info[rust]["config"]["settings"]["listeningOn"]:
            raise RuntimeError(
                f"expected zero listening endpoints on zero-interface startup: {info[rust]['config']['settings']['listeningOn']!r}"
            )
        rust_namespace.attach("underlay", rust_address)
        until("underlay endpoint after hot-plugging initial interface",
              lambda: rust.request("info")["config"]["settings"]["listeningOn"], seconds=5)
        print("Zero-interface startup recovered cleanly when the initial interface appeared", flush=True)
    if any(status["version"] != UPSTREAM_VERSION for status in info.values()):
        raise RuntimeError(f"all protocol cores must report {UPSTREAM_VERSION}")
    if info[root]["address"] != moon_id:
        raise RuntimeError("the root is not using the identity in the signed Moon")
    for node in (rust, stock):
        until(f"{node.home.name} path to Moon", lambda: preferred_path(node, moon_id))
    print("Both clients reached the isolated Moon", flush=True)

    if args.adhoc:
        test_adhoc_network(rust, stock)
        return

    # The pinned core assigns IPv4 and 6plane addresses without a controller.
    network = f"ff0a{moon_id}01"
    root.join(network)
    ports = {node: node.join(network) for node in (rust, stock)}
    if args.multicore:
        test_multicore(rust, ports[rust], cpus)
    addresses = {node: overlay_addresses(port) for node, port in ports.items()}
    for version in (4, 6):
        until(f"IPv{version} Rust to upstream", lambda: ping(rust, addresses[stock][version]))
        until(f"IPv{version} upstream to Rust", lambda: ping(stock, addresses[rust][version]))
    if args.diagnostics:
        test_diagnostics(directory, rust, stock, stock_cli, info, network, ports[rust], rust_address)
        return
    if args.cli_compat:
        test_cli_compat(rust, stock, stock_cli, network, ports, info, moon_id)
        return
    if args.config_api:
        test_config_api(args, cleanup, rust, stock, info)
        for version in (4, 6):
            until(f"IPv{version} traffic after restart", lambda: ping(rust, addresses[stock][version]))
        return
    if args.local_reload:
        test_local_reload(rust, stock, info[stock]["address"], rust_address,
                          reload_alias, stock_address, addresses[stock][args.underlay_family])
        return
    if args.underlay_reconnect:
        test_underlay_reconnect(rust, stock, rust_namespace, info[stock]["address"],
                                rust_address, stock_address, addresses[stock])
        return
    if args.metrics:
        test_metrics(args, cleanup, root, rust, stock, info, network, addresses)
        return
    if args.physical_paths:
        test_physical_paths(rust, stock, info, addresses, rust_address, stock_address, args.underlay_family)
        return
    if args.bonding:
        test_bonding(rust, stock, stock_cli, info[stock]["address"], addresses[rust], addresses[stock],
                     bond_paths, args.underlay_family)
        return
    if args.bonding_policy:
        test_bond_policy(rust, stock, info[stock]["address"], addresses[stock][4], args.bonding_policy,
                         bond_paths, args.underlay_family)
        return
    if args.bonding_ip_preference:
        test_bond_ip_preference(rust, stock, info, addresses[stock],
                                preference_local, preference_remote)
        return
    if args.bonding_quality or args.bonding_loss:
        test_bond_quality(rust, stock, info[stock]["address"], addresses[stock][args.underlay_family],
                          bond_paths, rust_address, loss=args.bonding_loss)
        return
    if args.bonding_reload:
        test_bond_reload(rust, stock, other, info, addresses[stock], network,
                         bond_paths, other_underlay, args.underlay_family)
        return
    if other:
        test_custom_bonding(rust, stock, other, info, addresses, network,
                            bond_paths, other_paths, args.underlay_family)
        return
    until("Rust direct path", lambda: (preferred_path(rust, info[stock]["address"]) or "").startswith(f"{stock_address}/"))
    until("upstream direct path", lambda: (preferred_path(stock, info[rust]["address"]) or "").startswith(f"{rust_address}/"))
    tcp_round_trip(rust, stock, addresses[stock][4])
    tcp_round_trip(stock, rust, addresses[rust][6])
    rust_device = ports[rust]["portDeviceName"]
    exchange_multicast(rust, stock, rust_device, ports[stock]["portDeviceName"], addresses[rust], addresses[stock])
    print("The Rust and stock TAP devices exchanged IPv4 and IPv6 UDP multicast", flush=True)
    test_multicast_subscriptions(rust, stock, network, ports, addresses)
    assigned = set(addresses[rust].values())
    rust.command("set", network, "allowManaged=false")
    until("managed addresses removed", lambda: assigned.isdisjoint(interface_addresses(rust, rust_device)))
    run(*rust.command_for(stock_cli), "set", network, "allowManaged=true")
    until("managed addresses restored", lambda: assigned.issubset(interface_addresses(rust, rust_device)))
    if rust.command("get", network, "allowManaged").stdout != "1\n":
        raise RuntimeError("the Rust and upstream CLIs disagree on network settings")
    until("IPv4 connectivity restored", lambda: ping(rust, addresses[stock][4]))
    for node, port in ports.items():
        node.command("leave", network)
        until(f"{node.home.name} TAP cleanup", lambda: run(
            *node.prefix, "ip", "link", "show", "dev", port["portDeviceName"], check=False,
        ).returncode != 0)
    if args.multicore and tap_queue_count(rust, rust_device) != 0:
        raise RuntimeError("leaving the network kept a TAP queue open")
    print(f"RustTierOne and ZeroTier One {UPSTREAM_VERSION} passed IPv4/IPv6 overlay traffic over an IPv{args.underlay_family} underlay, policy changes, and TAP cleanup")
    if cached_network is not None:
        test_exit_node(cleanup, rust, stock, stock_namespace, cached_network)
    test_moon_management(directory, rust, stock, stock_cli, moon_id)
    test_stock_import_from_rusttier_moon(directory, args, cleanup, root, stock, moon_id, root_address)
    if args.multicore:
        device = rust.join(network)["portDeviceName"]
        if tap_queue_count(rust, device) != 2:
            raise RuntimeError("rejoining the network did not restore both TAP queues")
        rust.process.terminate()
        if rust.process.wait(timeout=5) != 0:
            raise RuntimeError("the multicore daemon did not shut down cleanly")
        if run(*rust.prefix, "ip", "link", "show", "dev", device, check=False).returncode == 0:
            raise RuntimeError("daemon shutdown left its TAP device behind")
        print("Leaving and daemon shutdown released all TAP queues", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", type=Path, help="ZeroTier One 1.16.2 executable")
    parser.add_argument("--rusttier-one", "--rusttierd", default=Path("target/debug/rusttier-one"), type=Path)
    parser.add_argument("--rusttier-cli", "--rusttierctl", default=Path("target/debug/rusttier-cli"), type=Path)
    parser.add_argument("--rusttier-idtool", type=Path, help="generate both the Moon identity and signed world with this utility")
    parser.add_argument("--underlay-family", type=int, choices=(4, 6), default=4)
    parser.add_argument("--peer-network-ips-only", action="store_true",
                        help="check certified peer addresses and pause cleanup with --private-controller")
    parser.add_argument("--peer-speed-test", action="store_true",
                        help="use two RustTier clients with --private-controller for bidirectional speed tests")
    parser.add_argument("--exit-node", action="store_true", help="also test IPv4 and IPv6 forwarding through the upstream client")
    parser.add_argument("--relay-resume", action="store_true",
                        help="pause the daemon to test the post-resume UDP grace with --tcp-relay")
    parser.add_argument("--host-addresses", action="store_true",
                        help="use addresses chosen by the external TUN host with --ip-port")
    parser.add_argument("--ip-port-offload", action="store_true",
                        help="exercise Linux virtio-net framing and segmentation with --ip-port")
    parser.add_argument("--ip-port-controller", type=Path,
                        help="test signed live address and MTU changes with the isolated controller fixture")
    scenario = parser.add_mutually_exclusive_group()
    scenario.add_argument("--stock-moon-seed", action="store_true",
                          help="fetch a standard signed Moon with stock ZeroTier from a RustTier root with TCP enabled")
    scenario.add_argument("--moon-endpoints", action="store_true",
                          help="test RustTier Moon TCP, UDP preference, and peer display names")
    scenario.add_argument("--tcp-relay", type=Path, help="test forced and automatic fallback using an upstream tcp-proxy executable")
    scenario.add_argument("--port-mapping", choices=("nat-pmp", "upnp", "upnp-permanent"),
                          help="test a port mapping protocol and direct packet delivery")
    scenario.add_argument("--nat-rendezvous", action="store_true",
                          help="test Moon introductions and direct paths across two independent NAT gateways")
    scenario.add_argument("--ip-port", type=Path, help="test the caller-owned L3 TUN example")
    scenario.add_argument("--path-policy", action="store_true", help="test physical path filtering and peer hints")
    scenario.add_argument("--physical-paths", action="store_true",
                          help="test trustedpaths, per-prefix MTUs and bidirectional compatibility")
    scenario.add_argument("--managed-scope", action="store_true",
                          help="compare managed IP and route scopes against the original client")
    scenario.add_argument("--diagnostics", action="store_true",
                          help="test both CLIs' diagnostic exports against the daemons")
    scenario.add_argument("--multicore", action="store_true",
                          help="test parallel Linux TAP queues and CPU pinning")
    scenario.add_argument("--state-migration", action="store_true",
                          help="reuse a stock state directory and check legacy TAP names")
    scenario.add_argument("--daemon-lifecycle", action="store_true",
                          help="test background readiness, PID files, and exclusive state ownership")
    scenario.add_argument("--daemon-user", metavar="ACCOUNT",
                          help="test a non-root Rust daemon, retained capabilities, and state across restarts")
    scenario.add_argument("--cli-compat", action="store_true",
                          help="compare text output, address queries, and network settings against both daemons")
    scenario.add_argument("--adhoc", action="store_true",
                          help="verify IPv6-only ad-hoc addressing and TCP port boundaries")
    scenario.add_argument("--planet-updates", action="store_true",
                          help="verify the trust chain and persistence of a private Planet")
    scenario.add_argument("--config-api", action="store_true",
                          help="test loopback health and persistent configuration against both daemons")
    scenario.add_argument("--local-reload", action="store_true",
                          help="reload underlay policies, path MTUs, and metrics without restarting")
    scenario.add_argument("--underlay-reconnect", action="store_true",
                          help="recreate a physical interface and restore direct paths for an open TCP connection")
    scenario.add_argument("--underlay-addresses", action="store_true",
                          help="test IPv6 privacy address exclusion and late configured bindings")
    scenario.add_argument("--secondary-recovery", action="store_true",
                          help="compare automatic secondary UDP port changes after resuming offline clients")
    scenario.add_argument("--management-api", action="store_true",
                          help="test loopback listeners and management source CIDRs against both daemons")
    scenario.add_argument("--web-app", action="store_true",
                          help="test opt-in app hosting against both daemons")
    scenario.add_argument("--metrics", action="store_true",
                          help="test Prometheus metric families, live counters and authentication")
    scenario.add_argument("--sso-controller", type=Path,
                          help="test wire-level SSO challenges with the isolated controller fixture")
    scenario.add_argument("--private-controller", type=Path,
                          help="test signed private membership, live flow rules, and reauthorization")
    scenario.add_argument("--managed-route-updates", type=Path,
                          help="test signed live changes to IPv4 and IPv6 managed routes")
    scenario.add_argument("--dns-controller", type=Path,
                          help="test signed live split DNS configuration against systemd-resolved")
    scenario.add_argument("--bridge-controller", type=Path,
                          help="test authenticated Ethernet bridging to a separate Linux LAN")
    scenario.add_argument("--sso-template", action="store_true",
                          help="compare SSO callback templates with the SSO-enabled upstream package")
    scenario.add_argument("--oidc-controller", type=Path,
                          help="test complete PKCE login and token refresh with an isolated OIDC provider")
    scenario.add_argument("--bonding", action="store_true", help="test active-backup failover over two physical links")
    scenario.add_argument("--bonding-custom", action="store_true",
                          help="test named default and per-peer policies with configured interfaces")
    scenario.add_argument("--bonding-reload", action="store_true",
                          help="change live bond policies while carrying an established TCP connection")
    scenario.add_argument("--bonding-policy", choices=BOND_POLICY_CASES,
                          help="check the selected policy's wire traffic on both physical links")
    scenario.add_argument("--bonding-ip-preference", action="store_true",
                          help="test address family preference, failover, and failback on a dual-stack link")
    scenario.add_argument("--bonding-quality", action="store_true",
                          help="check balance-aware flow migration when one link develops latency")
    scenario.add_argument("--bonding-loss", action="store_true",
                          help="check balance-aware flow migration when one link develops packet loss")
    parser.add_argument("--isolated", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.moon_endpoints:
        if not args.rusttier_idtool or args.exit_node:
            parser.error("--moon-endpoints requires --rusttier-idtool and runs separately from --exit-node")
    elif not args.upstream:
        parser.error("--upstream is required unless testing --moon-endpoints")
    if args.relay_resume and not args.tcp_relay:
        parser.error("--relay-resume requires --tcp-relay")
    if args.host_addresses and not args.ip_port:
        parser.error("--host-addresses requires --ip-port")
    if args.ip_port_offload and not args.ip_port:
        parser.error("--ip-port-offload requires --ip-port")
    if args.ip_port_controller and (not args.ip_port or args.exit_node):
        parser.error("--ip-port-controller requires --ip-port without --exit-node")
    if (args.tcp_relay or args.port_mapping or args.nat_rendezvous) and (
        args.underlay_family != 4 or args.exit_node
    ):
        parser.error("relay, NAT, and port mapping require an IPv4 underlay and run separately")
    if (args.bonding or args.bonding_policy or args.bonding_ip_preference
        or args.bonding_quality or args.bonding_loss or args.bonding_custom or args.bonding_reload) and args.exit_node:
        parser.error("bonding scenarios run separately from --exit-node")
    if args.path_policy and args.exit_node:
        parser.error("--path-policy runs a separate test")
    if args.diagnostics and args.exit_node:
        parser.error("--diagnostics runs a separate test")
    if args.state_migration and args.exit_node:
        parser.error("--state-migration runs a separate test")
    if args.daemon_lifecycle and args.exit_node:
        parser.error("--daemon-lifecycle runs a separate test")
    if args.daemon_user and args.exit_node:
        parser.error("--daemon-user runs a separate test")
    if args.cli_compat and args.exit_node:
        parser.error("--cli-compat runs a separate test")
    if args.adhoc and args.exit_node:
        parser.error("--adhoc runs a separate test")
    if args.planet_updates and args.exit_node:
        parser.error("--planet-updates runs a separate test")
    if args.config_api and args.exit_node:
        parser.error("--config-api runs a separate test")
    if args.local_reload and args.exit_node:
        parser.error("--local-reload runs a separate test")
    if args.underlay_reconnect and args.exit_node:
        parser.error("--underlay-reconnect runs a separate test")
    if args.underlay_addresses and (args.underlay_family != 6 or args.exit_node):
        parser.error("--underlay-addresses requires an IPv6 underlay and runs separately")
    if args.secondary_recovery and (args.underlay_family != 4 or args.exit_node):
        parser.error("--secondary-recovery requires an IPv4 underlay and runs separately")
    if args.management_api and args.exit_node:
        parser.error("--management-api runs a separate test")
    if args.web_app and args.exit_node:
        parser.error("--web-app runs a separate test")
    if args.metrics and args.exit_node:
        parser.error("--metrics runs a separate test")
    if args.physical_paths and args.exit_node:
        parser.error("--physical-paths runs a separate test")
    if args.managed_scope and args.exit_node:
        parser.error("--managed-scope runs a separate test")
    if args.sso_controller and args.exit_node:
        parser.error("--sso-controller runs a separate test")
    if args.private_controller and args.exit_node:
        parser.error("--private-controller runs a separate test")
    if args.peer_network_ips_only and not args.private_controller:
        parser.error("--peer-network-ips-only requires --private-controller")
    if args.peer_speed_test and (not args.private_controller or not args.rusttier_idtool or args.peer_network_ips_only):
        parser.error("--peer-speed-test requires --private-controller and --rusttier-idtool and runs separately from --peer-network-ips-only")
    if args.managed_route_updates and args.exit_node:
        parser.error("--managed-route-updates runs a separate test")
    if args.dns_controller and args.exit_node:
        parser.error("--dns-controller runs a separate test")
    if args.bridge_controller and args.exit_node:
        parser.error("--bridge-controller runs a separate test")
    if args.sso_template and args.exit_node:
        parser.error("--sso-template runs a separate test")
    if args.oidc_controller and args.exit_node:
        parser.error("--oidc-controller runs a separate test")
    if not args.isolated:
        isolation = ["-Urn"]
        if args.peer_speed_test:
            isolation.extend(("--mount", "--propagation", "private"))
        if args.daemon_user or args.dns_controller:
            isolation = ["--net"]
            if os.geteuid() != 0:
                caller = pwd.getpwuid(os.getuid()).pw_name
                isolation.append("--map-root-user")
                for kind, option in (([], "--map-users"), (["-g"], "--map-groups")):
                    _, _, first, count = run("getsubids", *kind, caller).stdout.splitlines()[0].split()
                    isolation.append(f"{option}=1:{first}:{count}")
        return subprocess.call(["unshare", *isolation, sys.executable, __file__, "--isolated", *sys.argv[1:]])

    if args.upstream:
        args.upstream = args.upstream.resolve(strict=True)
    args.rusttier_one = args.rusttier_one.resolve(strict=True)
    args.rusttier_cli = args.rusttier_cli.resolve(strict=True)
    if args.rusttier_idtool:
        args.rusttier_idtool = args.rusttier_idtool.resolve(strict=True)
    if args.tcp_relay:
        args.tcp_relay = args.tcp_relay.resolve(strict=True)
    if args.ip_port:
        args.ip_port = args.ip_port.resolve(strict=True)
    if args.ip_port_controller:
        args.ip_port_controller = args.ip_port_controller.resolve(strict=True)
    if args.sso_controller:
        args.sso_controller = args.sso_controller.resolve(strict=True)
    if args.private_controller:
        args.private_controller = args.private_controller.resolve(strict=True)
    if args.managed_route_updates:
        args.managed_route_updates = args.managed_route_updates.resolve(strict=True)
    if args.dns_controller:
        args.dns_controller = args.dns_controller.resolve(strict=True)
    if args.bridge_controller:
        args.bridge_controller = args.bridge_controller.resolve(strict=True)
    if args.oidc_controller:
        args.oidc_controller = args.oidc_controller.resolve(strict=True)
    nodes = []
    with tempfile.TemporaryDirectory(prefix="rusttier-interop-") as directory:
        try:
            with ExitStack() as cleanup:
                test(Path(directory), args, cleanup, nodes)
        except Exception as error:
            if isinstance(error, subprocess.CalledProcessError) and error.stderr:
                print(error.stderr, file=sys.stderr, end="")
            for node in nodes:
                log = node.home / "daemon.log"
                if log.exists():
                    print(f"{node.home.name} daemon log:\n{log.read_text()}", file=sys.stderr)
            resolver_log = Path(directory) / "rust" / "resolver.log"
            if resolver_log.exists():
                print(f"Resolver fixture log:\n{resolver_log.read_text()}", file=sys.stderr)
            relay_log = Path(directory) / "relay.log"
            if relay_log.exists():
                print(f"TCP proxy log:\n{relay_log.read_text()}", file=sys.stderr)
            raise
    return 0


if __name__ == "__main__":
    sys.exit(main())
