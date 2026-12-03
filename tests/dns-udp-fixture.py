#!/usr/bin/env python3
"""Serve and query one DNS record over an isolated overlay TAP."""

import errno
import itertools
import select
import socket
import struct
import subprocess
import sys
import time


ROUTE_ERRORS = {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EADDRNOTAVAIL}


def a_question(domain):
    labels = [label.encode("ascii") for label in domain.split(".")]
    return b"".join(bytes([len(label)]) + label for label in labels) + b"\x00\x00\x01\x00\x01"


def a_reply(transaction, question, answer):
    header = transaction + struct.pack("!5H", 0x8180, 1, 1, 0, 0)
    record = struct.pack("!HHHIH", 0xc00c, 1, 1, 0, 4) + socket.inet_aton(answer)
    return header + question + record


def report_route_error(operation, error, family, local, remote, device):
    print(f"{time.monotonic():.3f} {operation} {local} -> {remote} on {device}: {error}", file=sys.stderr)
    route = subprocess.run(
        ["ip", "-6" if family == socket.AF_INET6 else "-4", "-j", "route", "get", remote[0],
         "from", local[0], "oif", device],
        capture_output=True, text=True,
    )
    print(f"Route after socket error: {(route.stdout or route.stderr).strip()}", file=sys.stderr, flush=True)


def serve(udp, address, device, question, answer):
    udp.bind((address, 53))
    print("ready", flush=True)
    while True:
        packet, remote = udp.recvfrom(1232)
        received_question = packet[12:12 + len(question)]
        if received_question.lower() != question:
            continue
        try:
            udp.sendto(a_reply(packet[:2], received_question, answer), remote)
        except OSError as error:
            if error.errno not in ROUTE_ERRORS:
                raise
            report_route_error("DNS server reply failed", error, udp.family, udp.getsockname(), remote, device)


def exchange(udp, transaction, question, answer, timeout):
    udp.send(transaction + struct.pack("!5H", 0x0100, 1, 0, 0, 0) + question)
    expected = a_reply(transaction, question, answer)
    deadline = time.monotonic() + timeout
    while (remaining := deadline - time.monotonic()) > 0:
        udp.settimeout(remaining)
        reply = udp.recv(1232)
        # A delayed reply may belong to a probe that already timed out.
        if reply[:2] != transaction:
            continue
        if reply != expected:
            raise RuntimeError(f"unexpected DNS answer from {udp.getpeername()}")
        return
    raise TimeoutError("DNS response timed out")


def watch(udp, device, question, answer):
    exchange(udp, b"\x00\x00", question, answer, 2)
    print("ready", flush=True)
    replies = 0
    timeouts = 0
    socket_errors = 0
    for sequence in itertools.count(1):
        # The parent closes stdin after both peers apply the updated TAP MTU.
        if select.select([sys.stdin], [], [], 0.025)[0]:
            break
        try:
            exchange(udp, (sequence % 65536).to_bytes(2, "big"), question, answer, 0.25)
            replies += 1
        except TimeoutError:
            timeouts += 1
        except OSError as error:
            if error.errno not in ROUTE_ERRORS:
                raise
            socket_errors += 1
            report_route_error("DNS client socket failed", error, udp.family, udp.getsockname(),
                               udp.getpeername(), device)
    print(f"IPv6 DNS probes during revision 2: {replies} replies, {timeouts} timeouts, "
          f"{socket_errors} client route errors", flush=True)


def main():
    mode, address, device, domain, answer = sys.argv[1:]
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    question = a_question(domain)
    with socket.socket(family, socket.SOCK_DGRAM) as udp:
        udp.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device.encode() + b"\x00")
        if mode == "serve":
            serve(udp, address, device, question, answer)
        else:
            udp.connect((address, 53))
            if mode == "query":
                exchange(udp, b"\x00\x00", question, answer, 2)
            elif mode == "watch":
                watch(udp, device, question, answer)
            else:
                raise ValueError(f"unknown DNS fixture mode {mode}")


if __name__ == "__main__":
    main()
