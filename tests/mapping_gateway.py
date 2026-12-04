"""Local NAT-PMP and UPnP IGD fixtures for the Linux namespace test."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import socket
import struct
import time
from threading import Event, Thread
from xml.etree import ElementTree


SERVICE = "urn:schemas-upnp-org:service:WANIPConnection:1"
MULTICAST = "239.255.255.250"
DEVICE = f"""<root><device><serviceList><service><serviceType>{SERVICE}</serviceType>
<SCPDURL>/schema</SCPDURL><controlURL>/control</controlURL>
</service></serviceList></device></root>"""
ACTIONS = {
    "AddPortMapping": (
        "NewRemoteHost", "NewExternalPort", "NewProtocol", "NewInternalPort", "NewInternalClient",
        "NewEnabled", "NewPortMappingDescription", "NewLeaseDuration",
    ),
    "DeletePortMapping": ("NewRemoteHost", "NewExternalPort", "NewProtocol"),
    "GetGenericPortMappingEntry": ("NewPortMappingIndex",),
    "GetExternalIPAddress": (),
}

def schema(specific_lookup):
    actions = dict(ACTIONS)
    if specific_lookup:
        actions["GetSpecificPortMappingEntry"] = ("NewRemoteHost", "NewExternalPort", "NewProtocol")
    return "<scpd><actionList>" + "".join(
        f"<action><name>{action}</name><argumentList>"
        + "".join(f"<argument><name>{arg}</name><direction>in</direction></argument>" for arg in args)
        + "</argumentList></action>"
        for action, args in actions.items()
    ) + "</actionList></scpd>"


def start(cleanup, protocol, internal, external, public_port, *, hold_renewals=None, commit_delays=(),
          mappings=None, slow_queries=None, queried=None, specific_lookup=False, stall_specific=None,
          pmp_lifetime=6, stop_grants=None, pmp_grants=None):
    requests = []
    if protocol == "nat-pmp":
        receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        receiver.bind((internal, 5351))

        def respond(message, source):
            if message == b"\0\0":
                receiver.sendto(struct.pack("!BBHI4s", 0, 128, 0, 42, socket.inet_aton(external)), source)
            elif len(message) == 12 and message[:4] == b"\0\1\0\0":
                local_port, suggested, lifetime = struct.unpack("!HHI", message[4:])
                requests.append((local_port, suggested, lifetime))
                if hold_renewals is not None and hold_renewals.is_set() and lifetime and suggested == public_port:
                    return
                if lifetime and stop_grants is not None and stop_grants.is_set():
                    return
                answer = struct.pack("!BBHIHHI", 0, 129, 0, 42, local_port,
                                     public_port if lifetime else 0, pmp_lifetime if lifetime else 0)
                if lifetime and pmp_grants is not None:
                    pmp_grants.append(time.monotonic())
                receiver.sendto(answer, source)
    else:
        if mappings is None:
            mappings = {}
        delays = iter(commit_delays)

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def reply(self, body, status=200):
                payload = body.encode()
                self.send_response(status)
                self.send_header("Content-Type", "text/xml")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                try:
                    self.wfile.write(payload)
                except (BrokenPipeError, ConnectionResetError):
                    pass  # The daemon can cancel a deliberately slow response.

            def do_GET(self):
                files = {"/device": DEVICE, "/schema": schema(specific_lookup)}
                if self.path in files:
                    self.reply(files[self.path])
                else:
                    self.send_error(404)

            def do_POST(self):
                action = self.headers["SOAPAction"].strip('"').rsplit("#", 1)[-1]
                data = self.rfile.read(int(self.headers["Content-Length"]))
                values = {node.tag: node.text for node in ElementTree.fromstring(data).iter()}
                if action == "GetExternalIPAddress":
                    response = f"<NewExternalIPAddress>{external}</NewExternalIPAddress>"
                elif action == "AddPortMapping" and values.get("NewProtocol") == "UDP":
                    lifetime = int(values["NewLeaseDuration"])
                    mapping = (values["NewInternalClient"], int(values["NewInternalPort"]),
                               int(values["NewExternalPort"]), lifetime)
                    if protocol == "upnp-permanent" and lifetime:
                        requests.append(mapping)
                        self.reply("<Envelope><Body><Fault><detail><UPnPError><errorCode>725</errorCode>"
                                   "<errorDescription>OnlyPermanentLeasesSupported</errorDescription>"
                                   "</UPnPError></detail></Fault></Body></Envelope>", 500)
                        return
                    if protocol == "upnp-permanent" and mapping[2] != public_port:
                        requests.append(mapping)
                        self.reply("<Envelope><Body><Fault><detail><UPnPError><errorCode>718</errorCode>"
                                   "<errorDescription>ConflictInMappingEntry</errorDescription>"
                                   "</UPnPError></detail></Fault></Body></Envelope>", 500)
                        return
                    withheld = protocol == "upnp-permanent" and hold_renewals is not None and hold_renewals.is_set()
                    if withheld:
                        requests.append(("pending", mapping[2]))
                        Event().wait(next(delays, 0))
                    mappings[int(values["NewExternalPort"])] = values
                    requests.append(mapping)
                    if withheld:
                        # Keep the committed mapping while the daemon waits for its response.
                        Event().wait(6)
                        return
                    response = ""
                elif action == "GetGenericPortMappingEntry":
                    index = int(values["NewPortMappingIndex"])
                    if slow_queries is not None and slow_queries.is_set():
                        Event().wait(0.2)
                    if queried is not None:
                        queried.set()
                    entries = list(mappings.values())
                    if index >= len(entries):
                        self.reply("<Envelope><Body><Fault><detail><UPnPError><errorCode>713</errorCode>"
                                   "<errorDescription>SpecifiedArrayIndexInvalid</errorDescription>"
                                   "</UPnPError></detail></Fault></Body></Envelope>", 500)
                        return
                    response = "".join(f"<{key}>{entries[index][key] or ''}</{key}>"
                                       for key in ACTIONS["AddPortMapping"])
                elif action == "GetSpecificPortMappingEntry" and specific_lookup:
                    port = int(values["NewExternalPort"])
                    requests.append(("lookup", port))
                    if stall_specific is not None and stall_specific.is_set():
                        Event().wait(1.5)
                        self.close_connection = True
                        return
                    if port not in mappings:
                        self.reply("<Envelope><Body><Fault><detail><UPnPError><errorCode>714</errorCode>"
                                   "<errorDescription>NoSuchEntryInArray</errorDescription>"
                                   "</UPnPError></detail></Fault></Body></Envelope>", 500)
                        return
                    response = "".join(f"<{key}>{mappings[port][key] or ''}</{key}>"
                                       for key in ACTIONS["AddPortMapping"][3:])
                elif action == "DeletePortMapping" and values.get("NewProtocol") == "UDP":
                    requests.append((None, None, int(values["NewExternalPort"]), 0))
                    mappings.pop(int(values["NewExternalPort"]), None)
                    response = ""
                else:
                    self.send_error(400)
                    return
                self.reply(f'<Envelope><Body><{action}Response>{response}</{action}Response></Body></Envelope>')

        http = ThreadingHTTPServer((internal, 0), Handler)
        thread = Thread(target=http.serve_forever, daemon=True)
        thread.start()
        cleanup.callback(http.server_close)
        cleanup.callback(http.shutdown)
        receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        receiver.bind(("", 1900))
        membership = socket.inet_aton(MULTICAST) + socket.inet_aton(internal)
        receiver.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, membership)
        # Send SSDP responses from the address hosting the HTTP descriptions.
        sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sender.bind((internal, 0))
        cleanup.callback(sender.close)

        def respond(message, source):
            if message.startswith(b"M-SEARCH "):
                reply = f"HTTP/1.1 200 OK\r\nLOCATION: http://{internal}:{http.server_port}/device\r\n\r\n"
                sender.sendto(reply.encode(), source)

    stopped = Event()

    def serve():
        receiver.settimeout(0.2)
        while not stopped.is_set():
            try:
                message, source = receiver.recvfrom(4096)
            except TimeoutError:
                continue
            respond(message, source)

    worker = Thread(target=serve, daemon=True)
    worker.start()

    def stop():
        stopped.set()
        worker.join(timeout=2)
        receiver.close()

    cleanup.callback(stop)
    return requests
