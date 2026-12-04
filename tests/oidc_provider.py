"""An isolated OIDC provider and network-authorization service for the interop test."""

import base64
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socket
import ssl
import subprocess
from threading import Thread
import time
from urllib.parse import parse_qs, urlencode, urlsplit


def encode(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def openssl(*args):
    return subprocess.run(["openssl", *args], check=True, capture_output=True, text=True).stdout


class Provider(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, directory, authorization, callback):
        self.address_family = socket.AF_INET6 if ":" in address else socket.AF_INET
        super().__init__((address, 0), Handler)
        host = f"[{address}]" if self.address_family == socket.AF_INET6 else address
        self.issuer = f"https://{host}:{self.server_port}"
        self.authorization = authorization
        self.callback = callback
        self.codes = {}
        self.first_expiry = None
        self.refreshed_expiry = None
        self.token_requests = []
        self.central_requests = []
        self.jwks_requests = 0
        self.jwks_requests_at_refresh = None
        self.jwks_outage = False
        self.stale_jwks = None
        self.publish_keys_at = None
        self.refresh_submissions = []
        self.request_times = []
        self.backoffs = []
        self.certificate = directory / "ca.pem"
        self.key = directory / "server.key"
        cert = directory / "server.pem"
        ca_key = directory / "ca.key"
        request = directory / "server.csr"
        extensions = directory / "server.ext"
        extensions.write_text(f"basicConstraints=critical,CA:FALSE\nsubjectAltName=IP:{address}\nextendedKeyUsage=serverAuth\n"
                              "authorityKeyIdentifier=keyid,issuer\nkeyUsage=critical,digitalSignature,keyEncipherment\n")
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=RustTier OIDC Test CA",
                "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                "-addext", "subjectKeyIdentifier=hash", "-keyout", ca_key, "-out", self.certificate)
        openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={address}", "-keyout", self.key, "-out", request)
        openssl("x509", "-req", "-in", request, "-CA", self.certificate, "-CAkey", ca_key, "-CAcreateserial",
                "-days", "1", "-extfile", extensions, "-out", cert)
        self.next_key = directory / "rotated-signing.key"
        openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", self.next_key)
        self.signing = self.signing_key(self.key, "fixture-key")
        self.first_login_key = self.signing_key(self.next_key, "first-login-key")
        self.rotated = self.signing_key(self.next_key, "rotated-key")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, self.key)
        self.socket = context.wrap_socket(self.socket, server_side=True)

    @staticmethod
    def signing_key(key, kid):
        modulus = openssl("rsa", "-in", key, "-modulus", "-noout").strip().split("=", 1)[1]
        return key, {"kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid,
                     "n": encode(bytes.fromhex(modulus)), "e": "AQAB"}

    def issue(self, nonce, expiry):
        claims = {"iss": self.issuer, "sub": "alice", "aud": "rusttier-test", "iat": int(time.time()), "exp": expiry,
                  "at_hash": encode(hashlib.sha256(b"fixture-access-token").digest()[:16])}
        if nonce is not None:
            claims["nonce"] = nonce
        key, jwk = self.signing
        head = encode(json.dumps({"alg": "RS256", "kid": jwk["kid"]}).encode())
        body = encode(json.dumps(claims).encode())
        message = f"{head}.{body}".encode()
        signature = subprocess.check_output(["openssl", "dgst", "-sha256", "-sign", key], input=message)
        return f"{head}.{body}.{encode(signature)}"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def send_json(self, status, body, *, retry=None):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        if retry is not None:
            name, delay = retry
            self.server.backoffs.append((name, time.monotonic(), delay))
            self.send_header("Retry-After", str(delay))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path)
        if path.path == "/.well-known/openid-configuration":
            base = self.server.issuer
            self.send_json(200, {"issuer": base, "authorization_endpoint": base + "/authorize",
                                 "token_endpoint": base + "/token", "jwks_uri": base + "/jwks",
                                 "response_types_supported": ["code"], "subject_types_supported": ["public"],
                                 "id_token_signing_alg_values_supported": ["RS256"],
                                 "token_endpoint_auth_methods_supported": ["none"]})
        elif path.path == "/jwks":
            self.server.request_times.append(("jwks", time.monotonic()))
            self.server.jwks_requests += 1
            if self.server.jwks_outage:
                self.server.jwks_outage = False
                self.send_json(429, {"error": "temporarily_unavailable"}, retry=("jwks", 1))
            elif self.server.publish_keys_at is not None and time.monotonic() < self.server.publish_keys_at:
                self.send_json(200, {"keys": [self.server.stale_jwks]})
            else:
                self.send_json(200, {"keys": [self.server.signing[1]]})
        elif path.path == "/authorize":
            fields = {key: value[0] for key, value in parse_qs(path.query).items()}
            expected = {"client_id": "rusttier-test", "response_type": "code", "nonce": "fixture-nonce",
                        "code_challenge_method": "S256", "redirect_uri": self.server.callback}
            if not all(fields.get(field) == value for field, value in expected.items()) or set(
                fields.get("scope", "").split()
            ) != {"openid", "profile", "email", "offline_access"} or not fields.get("state") or not fields.get("code_challenge"):
                self.send_json(400, {"error": "invalid_request"})
                return
            code = f"fixture-code-{len(self.server.codes)}"
            self.server.codes[code] = fields["code_challenge"]
            self.send_response(303)
            self.send_header("Location", self.server.callback + "?" + urlencode({"code": code, "state": fields["state"]}))
            self.end_headers()
        else:
            self.send_json(404, {})

    def do_POST(self):
        data = self.rfile.read(int(self.headers["Content-Length"])).decode()
        fields = {key: value[0] for key, value in parse_qs(data).items()}
        if self.path == "/token":
            self.token(fields)
        elif self.path == "/central":
            self.authorize(fields)
        else:
            self.send_json(404, {})

    def token(self, fields):
        grant = fields.get("grant_type")
        self.server.request_times.append((grant, time.monotonic()))
        bad_signature = False
        self.server.token_requests.append(grant)
        if fields.get("client_id") != "rusttier-test":
            self.send_json(400, {"error": "invalid_client"})
            return
        if grant == "authorization_code":
            code = fields.get("code", "")
            challenge = self.server.codes.get(code)
            verifier = fields.get("code_verifier", "").encode()
            if not challenge or challenge != encode(hashlib.sha256(verifier).digest()) or fields.get("redirect_uri") != self.server.callback:
                self.send_json(400, {"error": "invalid_grant"})
                return
            self.server.codes[code] = None
            nonce = "unrelated-nonce" if code == "fixture-code-0" else "fixture-nonce"
            bad_signature = code == "fixture-code-1"
            if code == "fixture-code-2":
                self.server.stale_jwks = self.server.signing[1]
                self.server.signing = self.server.first_login_key
                self.server.jwks_outage = True
                self.server.publish_keys_at = time.monotonic() + 1.1
            expiry = int(time.time()) + 18
            self.server.first_expiry = expiry
        elif (grant == "refresh_token" and fields.get("refresh_token") == "fixture-refresh-token"
              and self.server.refreshed_expiry is None):
            if self.server.token_requests.count("refresh_token") == 1:
                self.send_json(429, {"error": "temporarily_unavailable"}, retry=(grant, 6))
                return
            self.server.jwks_requests_at_refresh = self.server.jwks_requests
            self.server.stale_jwks = self.server.signing[1]
            self.server.signing = self.server.rotated
            self.server.jwks_outage = True
            self.server.publish_keys_at = time.monotonic() + 21
            nonce = None  # A compliant refreshed ID token may omit the nonce claim.
            expiry = int(time.time()) + 180
            self.server.refreshed_expiry = expiry
        else:
            self.send_json(400, {"error": "invalid_grant"})
            return
        token = self.server.issue(nonce, expiry)
        if bad_signature:
            content, signature = token.rsplit(".", 1)
            signature = ("B" if signature.startswith("A") else "A") + signature[1:]
            token = f"{content}.{signature}"
        self.send_json(200, {"token_type": "Bearer", "access_token": "fixture-access-token",
                             "refresh_token": "rotated-refresh-token" if grant == "refresh_token" else "fixture-refresh-token",
                             "id_token": token})

    def authorize(self, fields):
        state = fields.get("state")
        retry_name = f"central:{state}"
        self.server.request_times.append((retry_name, time.monotonic()))
        self.server.central_requests.append(state)
        if not fields.get("id_token") or (state != "fixture-state" and not (
            state == "refresh" and fields.get("extra_nonce") == "fixture-nonce"
        )):
            self.send_json(400, {"errorMessage": "invalid state"})
            return
        if state == "refresh":
            self.server.refresh_submissions.append(fields["id_token"])
            if len(self.server.refresh_submissions) == 1:
                self.send_json(503, {"errorMessage": "authorization temporarily unavailable"}, retry=(retry_name, 6))
                return
        elif self.server.central_requests.count("fixture-state") == 1:
            self.send_json(503, {"errorMessage": "authorization temporarily unavailable"}, retry=(retry_name, 1))
            return
        Path(self.server.authorization).touch()
        self.send_json(200, {})


def start(cleanup, address, directory, authorization, callback):
    provider = Provider(address, directory, authorization, callback)
    thread = Thread(target=provider.serve_forever, daemon=True)
    thread.start()
    cleanup.callback(provider.server_close)
    cleanup.callback(provider.shutdown)
    return provider
