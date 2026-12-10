"""A fake ChatGPT issuer on 127.0.0.1, and the browser steps of its sign-in.

It signs ID tokens with the crate's public test-only RSA key (tests/fixtures),
which authenticates nothing but this fake, and checks each request as the crate's
own fake does (src/tests.rs): PKCE, redirect URI, resource, issued client.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from cryptography.hazmat.primitives.serialization import load_der_private_key

FIXTURES = Path(__file__).resolve().parents[3] / "tests" / "fixtures"
SCOPE = "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct"
CLIENT = "issued-client"
EMAIL = "person@example.test"
MODELS = [
    {"slug": "preferred", "display_name": "Preferred model", "visibility": "list"},
    {"slug": "hidden", "visibility": "hide"},
    {"slug": "second", "display_name": "Second model", "visibility": "list"},
]


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _key() -> RSAPrivateKey:
    key = load_der_private_key((FIXTURES / "test-only-rsa.der").read_bytes(), None)
    assert isinstance(key, RSAPrivateKey)
    return key


@dataclass
class Wire:
    """What the fake answers, and what it saw."""

    scope: str = SCOPE
    expires_in: int = 3600
    bad_signature: bool = False
    models_status: int = 200
    models_body: bytes | None = None
    # From the latest authorization request, as the browser brought it there.
    nonce: str | None = None
    challenge: str | None = None
    redirect_uri: str | None = None
    issued: list[str] = field(default_factory=list)
    revocations: list[dict[str, str]] = field(default_factory=list)


class FakeIssuer:
    """The issuer, its API root at /v1, on a loopback port of its own."""

    def __init__(self) -> None:
        self.wire = Wire()
        self.key = _key()
        self.lock = threading.Lock()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _handler(self))
        self.origin = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def authorize(self, query: dict[str, str]) -> None:
        """The browser at the authorization endpoint: the fake learns the request."""
        with self.lock:
            self.wire.nonce = query["nonce"]
            self.wire.challenge = query["code_challenge"]
            self.wire.redirect_uri = query["redirect_uri"]

    def signed(self, claims: dict[str, Any]) -> str:
        header = {"alg": "RS256", "kid": "fixture", "typ": "JWT"}
        signing_input = f"{_b64(json.dumps(header).encode())}.{_b64(json.dumps(claims).encode())}"
        signature = self.key.sign(signing_input.encode(), padding.PKCS1v15(), hashes.SHA256())
        if self.wire.bad_signature:
            signature = bytes([signature[0] ^ 1]) + signature[1:]
        return f"{signing_input}.{_b64(signature)}"

    def grant(self, form: dict[str, str]) -> tuple[int, dict[str, Any]]:
        wire = self.wire
        if form.get("resource") != f"{self.origin}/v1":
            return 400, {"error": "invalid_target"}
        access = f"fixture-access-{len(wire.issued) + 1}"
        if form.get("grant_type") == "refresh_token":
            if form.get("refresh_token") != "fixture-refresh":
                return 400, {"error": "invalid_grant"}
            wire.issued.append(access)
            return 200, {
                "access_token": access,
                "token_type": "Bearer",
                "expires_in": wire.expires_in,
                "scope": wire.scope,
            }
        verifier = form.get("code_verifier", "")
        if (
            form.get("grant_type") != "authorization_code"
            or form.get("code") != "fixture-code"
            or _b64(hashlib.sha256(verifier.encode()).digest()) != wire.challenge
            or form.get("redirect_uri") != wire.redirect_uri
            or form.get("client_id") in (None, "dynamic_agent_client")
        ):
            return 400, {"error": "invalid_request"}
        now = int(time.time())
        claims = {
            "iss": self.origin,
            "sub": "account-one",
            "aud": form["client_id"],
            "iat": now,
            "exp": now + 3600,
            "nonce": wire.nonce,
            "email": EMAIL,
        }
        wire.issued.append(access)
        return 200, {
            "access_token": access,
            "refresh_token": "fixture-refresh",
            "id_token": self.signed(claims),
            "token_type": "Bearer",
            "expires_in": wire.expires_in,
            "scope": wire.scope,
        }


def _handler(issuer: FakeIssuer) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            pass

        def answer(self, status: int, body: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            origin = issuer.origin
            with issuer.lock:
                wire = issuer.wire
                if self.path == "/.well-known/openid-configuration":
                    discovery = {
                        "issuer": origin,
                        "authorization_endpoint": f"{origin}/authorize",
                        "token_endpoint": f"{origin}/token",
                        "jwks_uri": f"{origin}/jwks",
                        "revocation_endpoint": f"{origin}/revoke",
                    }
                    self.answer(200, json.dumps(discovery).encode())
                elif self.path == "/jwks":
                    self.answer(200, (FIXTURES / "jwks.json").read_bytes())
                elif self.path == "/v1/models":
                    bearer = self.headers.get("Authorization", "")
                    if not wire.issued or bearer != f"Bearer {wire.issued[-1]}":
                        self.answer(401, b"{}")
                    elif wire.models_body is not None:
                        self.answer(wire.models_status, wire.models_body)
                    else:
                        body = json.dumps({"models": MODELS}).encode()
                        self.answer(wire.models_status, body)
                else:
                    self.answer(404, b"{}")

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            form = dict(parse_qsl(self.rfile.read(length).decode()))
            with issuer.lock:
                if self.path == "/api/accounts/oauth/token":
                    status, body = issuer.grant(form)
                    self.answer(status, json.dumps(body).encode())
                elif self.path == "/revoke":
                    issuer.wire.revocations.append(form)
                    self.answer(200, b"")
                else:
                    self.answer(404, b"{}")

    return Handler


def get(url: str) -> tuple[int, str | None]:
    """One browser request without following redirects: its status and Location."""
    parts = urlsplit(url)
    assert parts.hostname is not None and parts.port is not None
    connection = http.client.HTTPConnection(parts.hostname, parts.port, timeout=5)
    try:
        target = parts.path + (f"?{parts.query}" if parts.query else "")
        connection.request("GET", target)
        response = connection.getresponse()
        response.read()
        return response.status, response.getheader("Location")
    finally:
        connection.close()


def open_sign_in(url: str) -> dict[str, str]:
    """The browser at SignIn.url: the authorization request it is sent to."""
    status, location = get(url)
    assert status == 302 and location is not None, status
    return dict(parse_qsl(urlsplit(location).query))


def callback(query: dict[str, str], **fields: str) -> str:
    """The callback URL the issuer sends the browser back to."""
    return f"{query['redirect_uri']}?{urlencode(fields)}"


def approved(query: dict[str, str]) -> str:
    """The callback of an approved authorization request."""
    return callback(query, state=query["state"], code="fixture-code", client_id=CLIENT)
