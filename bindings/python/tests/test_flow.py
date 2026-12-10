"""The whole account lifecycle against the fake issuer, through the Python API."""

from __future__ import annotations

import asyncio
import socket
import stat
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

import pytest
from fake_issuer import EMAIL, FakeIssuer, approved, callback, get, open_sign_in
from roomkit_auth import (
    Account,
    AuthError,
    ChatGpt,
    HttpError,
    IdentityError,
    Model,
    NetworkError,
    PlanUsageRequiredError,
    ProtocolError,
    SignInDeniedError,
    SignInRequiredError,
)


def mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


async def sign_in(auth: ChatGpt, issuer: FakeIssuer, account: str | None = None) -> Account:
    """Sign in as the browser would: open the URL, approve, follow the callback."""
    pending = await auth.sign_in(account)
    query = await asyncio.to_thread(open_sign_in, pending.url)
    issuer.authorize(query)
    status, _ = await asyncio.to_thread(get, approved(query))
    assert status == 200
    return await pending.wait()


async def test_sign_in_token_models_sign_out_and_removal(
    auth: ChatGpt, issuer: FakeIssuer, directory: Path
) -> None:
    account = await sign_in(auth, issuer)
    assert account.email == EMAIL
    assert account.connected and account.plan_usage
    assert auth.accounts() == [account]
    # Stored privately, in the crate's file.
    assert mode(directory / "accounts.json") == 0o600
    assert mode(directory) == 0o700

    token = await auth.access_token(account.id)
    assert token == issuer.wire.issued[-1]
    assert await auth.models(account.id) == [
        Model(id="preferred", name="Preferred model"),
        Model(id="second", name="Second model"),
    ]

    # Reopened, the directory still holds the account and its token.
    reopened = ChatGpt._replaying(directory, "Example App", issuer.origin)
    assert reopened.accounts() == [account]
    assert await reopened.access_token(account.id) == token

    assert await auth.sign_out(account.id) == "revoked"
    assert issuer.wire.revocations[-1]["token"] == "fixture-refresh"
    (signed_out,) = auth.accounts()
    assert signed_out.id == account.id and not signed_out.connected
    with pytest.raises(SignInRequiredError):
        await auth.access_token(account.id)

    # Signing in again to the saved account keeps its ID.
    again = await sign_in(auth, issuer, account.id)
    assert again.id == account.id and again.connected

    assert await auth.remove_account(account.id) == "revoked"
    assert auth.accounts() == []


async def test_a_token_about_to_expire_is_renewed(auth: ChatGpt, issuer: FakeIssuer) -> None:
    issuer.wire.expires_in = 30
    account = await sign_in(auth, issuer)
    first = issuer.wire.issued[-1]
    renewed = await auth.access_token(account.id)
    assert renewed != first
    assert renewed == issuer.wire.issued[-1]


async def test_a_sign_in_from_another_computer(auth: ChatGpt, issuer: FakeIssuer) -> None:
    pending = await auth.sign_in()
    # The other computer's browser opens the remote link, then lands on an
    # address it cannot reach, which the person pastes back.
    query = dict(parse_qsl(urlsplit(pending.remote_url).query))
    assert "login_hint" not in query and "id_token_hint" not in query
    issuer.authorize(query)
    pending.submit_callback(approved(query))
    account = await pending.wait()
    assert account.connected and account.email == EMAIL


async def test_an_account_without_plan_usage(auth: ChatGpt, issuer: FakeIssuer) -> None:
    issuer.wire.scope = "openid profile email offline_access"
    account = await sign_in(auth, issuer)
    assert account.connected and not account.plan_usage
    with pytest.raises(PlanUsageRequiredError):
        await auth.access_token(account.id)
    with pytest.raises(PlanUsageRequiredError):
        await auth.models(account.id)


async def test_a_declined_sign_in(auth: ChatGpt, issuer: FakeIssuer) -> None:
    pending = await auth.sign_in()
    query = await asyncio.to_thread(open_sign_in, pending.url)
    denied = callback(query, state=query["state"], error="access_denied")
    status, _ = await asyncio.to_thread(get, denied)
    assert status == 200
    with pytest.raises(SignInDeniedError):
        await pending.wait()


async def test_an_identity_that_fails_verification(auth: ChatGpt, issuer: FakeIssuer) -> None:
    issuer.wire.bad_signature = True
    with pytest.raises(IdentityError) as raised:
        await sign_in(auth, issuer)
    # The remedy is the same as for any account that must sign in again.
    assert isinstance(raised.value, SignInRequiredError)
    assert auth.accounts() == []


async def test_a_refusal_carries_its_http_status(auth: ChatGpt, issuer: FakeIssuer) -> None:
    account = await sign_in(auth, issuer)
    issuer.wire.models_status = 503
    with pytest.raises(HttpError) as raised:
        await auth.models(account.id)
    assert raised.value.status == 503
    assert str(raised.value) == "Authentication service returned HTTP 503"


async def test_an_unexpected_answer_is_a_protocol_error(auth: ChatGpt, issuer: FakeIssuer) -> None:
    account = await sign_in(auth, issuer)
    issuer.wire.models_body = b"<html>not json</html>"
    with pytest.raises(ProtocolError):
        await auth.models(account.id)


async def test_an_unreachable_service_is_a_network_error(directory: Path) -> None:
    with socket.socket() as unused:
        unused.bind(("127.0.0.1", 0))
        port = unused.getsockname()[1]
    auth = ChatGpt._replaying(directory, "Example App", f"http://127.0.0.1:{port}")
    with pytest.raises(NetworkError):
        await auth.sign_in()


async def test_no_token_reaches_an_error_message(auth: ChatGpt, issuer: FakeIssuer) -> None:
    issuer.wire.expires_in = 30
    account = await sign_in(auth, issuer)
    issuer.wire.models_status = 500
    with pytest.raises(AuthError) as raised:
        await auth.models(account.id)
    shown = [str(raised.value), repr(raised.value), *map(str, raised.value.args)]
    for token in [*issuer.wire.issued, "fixture-refresh"]:
        assert all(token not in text for text in shown)
