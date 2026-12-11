"""Opening a directory, listing accounts, and a sign-in's lifecycle up to its callback."""

from __future__ import annotations

import asyncio
import gc
import json
import os
from pathlib import Path
from urllib.parse import urlsplit

import pytest
import roomkit_auth
from fake_issuer import FakeIssuer, approved, callback, open_sign_in
from roomkit_auth import (
    AccountLimitError,
    ChatGpt,
    ConfigurationError,
    InvalidCallbackError,
    SignInCancelledError,
    SignInRequiredError,
    StorageError,
)


async def closes(url: str) -> bool:
    """Whether the listener behind url stops accepting within two seconds."""
    parts = urlsplit(url)
    assert parts.hostname == "127.0.0.1" and parts.port is not None
    deadline = asyncio.get_running_loop().time() + 2
    while asyncio.get_running_loop().time() < deadline:
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(parts.hostname, parts.port), timeout=0.1
            )
        except ConnectionRefusedError:
            return True
        except (ConnectionResetError, TimeoutError):
            # Shutdown can race a connect. Only a refused connection proves
            # the port is free, so give the listener another chance to close.
            pass
        else:
            writer.close()
            try:
                await writer.wait_closed()
            except ConnectionResetError:
                pass
        await asyncio.sleep(0.02)
    return False


def test_the_api_root_is_openais() -> None:
    assert roomkit_auth.CHATGPT_API_ROOT == "https://api.openai.com/v1"


def test_a_new_directory_is_private_and_holds_no_account(directory: Path) -> None:
    auth = ChatGpt(directory, "Example App")
    assert auth.accounts() == []
    assert directory.stat().st_mode & 0o777 == 0o700


def test_a_relative_directory_is_resolved_when_opened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    auth = ChatGpt("auth", "Example App")
    monkeypatch.chdir(tmp_path.parent)
    assert auth.accounts() == []
    assert (tmp_path / "auth").is_dir()


@pytest.mark.parametrize("name", ["", "x" * 101, "Example\nApp", "Tab\tApp"])
def test_an_invalid_application_name_is_refused(directory: Path, name: str) -> None:
    with pytest.raises(ConfigurationError):
        ChatGpt(directory, name)


def test_a_directory_open_to_others_is_refused(directory: Path) -> None:
    directory.mkdir(mode=0o755)
    os.chmod(directory, 0o755)
    with pytest.raises(StorageError):
        ChatGpt(directory, "Example App")


@pytest.mark.parametrize("service", ["", "x" * 257, "Example\nApp"])
def test_an_invalid_keychain_service_is_refused_before_the_keychain(
    directory: Path, service: str
) -> None:
    with pytest.raises(ConfigurationError):
        ChatGpt(directory, "Example App", keychain=service)


@pytest.mark.skipif(
    os.environ.get("ROOMKIT_AUTH_REAL_KEYCHAIN") != "1",
    reason="touches the system keychain: set ROOMKIT_AUTH_REAL_KEYCHAIN=1",
)
def test_the_system_keychain_opens_and_keeps_nothing_on_disk(directory: Path) -> None:
    auth = ChatGpt(directory, "Example App", keychain="roomkit-auth python test")
    assert auth.accounts() == []
    assert not (directory / "accounts.json").exists()


def test_only_a_loopback_fake_issuer_is_taken(directory: Path) -> None:
    with pytest.raises(ConfigurationError):
        ChatGpt._replaying(directory, "Example App", "https://auth.openai.com")


def test_arguments_of_the_wrong_type_are_refused(directory: Path) -> None:
    with pytest.raises(TypeError):
        ChatGpt(directory, 42)  # type: ignore[arg-type]


async def test_a_sign_in_listens_on_a_local_url_and_cancel_frees_it(
    auth: ChatGpt, issuer: FakeIssuer
) -> None:
    sign_in = await auth.sign_in()
    parts = urlsplit(sign_in.url)
    assert (parts.scheme, parts.hostname) == ("http", "127.0.0.1")
    assert parts.path.startswith("/start/")
    # The remote link goes to the issuer's authorization endpoint, without hints.
    assert sign_in.remote_url.startswith(f"{issuer.origin}/api/accounts/authorize?")
    query = open_sign_in(sign_in.url)
    assert query["client_id"] == "dynamic_agent_client"
    assert query["agent_name_hint"] == "Example App"
    assert urlsplit(query["redirect_uri"]).netloc == parts.netloc
    # The URLs stay out of the representation.
    assert "127.0.0.1" not in repr(sign_in)
    sign_in.cancel()
    assert await closes(sign_in.url)
    with pytest.raises(SignInCancelledError):
        await sign_in.wait()
    with pytest.raises(SignInCancelledError):
        sign_in.submit_callback(approved(query))


async def test_dropping_a_sign_in_frees_its_listener(auth: ChatGpt) -> None:
    sign_in = await auth.sign_in()
    url = sign_in.url
    open_sign_in(url)
    del sign_in
    gc.collect()
    assert await closes(url)


async def test_cancelling_the_task_that_waits_cancels_the_sign_in(auth: ChatGpt) -> None:
    sign_in = await auth.sign_in()
    query = open_sign_in(sign_in.url)
    waiting = asyncio.create_task(sign_in.wait())
    await asyncio.sleep(0.05)
    waiting.cancel()
    with pytest.raises(asyncio.CancelledError):
        await waiting
    assert await closes(sign_in.url)
    with pytest.raises(SignInCancelledError):
        sign_in.submit_callback(approved(query))
    with pytest.raises(SignInCancelledError):
        await sign_in.wait()


async def test_cancel_ends_a_pending_wait(auth: ChatGpt) -> None:
    sign_in = await auth.sign_in()
    waiting = asyncio.create_task(sign_in.wait())
    await asyncio.sleep(0.05)
    sign_in.cancel()
    with pytest.raises(SignInCancelledError):
        await asyncio.wait_for(waiting, 5)
    assert await closes(sign_in.url)


async def test_a_wait_timed_out_by_asyncio_cancels_the_sign_in(auth: ChatGpt) -> None:
    sign_in = await auth.sign_in()
    with pytest.raises(TimeoutError):
        await asyncio.wait_for(sign_in.wait(), 0.05)
    assert await closes(sign_in.url)


async def test_a_malformed_callback_is_refused_and_leaves_the_attempt_open(
    auth: ChatGpt, issuer: FakeIssuer
) -> None:
    sign_in = await auth.sign_in()
    query = dict(open_sign_in(sign_in.url))
    issuer.authorize(query)
    for pasted in [
        "not a url",
        "",
        "https://example.test/auth/callback?code=x",
        callback(query, state="wrong", code="fixture-code"),
        callback(query, state=query["state"]),
        approved(query) + "#fragment",
        approved(query) + "\n" + approved(query),
    ]:
        with pytest.raises(InvalidCallbackError):
            sign_in.submit_callback(pasted)
    sign_in.submit_callback(approved(query))
    # One submission per attempt.
    with pytest.raises(SignInCancelledError):
        sign_in.submit_callback(approved(query))
    account = await sign_in.wait()
    assert account.connected and account.plan_usage


async def test_a_sign_in_is_awaited_once(auth: ChatGpt, issuer: FakeIssuer) -> None:
    sign_in = await auth.sign_in()
    query = open_sign_in(sign_in.url)
    issuer.authorize(query)
    sign_in.submit_callback(approved(query))
    await sign_in.wait()
    with pytest.raises(RuntimeError, match="already awaited"):
        await sign_in.wait()


async def test_signing_in_to_an_unknown_account_asks_for_a_new_sign_in(auth: ChatGpt) -> None:
    with pytest.raises(SignInRequiredError):
        await auth.sign_in("no-such-account")
    with pytest.raises(SignInRequiredError):
        await auth.access_token("no-such-account")
    with pytest.raises(SignInRequiredError):
        await auth.sign_out("no-such-account")


async def test_a_full_directory_refuses_a_new_account(auth: ChatGpt, directory: Path) -> None:
    accounts = {
        f"account-{n}": {
            "id": f"account-{n}",
            "client_id": f"client-{n}",
            "issuer": "https://auth.openai.com",
            "subject": f"subject-{n}",
            "email": None,
            "revision": "revision",
            "tokens": None,
        }
        for n in range(64)
    }
    store = directory / "accounts.json"
    store.write_text(
        '{"version":1,"host":"urn:uuid:00000000-0000-4000-8000-000000000000","accounts":'
        + json.dumps(accounts)
        + "}"
    )
    os.chmod(store, 0o600)
    assert len(auth.accounts()) == 64
    with pytest.raises(AccountLimitError):
        await auth.sign_in()
