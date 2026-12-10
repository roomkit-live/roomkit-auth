"""Sign in with ChatGPT for local asyncio applications.

The person approves the application in their browser; the application then gets
access tokens for OpenAI's Responses API that draw on their ChatGPT plan. The
Rust crate roomkit-auth does the work: registration, verified identity, private
storage, renewal and revocation.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Literal

from . import _native
from ._errors import (
    AccountLimitError,
    AuthError,
    BusyError,
    ConfigurationError,
    ForkedProcessError,
    HttpError,
    IdentityError,
    InvalidCallbackError,
    KeychainUnavailableError,
    NetworkError,
    PlanUsageRequiredError,
    ProtocolError,
    ServiceError,
    SignInCancelledError,
    SignInDeniedError,
    SignInRequiredError,
    SignInTimeoutError,
    StorageError,
)

__all__ = [
    "CHATGPT_API_ROOT",
    "Account",
    "AccountLimitError",
    "AuthError",
    "BusyError",
    "ChatGpt",
    "ConfigurationError",
    "ForkedProcessError",
    "HttpError",
    "IdentityError",
    "InvalidCallbackError",
    "KeychainUnavailableError",
    "Model",
    "NetworkError",
    "PlanUsageRequiredError",
    "ProtocolError",
    "ServiceError",
    "SignIn",
    "SignInCancelledError",
    "SignInDeniedError",
    "SignInRequiredError",
    "SignInTimeoutError",
    "SignOut",
    "StorageError",
]

CHATGPT_API_ROOT: str = _native.CHATGPT_API_ROOT
"""The trusted inference root. Send the tokens there and nowhere else."""

SignOut = Literal["revoked", "local_only"]
"""``"revoked"``: the service confirmed the revocation, or the account was already
disconnected. ``"local_only"``: the local credentials are gone but the service did not
confirm; the person can disconnect the application in their ChatGPT settings."""


@dataclass(frozen=True, slots=True)
class Account:
    """One registration: a verified ChatGPT login with the client ID issued for it.

    Save ``id`` to refer to the account; ``email`` is only a label, and several
    registrations of one login (one per workspace) can share it.
    """

    id: str
    email: str | None
    connected: bool
    """Whether credentials remain locally."""
    plan_usage: bool
    """Whether the grant authorizes requests on the person's ChatGPT plan."""


@dataclass(frozen=True, slots=True)
class Model:
    """A model the service lists for the account."""

    id: str
    """The slug to send in a model request."""
    name: str
    """The display name."""


class SignIn:
    """A pending browser sign-in, which expires after ten minutes.

    Open ``url`` in the person's browser, then await ``wait()``. Cancelling the task
    that awaits it, calling ``cancel()``, or dropping this object before ``wait()``
    cancels the sign-in and stops its local listener.
    """

    __slots__ = ("_native",)

    def __init__(self, native: _native._SignIn) -> None:
        self._native = native

    @property
    def url(self) -> str:
        """The local URL to open in the browser of this computer.

        It holds no token, but keep it out of logs: until the attempt ends, anyone who
        reads it can interfere with it.
        """
        return self._native.url

    @property
    def remote_url(self) -> str:
        """The authorization URL to open in a browser on another computer.

        It carries no identity hint. After consent, that browser goes to a 127.0.0.1
        address it cannot reach: pass that whole address to ``submit_callback()``.
        Keep it out of logs, like ``url``.
        """
        return self._native.remote_url

    def submit_callback(self, url: str) -> None:
        """Submit the callback URL copied from the other computer's address bar, once.

        Makes no request to the pasted URL; ``wait()`` then exchanges its code and
        verifies the identity. Keep it out of logs and conversation history.

        Raises:
            InvalidCallbackError: not this attempt's callback; the attempt stays open
                for a corrected URL.
            SignInCancelledError: already submitted, cancelled or expired.
        """
        self._native.submit_callback(url)

    def cancel(self) -> None:
        """Cancel the sign-in: its listener stops and a pending ``wait()`` raises
        ``SignInCancelledError``."""
        self._native.cancel()

    async def wait(self) -> Account:
        """Wait for consent, the verified identity and durable storage.

        An account that declined plan usage is still returned, with ``plan_usage``
        false. A sign-in is awaited once.
        """
        return Account(*await self._native.wait())

    def __repr__(self) -> str:
        # The URLs stay out of representations, and so out of logs.
        return "<roomkit_auth.SignIn>"


class ChatGpt:
    """The ChatGPT accounts of one private directory.

    Processes sharing the directory take turns renewing tokens through its lock.
    """

    __slots__ = ("_native",)

    def __init__(
        self,
        directory: str | os.PathLike[str],
        app_name: str,
        *,
        keychain: str | None = None,
    ) -> None:
        """Open the private directory, creating it with mode 0700 if it is missing.

        No network access. ``app_name`` is the application's actual name, which people
        see when they approve it. A relative ``directory`` is resolved now, against the
        current working directory.

        With ``keychain``, a service name (the application's), the tokens live in the
        system keychain (macOS Keychain, Windows Credential Manager, the Linux Secret
        Service) and the directory keeps only what is not secret and the lock. Opening
        probes the keychain and moves into it the tokens a file-mode directory still
        holds; these calls block, so open the manager at startup or off the event loop.

        Raises:
            StorageError: the directory is open to group or others, or cannot be made.
            ConfigurationError: the application name is empty, over 100 bytes or holds
                control characters, or the keychain service name is empty, over 256 bytes
                or holds control characters.
            KeychainUnavailableError: ``keychain`` was given and the system keychain
                cannot store an entry.
        """
        self._native = _native._ChatGpt(os.path.abspath(directory), app_name, keychain)

    @classmethod
    def _replaying(cls, directory: str | os.PathLike[str], app_name: str, origin: str) -> ChatGpt:
        """Test seam: every request sent to a fake issuer at a loopback ``origin``."""
        auth = cls.__new__(cls)
        auth._native = _native._ChatGpt._replaying(os.path.abspath(directory), app_name, origin)
        return auth

    def accounts(self) -> list[Account]:
        """The saved accounts, signed-out ones included. No network access, no token."""
        return [Account(*fields) for fields in self._native.accounts()]

    async def sign_in(self, account: str | None = None) -> SignIn:
        """Start a browser sign-in on a 127.0.0.1 listener.

        Pass a saved account's ID to sign in to it again, which keeps its registration
        and asks again for plan usage it lacks; ``None`` adds an account.

        Raises:
            SignInRequiredError: no saved account has this ID.
            AccountLimitError: ``None`` while the directory holds 64 accounts.
        """
        return SignIn(await self._native.sign_in(account))

    async def access_token(self, account: str) -> str:
        """A valid bearer token for ``CHATGPT_API_ROOT``, renewed when about to expire.

        Call it before each model request, tool rounds included. Send the token to
        ``CHATGPT_API_ROOT`` only, and never log it.

        Raises:
            SignInRequiredError: sign in again (``IdentityError`` included).
            PlanUsageRequiredError: plan usage is not granted.
        """
        return await self._native.access_token(account)

    async def models(self, account: str) -> list[Model]:
        """The models the service lists for this account, in its order."""
        return [Model(*fields) for fields in await self._native.models(account)]

    async def sign_out(self, account: str) -> SignOut:
        """Try to revoke the application's access, then clear the tokens in any case.

        The account stays saved for a later ``sign_in(account)``.
        """
        return await self._native.sign_out(account)

    async def remove_account(self, account: str) -> SignOut:
        """Revoke like ``sign_out()``, then delete everything stored for the account.

        A sign-in still pending for it ends in ``SignInCancelledError``.
        """
        return await self._native.remove_account(account)
