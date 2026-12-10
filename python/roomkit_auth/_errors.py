"""The exceptions roomkit-auth raises, one per kind of failure.

Every message is safe to show to the person: none holds a token, a URL or a
response of the service.
"""

from __future__ import annotations


class AuthError(Exception):
    """Base of every roomkit-auth failure."""


class SignInRequiredError(AuthError):
    """The account is signed out, its credentials no longer work, or it does not exist.

    Check ``accounts()``, then ``sign_in(account_id)``, or ``sign_in()`` for a new account.
    """


class IdentityError(SignInRequiredError):
    """The signed-in identity could not be verified. Sign in again."""


class PlanUsageRequiredError(AuthError):
    """The person did not grant ChatGPT plan usage, or a renewal no longer includes it.

    ``sign_in(account_id)`` asks for it again, if they choose to enable it.
    """


class SignInDeniedError(AuthError):
    """The person declined in the browser. Offer a new attempt."""


class SignInTimeoutError(AuthError):
    """The sign-in was not finished within ten minutes. Offer a new attempt."""


class SignInCancelledError(AuthError):
    """The sign-in was cancelled, or superseded.

    It was cancelled or its wait abandoned, or the account changed meanwhile: removed,
    signed out or renewed. A callback submitted twice is refused with it too.
    """


class InvalidCallbackError(AuthError):
    """The pasted URL is not this sign-in's callback. The attempt stays open."""


class ConfigurationError(AuthError):
    """The application name is empty, over 100 bytes or holds control characters, or the
    system setup is invalid."""


class StorageError(AuthError):
    """The directory or a file in it is open to group or others, is a symlink, is corrupt
    or cannot be written, or the platform is not supported (Windows, without the keychain)."""


class KeychainUnavailableError(AuthError):
    """The system keychain cannot store an entry (no Secret Service on Linux, a locked or
    refused keychain): opening on it, or saving new tokens, failed. Nothing falls back to
    the file; the application may open the file storage instead."""


class BusyError(AuthError):
    """Another task or process held the credential lock for 30 seconds. Try again."""


class AccountLimitError(AuthError):
    """The directory holds 64 accounts. Remove one: signing out does not free a place."""


class ServiceError(AuthError):
    """The authentication service failed: unreachable, refusing or answering wrongly."""


class NetworkError(ServiceError):
    """The service could not be reached, or the local listener could not start."""


class HttpError(ServiceError):
    """The service refused the request with HTTP ``status``.

    Try again later after a 5xx or a 429; after another 4xx, do not repeat the request.
    """

    status: int

    def __init__(self, message: str, status: int) -> None:
        super().__init__(message, status)
        self.status = status

    def __str__(self) -> str:
        return str(self.args[0])


class ProtocolError(ServiceError):
    """The service answered in an unexpected way. Try again later."""


class ForkedProcessError(AuthError):
    """A call in a process forked after its parent's first call, which cannot complete."""
