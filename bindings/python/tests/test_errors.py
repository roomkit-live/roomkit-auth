"""Each crate error raises the exception of its kind, with the crate's safe message."""

from __future__ import annotations

import pickle

import roomkit_auth
from roomkit_auth import _native

# Every variant of roomkit_auth::Error, by its Rust name, and its exception.
EXPECTED = {
    "SignInRequired": roomkit_auth.SignInRequiredError,
    "Identity": roomkit_auth.IdentityError,
    "PlanUsageRequired": roomkit_auth.PlanUsageRequiredError,
    "Denied": roomkit_auth.SignInDeniedError,
    "Timeout": roomkit_auth.SignInTimeoutError,
    "Cancelled": roomkit_auth.SignInCancelledError,
    "InvalidCallback": roomkit_auth.InvalidCallbackError,
    "Configuration": roomkit_auth.ConfigurationError,
    "Storage": roomkit_auth.StorageError,
    "KeychainUnavailable": roomkit_auth.KeychainUnavailableError,
    "Busy": roomkit_auth.BusyError,
    "AccountLimit": roomkit_auth.AccountLimitError,
    "Network": roomkit_auth.NetworkError,
    "Http(503)": roomkit_auth.HttpError,
    "Protocol": roomkit_auth.ProtocolError,
    # Google's and Google Cloud's: never returned by the ChatGPT sign-in.
    "GoogleScopeRequired": roomkit_auth.AuthError,
    "NoCredentials": roomkit_auth.AuthError,
    "Unsupported": roomkit_auth.AuthError,
}


def test_every_crate_error_has_its_exception() -> None:
    raised = dict(_native._error_table())
    assert raised.keys() == EXPECTED.keys()
    for name, error in raised.items():
        assert type(error) is EXPECTED[name], name
        assert isinstance(error, roomkit_auth.AuthError)


def test_messages_are_the_crates_and_hold_no_url() -> None:
    for name, error in _native._error_table():
        message = str(error)
        assert message and message[0].isupper(), name
        assert "://" not in message and "127.0.0.1" not in message, name


def test_the_hierarchy_groups_errors_by_remedy() -> None:
    assert issubclass(roomkit_auth.IdentityError, roomkit_auth.SignInRequiredError)
    for service in (roomkit_auth.NetworkError, roomkit_auth.HttpError, roomkit_auth.ProtocolError):
        assert issubclass(service, roomkit_auth.ServiceError)
    for name in roomkit_auth.__all__:
        value = getattr(roomkit_auth, name)
        if isinstance(value, type) and issubclass(value, BaseException):
            assert issubclass(value, roomkit_auth.AuthError), name
            assert value.__module__ == "roomkit_auth._errors", name


def test_an_http_error_keeps_its_status_and_message_through_pickle() -> None:
    error = dict(_native._error_table())["Http(503)"]
    assert isinstance(error, roomkit_auth.HttpError)
    assert error.status == 503
    assert str(error) == "Authentication service returned HTTP 503"
    copy = pickle.loads(pickle.dumps(error))
    assert isinstance(copy, roomkit_auth.HttpError)
    assert (copy.status, str(copy)) == (503, str(error))
