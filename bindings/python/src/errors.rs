//! Every crate error raised as the Python exception of its kind.
//!
//! The exceptions are Python classes (`roomkit_auth._errors`), so that one of
//! them can carry an attribute, as `HttpError.status` does. Each is created
//! lazily from the crate's message, which holds no token, URL or response
//! of the service.

use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;
use roomkit_auth::Error;

pyo3::import_exception!(roomkit_auth._errors, AuthError);
pyo3::import_exception!(roomkit_auth._errors, SignInRequiredError);
pyo3::import_exception!(roomkit_auth._errors, IdentityError);
pyo3::import_exception!(roomkit_auth._errors, PlanUsageRequiredError);
pyo3::import_exception!(roomkit_auth._errors, SignInDeniedError);
pyo3::import_exception!(roomkit_auth._errors, SignInTimeoutError);
pyo3::import_exception!(roomkit_auth._errors, SignInCancelledError);
pyo3::import_exception!(roomkit_auth._errors, InvalidCallbackError);
pyo3::import_exception!(roomkit_auth._errors, ConfigurationError);
pyo3::import_exception!(roomkit_auth._errors, StorageError);
pyo3::import_exception!(roomkit_auth._errors, KeychainUnavailableError);
pyo3::import_exception!(roomkit_auth._errors, BusyError);
pyo3::import_exception!(roomkit_auth._errors, AccountLimitError);
pyo3::import_exception!(roomkit_auth._errors, NetworkError);
pyo3::import_exception!(roomkit_auth._errors, HttpError);
pyo3::import_exception!(roomkit_auth._errors, ProtocolError);
pyo3::import_exception!(roomkit_auth._errors, ForkedProcessError);

/// The Python exception of a crate error.
pub(crate) fn to_py(error: Error) -> PyErr {
    let message = error.to_string();
    match error {
        Error::SignInRequired => SignInRequiredError::new_err(message),
        // The same remedy as a sign-in required: sign in again.
        Error::Identity => IdentityError::new_err(message),
        Error::PlanUsageRequired => PlanUsageRequiredError::new_err(message),
        Error::Denied => SignInDeniedError::new_err(message),
        Error::Timeout => SignInTimeoutError::new_err(message),
        Error::Cancelled => SignInCancelledError::new_err(message),
        Error::InvalidCallback => InvalidCallbackError::new_err(message),
        Error::Configuration => ConfigurationError::new_err(message),
        Error::Storage => StorageError::new_err(message),
        Error::KeychainUnavailable => KeychainUnavailableError::new_err(message),
        Error::Busy => BusyError::new_err(message),
        Error::AccountLimit => AccountLimitError::new_err(message),
        Error::Network => NetworkError::new_err(message),
        Error::Http(status) => HttpError::new_err((message, status)),
        Error::Protocol => ProtocolError::new_err(message),
        // GoogleScopeRequired, NoCredentials and Unsupported belong to the
        // Google and Google Cloud identities, which the ChatGPT sign-in never
        // returns. The enum may grow: a new variant is an AuthError until it
        // has a class of its own.
        _ => AuthError::new_err(message),
    }
}

/// A call made while the interpreter exits.
pub(crate) fn shutting_down() -> PyErr {
    AuthError::new_err("roomkit-auth is shutting down with the interpreter")
}

/// A call made in a process forked after its parent's first call.
pub(crate) fn forked() -> PyErr {
    ForkedProcessError::new_err(
        "roomkit-auth cannot run in a process forked after its parent's first call; \
         make the calls after forking, or use the spawn or forkserver start method",
    )
}

/// A sign-in awaited a second time.
pub(crate) fn awaited() -> PyErr {
    PyRuntimeError::new_err("this sign-in was already awaited; start a new one")
}

/// Private diagnostic: each known crate error with the exception it raises.
#[pyfunction]
pub(crate) fn _error_table(py: Python<'_>) -> Vec<(String, Py<PyAny>)> {
    [
        Error::InvalidCallback,
        Error::Configuration,
        Error::Storage,
        Error::KeychainUnavailable,
        Error::Busy,
        Error::Network,
        Error::Http(503),
        Error::Protocol,
        Error::Identity,
        Error::Timeout,
        Error::Denied,
        Error::Cancelled,
        Error::SignInRequired,
        Error::AccountLimit,
        Error::GoogleScopeRequired,
        Error::NoCredentials,
        Error::Unsupported,
        Error::PlanUsageRequired,
    ]
    .into_iter()
    .map(|error| {
        let name = format!("{error:?}");
        (name, to_py(error).into_value(py).into_any())
    })
    .collect()
}
