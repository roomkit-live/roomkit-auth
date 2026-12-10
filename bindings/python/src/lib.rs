//! The native module of the `roomkit_auth` Python package: the ChatGPT
//! sign-in of roomkit-auth for asyncio programs.
//!
//! Behavior stays in the crate. This layer converts values, raises each
//! error as its Python exception and bridges futures to asyncio; the
//! package's Python layer gives them their public types.

use std::convert::Infallible;
use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use pyo3::prelude::*;
use pyo3::types::PyString;
use roomkit_auth::{
    Account, ChatGpt, Error, Model, RemoteSignIn, Secret, SignIn, SignOut, Storage,
};
use tokio_util::sync::CancellationToken;

mod errors;
mod fork;
mod runtime;

use errors::to_py;

/// An account as the Python layer builds it: id, email, connected, plan usage.
type AccountFields = (String, Option<String>, bool, bool);

fn account_fields(account: Account) -> AccountFields {
    (
        account.id,
        account.email,
        account.connected,
        account.plan_usage,
    )
}

fn model_fields(model: Model) -> (String, String) {
    (model.id, model.name)
}

fn sign_out_name(result: SignOut) -> &'static str {
    match result {
        SignOut::Revoked => "revoked",
        SignOut::LocalOnly => "local_only",
    }
}

/// An access token on its way to Python: the Python string is made from the
/// crate's secret, whose memory is cleared when it drops, with no other copy.
struct Token(Secret);

impl<'py> IntoPyObject<'py> for Token {
    type Target = PyString;
    type Output = Bound<'py, PyString>;
    type Error = Infallible;

    fn into_pyobject(self, py: Python<'py>) -> Result<Self::Output, Self::Error> {
        Ok(PyString::new(py, self.0.expose_secret()))
    }
}

/// The account manager of one private directory.
#[pyclass(name = "_ChatGpt", module = "roomkit_auth._native", frozen)]
#[derive(Debug)]
struct PyChatGpt {
    auth: ChatGpt,
}

#[pymethods]
impl PyChatGpt {
    #[new]
    #[pyo3(signature = (directory, app_name, keychain=None))]
    fn new(
        py: Python<'_>,
        directory: PathBuf,
        app_name: String,
        keychain: Option<String>,
    ) -> PyResult<Self> {
        fork::ensure_unforked()?;
        // Opening on the keychain probes it and may move a file's tokens into
        // it: blocking calls, made without the GIL.
        let auth = py
            .detach(|| {
                let storage = match keychain {
                    Some(service) => Storage::keychain(service),
                    None => Storage::File,
                };
                ChatGpt::with_storage(directory, app_name, storage)
            })
            .map_err(to_py)?;
        Ok(Self { auth })
    }

    /// Test seam: every request sent to a fake issuer at a loopback origin.
    #[staticmethod]
    fn _replaying(
        py: Python<'_>,
        directory: PathBuf,
        app_name: String,
        origin: &str,
    ) -> PyResult<Self> {
        fork::ensure_unforked()?;
        let auth = py
            .detach(|| ChatGpt::new(directory, app_name)?.replaying(origin))
            .map_err(to_py)?;
        Ok(Self { auth })
    }

    fn accounts(&self, py: Python<'_>) -> PyResult<Vec<AccountFields>> {
        fork::ensure_unforked()?;
        let accounts = py.detach(|| self.auth.accounts()).map_err(to_py)?;
        Ok(accounts.into_iter().map(account_fields).collect())
    }

    #[pyo3(signature = (account=None))]
    fn sign_in<'py>(
        &self,
        py: Python<'py>,
        account: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let auth = self.auth.clone();
        runtime::future_into_py(py, async move {
            let pending = auth.sign_in(account.as_deref()).await.map_err(to_py)?;
            Ok(PySignIn::new(pending))
        })
    }

    fn access_token<'py>(&self, py: Python<'py>, account: String) -> PyResult<Bound<'py, PyAny>> {
        let auth = self.auth.clone();
        runtime::future_into_py(py, async move {
            auth.access_token(&account).await.map(Token).map_err(to_py)
        })
    }

    fn models<'py>(&self, py: Python<'py>, account: String) -> PyResult<Bound<'py, PyAny>> {
        let auth = self.auth.clone();
        runtime::future_into_py(py, async move {
            let models = auth.models(&account).await.map_err(to_py)?;
            Ok(models.into_iter().map(model_fields).collect::<Vec<_>>())
        })
    }

    fn sign_out<'py>(&self, py: Python<'py>, account: String) -> PyResult<Bound<'py, PyAny>> {
        let auth = self.auth.clone();
        runtime::future_into_py(py, async move {
            auth.sign_out(&account)
                .await
                .map(sign_out_name)
                .map_err(to_py)
        })
    }

    fn remove_account<'py>(&self, py: Python<'py>, account: String) -> PyResult<Bound<'py, PyAny>> {
        let auth = self.auth.clone();
        runtime::future_into_py(py, async move {
            auth.remove_account(&account)
                .await
                .map(sign_out_name)
                .map_err(to_py)
        })
    }
}

/// A pending browser sign-in.
///
/// `wait` takes the crate's sign-in into its future: cancelling that future,
/// or `cancel`, drops it, which stops its listener and invalidates its
/// remote callback. So does dropping this object before `wait`.
#[pyclass(name = "_SignIn", module = "roomkit_auth._native", frozen)]
struct PySignIn {
    url: String,
    remote_url: String,
    remote: RemoteSignIn,
    pending: Arc<Mutex<Option<SignIn>>>,
    cancellation: CancellationToken,
}

impl PySignIn {
    fn new(pending: SignIn) -> Self {
        let remote = pending.remote();
        Self {
            url: pending.url().to_string(),
            remote_url: remote.url().to_string(),
            remote,
            pending: Arc::new(Mutex::new(Some(pending))),
            cancellation: CancellationToken::new(),
        }
    }

    fn take(pending: &Mutex<Option<SignIn>>) -> Option<SignIn> {
        pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }
}

// The URLs stay out of debug output, as the crate's own `SignIn` keeps them.
impl fmt::Debug for PySignIn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PySignIn").finish_non_exhaustive()
    }
}

#[pymethods]
impl PySignIn {
    #[getter]
    fn url(&self) -> &str {
        &self.url
    }

    #[getter]
    fn remote_url(&self) -> &str {
        &self.remote_url
    }

    fn submit_callback(&self, url: &str) -> PyResult<()> {
        if self.cancellation.is_cancelled() {
            return Err(to_py(Error::Cancelled));
        }
        self.remote.submit_callback(url).map_err(to_py)
    }

    fn cancel(&self) {
        self.cancellation.cancel();
        drop(Self::take(&self.pending));
    }

    fn wait<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let pending = Arc::clone(&self.pending);
        let cancellation = self.cancellation.clone();
        runtime::future_into_py(py, async move {
            // Taken here, not before: a call that fails to become an
            // awaitable leaves the sign-in pending.
            let Some(sign_in) = Self::take(&pending) else {
                return Err(if cancellation.is_cancelled() {
                    to_py(Error::Cancelled)
                } else {
                    errors::awaited()
                });
            };
            // A wait dropped before its end, by a cancelled task or the
            // interpreter's exit, cancels the sign-in for good.
            let abandoned = cancellation.clone().drop_guard();
            let result = tokio::select! {
                biased;
                () = cancellation.cancelled() => Err(Error::Cancelled),
                result = sign_in.wait() => result,
            };
            abandoned.disarm();
            result.map(account_fields).map_err(to_py)
        })
    }
}

/// The Python module `roomkit_auth._native`.
#[pymodule]
fn _native(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add("CHATGPT_API_ROOT", roomkit_auth::CHATGPT_API_ROOT)?;
    module.add_class::<PyChatGpt>()?;
    module.add_class::<PySignIn>()?;
    module.add_function(wrap_pyfunction!(errors::_error_table, module)?)?;
    runtime::install(module)?;
    Ok(())
}
