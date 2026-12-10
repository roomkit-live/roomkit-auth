//! The bridge between asyncio and the Tokio runtime of pyo3-async-runtimes.
//!
//! The runtime is process-wide and stays alive; its completion callbacks
//! must not outlive the interpreter. Every task of the bridge carries a
//! ticket, and the exit hook cancels the pending calls (a sign-in waits up
//! to ten minutes) and waits for their tickets before Python finalizes.
//! Each call's tasks also carry its event loop, so a completion that arrives
//! after the host closed that loop is dropped instead of reported as an
//! error.

use std::cell::RefCell;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Condvar, LazyLock, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};

use pyo3::intern;
use pyo3::prelude::*;
use pyo3_async_runtimes::TaskLocals;
use pyo3_async_runtimes::generic::{self, ContextExt, Runtime};
use roomkit_auth::Error;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::{errors, fork};

#[derive(Debug, Default)]
struct Activity {
    closing: bool,
    count: usize,
}

#[derive(Debug, Default)]
struct Bridge {
    activity: Mutex<Activity>,
    idle: Condvar,
    cancellation: CancellationToken,
}

static BRIDGE: LazyLock<Bridge> = LazyLock::new(Bridge::default);

fn activity() -> MutexGuard<'static, Activity> {
    BRIDGE
        .activity
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

#[derive(Debug)]
struct Ticket;

impl Ticket {
    fn nested() -> Self {
        activity().count += 1;
        Self
    }

    fn enter() -> PyResult<Self> {
        fork::ensure_unforked()?;
        let mut state = activity();
        if state.closing {
            return Err(errors::shutting_down());
        }
        // Before the count or the runtime changes: a child forked after
        // either one copies this mark and refuses native work.
        fork::mark_started();
        state.count += 1;
        Ok(Self)
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        let mut state = activity();
        state.count -= 1;
        if state.count == 0 {
            BRIDGE.idle.notify_all();
        }
    }
}

// Fields drop in declaration order: release the whole future, with its
// Python references, before reporting that its activity has finished.
#[derive(Debug)]
struct Tracked<F> {
    future: Pin<Box<F>>,
    _ticket: Ticket,
}

impl<F: Future> Future for Tracked<F> {
    type Output = F::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.get_mut().future.as_mut().poll(cx)
    }
}

struct BridgeRuntime;

/// The asyncio loop that receives one call's completion.
type CompletionLoop = Option<Arc<Py<PyAny>>>;

tokio::task_local! {
    static LOCALS: TaskLocals;
    static COMPLETION_LOOP: CompletionLoop;
}

thread_local! {
    // Set on the Python thread while the bridge spawns a call's first task.
    static SPAWNING_LOOP: RefCell<CompletionLoop> = const { RefCell::new(None) };
}

/// The loop of the call being spawned, inherited by its nested tasks.
fn completion_loop() -> CompletionLoop {
    COMPLETION_LOOP
        .try_with(Clone::clone)
        .unwrap_or_else(|_| SPAWNING_LOOP.with(|spawning| spawning.borrow().clone()))
}

/// Publishes a call's loop to the tasks spawned while it lives.
struct Spawning {
    previous: CompletionLoop,
}

impl Spawning {
    fn enter(event_loop: Arc<Py<PyAny>>) -> Self {
        let previous = SPAWNING_LOOP.with(|spawning| spawning.replace(Some(event_loop)));
        Self { previous }
    }
}

impl Drop for Spawning {
    fn drop(&mut self) {
        let previous = self.previous.take();
        SPAWNING_LOOP.with(|spawning| spawning.replace(previous));
    }
}

/// Run a completion callback unless its loop is already closed.
///
/// A host can abandon a call, close its loop and keep running: scheduling
/// the result there would raise and print "Event loop is closed". The check
/// and the callback share one hold of the interpreter.
fn complete(event_loop: CompletionLoop, callback: impl FnOnce()) {
    let Some(event_loop) = event_loop else {
        callback();
        return;
    };
    Python::attach(move |py| {
        let closed = event_loop
            .bind(py)
            .call_method0(intern!(py, "is_closed"))
            .and_then(|closed| closed.is_truthy())
            .unwrap_or(false);
        if closed {
            drop(callback);
        } else {
            callback();
        }
    });
}

impl Runtime for BridgeRuntime {
    type JoinError = tokio::task::JoinError;
    type JoinHandle = JoinHandle<()>;

    fn spawn<F>(future: F) -> Self::JoinHandle
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let future = COMPLETION_LOOP.scope(completion_loop(), future);
        pyo3_async_runtimes::tokio::get_runtime().spawn(Tracked {
            future: Box::pin(future),
            _ticket: Ticket::nested(),
        })
    }

    fn spawn_blocking<F>(callback: F) -> Self::JoinHandle
    where
        F: FnOnce() + Send + 'static,
    {
        let event_loop = completion_loop();
        let ticket = Ticket::nested();
        pyo3_async_runtimes::tokio::get_runtime().spawn_blocking(move || {
            // Once exit begins, no awaiting Python loop is left to notify.
            if activity().closing {
                drop(callback);
            } else {
                complete(event_loop, callback);
            }
            drop(ticket);
        })
    }
}

impl ContextExt for BridgeRuntime {
    fn scope<F, R>(locals: TaskLocals, future: F) -> Pin<Box<dyn Future<Output = R> + Send>>
    where
        F: Future<Output = R> + Send + 'static,
    {
        Box::pin(LOCALS.scope(locals, future))
    }

    fn get_task_locals() -> Option<TaskLocals> {
        LOCALS.try_with(Clone::clone).ok()
    }
}

/// An awaitable of the running loop for `future`.
///
/// Cancelling the awaitable drops `future`, and so does interpreter exit.
/// The crate finishes on its own task the storage work a renewal or a
/// revocation has started, whichever of the two ends the call.
pub(crate) fn future_into_py<'py, F, T>(py: Python<'py>, future: F) -> PyResult<Bound<'py, PyAny>>
where
    F: Future<Output = PyResult<T>> + Send + 'static,
    T: for<'a> IntoPyObject<'a> + Send + 'static,
{
    let _entry = Ticket::enter()?;
    let locals = generic::get_current_locals::<BridgeRuntime>(py)?;
    let _spawning = Spawning::enter(Arc::new(locals.event_loop(py).unbind()));
    let exit = BRIDGE.cancellation.child_token();
    generic::future_into_py_with_locals::<BridgeRuntime, _, _>(py, locals, async move {
        tokio::select! {
            biased;
            () = exit.cancelled() => Err(errors::to_py(Error::Cancelled)),
            result = future => result,
        }
    })
}

/// Private diagnostic: bridge tasks and completion callbacks still running.
///
/// A forked child runs none: the count it copied belongs to its parent.
#[pyfunction]
fn _activity() -> usize {
    if fork::is_forked() {
        return 0;
    }
    activity().count
}

/// Private exit hook. Returns the activity it found, for diagnostics.
///
/// A forked child returns at once: no thread there would ever finish the
/// parent's calls, and its copied locks may be held by threads it lacks.
#[pyfunction]
fn _shutdown(py: Python<'_>) -> usize {
    if fork::is_forked() {
        return 0;
    }
    let count = {
        let mut state = activity();
        state.closing = true;
        state.count
    };
    BRIDGE.cancellation.cancel();
    py.detach(|| {
        let mut state = activity();
        while state.count != 0 {
            state = BRIDGE
                .idle
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    });
    count
}

pub(crate) fn install(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(_activity, module)?)?;
    module.add_function(wrap_pyfunction!(_shutdown, module)?)?;
    module
        .py()
        .import("atexit")?
        .call_method1("register", (module.getattr("_shutdown")?,))?;
    Ok(())
}
