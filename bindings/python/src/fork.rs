//! Refuse native work in a child forked after the bridge started.
//!
//! `fork()` copies the bridge's state but not the Tokio runtime's threads: a
//! call in such a child would never complete, and its exit hook would wait
//! for calls only the parent runs. A child forked before the first native
//! call builds its own runtime on first use, like any other process.
//!
//! The bridge records the process that started it and compares that record
//! with the current process. Nothing runs inside `fork()`: an at-fork hook
//! would enter PyO3 in every child, where a lock a parent thread held at the
//! moment of the fork would never be released.

use std::sync::atomic::{AtomicU32, Ordering};

use pyo3::prelude::*;

use crate::errors;

/// The process that started the runtime's threads; zero before the first call.
static STARTED_BY: AtomicU32 = AtomicU32::new(0);

/// Record that this process may now own runtime threads.
pub(crate) fn mark_started() {
    if STARTED_BY.load(Ordering::Relaxed) == 0 {
        STARTED_BY.store(std::process::id(), Ordering::Relaxed);
    }
}

/// Whether this process was forked after its parent started native work.
pub(crate) fn is_forked() -> bool {
    let started_by = STARTED_BY.load(Ordering::Relaxed);
    started_by != 0 && started_by != std::process::id()
}

/// Fail at once, without touching state a parent thread may have held.
pub(crate) fn ensure_unforked() -> PyResult<()> {
    if is_forked() {
        return Err(errors::forked());
    }
    Ok(())
}
