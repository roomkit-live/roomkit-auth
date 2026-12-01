//! The clock and the waits of the token requests of a server identity,
//! which a replay of recorded cases sets.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

/// The time, in seconds since 1970.
#[doc(hidden)]
pub type Clock = Arc<dyn Fn() -> f64 + Send + Sync>;

/// A wait of the time it is given.
#[doc(hidden)]
pub type Wait = Arc<dyn Fn(Duration) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// A clock and the waits between tries, which a replay sets.
#[derive(Clone)]
#[doc(hidden)]
pub struct Pace {
    /// The time.
    pub now: Clock,
    /// Waits for as long as it is given.
    pub wait: Wait,
}

impl Default for Pace {
    fn default() -> Self {
        Self {
            now: Arc::new(|| {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0.0, |since| since.as_secs_f64())
            }),
            wait: Arc::new(|wait| Box::pin(tokio::time::sleep(wait))),
        }
    }
}

impl std::fmt::Debug for Pace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pace").finish_non_exhaustive()
    }
}
