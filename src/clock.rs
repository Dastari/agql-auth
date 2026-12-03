//! Injectable clocks for deterministic auth tests and validation.

use std::sync::{Arc, Mutex, MutexGuard};

use time::{Duration, OffsetDateTime, PrimitiveDateTime};

/// Source of the current UTC time used by validators and status checks.
pub trait Clock: Send + Sync + std::fmt::Debug {
    /// Returns the current UTC timestamp.
    fn now(&self) -> OffsetDateTime;
}

/// System wall clock.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }
}

/// Fixed/test clock that can be advanced deliberately.
#[derive(Debug, Clone)]
pub struct FixedClock {
    now: Arc<Mutex<OffsetDateTime>>,
}

impl FixedClock {
    /// Creates a clock fixed at `now`.
    pub fn new(now: OffsetDateTime) -> Self {
        Self {
            now: Arc::new(Mutex::new(now)),
        }
    }

    fn lock_now(&self) -> MutexGuard<'_, OffsetDateTime> {
        self.now
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Sets the current time.
    pub fn set(&self, now: OffsetDateTime) {
        *self.lock_now() = now;
    }

    /// Advances the clock by `delta` (may be negative or sub-second).
    ///
    /// Uses checked timestamp arithmetic and saturates at `time`'s
    /// representable UTC bounds if adding `delta` overflows.
    pub fn advance(&self, delta: Duration) {
        let mut guard = self.lock_now();
        *guard = guard.checked_add(delta).unwrap_or_else(|| {
            if delta.is_negative() {
                PrimitiveDateTime::MIN.assume_utc()
            } else {
                PrimitiveDateTime::MAX.assume_utc()
            }
        });
    }

    /// Advances the clock by `delta` seconds (may be negative).
    pub fn advance_seconds(&self, delta: i64) {
        self.advance(Duration::seconds(delta));
    }
}

impl Clock for FixedClock {
    fn now(&self) -> OffsetDateTime {
        *self.lock_now()
    }
}
