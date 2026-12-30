//! The clock of the remembered approval. The table is generic over it; tests drive a manual one.

use std::time::Duration;

use rustix::time::{ClockId, clock_gettime};

/// A monotonic reading since an arbitrary start. Only differences between readings mean anything.
pub trait Clock {
    fn now(&self) -> Duration;
}

/// The one place that names the clock of the shipped binary: `CLOCK_BOOTTIME`, which, unlike
/// `CLOCK_MONOTONIC`, keeps running while the machine is suspended, so a remembered approval cannot
/// outlive its 15 s by sleeping through them. That property belongs to the kernel and is not tested.
const CLOCK_ID: ClockId = ClockId::Boottime;

/// The production clock.
#[derive(Clone, Copy, Debug, Default)]
pub struct BootClock;

impl Clock for BootClock {
    fn now(&self) -> Duration {
        let ts = clock_gettime(CLOCK_ID);
        Duration::new(
            ts.tv_sec.unsigned_abs(),
            u32::try_from(ts.tv_nsec).unwrap_or(0),
        )
    }
}
