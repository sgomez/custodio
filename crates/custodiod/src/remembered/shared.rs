//! The remembered approval as the service uses it: one [`Table`] behind a lock, shared by the bus and the snap
//! socket, the wakeups of waiting calls, and a watch on the pidfd of each process that holds something.
//!
//! The watch is one thread per process that holds an approval, an open dialog or a waiting call, and it ends when
//! the process exits or holds nothing any more (it looks every second). A process holds something only while a
//! call of it is open or for at most 15 s after an approval, so the threads are bounded by the calls the bus and
//! the socket already admit (their request limits) and by that window.
//! Waiting calls are bounded the same way: each is one admitted call.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::os::fd::OwnedFd;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;

use super::{
    BootClock, Clock, Decision, DialogId, Identity, Operation, Outcome, Subject, Table, Ticket,
    Wake, Wakeup,
};
use crate::audit::Outcome as Audited;
use crate::error::ServiceError;
use crate::polkit::AuthError;

/// How often a watch looks at whether its process still holds anything.
const WATCH_TICK: Timespec = Timespec {
    tv_sec: 1,
    tv_nsec: 0,
};

/// A clock the table can own whatever it is: the shipped one, or a test's.
struct SharedClock(Arc<dyn Clock + Send + Sync>);

impl Clock for SharedClock {
    fn now(&self) -> Duration {
        self.0.now()
    }
}

/// Where a waiting call gets its wakeup.
#[derive(Default)]
struct Slot(Mutex<(Option<Wake>, Option<Waker>)>);

impl Slot {
    fn set(&self, wake: Wake) {
        let mut g = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        g.0 = Some(wake);
        if let Some(w) = g.1.take() {
            w.wake();
        }
    }

    fn take(&self) -> Option<Wake> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .0
            .take()
    }
}

struct Waiting<'a>(&'a Slot);

impl Future for Waiting<'_> {
    type Output = Wake;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Wake> {
        let mut g = self.0.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(w) = g.0.take() {
            return Poll::Ready(w);
        }
        g.1 = Some(cx.waker().clone());
        Poll::Pending
    }
}

struct State {
    table: Table<SharedClock>,
    slots: HashMap<Ticket, Arc<Slot>>,
    watched: HashSet<Identity>,
}

/// What a `Sign` on a `15s` key did.
pub struct Ran {
    pub outcome: Audited,
    pub result: Result<Vec<u8>, ServiceError>,
    /// The signature was made without asking, under an approval already remembered.
    pub unasked: bool,
}

/// The remembered approvals of the service.
pub struct Remembered {
    state: Mutex<State>,
    /// Ticks of any watch that found its process still holding something (a test counter).
    #[cfg(feature = "test-seam")]
    held_ticks: std::sync::atomic::AtomicUsize,
}

/// What a call does next, after its decision.
enum Next {
    Sign,
    Ask(Option<DialogId>),
    Gone,
}

impl Remembered {
    /// The shipped one: `CLOCK_BOOTTIME`.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Self::on(Arc::new(BootClock))
    }

    /// With another clock: the shipped path is [`Remembered::new`]; only a test gives another one.
    #[cfg(feature = "test-seam")]
    #[must_use]
    pub fn with_clock(clock: Arc<dyn Clock + Send + Sync>) -> Arc<Self> {
        Self::on(clock)
    }

    fn on(clock: Arc<dyn Clock + Send + Sync>) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State {
                table: Table::new(SharedClock(clock)),
                slots: HashMap::new(),
                watched: HashSet::new(),
            }),
            #[cfg(feature = "test-seam")]
            held_ticks: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn dispatch(st: &mut State, wakeups: Vec<Wakeup>) {
        for w in wakeups {
            if let Some(slot) = st.slots.remove(&w.ticket) {
                slot.set(w.wake);
            }
        }
    }

    fn finish(&self, dialog: DialogId, outcome: Outcome) {
        let mut st = self.lock();
        let wakeups = st.table.finish(dialog, outcome);
        Self::dispatch(&mut st, wakeups);
    }

    /// A key of `owner` was deleted.
    pub fn key_deleted(&self, owner: u32, key: &str) {
        self.lock().table.key_deleted(owner, key);
    }

    /// The certificate of a key of `owner` was replaced.
    pub fn certificate_replaced(&self, owner: u32, key: &str) {
        self.lock().table.certificate_replaced(owner, key);
    }

    /// The stored policy of a key of `owner` changed.
    pub fn policy_changed(&self, owner: u32, key: &str) {
        self.lock().table.policy_changed(owner, key);
    }

    /// How many entries the table holds (a test accessor).
    #[cfg(feature = "test-seam")]
    #[must_use]
    pub fn held(&self) -> usize {
        self.lock().table.held()
    }

    /// How many processes have a pidfd watch running (a test accessor).
    #[cfg(feature = "test-seam")]
    #[must_use]
    pub fn watching(&self) -> usize {
        self.lock().watched.len()
    }

    /// How many watch ticks found their process still holding something (a test accessor).
    #[cfg(feature = "test-seam")]
    #[must_use]
    pub fn held_ticks(&self) -> usize {
        self.held_ticks.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// How many dialogs are open (a test accessor).
    #[cfg(feature = "test-seam")]
    #[must_use]
    pub fn open_dialogs(&self) -> usize {
        self.lock().table.open_dialogs()
    }

    /// Starts watching the process, once. `false` if it cannot be watched.
    fn watch(self: &Arc<Self>, st: &mut State, identity: Identity, pidfd: &OwnedFd) -> bool {
        if st.watched.contains(&identity) {
            return true;
        }
        let Ok(fd) = pidfd.try_clone() else {
            return false;
        };
        let me = Arc::clone(self);
        let spawned = std::thread::Builder::new()
            .name("remembered-watch".to_owned())
            .spawn(move || me.watch_loop(identity, &fd));
        if spawned.is_ok() {
            st.watched.insert(identity);
        }
        spawned.is_ok()
    }

    fn watch_loop(&self, identity: Identity, fd: &OwnedFd) {
        loop {
            let mut fds = [PollFd::new(fd, PollFlags::IN)];
            match poll(&mut fds, Some(&WATCH_TICK)) {
                Err(Errno::INTR) => {}
                Ok(0) => {
                    let mut st = self.lock();
                    if !st.table.holds(identity) {
                        st.watched.remove(&identity);
                        return;
                    }
                    #[cfg(feature = "test-seam")]
                    self.held_ticks
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
                // Readable (the process exited) or a failure: the process is no longer trusted.
                Ok(_) | Err(_) => {
                    let mut st = self.lock();
                    let wakeups = st.table.process_exited(identity);
                    st.watched.remove(&identity);
                    Self::dispatch(&mut st, wakeups);
                    return;
                }
            }
        }
    }

    /// The decision for one `Sign` on a `15s` key. A process that cannot be watched is asked every time.
    fn decide(
        self: &Arc<Self>,
        subject: &Subject,
        pidfd: &OwnedFd,
    ) -> (Decision, Option<Arc<Slot>>) {
        let mut st = self.lock();
        let operation = if self.watch(&mut st, subject.identity, pidfd) {
            Operation::Sign
        } else {
            Operation::Other
        };
        let decision = st.table.decide(subject, operation);
        let slot = if let Decision::Wait(ticket) = decision {
            let slot = Arc::new(Slot::default());
            st.slots.insert(ticket, Arc::clone(&slot));
            Some(slot)
        } else {
            None
        };
        (decision, slot)
    }

    /// One `Sign` on a `15s` key of an identified process. `ask` is the polkit question, `sign` the signature; at
    /// most one of the calls of the same process and key asks at a time.
    pub async fn run<Fut>(
        self: &Arc<Self>,
        subject: &Subject,
        pidfd: &OwnedFd,
        ask: impl FnOnce() -> Fut,
        sign: impl FnOnce() -> Result<Vec<u8>, ServiceError>,
    ) -> Ran
    where
        Fut: Future<Output = Result<(), AuthError>>,
    {
        let (decision, slot) = self.decide(subject, pidfd);
        let next = match decision {
            Decision::Sign => Next::Sign,
            Decision::Ask(dialog) => Next::Ask(Some(dialog)),
            Decision::AskOnly => Next::Ask(None),
            Decision::Wait(ticket) => {
                let slot = slot.unwrap_or_default();
                // After a wakeup the guard's drop finds the slot empty and the ticket gone: it does nothing.
                let _guard = WaitGuard {
                    owner: self,
                    ticket,
                    slot: &slot,
                };
                let wake = Waiting(&slot).await;
                match wake {
                    Wake::Sign => Next::Sign,
                    Wake::Ask(dialog) => Next::Ask(Some(dialog)),
                    Wake::Gone => Next::Gone,
                }
            }
        };
        match next {
            Next::Gone => Ran {
                outcome: Audited::AuthorizationUnavailable,
                result: Err(ServiceError::AuthorizationUnavailable),
                unasked: false,
            },
            Next::Sign => {
                let result = sign();
                Ran {
                    outcome: signed_outcome(&result),
                    result,
                    unasked: true,
                }
            }
            Next::Ask(dialog) => self.asked(dialog, ask, sign).await,
        }
    }

    async fn asked<Fut>(
        &self,
        dialog: Option<DialogId>,
        ask: impl FnOnce() -> Fut,
        sign: impl FnOnce() -> Result<Vec<u8>, ServiceError>,
    ) -> Ran
    where
        Fut: Future<Output = Result<(), AuthError>>,
    {
        let guard = DialogGuard {
            owner: self,
            dialog,
        };
        let refused = |outcome, error| Ran {
            outcome,
            result: Err(error),
            unasked: false,
        };
        match ask().await {
            Ok(()) => {
                let approved_at = self.lock().table.now();
                let result = sign();
                let outcome = signed_outcome(&result);
                guard.end(if result.is_ok() {
                    Outcome::Signed { approved_at }
                } else {
                    Outcome::SignFailed
                });
                Ran {
                    outcome,
                    result,
                    unasked: false,
                }
            }
            Err(AuthError::Denied) => {
                drop(guard);
                refused(Audited::Denied, ServiceError::PolkitDenied)
            }
            Err(AuthError::BadSender | AuthError::Unavailable(_)) => {
                drop(guard);
                refused(
                    Audited::AuthorizationUnavailable,
                    ServiceError::AuthorizationUnavailable,
                )
            }
        }
    }
}

fn signed_outcome(result: &Result<Vec<u8>, ServiceError>) -> Audited {
    if result.is_ok() {
        Audited::Signed
    } else {
        Audited::SigningFailed
    }
}

/// An open dialog always ends in the table, also when its call is dropped or fails before the answer.
struct DialogGuard<'a> {
    owner: &'a Remembered,
    dialog: Option<DialogId>,
}

impl DialogGuard<'_> {
    fn end(mut self, outcome: Outcome) {
        if let Some(dialog) = self.dialog.take() {
            self.owner.finish(dialog, outcome);
        }
    }
}

impl Drop for DialogGuard<'_> {
    fn drop(&mut self) {
        if let Some(dialog) = self.dialog.take() {
            self.owner.finish(dialog, Outcome::Refused);
        }
    }
}

/// A waiting call that is dropped leaves the line; a dialog it was handed is given back.
struct WaitGuard<'a> {
    owner: &'a Remembered,
    ticket: Ticket,
    slot: &'a Slot,
}

impl Drop for WaitGuard<'_> {
    fn drop(&mut self) {
        let mut st = self.owner.lock();
        st.slots.remove(&self.ticket);
        match self.slot.take() {
            Some(Wake::Ask(dialog)) => {
                let wakeups = st.table.finish(dialog, Outcome::Refused);
                Remembered::dispatch(&mut st, wakeups);
            }
            Some(Wake::Sign | Wake::Gone) => {}
            None => st.table.abandon(self.ticket),
        }
    }
}
