//! The remembered approval of a `15s` key (SPEC Design 5): a state machine that decides, for a `Sign`,
//! whether to sign without asking, to ask, or to wait for the dialog already open for the same process
//! and key. It does no I/O; the caller feeds it events and acts on its answers.
//!
//! The caller (F237) makes sure that only a `Sign` on a `15s` key reaches it: a key whose policy is
//! `always` must never be passed to [`Table::decide`], because the table does not know the policy.
//!
//! Flow of one call: [`Table::decide`]. On `Ask(dialog)` the caller asks polkit, signs, then reports with
//! [`Table::finish`]. On `Sign` it signs at once (the attempt is already counted, whatever its result).
//! On `Wait(ticket)` it waits for the [`Wakeup`] with that ticket, returned by `finish` or
//! `process_exited`. Memory only: nothing here is serialised or written.

mod clock;
mod identity;
mod shared;

use std::time::Duration;

pub use clock::{BootClock, Clock};
pub use identity::identity_of;
pub use shared::{Ran, Remembered};

/// How long an approval lasts, from the instant polkit approved.
pub const WINDOW: Duration = Duration::from_secs(15);
/// How many signatures an approval covers in all, the approved one included.
pub const MAX_SIGNATURES: u32 = 6;

/// The identity of the calling process, opaque to this module. Equality must not hold for a reused pid, so
/// it is built from the pinned pidfd (its pidfs inode id, unique for the life of the boot), never from the
/// pid number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Identity(pub u64);

/// Everything an approval matches on: the same process, the same caller uid, the same key owner and key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subject {
    pub identity: Identity,
    pub uid: u32,
    pub owner: u32,
    pub key: String,
}

/// What the caller asks to do. Only `Sign` is ever remembered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    Sign,
    SignBatch,
    Other,
}

/// An open dialog, to be reported back with [`Table::finish`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DialogId(u64);

/// A call waiting for the dialog of its process and key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Ticket(u64);

#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    /// Sign without asking.
    Sign,
    /// Ask polkit, then report with `finish`.
    Ask(DialogId),
    /// Ask polkit for an operation that is never remembered; there is nothing to report.
    AskOnly,
    /// Wait for the wakeup with this ticket.
    Wait(Ticket),
}

/// How a dialog ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Polkit approved at `approved_at` (read from the table's clock) and the signature succeeded.
    Signed { approved_at: Duration },
    /// Polkit approved but the signature failed: nothing is remembered.
    SignFailed,
    /// Denied, cancelled or unavailable: nothing is remembered and nothing ends.
    Refused,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Wake {
    Sign,
    Ask(DialogId),
    /// The process exited: end without signing.
    Gone,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Wakeup {
    pub ticket: Ticket,
    pub wake: Wake,
}

struct Approval {
    subject: Subject,
    opened_at: Duration,
    count: u32,
}

impl Approval {
    fn live(&self, now: Duration) -> bool {
        now.saturating_sub(self.opened_at) < WINDOW && self.count < MAX_SIGNATURES
    }
}

struct OpenDialog {
    id: DialogId,
    subject: Subject,
    /// The key was deleted, replaced or its policy changed meanwhile: an approval remembers nothing.
    stale: bool,
}

struct Waiter {
    ticket: Ticket,
    subject: Subject,
}

/// The approvals, open dialogs and waiting calls. A new table is empty: a restart forgets everything.
pub struct Table<C: Clock> {
    clock: C,
    approvals: Vec<Approval>,
    dialogs: Vec<OpenDialog>,
    waiters: Vec<Waiter>,
    next_id: u64,
}

impl<C: Clock> Table<C> {
    pub fn new(clock: C) -> Self {
        Self {
            clock,
            approvals: Vec::new(),
            dialogs: Vec::new(),
            waiters: Vec::new(),
            next_id: 0,
        }
    }

    /// The clock's reading, for `Outcome::Signed`.
    pub fn now(&self) -> Duration {
        self.clock.now()
    }

    pub fn decide(&mut self, subject: &Subject, operation: Operation) -> Decision {
        if operation != Operation::Sign {
            return Decision::AskOnly;
        }
        if self.use_approval(subject) {
            return Decision::Sign;
        }
        if self.dialog_open(subject) {
            let ticket = Ticket(self.id());
            self.waiters.push(Waiter {
                ticket,
                subject: subject.clone(),
            });
            return Decision::Wait(ticket);
        }
        Decision::Ask(self.open_dialog(subject))
    }

    /// Reports how a dialog ended; returns what happens to the calls that waited for it. An unknown
    /// dialog (its process exited) opens nothing.
    pub fn finish(&mut self, dialog: DialogId, outcome: Outcome) -> Vec<Wakeup> {
        let Some(pos) = self.dialogs.iter().position(|d| d.id == dialog) else {
            return Vec::new();
        };
        let done = self.dialogs.remove(pos);
        if let Outcome::Signed { approved_at } = outcome
            && !done.stale
        {
            self.approvals.retain(|a| a.subject != done.subject);
            self.approvals.push(Approval {
                subject: done.subject.clone(),
                opened_at: approved_at,
                count: 1,
            });
        }
        self.drain(&done.subject)
    }

    /// The process exited: its approvals and dialog end and its waiting calls end without signing.
    pub fn process_exited(&mut self, identity: Identity) -> Vec<Wakeup> {
        self.approvals.retain(|a| a.subject.identity != identity);
        self.dialogs.retain(|d| d.subject.identity != identity);
        let (gone, kept): (Vec<_>, Vec<_>) = self
            .waiters
            .drain(..)
            .partition(|w| w.subject.identity == identity);
        self.waiters = kept;
        gone.into_iter()
            .map(|w| Wakeup {
                ticket: w.ticket,
                wake: Wake::Gone,
            })
            .collect()
    }

    /// A waiting call went away before its wakeup: it no longer waits.
    pub fn abandon(&mut self, ticket: Ticket) {
        self.waiters.retain(|w| w.ticket != ticket);
    }

    /// Whether anything of this process is still held: a live approval, an open dialog or a waiting call.
    pub fn holds(&mut self, identity: Identity) -> bool {
        let now = self.clock.now();
        self.approvals.retain(|a| a.live(now));
        self.approvals
            .iter()
            .any(|a| a.subject.identity == identity)
            || self.dialogs.iter().any(|d| d.subject.identity == identity)
            || self.waiters.iter().any(|w| w.subject.identity == identity)
    }

    /// How many approvals, open dialogs and waiting calls the table holds (a test accessor).
    #[cfg(feature = "test-seam")]
    pub fn held(&self) -> usize {
        self.approvals.len() + self.dialogs.len() + self.waiters.len()
    }

    /// How many dialogs are open (a test accessor).
    #[cfg(feature = "test-seam")]
    pub fn open_dialogs(&self) -> usize {
        self.dialogs.len()
    }

    pub fn key_deleted(&mut self, owner: u32, key: &str) {
        self.end_key(owner, key);
    }

    pub fn certificate_replaced(&mut self, owner: u32, key: &str) {
        self.end_key(owner, key);
    }

    /// Any change of the key's policy, to any value.
    pub fn policy_changed(&mut self, owner: u32, key: &str) {
        self.end_key(owner, key);
    }

    fn end_key(&mut self, owner: u32, key: &str) {
        let same = |s: &Subject| s.owner == owner && s.key == key;
        self.approvals.retain(|a| !same(&a.subject));
        for d in self.dialogs.iter_mut().filter(|d| same(&d.subject)) {
            d.stale = true;
        }
    }

    fn id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    fn dialog_open(&self, subject: &Subject) -> bool {
        self.dialogs.iter().any(|d| d.subject == *subject)
    }

    fn open_dialog(&mut self, subject: &Subject) -> DialogId {
        let id = DialogId(self.id());
        self.dialogs.push(OpenDialog {
            id,
            subject: subject.clone(),
            stale: false,
        });
        id
    }

    /// Counts one signature under a live approval of `subject`, if there is one.
    fn use_approval(&mut self, subject: &Subject) -> bool {
        let now = self.clock.now();
        self.approvals.retain(|a| a.live(now));
        match self.approvals.iter_mut().find(|a| a.subject == *subject) {
            Some(a) => {
                a.count += 1;
                true
            }
            None => false,
        }
    }

    /// Serves the waiters of `subject` in order: those the approval still covers sign, the first one
    /// beyond it asks, and the rest keep waiting for that dialog.
    fn drain(&mut self, subject: &Subject) -> Vec<Wakeup> {
        let mut out = Vec::new();
        while let Some(i) = self.waiters.iter().position(|w| w.subject == *subject) {
            let wake = if self.use_approval(subject) {
                Wake::Sign
            } else if !self.dialog_open(subject) {
                Wake::Ask(self.open_dialog(subject))
            } else {
                break;
            };
            out.push(Wakeup {
                ticket: self.waiters.remove(i).ticket,
                wake,
            });
        }
        out
    }
}

#[cfg(test)]
mod tests;
