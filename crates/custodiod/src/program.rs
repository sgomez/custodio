//! Names the program that calls the service (SPEC Design 1), from the process the bus pinned (`ProcessFD`) or the
//! snap socket's peer pidfd, never from an argument or anything a client sends.
//!
//! The order is: (1) a snap, from an `AppArmor` label that is exactly a snap profile in enforce mode
//! ([`peer_label::snap_claim`], the rules of the snap socket); (2) a Flatpak app-id from the cgroup scope lookup
//! ([`AppIdSource`]); (3) the `comm` of the process; (4) unknown. Every name goes through
//! [`dialog::clean::program_name`](crate::dialog::clean::program_name): a value that fails is unknown.
//!
//! Decisions that follow the conservative reading of SPEC:
//! - A label that starts with `snap.`, is well formed and in enforce mode claims to be a snap. If its name is
//!   unusable (fails the cleaning, or the label has no app part) the result is unknown, with no fall-through to a
//!   lower-priority name that would misname the caller. A label that is not an enforce snap label (any structural
//!   fault, complain, `unconfined`, another profile) says nothing and the order goes on.
//! - The lookup says `None` (not in a Flatpak scope): the order goes on to `comm`. It says `Undetermined` (a
//!   Flatpak scope or a failed read): unknown, since `comm` would name the sandbox's helper, not the app.
//! - `comm` is read by pid from `/proc/<pid>/comm` (world readable; never `exe`, `environ` or `cmdline`, which another
//!   user's process denies). It is used only if the pidfd gives the same pid before and after the read, so a reused
//!   pid never lends its name.
//! - The whole identification takes at most the deadline (1 s, the lookup's): `comm` gets the time left. A read past
//!   it runs on a thread of its own, held by a limiter of its own with the same cap as the lookup's; at the cap no
//!   read is started and the result is unknown.
//!
//! Identification never fails a request: it returns a [`Program`], never an error.

use std::io::Read;
use std::os::fd::{AsFd, BorrowedFd};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::app_id::AppIdOutcome;
use crate::app_id_source::limiter::Limiter;
use crate::app_id_source::{AppIdSource, LOOKUP_DEADLINE, MAX_STUCK, read_pid};
use crate::dialog::message::Program;
use crate::peer_label::{SnapClaim, snap_claim};

/// Longest `comm` file looked at (the kernel's names are 15 bytes and a newline).
const MAX_COMM_BYTES: u64 = 64;

/// Reads the pid of a pidfd. Tests replace it.
type PidReader = Arc<dyn Fn(BorrowedFd<'_>) -> Option<u32> + Send + Sync>;
/// Reads the bytes of `/proc/<pid>/comm`. Tests replace it.
type CommReader = Arc<dyn Fn(u32) -> Option<Vec<u8>> + Send + Sync>;

/// The bytes of `/proc/<pid>/comm`, as the kernel gives them.
fn read_comm(pid: u32) -> Option<Vec<u8>> {
    let file = std::fs::File::open(format!("/proc/{pid}/comm")).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_COMM_BYTES).read_to_end(&mut bytes).ok()?;
    Some(bytes)
}

/// What a label alone says: `Some` when it claims to be a snap (a name, or unknown if the claim has no usable name),
/// `None` when it says nothing and the order goes on.
#[must_use]
pub fn snap_program(label: Option<&[u8]>) -> Option<Program> {
    match label.map_or(SnapClaim::Not, snap_claim) {
        SnapClaim::Name(name) => Some(Program::from_raw(Program::Snap, name)),
        SnapClaim::Malformed => Some(Program::Unknown),
        SnapClaim::Not => None,
    }
}

/// A source for an [`Identifier`] that is only used through [`Identifier::identify_after`]: the lookup was made
/// elsewhere, so this one says it could not determine anything.
pub struct NoSource;

impl AppIdSource for NoSource {
    fn app_id(
        &self,
        _: BorrowedFd<'_>,
        _: u32,
    ) -> impl std::future::Future<Output = AppIdOutcome> + Send {
        std::future::ready(AppIdOutcome::Undetermined)
    }
}

/// Finds the program of a pinned process.
pub struct Identifier<S> {
    source: S,
    deadline: Duration,
    comm_limiter: Limiter,
    pid_reader: PidReader,
    comm_reader: CommReader,
}

impl<S: AppIdSource> Identifier<S> {
    /// The identifier of the service: the documented deadline and cap, the real readers.
    #[must_use]
    pub fn new(source: S) -> Self {
        Self {
            source,
            deadline: LOOKUP_DEADLINE,
            comm_limiter: Limiter::new(LOOKUP_DEADLINE, MAX_STUCK),
            pid_reader: Arc::new(read_pid),
            comm_reader: Arc::new(read_comm),
        }
    }

    /// Replaces the reader of `/proc/<pid>/comm`, so a test can give a name no process can have (over 64 bytes) or
    /// none.
    #[must_use]
    pub fn with_comm_reader(
        mut self,
        reader: impl Fn(u32) -> Option<Vec<u8>> + Send + Sync + 'static,
    ) -> Self {
        self.comm_reader = Arc::new(reader);
        self
    }

    #[cfg(test)]
    fn with_parts(
        mut self,
        deadline: Duration,
        cap: usize,
        pid_reader: PidReader,
        comm_reader: CommReader,
    ) -> Self {
        self.deadline = deadline;
        self.comm_limiter = Limiter::new(deadline, cap);
        self.pid_reader = pid_reader;
        self.comm_reader = comm_reader;
        self
    }

    /// The program behind `pidfd`, whose bus credentials say `uid`; `label` is the caller's `AppArmor` label
    /// bytes when the caller has them. Never fails: what cannot be told is [`Program::Unknown`].
    pub async fn identify(&self, pidfd: BorrowedFd<'_>, uid: u32, label: Option<&[u8]>) -> Program {
        let start = Instant::now();
        if let Some(program) = snap_program(label) {
            return program;
        }
        let app_id = self.source.app_id(pidfd, uid).await;
        self.identify_after(pidfd, label, app_id, start).await
    }

    /// As [`identify`](Self::identify) when the app-id lookup was already made (`app_id`) and began at `start`: the
    /// request asks the source once, for its journal entry and for the name, and the deadline counts from `start`.
    pub async fn identify_after(
        &self,
        pidfd: BorrowedFd<'_>,
        label: Option<&[u8]>,
        app_id: AppIdOutcome,
        start: Instant,
    ) -> Program {
        if let Some(program) = snap_program(label) {
            return program;
        }
        match app_id {
            AppIdOutcome::Read(id) => return Program::from_raw(Program::Flatpak, id.as_str()),
            AppIdOutcome::Undetermined => return Program::Unknown,
            AppIdOutcome::None => {}
        }
        let Some(left) = self
            .deadline
            .checked_sub(start.elapsed())
            .filter(|d| !d.is_zero())
        else {
            return Program::Unknown;
        };
        self.native(pidfd, left).await
    }

    async fn native(&self, pidfd: BorrowedFd<'_>, left: Duration) -> Program {
        let Ok(owned) = pidfd.try_clone_to_owned() else {
            return Program::Unknown;
        };
        let (pid_reader, comm_reader) =
            (Arc::clone(&self.pid_reader), Arc::clone(&self.comm_reader));
        let bytes = self
            .comm_limiter
            .run_within(left, move || {
                let before = pid_reader(owned.as_fd())?;
                let bytes = comm_reader(before)?;
                // The pidfd names the process, not the number: the same pid after the read means the name is its.
                (pid_reader(owned.as_fd()) == Some(before)).then_some(bytes)
            })
            .await
            .flatten();
        let Some(bytes) = bytes else {
            return Program::Unknown;
        };
        let text = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
        std::str::from_utf8(text)
            .map_or(Program::Unknown, |t| Program::from_raw(Program::Native, t))
    }
}

#[cfg(test)]
mod tests;
