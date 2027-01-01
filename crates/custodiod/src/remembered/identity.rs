//! The identity of a process from its pidfd: the pidfs inode id, which is unique for the life of the boot and
//! the same for every descriptor of one process. Never the pid number, which can be reused.

use std::os::fd::BorrowedFd;

use rustix::fs::{fstat, fstatfs};

use super::Identity;

/// `PIDFS_MAGIC` (`linux/magic.h`): the filesystem of a pidfd.
const PIDFS_MAGIC: i64 = 0x5049_4446;

/// The identity of the process `pidfd` names, or `None` if the descriptor is not on pidfs (then the caller
/// has no identity and every `Sign` asks).
#[must_use]
pub fn identity_of(pidfd: BorrowedFd<'_>) -> Option<Identity> {
    let fs = fstatfs(pidfd).ok()?;
    // `f_type` is i32 or i64 depending on the target.
    #[allow(clippy::unnecessary_cast, clippy::cast_lossless)]
    if fs.f_type as i64 != PIDFS_MAGIC {
        return None;
    }
    Some(Identity(fstat(pidfd).ok()?.st_ino))
}

#[cfg(test)]
mod tests;
