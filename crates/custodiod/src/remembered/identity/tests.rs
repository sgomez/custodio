//! Tests of the identity of a process.

use std::error::Error;
use std::os::fd::{AsFd, OwnedFd};

use rustix::process::{Pid, PidfdFlags, pidfd_open};

use super::*;

fn pidfd(pid: u32) -> Result<OwnedFd, Box<dyn Error>> {
    let pid = Pid::from_raw(i32::try_from(pid)?).ok_or("no pid")?;
    Ok(pidfd_open(pid, PidfdFlags::empty())?)
}

#[test]
fn a_pidfd_gives_the_identity_of_its_process_and_nothing_else_does() -> Result<(), Box<dyn Error>> {
    let me = pidfd(std::process::id())?;
    let again = pidfd(std::process::id())?;
    let a = identity_of(me.as_fd());
    assert!(a.is_some());
    assert_eq!(a, identity_of(again.as_fd()));
    let mut child = std::process::Command::new("sleep").arg("5").spawn()?;
    let other = pidfd(child.id())?;
    let b = identity_of(other.as_fd());
    let _ = child.kill();
    let _ = child.wait();
    assert!(b.is_some());
    assert_ne!(a, b);
    let file = std::fs::File::open("/proc/self/status")?;
    assert_eq!(identity_of(file.as_fd()), None);
    let (r, _w) = std::io::pipe()?;
    assert_eq!(identity_of(r.as_fd()), None);
    Ok(())
}
