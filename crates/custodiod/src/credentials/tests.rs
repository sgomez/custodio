use super::*;

fn own_pid() -> u32 {
    std::process::id()
}

type R = Result<(), Box<dyn std::error::Error>>;

fn fd_variant(fd: std::os::fd::OwnedFd) -> Result<OwnedVariant, Box<dyn std::error::Error>> {
    Ok(OwnedVariant::try_from(zbus::Variant::from(Fd::from(fd)))?)
}

fn pidfd_of(pid: u32) -> Result<OwnedVariant, Box<dyn std::error::Error>> {
    let pid = rustix::process::Pid::from_raw(i32::try_from(pid)?).ok_or("pid 0")?;
    fd_variant(rustix::process::pidfd_open(
        pid,
        rustix::process::PidfdFlags::empty(),
    )?)
}

fn map(uid: Option<OwnedVariant>, pid: Option<OwnedVariant>) -> HashMap<String, OwnedVariant> {
    let mut m = HashMap::new();
    if let Some(v) = uid {
        m.insert("UnixUserID".to_owned(), v);
    }
    if let Some(v) = pid {
        m.insert("ProcessID".to_owned(), v);
    }
    m
}

/// A complete map for the test process itself, then `edit`ed.
fn full(
    edit: impl FnOnce(&mut HashMap<String, OwnedVariant>),
) -> Result<HashMap<String, OwnedVariant>, Box<dyn std::error::Error>> {
    let mut m = map(Some(num(1_234_567)), Some(num(own_pid())));
    m.insert("ProcessFD".to_owned(), pidfd_of(own_pid())?);
    edit(&mut m);
    Ok(m)
}

fn num(v: u32) -> OwnedVariant {
    OwnedVariant::from(v)
}

#[test]
fn complete_map_with_real_pidfd() -> R {
    assert_eq!(
        caller_from(&full(|_| {})?),
        Ok(Caller {
            uid: 1_234_567,
            pid: own_pid()
        })
    );
    Ok(())
}

#[test]
fn missing_process_fd() -> R {
    let m = full(|m| {
        m.remove("ProcessFD");
    })?;
    assert_eq!(caller_from(&m), Err(CredentialsError::Missing));
    Ok(())
}

#[test]
fn process_fd_of_wrong_type() -> R {
    for v in [num(3), OwnedVariant::from(true)] {
        let m = full(|m| {
            m.insert("ProcessFD".to_owned(), v);
        })?;
        assert_eq!(caller_from(&m), Err(CredentialsError::Missing));
    }
    Ok(())
}

#[test]
fn pidfd_of_another_process_is_refused() -> R {
    let parent = std::os::unix::process::parent_id();
    assert_ne!(parent, own_pid());
    let other = pidfd_of(parent)?;
    let m = full(|m| {
        m.insert("ProcessFD".to_owned(), other);
    })?;
    assert_eq!(caller_from(&m), Err(CredentialsError::Missing));
    Ok(())
}

/// A pidfd of a child that has exited, with the child's pid. With `reap` the child is waited for
/// (fdinfo shows `Pid: -1`); without it the child stays a zombie, returned so it is reaped on drop.
fn exited_child(
    reap: bool,
) -> Result<(u32, OwnedVariant, std::process::Child), Box<dyn std::error::Error>> {
    let mut child = std::process::Command::new("true").spawn()?;
    let pid = child.id();
    let fd = pidfd_of(pid)?;
    if reap {
        child.wait()?;
    } else {
        loop {
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
            if stat.rsplit(") ").next().is_some_and(|r| r.starts_with('Z')) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }
    Ok((pid, fd, child))
}

#[test]
fn pidfd_of_reaped_child_is_refused() -> R {
    // After `wait()` the fdinfo shows `Pid: -1`.
    let (pid, fd, _child) = exited_child(true)?;
    let m = full(|m| {
        m.insert("ProcessID".to_owned(), num(pid));
        m.insert("ProcessFD".to_owned(), fd);
    })?;
    assert_eq!(caller_from(&m), Err(CredentialsError::Missing));
    Ok(())
}

#[test]
fn pidfd_of_reaped_child_is_refused_for_own_pid() -> R {
    let (_, fd, _child) = exited_child(true)?;
    let m = full(|m| {
        m.insert("ProcessFD".to_owned(), fd);
    })?;
    assert_eq!(caller_from(&m), Err(CredentialsError::Missing));
    Ok(())
}

#[test]
fn pidfd_of_zombie_child_is_accepted_for_its_pid() -> R {
    // Current behaviour, not a requirement: an exited but not reaped process still shows its
    // pid in fdinfo. Refusing it would need PIDFD_GET_INFO or /proc access.
    let (pid, fd, _child) = exited_child(false)?;
    let m = full(|m| {
        m.insert("ProcessID".to_owned(), num(pid));
        m.insert("ProcessFD".to_owned(), fd);
    })?;
    assert_eq!(
        caller_from(&m),
        Ok(Caller {
            uid: 1_234_567,
            pid
        })
    );
    Ok(())
}

#[test]
fn process_fd_that_is_not_a_pidfd_is_refused() -> R {
    // /dev/null has no `Pid:` line in its fdinfo.
    let null = fd_variant(std::fs::File::open("/dev/null")?.into())?;
    let m = full(|m| {
        m.insert("ProcessFD".to_owned(), null);
    })?;
    assert_eq!(caller_from(&m), Err(CredentialsError::Missing));
    Ok(())
}

#[test]
fn pidfd_info_parser() {
    let ok = "pos:\t0\nflags:\t02000002\nPid:\t4242\nNSpid:\t4242\n";
    assert_eq!(check_pidfd_info(ok, 4242), Ok(()));
    assert_eq!(check_pidfd_info(ok, 4243), Err(CredentialsError::Missing));
    for bad in [
        "Pid:\t-1\n",
        "pos:\t0\nflags:\t0\n",
        "Pid:\tabc\n",
        "Pid:\t\n",
        "",
    ] {
        assert_eq!(check_pidfd_info(bad, 4242), Err(CredentialsError::Missing));
    }
    assert_eq!(check_pidfd_info("Pid:\t0\n", 0), Ok(()));
}

#[test]
fn errors_name_no_fd() {
    for e in [CredentialsError::Missing, CredentialsError::Bus] {
        let text = format!("{e} {e:?}");
        assert!(!text.chars().any(|c| c.is_ascii_digit()), "{text}");
    }
}

#[test]
fn caller_from_both_fields() -> R {
    let got = caller_from(&full(|m| {
        m.insert("UnixUserID".to_owned(), num(7_654_321));
    })?);
    assert_eq!(
        got,
        Ok(Caller {
            uid: 7_654_321,
            pid: own_pid()
        })
    );
    Ok(())
}

#[test]
fn caller_from_missing_pid() -> R {
    let m = full(|m| {
        m.remove("ProcessID");
    })?;
    assert_eq!(caller_from(&m), Err(CredentialsError::Missing));
    Ok(())
}

#[test]
fn caller_from_missing_uid() -> R {
    let m = full(|m| {
        m.remove("UnixUserID");
    })?;
    assert_eq!(caller_from(&m), Err(CredentialsError::Missing));
    Ok(())
}

#[test]
fn caller_from_wrong_types() -> R {
    for name in ["UnixUserID", "ProcessID"] {
        let m = full(|m| {
            m.insert(name.to_owned(), OwnedVariant::from(true));
        })?;
        assert_eq!(caller_from(&m), Err(CredentialsError::Missing));
    }
    Ok(())
}

#[test]
fn caller_from_empty_map() {
    assert_eq!(caller_from(&HashMap::new()), Err(CredentialsError::Missing));
}

#[test]
fn errors_display() {
    assert_eq!(
        CredentialsError::Missing.to_string(),
        "bus credentials incomplete"
    );
    assert_eq!(
        CredentialsError::Bus.to_string(),
        "bus credentials unavailable"
    );
}

#[test]
fn the_security_label_is_the_byte_array_or_nothing() {
    let label = |v: OwnedVariant| HashMap::from([("LinuxSecurityLabel".to_owned(), v)]);
    let wire = |b: &[u8]| {
        OwnedVariant::try_from(zbus::Variant::from(b.to_vec()))
            .ok()
            .map(label)
            .and_then(|m| label_from(&m))
    };
    // The bus sends the label followed by one NUL.
    assert_eq!(
        wire(b"snap.a.b (enforce)\0"),
        Some(b"snap.a.b (enforce)".to_vec())
    );
    assert_eq!(
        wire(b"snap.a.b (enforce)"),
        Some(b"snap.a.b (enforce)".to_vec())
    );
    assert_eq!(wire(b"\0"), None);
    assert_eq!(wire(b""), None);
    assert_eq!(wire(b"x\0y\0"), None);
    assert_eq!(wire(b"x\0\0"), None);
    assert_eq!(label_from(&HashMap::new()), None);
    assert_eq!(label_from(&label(num(7))), None);
}
