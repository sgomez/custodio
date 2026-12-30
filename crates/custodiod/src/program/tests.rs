use super::*;
use crate::app_id::validate;
use crate::app_id_source::FakeAppIdSource;
use std::os::fd::OwnedFd;
use std::sync::mpsc;
use zbus::block_on;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn own_pidfd() -> Result<OwnedFd, rustix::io::Errno> {
    rustix::process::pidfd_open(
        rustix::process::getpid(),
        rustix::process::PidfdFlags::empty(),
    )
}

fn flatpak(id: &str) -> FakeAppIdSource {
    FakeAppIdSource::reading(id).unwrap_or_else(|| FakeAppIdSource::new(AppIdOutcome::Undetermined))
}

fn none() -> FakeAppIdSource {
    FakeAppIdSource::new(AppIdOutcome::None)
}

fn pid_is(pid: u32) -> PidReader {
    Arc::new(move |_| Some(pid))
}

fn comm_is(text: &[u8]) -> CommReader {
    let text = text.to_vec();
    Arc::new(move |_| Some(text.clone()))
}

fn no_comm() -> CommReader {
    Arc::new(|_| None)
}

fn identifier(source: FakeAppIdSource, comm: CommReader) -> Identifier<FakeAppIdSource> {
    Identifier::new(source).with_parts(Duration::from_secs(5), 4, pid_is(7), comm)
}

fn run(
    id: &Identifier<FakeAppIdSource>,
    label: Option<&[u8]>,
) -> Result<Program, rustix::io::Errno> {
    let fd = own_pidfd()?;
    Ok(block_on(id.identify(fd.as_fd(), 1000, label)))
}

fn snap(s: &str) -> Program {
    Program::from_raw(Program::Snap, s)
}

fn native(s: &str) -> Program {
    Program::from_raw(Program::Native, s)
}

fn app(s: &str) -> Program {
    Program::from_raw(Program::Flatpak, s)
}

const FP: &str = "org.example.App";

#[test]
fn snap_name_comes_from_an_enforce_label() -> TestResult {
    let id = identifier(none(), no_comm());
    for (label, want) in [
        ("snap.foo.bar (enforce)", "foo"),
        ("snap.foo.hook.configure (enforce)", "foo"),
        ("snap.foo.bar.baz (enforce)", "foo"),
        ("snap.my-snap_2.x (enforce)", "my-snap_2"),
    ] {
        assert_eq!(run(&id, Some(label.as_bytes()))?, snap(want), "{label}");
    }
    Ok(())
}

#[test]
fn labels_that_are_not_snap_labels_fall_through() -> TestResult {
    let long = format!("snap.foo.bar{} (enforce)", "x".repeat(300));
    let cases: Vec<(&str, Option<Vec<u8>>)> = vec![
        ("no label", None),
        ("unconfined", Some(b"unconfined".to_vec())),
        ("other profile", Some(b"/usr/bin/foo (enforce)".to_vec())),
        ("complain", Some(b"snap.foo.bar (complain)".to_vec())),
        ("no mode", Some(b"snap.foo.bar".to_vec())),
        ("bad mode", Some(b"snap.foo.bar (kill)".to_vec())),
        ("mode case", Some(b"snap.foo.bar (Enforce)".to_vec())),
        ("stacked", Some(b"snap.foo.bar//&other (enforce)".to_vec())),
        ("child", Some(b"snap.foo.bar//child (enforce)".to_vec())),
        (
            "selinux",
            Some(b"system_u:system_r:unconfined_t:s0".to_vec()),
        ),
        ("nul", Some(b"snap.foo.bar\0 (enforce)".to_vec())),
        ("trailing nul", Some(b"snap.foo.bar (enforce)\0".to_vec())),
        ("not utf8", Some(b"snap.foo.\xff (enforce)".to_vec())),
        ("space before", Some(b" snap.foo.bar (enforce)".to_vec())),
        ("space after", Some(b"snap.foo.bar (enforce) ".to_vec())),
        ("newline", Some(b"snap.foo.bar (enforce)\n".to_vec())),
        ("empty", Some(Vec::new())),
        ("too long", Some(long.into_bytes())),
        (
            "not snap. prefix",
            Some(b"snapfoo.bar.baz (enforce)".to_vec()),
        ),
    ];
    let native_id = identifier(none(), comm_is(b"calc\n"));
    let flatpak_id = identifier(flatpak(FP), comm_is(b"calc\n"));
    for (what, label) in cases {
        assert_eq!(run(&native_id, label.as_deref())?, native("calc"), "{what}");
        assert_eq!(run(&flatpak_id, label.as_deref())?, app(FP), "{what}");
    }
    Ok(())
}

#[test]
fn snap_claims_with_an_unusable_name_are_unknown() -> TestResult {
    let id = identifier(flatpak(FP), comm_is(b"calc"));
    let long = format!("snap.{}.app (enforce)", "a".repeat(65));
    for label in [
        "snap.<b>.app (enforce)",
        "snap.$(x).app (enforce)",
        "snap.a&b.app (enforce)",
        "snap..app (enforce)",
        "snap.foo (enforce)",
        "snap.foo. (enforce)",
        "snap. (enforce)",
        "snap.foo bar.app (enforce)",
        long.as_str(),
    ] {
        assert_eq!(
            run(&id, Some(label.as_bytes()))?,
            Program::Unknown,
            "{label}"
        );
    }
    // The same inputs, one mode away from the claim, name the next in the order.
    assert_eq!(run(&id, Some(b"snap.foo.app (complain)"))?, app(FP));
    Ok(())
}

#[test]
fn order_is_snap_then_flatpak_then_comm_then_unknown() -> TestResult {
    let label: &[u8] = b"snap.foo.bar (enforce)";
    assert_eq!(
        run(&identifier(flatpak(FP), comm_is(b"calc")), Some(label))?,
        snap("foo")
    );
    assert_eq!(
        run(&identifier(flatpak(FP), comm_is(b"calc")), None)?,
        app(FP)
    );
    assert_eq!(
        run(&identifier(none(), comm_is(b"calc")), None)?,
        native("calc")
    );
    assert_eq!(run(&identifier(none(), no_comm()), None)?, Program::Unknown);
    Ok(())
}

#[test]
fn flatpak_from_a_cgroup_scope() -> TestResult {
    use crate::app_id_source::CgroupAppIdSource;
    let uid = 1001;
    let dir = tempfile::tempdir()?;
    let scope = dir.path().join(format!(
        "user.slice/user-{uid}.slice/user@{uid}.service/app.slice/app-flatpak-{FP}-5151.scope"
    ));
    std::fs::create_dir_all(&scope)?;
    std::fs::write(
        scope.join("cgroup.procs"),
        format!("{}\n", std::process::id()),
    )?;
    let source = CgroupAppIdSource::with_root(dir.path().to_path_buf(), Duration::from_secs(5), 2);
    let id = Identifier::new(source).with_parts(Duration::from_secs(5), 2, pid_is(4242), no_comm());
    let fd = own_pidfd()?;
    assert_eq!(block_on(id.identify(fd.as_fd(), uid, None)), app(FP));
    Ok(())
}

#[test]
fn undetermined_lookup_is_unknown_even_with_comm() -> TestResult {
    let id = identifier(
        FakeAppIdSource::new(AppIdOutcome::Undetermined),
        comm_is(b"calc"),
    );
    assert_eq!(run(&id, None)?, Program::Unknown);
    Ok(())
}

#[test]
fn flatpak_id_failing_the_cleaning_is_unknown() -> TestResult {
    // 70 characters: a valid Flatpak id, over the dialog's bound.
    let long = format!("org.example.{}", "A".repeat(58));
    assert!(validate(long.as_bytes()).is_some());
    let id = identifier(flatpak(&long), comm_is(b"calc"));
    assert_eq!(run(&id, None)?, Program::Unknown);
    Ok(())
}

#[test]
fn real_comm_of_the_test_process() -> TestResult {
    let id = Identifier::new(none());
    let fd = own_pidfd()?;
    let got = block_on(id.identify(fd.as_fd(), 1000, None));
    let comm = std::fs::read_to_string("/proc/self/comm")?;
    assert_eq!(
        got,
        Program::from_raw(Program::Native, comm.trim_end_matches('\n'))
    );
    assert!(matches!(got, Program::Native(_)), "{got:?}");
    Ok(())
}

#[test]
fn comm_with_diacritics_and_newline() -> TestResult {
    let id = identifier(none(), comm_is("Café\n".as_bytes()));
    assert_eq!(run(&id, None)?, native("Café"));
    Ok(())
}

#[test]
fn comm_routes_to_unknown() -> TestResult {
    let long = "a".repeat(65);
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", b"".to_vec()),
        ("newline only", b"\n".to_vec()),
        ("markup", b"<b>x</b>\n".to_vec()),
        ("control", b"a\x07b\n".to_vec()),
        ("substitution", b"$(key)\n".to_vec()),
        ("over bound", long.into_bytes()),
        ("not utf8", b"\xff\xfe\n".to_vec()),
        ("two lines", b"a\nb\n".to_vec()),
        ("double space", b"a  b\n".to_vec()),
    ];
    for (what, comm) in cases {
        assert_eq!(
            run(&identifier(none(), comm_is(&comm)), None)?,
            Program::Unknown,
            "{what}"
        );
    }
    assert_eq!(run(&identifier(none(), no_comm()), None)?, Program::Unknown);
    Ok(())
}

#[test]
fn unreadable_pidfd_is_unknown() -> TestResult {
    let id = Identifier::new(none()).with_parts(
        Duration::from_secs(5),
        4,
        Arc::new(|_| None),
        comm_is(b"calc"),
    );
    assert_eq!(run(&id, None)?, Program::Unknown);
    Ok(())
}

#[test]
fn a_pid_that_changed_during_the_read_lends_no_name() -> TestResult {
    let calls = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let counter = Arc::clone(&calls);
    let reader: PidReader =
        Arc::new(move |_| Some(counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst)));
    let id =
        Identifier::new(none()).with_parts(Duration::from_secs(5), 4, reader, comm_is(b"calc"));
    assert_eq!(run(&id, None)?, Program::Unknown);
    // Negative control: a pid that stays the same is used.
    assert_eq!(
        run(&identifier(none(), comm_is(b"calc")), None)?,
        native("calc")
    );
    Ok(())
}

#[test]
fn the_pid_read_before_is_the_pid_whose_comm_is_read() -> TestResult {
    let seen = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let sink = Arc::clone(&seen);
    let comm: CommReader = Arc::new(move |pid| {
        sink.store(pid, std::sync::atomic::Ordering::SeqCst);
        Some(b"calc".to_vec())
    });
    assert_eq!(run(&identifier(none(), comm), None)?, native("calc"));
    assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 7);
    Ok(())
}

#[test]
fn pidfd_of_a_dead_process_is_unknown() -> TestResult {
    let mut child = std::process::Command::new("true").spawn()?;
    let pid = rustix::process::Pid::from_raw(i32::try_from(child.id())?).ok_or("pid 0")?;
    let fd = rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty())?;
    child.wait()?;
    let id = Identifier::new(none());
    assert_eq!(
        block_on(id.identify(fd.as_fd(), 1000, None)),
        Program::Unknown
    );
    Ok(())
}

#[test]
fn a_slow_comm_read_is_unknown_within_the_deadline() -> TestResult {
    let (tx, rx) = mpsc::channel::<()>();
    let rx = std::sync::Mutex::new(rx);
    let slow: CommReader = Arc::new(move |_| {
        let _ = rx.lock().ok()?.recv();
        Some(b"calc".to_vec())
    });
    let id = Identifier::new(none()).with_parts(Duration::from_millis(50), 4, pid_is(7), slow);
    let begin = Instant::now();
    assert_eq!(run(&id, None)?, Program::Unknown);
    assert!(begin.elapsed() < Duration::from_secs(5));
    drop(tx);
    Ok(())
}

#[test]
fn a_slow_lookup_leaves_no_time_for_comm() -> TestResult {
    struct Slow;
    impl AppIdSource for Slow {
        fn app_id(&self, _: BorrowedFd<'_>, _: u32) -> impl Future<Output = AppIdOutcome> + Send {
            std::thread::sleep(Duration::from_millis(80));
            std::future::ready(AppIdOutcome::None)
        }
    }
    let started = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = Arc::clone(&started);
    let comm: CommReader = Arc::new(move |_| {
        flag.store(true, std::sync::atomic::Ordering::SeqCst);
        Some(b"calc".to_vec())
    });
    let id = Identifier::new(Slow).with_parts(Duration::from_millis(50), 4, pid_is(7), comm);
    let fd = own_pidfd()?;
    assert_eq!(
        block_on(id.identify(fd.as_fd(), 1000, None)),
        Program::Unknown
    );
    assert!(!started.load(std::sync::atomic::Ordering::SeqCst));
    Ok(())
}

#[test]
fn comm_gets_only_the_time_left() -> TestResult {
    struct Slow;
    impl AppIdSource for Slow {
        fn app_id(&self, _: BorrowedFd<'_>, _: u32) -> impl Future<Output = AppIdOutcome> + Send {
            std::thread::sleep(Duration::from_millis(150));
            std::future::ready(AppIdOutcome::None)
        }
    }
    let (tx, rx) = mpsc::channel::<()>();
    let rx = std::sync::Mutex::new(rx);
    let blocked: CommReader = Arc::new(move |_| {
        let _ = rx.lock().ok()?.recv();
        None
    });
    // 600 ms in total: the lookup takes 150 ms, so the blocked read is cut at about 450 ms, not at 600 + 150.
    let id = Identifier::new(Slow).with_parts(Duration::from_millis(600), 4, pid_is(7), blocked);
    let fd = own_pidfd()?;
    let begin = Instant::now();
    assert_eq!(
        block_on(id.identify(fd.as_fd(), 1000, None)),
        Program::Unknown
    );
    let took = begin.elapsed();
    assert!(took < Duration::from_millis(700), "{took:?}");
    drop(tx);
    Ok(())
}

#[test]
fn stuck_comm_reads_are_capped() -> TestResult {
    let (tx, rx) = mpsc::channel::<()>();
    let rx = Arc::new(std::sync::Mutex::new(rx));
    let starts = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let (gate, count) = (Arc::clone(&rx), Arc::clone(&starts));
    let blocked: CommReader = Arc::new(move |_| {
        count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let _ = gate.lock().ok()?.recv();
        None
    });
    let id = Identifier::new(none()).with_parts(Duration::from_millis(50), 1, pid_is(7), blocked);
    assert_eq!(run(&id, None)?, Program::Unknown);
    assert_eq!(run(&id, None)?, Program::Unknown);
    assert_eq!(
        starts.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the second read must not start"
    );
    drop(tx);
    Ok(())
}

fn after(
    id: &Identifier<FakeAppIdSource>,
    label: Option<&[u8]>,
    app_id: AppIdOutcome,
    start: Instant,
) -> Result<Program, rustix::io::Errno> {
    let fd = own_pidfd()?;
    Ok(block_on(id.identify_after(
        fd.as_fd(),
        label,
        app_id,
        start,
    )))
}

#[test]
fn identify_after_uses_the_given_lookup_and_never_asks_the_source() -> TestResult {
    // The source would say Flatpak; the lookup that was already made says none, so `comm` is used.
    let id = identifier(flatpak("org.example.App"), comm_is(b"tool\n"));
    let now = Instant::now();
    assert_eq!(
        after(&id, None, AppIdOutcome::None, now)?,
        Program::from_raw(Program::Native, "tool")
    );
    let read = validate(b"org.example.Other").map(AppIdOutcome::Read);
    assert_eq!(
        after(&id, None, read.ok_or("id")?, now)?,
        Program::from_raw(Program::Flatpak, "org.example.Other")
    );
    assert_eq!(
        after(&id, None, AppIdOutcome::Undetermined, now)?,
        Program::Unknown
    );
    // A snap label wins over the lookup.
    assert_eq!(
        after(
            &id,
            Some(b"snap.foo.bar (enforce)"),
            AppIdOutcome::None,
            now
        )?,
        snap("foo")
    );
    Ok(())
}

#[test]
fn identify_after_counts_the_time_from_the_start_it_was_given() -> TestResult {
    let id = Identifier::new(none()).with_parts(
        Duration::from_secs(1),
        4,
        pid_is(7),
        comm_is(b"tool\n"),
    );
    let Some(long_ago) = Instant::now().checked_sub(Duration::from_secs(2)) else {
        return Ok(());
    };
    assert_eq!(
        after_none(&id, long_ago)?,
        Program::Unknown,
        "the deadline had passed"
    );
    Ok(())
}

fn after_none(
    id: &Identifier<FakeAppIdSource>,
    start: Instant,
) -> Result<Program, rustix::io::Errno> {
    after(id, None, AppIdOutcome::None, start)
}

#[test]
fn snap_program_says_something_only_for_a_snap_claim() {
    assert_eq!(
        snap_program(Some(b"snap.foo.bar (enforce)")),
        Some(snap("foo"))
    );
    assert_eq!(
        snap_program(Some(b"snap.foo (enforce)")),
        Some(Program::Unknown)
    );
    assert_eq!(snap_program(Some(b"snap.foo.bar (complain)")), None);
    assert_eq!(snap_program(Some(b"/usr/bin/x (enforce)")), None);
    assert_eq!(snap_program(None), None);
}

#[test]
fn no_source_determines_nothing() -> TestResult {
    let fd = own_pidfd()?;
    assert_eq!(
        block_on(NoSource.app_id(fd.as_fd(), 1000)),
        AppIdOutcome::Undetermined
    );
    Ok(())
}
