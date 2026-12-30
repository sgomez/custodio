//! The program named by the real `comm` of a process: a re-executed copy of this binary takes the name.

use std::ffi::OsString;
use std::io::Read;
use std::os::unix::ffi::OsStringExt;
use std::process::{Child, Stdio};
use std::time::{Duration, Instant};

use super::*;

const CHILD_ENV: &str = "CUSTODIO_DIALOG_DETAILS_COMM";

/// The re-executed copy of this binary: sets its `comm`, then waits for its stdin to close.
#[test]
fn comm_child() {
    let Some(name) = std::env::var_os(CHILD_ENV) else {
        return;
    };
    assert!(std::fs::write("/proc/self/comm", name.into_vec()).is_ok());
    let mut sink = Vec::new();
    let _ = std::io::stdin().read_to_end(&mut sink);
}

/// A child process whose `comm` is `name` (at most 15 bytes), once the kernel shows it.
fn child_named(name: &[u8]) -> Result<Child, Box<dyn Error>> {
    let exe = std::env::current_exe()?;
    let child = custodio_it::spawn::closed_fds(exe)
        .args([
            "--exact",
            "dialog_details::process::comm_child",
            "--test-threads=1",
        ])
        .env(CHILD_ENV, OsString::from_vec(name.to_vec()))
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let mut want: Vec<u8> = name.iter().copied().take(15).collect();
    want.push(b'\n');
    let path = format!("/proc/{}/comm", child.id());
    let start = Instant::now();
    while std::fs::read(&path).ok().as_deref() != Some(want.as_slice()) {
        if start.elapsed() > Duration::from_secs(20) {
            return Err("the child never took its name".into());
        }
        std::thread::yield_now();
    }
    Ok(child)
}

/// Signs as the process `pid` and returns the details polkit got.
async fn sign_as(rig: &Rig, pid: u32) -> Result<HashMap<String, String>, Box<dyn Error>> {
    rig.who.set(Some(pid), None);
    let before = rig.recorded().len();
    sign(&rig.f.client, "k", CKM_RSA_PKCS, &digest_info()).await?;
    rig.recorded()
        .get(before)
        .cloned()
        .ok_or_else(|| "no question".into())
}

#[test]
fn a_native_process_names_its_process_name() -> TestResult {
    zbus::block_on(async {
        // The real `comm`, read through the real reader: no injected one here.
        let sink = Arc::new(Sink::default());
        let who = Who::default();
        let f = Fixture::start_full(
            Answer::Yes,
            {
                let who = who.clone();
                move |_: &Connection| who
            },
            sink,
            None,
            Some(source(AppIdOutcome::None)),
        )
        .await?;
        put_rsa(&f, "k")?;
        let rig = Rig {
            f,
            who,
            comm: Comm::new(None),
            sink: Arc::new(Sink::default()),
        };
        for name in ["my-prog", "prögram-é"] {
            let mut child = child_named(name.as_bytes())?;
            let got = sign_as(&rig, child.id()).await;
            let _ = child.kill();
            let _ = child.wait();
            assert_eq!(got?, expected(&native(name), Op::Sign), "{name}");
        }
        Ok(())
    })
}

#[test]
fn hostile_names_of_a_real_process_are_unknown() -> TestResult {
    zbus::block_on(async {
        let who = Who::default();
        let f = Fixture::start_full(
            Answer::Yes,
            {
                let who = who.clone();
                move |_: &Connection| who
            },
            Arc::new(Sink::default()),
            None,
            Some(source(AppIdOutcome::None)),
        )
        .await?;
        put_rsa(&f, "k")?;
        let rig = Rig {
            f,
            who,
            comm: Comm::new(None),
            sink: Arc::new(Sink::default()),
        };
        let hostile: [&[u8]; 8] = [
            b"<b>x</b>",
            b"a\nb",
            b"a\rb",
            b"\x1b[31mred",
            "a\u{85}b".as_bytes(),
            "a\u{202e}b".as_bytes(),
            b"$(x)",
            b"a&b",
        ];
        for name in hostile {
            let mut child = child_named(name)?;
            let got = sign_as(&rig, child.id()).await;
            let _ = child.kill();
            let _ = child.wait();
            let got = got?;
            assert_eq!(got, expected(&Program::Unknown, Op::Sign), "{name:?}");
            assert_clean(&got);
        }
        Ok(())
    })
}
