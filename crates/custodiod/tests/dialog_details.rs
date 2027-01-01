//! What the four polkit checks send as details (F232): the program (F231) and the key id, in the message of F230.
//! Private bus, scripted polkit that records the details it receives, the fake app-id source, an injected reader of
//! `comm`, and a re-executed copy of this binary whose `comm` carries a chosen name.

use std::collections::{BTreeMap, HashMap};
use std::error::Error;
use std::future::Future;
use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex, PoisonError};

use custodiod::app_id::AppIdOutcome;
use custodiod::app_id_source::{FakeAppIdSource, GuardedSource};
use custodiod::audit::{Caller, Operation as Op};
use custodiod::credentials::{BusCredentials, CallerCredentials, CredentialsError, Pinned};
use custodiod::dialog::clean;
use custodiod::dialog::message::{Details, Operation, Program, details};
use custodiod::polkit::{
    ACTION_ID, BATCH_ACTION_ID, DELETE_ACTION_ID, IMPORT_ACTION_ID, POLICY_ACTION_ID,
    REPLACE_ACTION_ID,
};
use zbus::Connection;

use crate::app_id_audit::{Fail, Sink, drive, put_rsa, snapshot};
use crate::bus::{Answer, CommReader, Fixture, TestResult, call, error_name, sign};
use crate::common::{CKM_RSA_PKCS, digest_info, uid};

#[path = "dialog_details/process.rs"]
mod process;

const NAME: &str = "tester";

/// What the fake credentials say about the next caller. Shared, so one service serves many callers.
#[derive(Clone, Default)]
struct Who(Arc<Mutex<Next>>);

/// The pid and the label of the next caller.
type Next = (Option<u32>, Option<Vec<u8>>);

impl Who {
    fn set(&self, pid: Option<u32>, label: Option<&[u8]>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = (pid, label.map(<[u8]>::to_vec));
    }

    fn own(label: Option<&[u8]>) -> Self {
        let who = Self::default();
        who.set(Some(std::process::id()), label);
        who
    }
}

fn pidfd_of(pid: u32) -> Option<OwnedFd> {
    let pid = rustix::process::Pid::from_raw(i32::try_from(pid).ok()?)?;
    rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()).ok()
}

impl CallerCredentials for Who {
    async fn credentials(&self, sender: &str) -> Result<Caller, CredentialsError> {
        self.pinned_with_label(sender).await.map(|p| p.caller)
    }

    async fn pinned_credentials(
        &self,
        sender: &str,
    ) -> Result<(Caller, Option<OwnedFd>), CredentialsError> {
        self.pinned_with_label(sender)
            .await
            .map(|p| (p.caller, p.pidfd))
    }

    fn pinned_with_label(
        &self,
        _: &str,
    ) -> impl Future<Output = Result<Pinned, CredentialsError>> + Send {
        let (pid, label) = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        std::future::ready(match pid {
            Some(pid) => Ok(Pinned {
                caller: Caller { uid: uid(), pid },
                pidfd: pidfd_of(pid),
                label,
            }),
            None => Err(CredentialsError::Missing),
        })
    }
}

/// A `comm` the test chooses: `None` reads nothing.
#[derive(Clone)]
struct Comm(Arc<Mutex<Option<Vec<u8>>>>);

impl Comm {
    fn new(name: Option<&str>) -> Self {
        Self(Arc::new(Mutex::new(
            name.map(|n| format!("{n}\n").into_bytes()),
        )))
    }

    fn set(&self, bytes: Option<Vec<u8>>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = bytes;
    }

    fn reader(&self) -> CommReader {
        let me = self.clone();
        Arc::new(move |_| me.0.lock().unwrap_or_else(PoisonError::into_inner).clone())
    }
}

/// The source's answer for the app-id: none (not in a Flatpak scope), a Flatpak app-id, or undetermined.
fn source(outcome: AppIdOutcome) -> GuardedSource {
    GuardedSource::new(FakeAppIdSource::new(outcome))
}

fn app(id: &str) -> Result<AppIdOutcome, Box<dyn Error>> {
    Ok(AppIdOutcome::Read(
        custodiod::app_id::validate(id.as_bytes()).ok_or("app id")?,
    ))
}

struct Rig {
    f: Fixture,
    who: Who,
    sink: Arc<Sink>,
}

impl Rig {
    async fn start(
        op: Op,
        answer: Answer,
        outcome: AppIdOutcome,
        who: Who,
        comm: Comm,
    ) -> Result<Self, Box<dyn Error>> {
        let sink = Arc::new(Sink::default());
        let shared = who.clone();
        let f = Fixture::start_all(
            answer,
            move |_: &Connection| shared,
            sink.clone(),
            None,
            (Some(source(outcome)), Some(comm.reader())),
        )
        .await?;
        if op != Op::Import {
            put_rsa(&f, "k")?;
        }
        Ok(Self { f, who, sink })
    }

    fn recorded(&self) -> Vec<HashMap<String, String>> {
        self.f
            .details
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The one question polkit got.
    fn only(&self) -> Result<HashMap<String, String>, Box<dyn Error>> {
        let mut all = self.recorded();
        if all.len() != 1 {
            return Err(format!("{} questions", all.len()).into());
        }
        Ok(all.remove(0))
    }
}

fn operation_of(op: Op) -> Operation {
    match op {
        Op::Sign => Operation::Sign(clean::key_id("k")),
        Op::SignBatch => Operation::SignBatch {
            key: clean::key_id("k"),
            count: 1,
            title: None,
        },
        Op::Delete => Operation::DeleteKey(clean::key_id("k")),
        Op::ReplaceCertificate => Operation::ReplaceCertificate(clean::key_id("k")),
        Op::ChangePolicy => Operation::ChangeTo15s(clean::key_id("k")),
        _ => Operation::ImportP12,
    }
}

fn wire(d: &Details) -> HashMap<String, String> {
    d.0.iter()
        .map(|(k, v)| ((*k).to_owned(), v.clone()))
        .collect()
}

fn expected(program: &Program, op: Op) -> HashMap<String, String> {
    wire(&details(program, &operation_of(op)))
}

fn native(name: &str) -> Program {
    Program::from_raw(Program::Native, name)
}

fn action_of(op: Op) -> &'static str {
    match op {
        Op::Sign => ACTION_ID,
        Op::SignBatch => BATCH_ACTION_ID,
        Op::Delete => DELETE_ACTION_ID,
        Op::ReplaceCertificate => REPLACE_ACTION_ID,
        Op::ChangePolicy => POLICY_ACTION_ID,
        _ => IMPORT_ACTION_ID,
    }
}

/// No value that reaches a dialog holds markup, a control, a line or paragraph break, or a bidirectional control.
fn assert_clean(d: &HashMap<String, String>) {
    for (k, v) in d {
        for c in v.chars() {
            let bad = matches!(
                c,
                '<' | '>' | '&' | '"' | '\u{1b}' | '\u{2028}' | '\u{2029}'
            ) || c.is_control()
                || matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
            // Only a batch message quotes a title with `"`; none of these operations is a batch.
            assert!(!bad, "{k}: {v:?}");
        }
    }
}

#[test]
fn each_operation_sends_the_program_and_the_key() -> TestResult {
    zbus::block_on(async {
        for op in Op::requests() {
            let rig = Rig::start(
                op,
                Answer::Yes,
                AppIdOutcome::None,
                Who::own(None),
                Comm::new(Some(NAME)),
            )
            .await?;
            drive(&rig.f, op, Fail::No).await?;
            let got = rig.only()?;
            assert_eq!(got, expected(&native(NAME), op), "{op:?}");
            // The import names no key; the others name `k`.
            assert_eq!(got.contains_key("key"), op != Op::Import, "{op:?}");
            // The action and the subject are the ones polkit has always been asked about.
            let requests = rig.f.requests.lock().map_err(|_| "poisoned")?.clone();
            assert_eq!(requests, vec![(action_of(op).to_owned(), 1)], "{op:?}");
            let sender = rig.f.client.unique_name().map(|n| n.as_str().to_owned());
            assert_eq!(rig.f.asked(), sender.into_iter().collect::<Vec<_>>());
        }
        Ok(())
    })
}

#[test]
fn a_flatpak_scope_names_the_app_id() -> TestResult {
    zbus::block_on(async {
        for op in [Op::Sign, Op::Delete, Op::ReplaceCertificate, Op::Import] {
            let rig = Rig::start(
                op,
                Answer::Yes,
                app("org.example.App")?,
                Who::own(None),
                Comm::new(Some(NAME)),
            )
            .await?;
            drive(&rig.f, op, Fail::No).await?;
            let flatpak = Program::from_raw(Program::Flatpak, "org.example.App");
            assert_eq!(rig.only()?, expected(&flatpak, op), "{op:?}");
        }
        Ok(())
    })
}

#[test]
fn names_that_cannot_be_used_are_unknown() -> TestResult {
    zbus::block_on(async {
        let who = Who::own(None);
        let comm = Comm::new(None);
        let rig = Rig::start(Op::Sign, Answer::Yes, AppIdOutcome::None, who, comm.clone()).await?;
        // 65 or more characters of the allowed kind: only the length is wrong.
        let long = "a".repeat(65);
        let cases: [Option<Vec<u8>>; 6] = [
            Some(format!("{long}\n").into_bytes()),
            Some(format!("{}\n", "a".repeat(200)).into_bytes()),
            Some(b"\n".to_vec()),
            Some(Vec::new()),
            Some(vec![0xff, 0xfe, b'\n']),
            None,
        ];
        // The longest accepted name is 64 characters.
        comm.set(Some(format!("{}\n", "a".repeat(64)).into_bytes()));
        sign(&rig.f.client, "k", CKM_RSA_PKCS, &digest_info()).await?;
        assert_eq!(
            rig.recorded().last().cloned(),
            Some(expected(&native(&"a".repeat(64)), Op::Sign))
        );
        for case in cases {
            comm.set(case.clone());
            sign(&rig.f.client, "k", CKM_RSA_PKCS, &digest_info()).await?;
            let got = rig.recorded().last().cloned().ok_or("none")?;
            assert_eq!(got, expected(&Program::Unknown, Op::Sign), "{case:?}");
            assert_clean(&got);
        }
        Ok(())
    })
}

#[test]
fn a_hostile_flatpak_app_id_or_snap_name_is_unknown() -> TestResult {
    zbus::block_on(async {
        // An app-id over the bound, and snap names that are not names: unknown, and never the `comm`.
        let long_app = format!("org.example.{}", "a".repeat(60));
        let snaps = [
            format!("snap.{}.app (enforce)", "a".repeat(65)),
            "snap.a$b.app (enforce)".to_owned(),
            "snap.foo (enforce)".to_owned(),
            "snap.foo. (enforce)".to_owned(),
        ];
        let rig = Rig::start(
            Op::Sign,
            Answer::Yes,
            app(&long_app)?,
            Who::own(None),
            Comm::new(Some(NAME)),
        )
        .await?;
        sign(&rig.f.client, "k", CKM_RSA_PKCS, &digest_info()).await?;
        assert_eq!(rig.only()?, expected(&Program::Unknown, Op::Sign));
        for label in snaps {
            let rig = Rig::start(
                Op::Sign,
                Answer::Yes,
                AppIdOutcome::None,
                Who::own(Some(label.as_bytes())),
                Comm::new(Some(NAME)),
            )
            .await?;
            sign(&rig.f.client, "k", CKM_RSA_PKCS, &digest_info()).await?;
            let got = rig.only()?;
            assert_eq!(got, expected(&Program::Unknown, Op::Sign), "{label}");
            assert_clean(&got);
        }
        Ok(())
    })
}

#[test]
fn the_bus_label_reaches_the_identifier() -> TestResult {
    zbus::block_on(async {
        let rig = Rig::start(
            Op::Sign,
            Answer::Yes,
            AppIdOutcome::None,
            Who::own(Some(b"snap.my-snap.app (enforce)")),
            Comm::new(Some(NAME)),
        )
        .await?;
        sign(&rig.f.client, "k", CKM_RSA_PKCS, &digest_info()).await?;
        let snap = Program::from_raw(Program::Snap, "my-snap");
        assert_eq!(rig.only()?, expected(&snap, Op::Sign));
        // Not an enforce snap profile: it names no snap, and the process name is used.
        for label in [
            &b"snap.my-snap.app (complain)"[..],
            b"/usr/bin/x (enforce)",
            b"unconfined",
        ] {
            rig.who.set(Some(std::process::id()), Some(label));
            sign(&rig.f.client, "k", CKM_RSA_PKCS, &digest_info()).await?;
            let got = rig.recorded().last().cloned().ok_or("none")?;
            assert_eq!(got, expected(&native(NAME), Op::Sign), "{label:?}");
        }
        Ok(())
    })
}

#[test]
fn the_real_bus_gives_a_label_or_none() -> TestResult {
    zbus::block_on(async {
        let rig = Rig::start(
            Op::Sign,
            Answer::Yes,
            AppIdOutcome::None,
            Who::own(None),
            Comm::new(None),
        )
        .await?;
        let name = rig.f.client.unique_name().ok_or("no name")?.to_string();
        let found = BusCredentials::new(rig.f.client.clone())
            .pinned_with_label(&name)
            .await?;
        assert_eq!(found.caller.pid, std::process::id());
        assert!(found.pidfd.is_some());
        // The label is the bus's own: AppArmor's if it has one, nothing otherwise; never an error.
        assert_ne!(found.label.as_deref(), Some(&b""[..]));
        Ok(())
    })
}

#[test]
fn a_call_refused_before_polkit_identifies_and_asks_nothing() -> TestResult {
    zbus::block_on(async {
        let rig = Rig::start(
            Op::Delete,
            Answer::Yes,
            AppIdOutcome::None,
            Who::own(None),
            Comm::new(Some(NAME)),
        )
        .await?;
        // The caller and the argument pass; the key is not there.
        let reply = call(&rig.f.client, "DeleteKey", &("missing",)).await;
        let err = reply.err().map(|e| error_name(&e)).unwrap_or_default();
        assert_eq!(err, "com.rfirma.Custodio1.Error.NoSuchKey");
        assert_eq!(rig.recorded().len(), 0);
        assert_eq!(rig.f.asked().len(), 0);
        Ok(())
    })
}

/// Everything a caller can see or leave behind from one call.
#[derive(Debug, PartialEq)]
struct Outcome {
    reply: Result<(), String>,
    requests: Vec<(String, u32)>,
    questions: usize,
    journal: Vec<Vec<(&'static str, String)>>,
    files: Vec<String>,
}

async fn outcome_of(op: Op, answer: Answer, known: bool) -> Result<Outcome, Box<dyn Error>> {
    let comm = Comm::new(known.then_some(NAME));
    let rig = Rig::start(op, answer, AppIdOutcome::None, Who::own(None), comm).await?;
    let reply = drive(&rig.f, op, Fail::No).await;
    let program = if known {
        native(NAME)
    } else {
        Program::Unknown
    };
    assert_eq!(rig.only()?, expected(&program, op), "{op:?}");
    let files: BTreeMap<String, Vec<u8>> = snapshot(rig.f.store_dir())?;
    Ok(Outcome {
        reply,
        requests: rig.f.requests.lock().map_err(|_| "poisoned")?.clone(),
        questions: rig.f.asked().len(),
        journal: rig.sink.fields(),
        files: files.into_keys().collect(),
    })
}

#[test]
fn an_unknown_program_is_decided_exactly_as_a_known_one() -> TestResult {
    zbus::block_on(async {
        for op in Op::requests() {
            for answer in [Answer::Yes, Answer::No, Answer::Fail] {
                let known = outcome_of(op, answer, true).await?;
                let unknown = outcome_of(op, answer, false).await?;
                assert_eq!(known, unknown, "{op:?}");
                // The action and the flags are the operation's, whoever calls.
                assert_eq!(known.requests, vec![(action_of(op).to_owned(), 1)]);
            }
        }
        Ok(())
    })
}

#[test]
fn the_snap_socket_names_the_snap_and_the_key() -> TestResult {
    use crate::snap_socket_sign::{Options, Rig};
    let rig = Rig::start(&Options::default())?;
    rig.answers(&[crate::snap_polkit::Answer::Yes]);
    let c = rig.client()?;
    rig.sign(&c, "ec", custodiod::dbus::CKM_ECDSA, &[7u8; 32])?;
    let calls = rig.calls();
    let [one] = calls.as_slice() else {
        return Err(format!("{} questions", calls.len()).into());
    };
    let snap = Program::from_raw(Program::Snap, "firefox");
    let want = details(&snap, &Operation::Sign(clean::key_id("ec")));
    assert_eq!(one.details, wire(&want));
    // The subject is still the process: `unix-process` with its pidfd and uid.
    assert_eq!(one.kind, "unix-process");
    assert_eq!(one.keys, ["pidfd", "uid"]);
    assert_eq!(one.action, ACTION_ID);
    Ok(())
}
