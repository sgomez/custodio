//! Tests of the remembered approval on a manually advanced clock.

use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;

use rustix::time::{ClockId, clock_gettime};

use super::*;

/// The clock of the tests; it is compiled only here and never ships.
#[derive(Clone, Default)]
struct Manual(Rc<Cell<Duration>>);

impl Manual {
    fn advance(&self, by: Duration) {
        self.0.set(self.0.get() + by);
    }
    fn set(&self, to: Duration) {
        self.0.set(to);
    }
}

impl Clock for Manual {
    fn now(&self) -> Duration {
        self.0.get()
    }
}

const SEC: Duration = Duration::from_secs(1);

fn subject(identity: u64, key: &str) -> Subject {
    Subject {
        identity: Identity(identity),
        uid: 1000,
        owner: 1000,
        key: key.to_owned(),
    }
}

fn setup() -> (Table<Manual>, Manual, Subject) {
    let clock = Manual::default();
    (Table::new(clock.clone()), clock, subject(1, "k"))
}

type Tab = Table<Manual>;

fn ask(table: &mut Tab, who: &Subject) -> DialogId {
    let decision = table.decide(who, Operation::Sign);
    assert!(
        matches!(decision, Decision::Ask(_)),
        "expected Ask, got {decision:?}"
    );
    match decision {
        Decision::Ask(dialog) => dialog,
        _ => DialogId(0),
    }
}

fn wait(table: &mut Tab, who: &Subject) -> Ticket {
    let decision = table.decide(who, Operation::Sign);
    assert!(
        matches!(decision, Decision::Wait(_)),
        "expected Wait, got {decision:?}"
    );
    match decision {
        Decision::Wait(ticket) => ticket,
        _ => Ticket(0),
    }
}

/// The dialog a wakeup tells its call to open.
fn dialog_of(wakeup: Option<&Wakeup>) -> DialogId {
    assert!(
        matches!(
            wakeup,
            Some(Wakeup {
                wake: Wake::Ask(_),
                ..
            })
        ),
        "expected an Ask wakeup, got {wakeup:?}"
    );
    match wakeup {
        Some(Wakeup {
            wake: Wake::Ask(dialog),
            ..
        }) => *dialog,
        _ => DialogId(0),
    }
}

/// The one wakeup of `ticket`, which must tell it to ask.
fn lone_ask(woken: &[Wakeup], ticket: Ticket) -> DialogId {
    assert_eq!(woken.len(), 1, "{woken:?}");
    assert_eq!(woken.first().map(|w| w.ticket), Some(ticket));
    dialog_of(woken.first())
}

fn approve(table: &mut Tab, who: &Subject) -> Vec<Wakeup> {
    let dialog = ask(table, who);
    let at = table.now();
    table.finish(dialog, Outcome::Signed { approved_at: at })
}

fn signs(table: &mut Tab, who: &Subject) -> bool {
    table.decide(who, Operation::Sign) == Decision::Sign
}

fn asks(table: &mut Tab, who: &Subject) -> bool {
    matches!(table.decide(who, Operation::Sign), Decision::Ask(_))
}

#[test]
fn nothing_remembered_asks() {
    let (mut table, _, who) = setup();
    assert!(asks(&mut table, &who));
}

#[test]
fn approved_and_signed_then_signs_without_asking() {
    let (mut table, _, who) = setup();
    approve(&mut table, &who);
    assert!(signs(&mut table, &who));
}

#[test]
fn failed_signature_opens_nothing() {
    let (mut table, _, who) = setup();
    let d = ask(&mut table, &who);
    table.finish(d, Outcome::SignFailed);
    assert!(asks(&mut table, &who));
}

#[test]
fn window_boundaries_from_the_approval_instant() {
    for (after, covered) in [
        (Duration::from_nanos(14_999_999_999), true),
        (WINDOW, false),
        (Duration::from_nanos(15_000_000_001), false),
    ] {
        let (mut table, clock, who) = setup();
        clock.set(100 * SEC);
        let d = ask(&mut table, &who);
        let approved_at = table.now();
        clock.advance(5 * SEC); // the signature completes later; the end does not move
        table.finish(d, Outcome::Signed { approved_at });
        clock.set(approved_at + after);
        assert_eq!(signs(&mut table, &who), covered, "after {after:?}");
    }
}

#[test]
fn signing_does_not_extend_the_window() {
    let (mut table, clock, who) = setup();
    approve(&mut table, &who);
    clock.advance(10 * SEC);
    assert!(signs(&mut table, &who));
    clock.advance(6 * SEC);
    assert!(asks(&mut table, &who));
}

#[test]
fn six_signatures_in_all_then_asks() {
    let (mut table, _, who) = setup();
    approve(&mut table, &who);
    for n in 2..=6 {
        assert!(signs(&mut table, &who), "attempt {n}");
    }
    assert!(asks(&mut table, &who), "attempt 7");
}

#[test]
fn attempts_count_whatever_their_result() {
    // The table counts the decision; the caller'who later failures change nothing: still six in all.
    let (mut table, _, who) = setup();
    approve(&mut table, &who);
    for _ in 0..5 {
        assert!(signs(&mut table, &who));
    }
    assert!(asks(&mut table, &who));
}

#[test]
fn a_new_approval_after_the_count_starts_afresh() {
    let (mut table, _, who) = setup();
    approve(&mut table, &who);
    for _ in 0..5 {
        signs(&mut table, &who);
    }
    approve(&mut table, &who);
    assert!(signs(&mut table, &who));
}

#[test]
fn approval_instant_already_past_the_window_covers_nothing() {
    let (mut table, clock, who) = setup();
    clock.set(100 * SEC);
    let d = ask(&mut table, &who);
    table.finish(
        d,
        Outcome::Signed {
            approved_at: 80 * SEC,
        },
    );
    assert!(asks(&mut table, &who));
}

#[test]
fn each_part_of_the_subject_must_match() {
    let (mut table, _, who) = setup();
    approve(&mut table, &who);
    let others = [
        Subject {
            identity: Identity(2),
            ..who.clone()
        }, // same pid, other identity: the pid is not part of it
        Subject {
            uid: 1001,
            ..who.clone()
        },
        Subject {
            owner: 1001,
            ..who.clone()
        },
        Subject {
            key: "other".into(),
            ..who.clone()
        },
    ];
    for other in others {
        assert!(asks(&mut table, &other), "{other:?}");
    }
    assert!(signs(&mut table, &who));
}

#[test]
fn only_sign_uses_the_approval() {
    let (mut table, _, who) = setup();
    approve(&mut table, &who);
    for op in [Operation::SignBatch, Operation::Other] {
        assert_eq!(table.decide(&who, op), Decision::AskOnly);
    }
    // neither used nor ended it, and neither counted
    for _ in 0..5 {
        assert!(signs(&mut table, &who));
    }
    assert!(asks(&mut table, &who));
}

#[test]
fn non_sign_dialog_remembers_nothing() {
    let (mut table, _, who) = setup();
    assert_eq!(table.decide(&who, Operation::SignBatch), Decision::AskOnly);
    assert!(asks(&mut table, &who));
}

#[test]
fn process_exit_ends_only_its_approvals() {
    let (mut table, _, who) = setup();
    let other = subject(2, "k");
    approve(&mut table, &who);
    approve(&mut table, &other);
    assert_eq!(table.process_exited(who.identity), Vec::new());
    assert!(asks(&mut table, &who));
    assert!(signs(&mut table, &other));
}

#[test]
fn key_deletion_ends_that_key_for_every_process() {
    let (mut table, _, who) = setup();
    let same_key = subject(2, "k");
    let other_key = subject(1, "j");
    for x in [&who, &same_key, &other_key] {
        approve(&mut table, x);
    }
    table.key_deleted(1000, "k");
    assert!(asks(&mut table, &who));
    assert!(asks(&mut table, &same_key));
    assert!(signs(&mut table, &other_key));
}

#[test]
fn key_deletion_of_another_owner_ends_nothing() {
    let (mut table, _, who) = setup();
    approve(&mut table, &who);
    table.key_deleted(1001, "k");
    assert!(signs(&mut table, &who));
}

#[test]
fn certificate_replacement_ends_the_key() {
    let (mut table, _, who) = setup();
    let other_key = subject(1, "j");
    approve(&mut table, &who);
    approve(&mut table, &other_key);
    table.certificate_replaced(1000, "k");
    assert!(asks(&mut table, &who));
    assert!(signs(&mut table, &other_key));
}

#[test]
fn policy_change_ends_the_key() {
    let (mut table, _, who) = setup();
    let other_key = subject(1, "j");
    approve(&mut table, &who);
    approve(&mut table, &other_key);
    table.policy_changed(1000, "k");
    assert!(asks(&mut table, &who));
    assert!(signs(&mut table, &other_key));
}

#[test]
fn restart_is_a_new_empty_table() {
    let (mut table, _, who) = setup();
    approve(&mut table, &who);
    let mut fresh = Table::new(Manual::default());
    assert!(asks(&mut fresh, &who));
}

#[test]
fn refused_dialog_remembers_nothing() {
    let (mut table, _, who) = setup();
    let d = ask(&mut table, &who);
    table.finish(d, Outcome::Refused);
    assert!(asks(&mut table, &who));
}

#[test]
fn refused_dialog_ends_no_other_approval() {
    let (mut table, _, who) = setup();
    let other_process = subject(2, "k");
    let other_key = subject(1, "j");
    approve(&mut table, &other_process);
    approve(&mut table, &other_key);
    let d = ask(&mut table, &who);
    table.finish(d, Outcome::Refused);
    assert!(signs(&mut table, &other_process));
    assert!(signs(&mut table, &other_key));
}

#[test]
fn refused_dialog_of_one_key_leaves_the_live_approval_of_another_key_of_the_process() {
    let (mut table, _, who) = setup();
    let other_key = subject(1, "j");
    approve(&mut table, &other_key);
    let d = ask(&mut table, &who);
    table.finish(d, Outcome::Refused);
    assert!(signs(&mut table, &other_key));
}

#[test]
fn waiters_use_the_approval_that_opens() {
    let (mut table, _, who) = setup();
    let d = ask(&mut table, &who);
    let (a, b) = (wait(&mut table, &who), wait(&mut table, &who));
    let at = table.now();
    let woken = table.finish(d, Outcome::Signed { approved_at: at });
    assert_eq!(
        woken,
        vec![
            Wakeup {
                ticket: a,
                wake: Wake::Sign
            },
            Wakeup {
                ticket: b,
                wake: Wake::Sign
            }
        ]
    );
    // 1 + 2 used; three more fit, the seventh asks
    for _ in 0..3 {
        assert!(signs(&mut table, &who));
    }
    assert!(asks(&mut table, &who));
}

#[test]
fn a_dialog_after_the_count_was_reached_serves_its_waiters() {
    let (mut table, _, who) = setup();
    approve(&mut table, &who);
    for _ in 0..4 {
        signs(&mut table, &who); // five used
    }
    // the sixth signature is the last the old approval covers; the seventh call asks and the others wait
    let d = {
        assert!(signs(&mut table, &who));
        ask(&mut table, &who)
    };
    let (a, b) = (wait(&mut table, &who), wait(&mut table, &who));
    let at = table.now();
    let woken = table.finish(d, Outcome::Signed { approved_at: at });
    assert_eq!(
        woken,
        vec![
            Wakeup {
                ticket: a,
                wake: Wake::Sign
            },
            Wakeup {
                ticket: b,
                wake: Wake::Sign
            }
        ]
    );
}

#[test]
fn waiters_beyond_the_count_of_a_new_approval_ask() {
    let (mut table, _, who) = setup();
    let d = ask(&mut table, &who);
    let tickets: Vec<_> = (0..7).map(|_| wait(&mut table, &who)).collect();
    let at = table.now();
    let woken = table.finish(d, Outcome::Signed { approved_at: at });
    // the approval covers 5 more; the sixth waiter asks, the seventh keeps waiting for it
    let signed: Vec<_> = tickets
        .iter()
        .take(5)
        .map(|&ticket| Wakeup {
            ticket,
            wake: Wake::Sign,
        })
        .collect();
    assert_eq!(
        woken.iter().take(5).collect::<Vec<_>>(),
        signed.iter().collect::<Vec<_>>()
    );
    assert_eq!(woken.len(), 6);
    lone_ask(
        woken.get(5..).unwrap_or_default(),
        tickets.get(5).copied().unwrap_or(Ticket(0)),
    );
}

#[test]
fn waiters_ask_when_the_window_passed_before_the_result() {
    let (mut table, clock, who) = setup();
    let d = ask(&mut table, &who);
    let (a, _b) = (wait(&mut table, &who), wait(&mut table, &who));
    let at = table.now();
    clock.advance(WINDOW);
    let woken = table.finish(d, Outcome::Signed { approved_at: at });
    lone_ask(&woken, a);
}

#[test]
fn waiters_just_inside_the_window_sign() {
    let (mut table, clock, who) = setup();
    let d = ask(&mut table, &who);
    let a = wait(&mut table, &who);
    let at = table.now();
    clock.advance(Duration::from_nanos(14_999_999_999));
    let woken = table.finish(d, Outcome::Signed { approved_at: at });
    assert_eq!(
        woken,
        vec![Wakeup {
            ticket: a,
            wake: Wake::Sign
        }]
    );
}

#[test]
fn denied_dialog_lets_waiters_ask_one_at_a_time_and_the_approval_serves_the_rest() {
    let (mut table, _, who) = setup();
    let d = ask(&mut table, &who);
    let (a, b) = (wait(&mut table, &who), wait(&mut table, &who));
    let woken = table.finish(d, Outcome::Refused);
    let da = lone_ask(&woken, a);
    let at = table.now();
    let woken = table.finish(da, Outcome::Signed { approved_at: at });
    assert_eq!(
        woken,
        vec![Wakeup {
            ticket: b,
            wake: Wake::Sign
        }]
    );
}

#[test]
fn denied_waiter_lets_the_next_one_ask() {
    let (mut table, _, who) = setup();
    let d = ask(&mut table, &who);
    let (_a, b) = (wait(&mut table, &who), wait(&mut table, &who));
    let da = dialog_of(table.finish(d, Outcome::Refused).first());
    let woken = table.finish(da, Outcome::Refused);
    lone_ask(&woken, b);
}

#[test]
fn failed_signature_also_lets_a_waiter_ask() {
    let (mut table, _, who) = setup();
    let d = ask(&mut table, &who);
    let a = wait(&mut table, &who);
    let woken = table.finish(d, Outcome::SignFailed);
    lone_ask(&woken, a);
}

#[test]
fn a_waiting_call_never_delays_another_process_key_or_operation() {
    let (mut table, _, who) = setup();
    ask(&mut table, &who);
    wait(&mut table, &who);
    assert!(asks(&mut table, &subject(2, "k")));
    assert!(asks(&mut table, &subject(1, "j")));
    assert!(asks(
        &mut table,
        &Subject {
            uid: 1001,
            ..who.clone()
        }
    ));
    assert_eq!(table.decide(&who, Operation::SignBatch), Decision::AskOnly);
    assert_eq!(table.decide(&who, Operation::Other), Decision::AskOnly);
}

#[test]
fn a_waiter_whose_process_exits_ends_without_signing() {
    let (mut table, _, who) = setup();
    let other = subject(2, "k");
    let d = ask(&mut table, &who);
    let a = wait(&mut table, &who);
    let d2 = ask(&mut table, &other);
    let b = wait(&mut table, &other);
    assert_eq!(
        table.process_exited(who.identity),
        vec![Wakeup {
            ticket: a,
            wake: Wake::Gone
        }]
    );
    // the dialog of the gone process remembers nothing, and no one is woken by it
    let at = table.now();
    assert_eq!(
        table.finish(d, Outcome::Signed { approved_at: at }),
        Vec::new()
    );
    assert!(asks(&mut table, &who));
    // the other process is unaffected
    let woken = table.finish(d2, Outcome::Signed { approved_at: at });
    assert_eq!(
        woken,
        vec![Wakeup {
            ticket: b,
            wake: Wake::Sign
        }]
    );
}

#[test]
fn three_calls_at_once_with_one_dialog() {
    let (mut table, _, who) = setup();
    let d = ask(&mut table, &who);
    let (a, b) = (wait(&mut table, &who), wait(&mut table, &who));
    assert_ne!(a, b);
    let at = table.now();
    assert_eq!(
        table.finish(d, Outcome::Signed { approved_at: at }).len(),
        2
    );
}

#[test]
fn a_dialog_open_while_the_key_changes_remembers_nothing() {
    for change in 0..3 {
        let (mut table, _, who) = setup();
        let d = ask(&mut table, &who);
        let a = wait(&mut table, &who);
        match change {
            0 => table.key_deleted(1000, "k"),
            1 => table.certificate_replaced(1000, "k"),
            _ => table.policy_changed(1000, "k"),
        }
        let at = table.now();
        let woken = table.finish(d, Outcome::Signed { approved_at: at });
        lone_ask(&woken, a);
        assert!(!signs(&mut table, &who));
    }
}

#[test]
fn a_key_change_leaves_the_dialog_of_another_key_alone() {
    let (mut table, _, who) = setup();
    let d = ask(&mut table, &who);
    table.key_deleted(1000, "j");
    table.key_deleted(1001, "k");
    let at = table.now();
    table.finish(d, Outcome::Signed { approved_at: at });
    assert!(signs(&mut table, &who));
}

#[test]
fn unknown_dialog_changes_nothing() {
    let (mut table, _, who) = setup();
    let d = ask(&mut table, &who);
    table.finish(d, Outcome::Refused);
    let late = table.finish(
        d,
        Outcome::Signed {
            approved_at: Duration::ZERO,
        },
    );
    assert_eq!(late, Vec::new());
    assert!(asks(&mut table, &who));
}

#[test]
fn production_clock_reads_boottime() {
    // Proves the reading path only; that BOOTTIME and not MONOTONIC is read is by review of `CLOCK_ID`.
    let clock = BootClock;
    let before = clock.now();
    let ts = clock_gettime(ClockId::Boottime);
    let direct = Duration::new(
        ts.tv_sec.unsigned_abs(),
        u32::try_from(ts.tv_nsec).unwrap_or(0),
    );
    let after = clock.now();
    assert!(before > Duration::ZERO && before <= direct && direct <= after);
}

#[test]
fn now_is_the_injected_clock() {
    let (table, clock, _) = setup();
    clock.set(7 * SEC);
    assert_eq!(table.now(), 7 * SEC);
}

#[test]
fn an_abandoned_waiter_is_not_served_and_holds_reports_what_is_held() {
    let (mut table, clock, who) = setup();
    assert!(!table.holds(who.identity));
    let first = ask(&mut table, &who);
    let ticket = wait(&mut table, &who);
    let other = subject(2, "k");
    assert!(table.holds(who.identity));
    assert!(!table.holds(other.identity));
    table.abandon(ticket);
    // Approved with nobody waiting: nothing to wake, the approval is held until its window ends.
    let woken = table.finish(
        first,
        Outcome::Signed {
            approved_at: clock.now(),
        },
    );
    assert_eq!(woken, Vec::new());
    assert!(table.holds(who.identity));
    clock.advance(WINDOW);
    assert!(!table.holds(who.identity));
}
