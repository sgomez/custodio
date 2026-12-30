#!/usr/bin/python3 -I
"""F239: container-free check of e2e/confirm.py, the judge of the confirm-* cases. Usage: test_e2e_confirm.py JUDGE.
The accepted set has the shape confirm-run.sh records (the agent's terminal per run, the exit statuses, the lists, the journal as JSON lines); the negative control is a `15s`
run whose second signature shows a second dialog while the journal has no remembered mark; each rule of the judge gets a copy of the set with one fact broken. Not checked here:
the real runs."""
import json
import os
import shutil
import subprocess
import sys
import tempfile

JUDGE = sys.argv[1]
ACCT = "cfuser"
SIGN, CHANGE, IMPORT = "com.rfirma.custodio.sign", "com.rfirma.custodio.change-policy", "com.rfirma.custodio.import-certificate"
REM = " If you approve, this program may sign again with this key for 15 seconds."
COST = [
    "For 15 seconds after you approve one signature, a compromised program, or any code in the same process, can sign anything with this key, unseen.",
    "A Flatpak's processes share that approval.",
    "A polkit rule added meanwhile applies only from the next dialog.",
]
T0 = 1_700_000_000_000_000


def agent(action, msg):
    return "\x1b[1;31m==== AUTHENTICATING FOR %s ====\r\n\x1b[0m%s\r\nAuthenticating as: %s\r\nPassword: \r\n\x1b[1;31m==== AUTHENTICATION COMPLETE ====\r\n\x1b[0m" % (action, msg, ACCT)


def sign_msg(key, rem):
    return "The program python3 asks to sign with the key %s.%s" % (key, REM if rem else "")


def change_msg(key):
    return "The program custodio asks to let the key %s sign without asking again for 15 seconds after each approval, for the same program." % key


def put(d, name, text):
    with open(os.path.join(d, name), "w", newline="") as f:
        f.write(text)


def sign_entry(key, pid, at, marked):
    e = {"CUSTODIO_OPERATION": "sign", "CUSTODIO_KEY_ID": key, "CUSTODIO_PID": str(pid), "CUSTODIO_OUTCOME": "signed", "__REALTIME_TIMESTAMP": str(T0 + at * 1_000_000)}
    if marked:
        e["CUSTODIO_REMEMBERED"] = "yes"
    return e


def change_entry(key, outcome, old, new, at):
    return {"CUSTODIO_OPERATION": "change_policy", "CUSTODIO_KEY_ID": key, "CUSTODIO_OUTCOME": outcome, "CUSTODIO_POLICY_OLD": old, "CUSTODIO_POLICY_NEW": new,
            "__REALTIME_TIMESTAMP": str(T0 + at * 1_000_000)}


def table(rows):
    return "".join("%s  rsa2048  tpm  %s  CN=x  2030-01-01\n" % r for r in rows)


def sign_run(d, name, pid, n, blocks):
    put(d, name + ".out", "".join(blocks))
    put(d, name + ".comm", "707974686f6e330a\n")
    put(d, name + ".ops", "".join("%d %d\n" % (i, pid) for i in range(n)))
    put(d, name + ".verify", "".join("%d ok\n" % i for i in range(n)))
    put(d, name + ".rc", "0\n")


def good(d):
    os.makedirs(d)
    put(d, "set15.out", "\r\n".join(COST) + "\r\n" + agent(CHANGE, change_msg("cf-set")) + "ok  cf-set  approval remembered for 15 seconds\r\n")
    put(d, "set15.rc", "0\n")
    put(d, "deny.out", agent(CHANGE, change_msg("cf-deny")) * 3 + "the policy of 'cf-deny' was not changed: not authorized\r\n")
    put(d, "deny.rc", "1\n")
    sign_run(d, "deny-sign", 4001, 1, [agent(SIGN, sign_msg("cf-deny", False))])
    put(d, "flip15.out", agent(CHANGE, change_msg("cf-flip")) + "ok\r\n")
    put(d, "flip15.rc", "0\n")
    put(d, "flipalways.out", "ok  cf-flip  asks every time\r\n")
    put(d, "flipalways.rc", "0\n")
    put(d, "imp.out", agent(IMPORT, "The program custodio asks to import a certificate and key.") + agent(CHANGE, change_msg("cf-imp")))
    put(d, "imp.rc", "0\n")
    put(d, "impdeny.out", agent(IMPORT, "The program custodio asks to import a certificate and key.") + agent(CHANGE, change_msg("cf-imp2")) * 3
        + "\x1b[1mcustodio:\x1b[0m the key 'cf-imp2' is imported and still asks every time; the 15s policy was not set: not authorized\r\nRun 'custodio confirm cf-imp2 15s' to set it.\r\n")
    put(d, "impdeny.rc", "1\n")
    sign_run(d, "one", 4100, 4, [agent(SIGN, sign_msg("cf-one", True))])
    sign_run(d, "two", 4101, 1, [agent(SIGN, sign_msg("cf-one", True))])
    sign_run(d, "win", 4200, 5, [agent(SIGN, sign_msg("cf-win", True))] * 3)
    sign_run(d, "al", 4300, 3, [agent(SIGN, sign_msg("cf-always", False))] * 3)
    put(d, "restart.pids", "700 701\n")
    put(d, "list-set15.out", table([("cf-set", "15s")]))
    put(d, "list-deny.out", table([("cf-set", "15s"), ("cf-deny", "always")]))
    put(d, "list-policy.out", table([("cf-set", "15s"), ("cf-deny", "always")]))
    put(d, "list-flip.out", table([("cf-flip", "always")]))
    put(d, "list-imp.out", table([("cf-imp", "15s")]))
    put(d, "list-impdeny.out", table([("cf-imp2", "always")]))
    put(d, "list-restart.out", table([("cf-win", "15s"), ("cf-always", "always")]))
    es = [change_entry("cf-set", "changed", "always", "15s", 1), change_entry("cf-deny", "denied", "always", "15s", 2),
          change_entry("cf-flip", "changed", "always", "15s", 3), change_entry("cf-flip", "changed", "15s", "always", 4),
          sign_entry("cf-deny", 4001, 5, False)]
    es += [sign_entry("cf-one", 4100, 10 + i, i > 0) for i in range(4)] + [sign_entry("cf-one", 4101, 14, False)]
    es += [sign_entry("cf-win", 4200, at, m) for at, m in ((20, False), (21, True), (37, False), (38, True), (40, False))]
    es += [sign_entry("cf-always", 4300, 50 + i, False) for i in range(3)]
    put(d, "journal.json", "".join(json.dumps(e) + "\n" for e in es))


def edit_journal(d, fn):
    p = os.path.join(d, "journal.json")
    es = [json.loads(ln) for ln in open(p) if ln.strip()]
    es = fn(es)
    put(d, "journal.json", "".join(json.dumps(e) + "\n" for e in es))


def replace(d, name, old, new):
    p = os.path.join(d, name)
    s = open(p, newline="").read()
    assert old in s, (name, old)
    put(d, name, s.replace(old, new, 1))


def unmark(d, key, pid=None):
    def fn(es):
        for e in es:
            if e["CUSTODIO_KEY_ID"] == key and (pid is None or e.get("CUSTODIO_PID") == str(pid)):
                e.pop("CUSTODIO_REMEMBERED", None)
        return es
    edit_journal(d, fn)


def shift(key, pid, at, by):
    def fn(es):
        for e in es:
            if e["CUSTODIO_KEY_ID"] == key and e.get("CUSTODIO_PID") == str(pid) and e["__REALTIME_TIMESTAMP"] == str(T0 + at * 1_000_000):
                e["__REALTIME_TIMESTAMP"] = str(T0 + (at + by) * 1_000_000)
        return es
    return fn


CASES = ["confirm-set-15s-asks-once", "confirm-set-denied-stays-always", "confirm-always-asks-nothing", "confirm-list-shows-policy", "confirm-import-two-dialogs",
         "confirm-import-second-denied", "confirm-15s-one-dialog", "confirm-15s-journal-marks", "confirm-15s-other-process-asks", "confirm-15s-expires",
         "confirm-15s-restart-asks", "confirm-always-every-sign-asks", "confirm-15s-dialog-text"]
# (name, case, words the problem must hold, change)
BAD = [
    # the negative control: a second dialog for the second signature, and the journal has no mark
    ("control-second-dialog-no-marks", "confirm-15s-one-dialog", "2 agent block(s)",
     lambda d: (put(d, "one.out", agent(SIGN, sign_msg("cf-one", True)) * 2), unmark(d, "cf-one", 4100))),
    ("set-15s-no-dialog", "confirm-set-15s-asks-once", "0 agent block(s)", lambda d: put(d, "set15.out", "\r\n".join(COST) + "\r\n")),
    ("set-15s-no-cost", "confirm-set-15s-asks-once", "cost line", lambda d: replace(d, "set15.out", COST[1] + "\r\n", "")),
    ("set-15s-not-listed", "confirm-set-15s-asks-once", "policy of cf-set", lambda d: put(d, "list-set15.out", table([("cf-set", "always")]))),
    ("set-15s-no-journal", "confirm-set-15s-asks-once", "change_policy entries of cf-set", lambda d: edit_journal(d, lambda es: [e for e in es if e["CUSTODIO_KEY_ID"] != "cf-set"])),
    ("denied-exit-0", "confirm-set-denied-stays-always", "exit status", lambda d: put(d, "deny.rc", "0\n")),
    ("denied-became-15s", "confirm-set-denied-stays-always", "policy of cf-deny", lambda d: put(d, "list-deny.out", table([("cf-deny", "15s")]))),
    ("denied-then-sign-says-15s", "confirm-set-denied-stays-always", "deny-sign: block 1 says",
     lambda d: put(d, "deny-sign.out", agent(SIGN, sign_msg("cf-deny", True)))),
    ("denied-not-journalled", "confirm-set-denied-stays-always", "change_policy entries of cf-deny",
     lambda d: edit_journal(d, lambda es: [e for e in es if e.get("CUSTODIO_OUTCOME") != "denied"])),
    ("always-asks", "confirm-always-asks-nothing", "agent block(s), expected none", lambda d: put(d, "flipalways.out", agent(CHANGE, change_msg("cf-flip")))),
    ("always-only-journalled", "confirm-always-asks-nothing", "policy of cf-flip", lambda d: put(d, "list-flip.out", table([("cf-flip", "15s")]))),
    ("list-no-column", "confirm-list-shows-policy", "policy of cf-deny", lambda d: put(d, "list-policy.out", table([("cf-set", "15s"), ("cf-deny", "15s")]))),
    ("import-one-dialog", "confirm-import-two-dialogs", "1 agent block(s)", lambda d: put(d, "imp.out", agent(IMPORT, "The program custodio asks to import a certificate and key."))),
    ("import-not-15s", "confirm-import-two-dialogs", "policy of cf-imp", lambda d: put(d, "list-imp.out", table([("cf-imp", "always")]))),
    ("import-second-denied-exit-0", "confirm-import-second-denied", "exit status", lambda d: put(d, "impdeny.rc", "0\n")),
    ("import-second-denied-silent", "confirm-import-second-denied", "no line", lambda d: replace(d, "impdeny.out", "Run 'custodio confirm cf-imp2 15s' to set it.", "failed")),
    ("import-second-denied-key-15s", "confirm-import-second-denied", "policy of cf-imp2", lambda d: put(d, "list-impdeny.out", table([("cf-imp2", "15s")]))),
    ("one-dialog-per-sign", "confirm-15s-one-dialog", "4 agent block(s)", lambda d: put(d, "one.out", agent(SIGN, sign_msg("cf-one", True)) * 4)),
    ("marks-missing", "confirm-15s-journal-marks", "journal marks", lambda d: unmark(d, "cf-one", 4100)),
    ("mark-on-the-asked-one", "confirm-15s-journal-marks", "journal marks",
     lambda d: edit_journal(d, lambda es: [dict(e, CUSTODIO_REMEMBERED="yes") if e.get("CUSTODIO_PID") == "4100" and e["__REALTIME_TIMESTAMP"] == str(T0 + 10_000_000) else e for e in es])),
    ("second-process-no-dialog", "confirm-15s-other-process-asks", "0 agent block(s)", lambda d: put(d, "two.out", "")),
    ("second-process-marked", "confirm-15s-other-process-asks", "journal marks", lambda d: edit_journal(d, lambda es: [dict(e, CUSTODIO_REMEMBERED="yes") if e.get("CUSTODIO_PID") == "4101" else e for e in es])),
    ("second-process-same-pid", "confirm-15s-other-process-asks", "pid of the first",
     lambda d: (put(d, "two.ops", "0 4100\n"), edit_journal(d, lambda es: [dict(e, CUSTODIO_PID="4100") if e.get("CUSTODIO_PID") == "4101" else e for e in es]))),
    ("second-process-after-window", "confirm-15s-other-process-asks", "after the window",
     lambda d: edit_journal(d, lambda es: [dict(e, __REALTIME_TIMESTAMP=str(T0 + 30_000_000)) if e.get("CUSTODIO_PID") == "4101" else e for e in es])),
    ("no-asking-after-window", "confirm-15s-expires", "agent block(s)", lambda d: put(d, "win.out", agent(SIGN, sign_msg("cf-win", True)) * 2)),
    ("asks-before-the-window-ends", "confirm-15s-expires", "inside the window", lambda d: edit_journal(d, shift("cf-win", 4200, 37, -20))),
    ("always-asking-key-in-the-window", "confirm-15s-expires", "journal marks", lambda d: unmark(d, "cf-win", 4200)),
    ("restart-keeps-approval", "confirm-15s-restart-asks", "agent block(s)", lambda d: put(d, "win.out", agent(SIGN, sign_msg("cf-win", True)) * 2)),
    ("restart-same-service", "confirm-15s-restart-asks", "new main pid", lambda d: put(d, "restart.pids", "700 700\n")),
    ("restart-after-the-window", "confirm-15s-restart-asks", "proves nothing", lambda d: edit_journal(d, shift("cf-win", 4200, 40, 20))),
    ("restart-policy-lost", "confirm-15s-restart-asks", "policy of cf-win", lambda d: put(d, "list-restart.out", table([("cf-win", "always")]))),
    ("always-asks-once", "confirm-always-every-sign-asks", "1 agent block(s)", lambda d: put(d, "al.out", agent(SIGN, sign_msg("cf-always", False)))),
    ("always-with-15s-text", "confirm-always-every-sign-asks", "block 1 says", lambda d: put(d, "al.out", agent(SIGN, sign_msg("cf-always", True)) * 3)),
    ("15s-text-without-sentence", "confirm-15s-dialog-text", "one: the dialog says", lambda d: put(d, "one.out", agent(SIGN, sign_msg("cf-one", False)))),
    ("always-text-with-sentence", "confirm-15s-dialog-text", "al: the dialog says", lambda d: put(d, "al.out", agent(SIGN, sign_msg("cf-always", True)) * 3)),
    ("no-recording", "confirm-15s-dialog-text", "no recording", lambda d: os.remove(os.path.join(d, "one.out"))),
    ("signature-fails-to-verify", "confirm-15s-one-dialog", "does not verify", lambda d: put(d, "one.verify", "0 ok\n1 ok\n2 ok\n3 no\n")),
]


def judge(case, d):
    r = subprocess.run([sys.executable, "-I", JUDGE, case, d, ACCT], capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


def main():
    tmp = tempfile.mkdtemp()
    fail = []
    try:
        base = os.path.join(tmp, "good")
        good(base)
        for c in CASES:
            rc, out = judge(c, base)
            if rc != 0:
                fail.append("the accepted set is rejected for %s: %s" % (c, out))
        for i, (name, case, words, fn) in enumerate(BAD):
            d = os.path.join(tmp, "bad%d" % i)
            shutil.copytree(base, d)
            fn(d)
            rc, out = judge(case, d)
            if rc == 0:
                fail.append("not rejected: %s" % name)
            elif "Traceback" in out:
                fail.append("%s: the judge crashed: %s" % (name, out))
            elif words not in out:
                fail.append("%s: rejected without %r: %s" % (name, words, out))
    finally:
        shutil.rmtree(tmp)
    for f in fail:
        print("test-e2e-confirm: " + f, file=sys.stderr)
    sys.exit(1 if fail else 0)


main()
