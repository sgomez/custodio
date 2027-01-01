#!/usr/bin/python3 -I
"""Judge of the confirm-* cases (F239). Usage: confirm.py CASE DIR ACCOUNT; prints one problem per line, exit 1 if any.

confirm-run.sh records in DIR, for each run, NAME.out (the bytes of the terminal of the real `pkttyagent`, with its blocks, one per dialog) and NAME.rc (the exit status);
the CLI runs (set15, deny, flip15, flipalways, imp, impdeny) also hold the CLI's own lines, and the signing runs (deny-sign, one, two, win, al) hold NAME.comm (hex of
the client's /proc/PID/comm), NAME.ops (one line per signature, "INDEX PID") and NAME.verify (one line per signature, "INDEX ok" when the signature verifies with the
key's public key). list-STAGE.out is `custodio list` after a stage, journal.json the service's journal, one JSON object per line, and restart.pids the main pid of the
service before and after the restart. The expected dialog texts are rebuilt from the sentences of the service (crates/custodiod/src/dialog/message.rs) and compared
line by line; no word is searched for.
"""
import json
import os
import re
import sys

SIGN = "com.rfirma.custodio.sign"
CHANGE = "com.rfirma.custodio.change-policy"
IMPORT = "com.rfirma.custodio.import-certificate"
WINDOW_US = 15_000_000
REMEMBER = " If you approve, this program may sign again with this key for 15 seconds."
COST = [
    "For 15 seconds after you approve one signature, a compromised program, or any code in the same process, can sign anything with this key, unseen.",
    "A Flatpak's processes share that approval.",
    "A polkit rule added meanwhile applies only from the next dialog.",
]
HEAD = re.compile(r"\x1b\[1;31m==== AUTHENTICATING FOR (\S+) ====\r\n\x1b\[0m([^\r\n]*)\r\nAuthenticating as: ([^\r\n]*)\r\n")


def sign_text(comm, key, remembered):
    return "The program %s asks to sign with the key %s.%s" % (comm, key, REMEMBER if remembered else "")


def change_text(key):
    return "The program custodio asks to let the key %s sign without asking again for 15 seconds after each approval, for the same program." % key


IMPORT_TEXT = "The program custodio asks to import a certificate and key."


class Obs:
    def __init__(self, d):
        self.d = d

    def get(self, name):
        try:
            with open(os.path.join(self.d, name), "rb") as f:
                return f.read()
        except OSError:
            return None

    def text(self, name):
        raw = self.get(name)
        return None if raw is None else raw.decode("utf-8", "replace")

    def rc(self, name):
        raw = self.get(name + ".rc")
        try:
            return int(raw.strip())
        except (AttributeError, ValueError):
            return None


def blocks(text):
    """The agent blocks of a recording: (action, message line, account line)."""
    return [m.groups() for m in HEAD.finditer(text)]


def judge_blocks(got, want, account, what):
    """got: parsed blocks; want: [(action, message)]: the number, the order, the action ids and the message lines."""
    probs = []
    if len(got) != len(want):
        probs.append("%s: %d agent block(s), expected %d" % (what, len(got), len(want)))
    for i, (g, w) in enumerate(zip(got, want)):
        if g[0] != w[0]:
            probs.append("%s: block %d is for %s, expected %s" % (what, i + 1, g[0], w[0]))
        if g[1] != w[1]:
            probs.append("%s: block %d says %r, expected %r" % (what, i + 1, g[1], w[1]))
        if g[2] != account:
            probs.append("%s: block %d authenticates %r, expected %r" % (what, i + 1, g[2], account))
    return probs


def recorded_blocks(o, name):
    text = o.text(name + ".out")
    return (None, ["%s: no recording" % name]) if text is None else (blocks(text), [])


def journal(o):
    raw = o.text("journal.json") or ""
    entries = []
    for line in raw.splitlines():
        if line.strip():
            try:
                entries.append(json.loads(line))
            except ValueError:
                pass
    return entries


def policy_changes(o, key):
    return [e for e in journal(o) if e.get("CUSTODIO_OPERATION") == "change_policy" and e.get("CUSTODIO_KEY_ID") == key]


def change_row(e):
    return (e.get("CUSTODIO_OUTCOME"), e.get("CUSTODIO_POLICY_OLD"), e.get("CUSTODIO_POLICY_NEW"))


def listed(o, stage, key):
    """The POLICY column of a key in the recorded `custodio list`."""
    text = o.text("list-%s.out" % stage)
    if text is None:
        return None
    for line in text.splitlines():
        cols = line.split()  # no header when the output is not a terminal: ID TYPE STORAGE POLICY SUBJECT EXPIRES
        if len(cols) >= 4 and cols[0] == key:
            return cols[3]
    return None


def need_listed(o, stage, key, policy):
    got = listed(o, stage, key)
    return [] if got == policy else ["list after %s: the policy of %s is %r, expected %r" % (stage, key, got, policy)]


def signatures(o, name, count):
    """The (index, pid) pairs of a signing run, and the problems of its signatures: count, verified, one process."""
    probs = []
    ops = []
    for line in (o.text(name + ".ops") or "").splitlines():
        parts = line.split()
        if len(parts) == 2:
            ops.append((parts[0], parts[1]))
    if len(ops) != count:
        probs.append("%s: %d signature(s) recorded, expected %d" % (name, len(ops), count))
    ok = {ln.split()[0] for ln in (o.text(name + ".verify") or "").splitlines() if ln.split()[1:] == ["ok"]}
    for idx, _ in ops:
        if idx not in ok:
            probs.append("%s: signature %s does not verify" % (name, idx))
    if len({pid for _, pid in ops}) > 1:
        probs.append("%s: the signatures were made by more than one process" % name)
    if o.rc(name) != 0:
        probs.append("%s: exit status %r, expected 0" % (name, o.rc(name)))
    return ops, probs


def comm_of(o, name):
    raw = o.get(name + ".comm")
    try:
        return bytes.fromhex(raw.decode().strip()).rstrip(b"\n").decode("utf-8", "replace")
    except (AttributeError, ValueError):
        return None


def sign_entries(o, key, pid):
    es = [e for e in journal(o) if e.get("CUSTODIO_OPERATION") == "sign" and e.get("CUSTODIO_KEY_ID") == key and e.get("CUSTODIO_PID") == pid]
    return sorted(es, key=lambda e: int(e.get("__REALTIME_TIMESTAMP", "0")))


def marks(entries):
    """The entries as signed-and-marked flags; a refused or failed signature is None."""
    return [(e.get("CUSTODIO_REMEMBERED") == "yes") if e.get("CUSTODIO_OUTCOME") == "signed" else None for e in entries]


def stamp(e):
    return int(e.get("__REALTIME_TIMESTAMP", "0"))


def run_sign(o, name, key, count, asked, account, remembered=True):
    """A signing run: `asked` is the list of booleans, one per signature, true when it must have asked. Returns (problems, entries, blocks)."""
    ops, probs = signatures(o, name, count)
    got, p = recorded_blocks(o, name)
    probs += p
    comm = comm_of(o, name)
    if comm is None:
        return probs + ["%s: no comm" % name], [], got or []
    pid = ops[0][1] if ops else None
    entries = sign_entries(o, key, pid)
    if marks(entries) != [not a for a in asked]:
        probs.append("%s: the journal marks are %r, expected %r (asked: %r)" % (name, marks(entries), [not a for a in asked], asked))
    if got is not None:
        want = [(SIGN, sign_text(comm, key, remembered)) for a in asked if a]
        probs += judge_blocks(got, want, account, name)
    return probs, entries, got or []


def run(case, d, account):
    o = Obs(d)
    if case == "confirm-set-15s-asks-once":
        got, probs = recorded_blocks(o, "set15")
        if got is not None:
            probs += judge_blocks(got, [(CHANGE, change_text("cf-set"))], account, "set15")
        if o.rc("set15") != 0:
            probs.append("set15: exit status %r, expected 0" % o.rc("set15"))
        lines = (o.text("set15.out") or "").replace("\r", "").split("\n")
        for c in COST:
            if c not in lines:
                probs.append("set15: the cost line %r is not printed" % c)
        rows = [change_row(e) for e in policy_changes(o, "cf-set")]
        if rows != [("changed", "always", "15s")]:
            probs.append("journal: change_policy entries of cf-set are %r, expected one changed always -> 15s" % rows)
        return probs + need_listed(o, "set15", "cf-set", "15s")
    if case == "confirm-set-denied-stays-always":
        got, probs = recorded_blocks(o, "deny")
        if got is not None:
            if not got or any(b[0] != CHANGE or b[1] != change_text("cf-deny") for b in got):
                probs.append("deny: the dialogs are %r, expected only the change-policy one" % got)
        if o.rc("deny") in (0, None):
            probs.append("deny: exit status %r, expected non-zero" % o.rc("deny"))
        rows = [change_row(e) for e in policy_changes(o, "cf-deny")]
        if rows != [("denied", "always", "15s")]:
            probs.append("journal: change_policy entries of cf-deny are %r, expected one denied always -> 15s" % rows)
        probs += need_listed(o, "deny", "cf-deny", "always")
        return probs + run_sign(o, "deny-sign", "cf-deny", 1, [True], account, remembered=False)[0]
    if case == "confirm-always-asks-nothing":
        got, probs = recorded_blocks(o, "flipalways")
        if got:
            probs.append("flipalways: %d agent block(s), expected none" % len(got))
        if o.rc("flipalways") != 0:
            probs.append("flipalways: exit status %r, expected 0" % o.rc("flipalways"))
        rows = [change_row(e) for e in sorted(policy_changes(o, "cf-flip"), key=stamp)]
        if rows != [("changed", "always", "15s"), ("changed", "15s", "always")]:
            probs.append("journal: change_policy entries of cf-flip are %r, expected 15s then always, both changed" % rows)
        got, p = recorded_blocks(o, "flip15")
        probs += p
        if got is not None:
            probs += judge_blocks(got, [(CHANGE, change_text("cf-flip"))], account, "flip15")
        return probs + need_listed(o, "flip", "cf-flip", "always")
    if case == "confirm-list-shows-policy":
        return need_listed(o, "policy", "cf-set", "15s") + need_listed(o, "policy", "cf-deny", "always")
    if case == "confirm-import-two-dialogs":
        got, probs = recorded_blocks(o, "imp")
        if got is not None:
            probs += judge_blocks(got, [(IMPORT, IMPORT_TEXT), (CHANGE, change_text("cf-imp"))], account, "imp")
        if o.rc("imp") != 0:
            probs.append("imp: exit status %r, expected 0" % o.rc("imp"))
        return probs + need_listed(o, "imp", "cf-imp", "15s")
    if case == "confirm-import-second-denied":
        got, probs = recorded_blocks(o, "impdeny")
        if got is not None:
            if len(got) < 2 or got[0][:2] != (IMPORT, IMPORT_TEXT) or any(b[:2] != (CHANGE, change_text("cf-imp2")) for b in got[1:]):
                probs.append("impdeny: the dialogs are %r, expected the import and then the change-policy one" % got)
        if o.rc("impdeny") in (0, None):
            probs.append("impdeny: exit status %r, expected non-zero" % o.rc("impdeny"))
        plain = re.sub(r"\x1b\[[0-9;]*m", "", (o.text("impdeny.out") or "").replace("\r", ""))
        lines = plain.split("\n")
        # the CLI's two lines (crates/custodio-cli/src/confirm.rs, `PolicyNotSet`), with the denial named and the command to run
        for want in ("custodio: the key 'cf-imp2' is imported and still asks every time; the 15s policy was not set: not authorized",
                     "Run 'custodio confirm cf-imp2 15s' to set it."):
            if want not in lines:
                probs.append("impdeny: no line %r (the denied second dialog is not reported with the command to run)" % want)
        return probs + need_listed(o, "impdeny", "cf-imp2", "always")
    if case in ("confirm-15s-one-dialog", "confirm-15s-journal-marks", "confirm-15s-other-process-asks"):
        probs, entries, _ = run_sign(o, "one", "cf-one", 4, [True, False, False, False], account)
        ops_a = signatures(o, "one", 4)[0]
        if case == "confirm-15s-one-dialog":
            return [p for p in probs if p.startswith("one: ") and "journal marks" not in p]
        if case == "confirm-15s-journal-marks":
            return [p for p in probs if "journal marks" in p or "does not verify" in p]
        p2, e2, _ = run_sign(o, "two", "cf-one", 1, [True], account)
        ops_b = signatures(o, "two", 1)[0]
        if ops_a and ops_b and ops_a[0][1] == ops_b[0][1]:
            p2.append("two: the second client has the pid of the first")
        if entries and e2 and stamp(e2[0]) - stamp(entries[0]) >= WINDOW_US:
            p2.append("two: the other process signed after the window of the first, so it proves nothing")
        return p2
    if case in ("confirm-15s-expires", "confirm-15s-restart-asks"):
        pattern = [True, False, True, False, True]
        probs, entries, _ = run_sign(o, "win", "cf-win", 5, pattern, account)
        if len(entries) != 5:
            return probs
        if case == "confirm-15s-expires":
            if stamp(entries[2]) - stamp(entries[0]) < WINDOW_US:
                probs.append("win: the third signature came %d us after the first, inside the window" % (stamp(entries[2]) - stamp(entries[0])))
            return probs
        pids = (o.text("restart.pids") or "").split()
        if len(pids) != 2 or pids[0] == pids[1]:
            probs.append("restart.pids: %r, the service must have a new main pid" % pids)
        if stamp(entries[4]) - stamp(entries[2]) >= WINDOW_US:
            probs.append("win: the signature after the restart came after the window of the one before, so it proves nothing")
        return probs + need_listed(o, "restart", "cf-win", "15s")
    if case == "confirm-always-every-sign-asks":
        probs = run_sign(o, "al", "cf-always", 3, [True, True, True], account, remembered=False)[0]
        return probs + need_listed(o, "restart", "cf-always", "always")
    if case == "confirm-15s-dialog-text":
        probs = []
        for name, key, remembered in (("one", "cf-one", True), ("al", "cf-always", False)):
            got, p = recorded_blocks(o, name)
            probs += p
            comm = comm_of(o, name)
            if got and comm is not None:
                want = sign_text(comm, key, remembered)
                if got[0][1] != want:
                    probs.append("%s: the dialog says %r, expected %r" % (name, got[0][1], want))
        a, b = (blocks(o.text(n + ".out") or "") for n in ("one", "al"))
        if a and b and a[0][1] == b[0][1]:
            probs.append("the 15s dialog and the always dialog say the same")
        return probs
    return ["unknown case %s" % case]


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    probs = run(*sys.argv[1:])
    for p in probs:
        print(p)
    sys.exit(1 if probs else 0)


if __name__ == "__main__":
    main()
