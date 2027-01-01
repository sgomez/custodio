#!/usr/bin/python3 -I
"""Judge of the batch-* cases (F242). Usage: batch.py CASE DIR ACCOUNT; prints one problem per line, exit 1 if any.

batch-run.sh records in DIR, for each run NAME of the client (e2e/batch-call.py) under the real `pkttyagent`: NAME.out (the bytes of the agent's terminal, one block per dialog),
NAME.comm (hex of the client's /proc/PID/comm), NAME.rc, NAME.reply (`ok`, or `error <D-Bus error name>`), NAME.pid (the client's pid, the CUSTODIO_PID of its journal
entry), NAME.title (the title it sent, as bytes), NAME.sigN (the signature of item N, one file per signature the reply held) and NAME.verify (one line `N ok` or `N no` per
signature: `openssl dgst -sha256 -verify` of the key's public key over the file of item N). journal.json is the service's journal, one JSON object per line. The runs: rsa, ec
(key bt-rsa, bt-ec, an accepted title), dia (diacritics), ctl, esc, bidi, lf (a hostile title each) and den (a wrong password until polkit denies). The expected dialog
text is rebuilt from the sentence of the service (crates/custodiod/src/dialog/message.rs, `SignBatch`) and compared line by line; no word is searched for.
"""
import json
import os
import re
import sys

BATCH = "com.rfirma.custodio.sign-batch"
ERR = "com.rfirma.Custodio1.Error."
COUNT = 3
KEYS = {"rsa": "bt-rsa", "ec": "bt-ec", "dia": "bt-rsa", "den": "bt-rsa"}
HOSTILE = {"batch-title-control": "ctl", "batch-title-escape": "esc", "batch-title-bidi": "bidi", "batch-title-linebreak": "lf"}
HEAD = re.compile(r"\x1b\[1;31m==== AUTHENTICATING FOR (\S+) ====\r\n\x1b\[0m([^\r\n]*)\r\nAuthenticating as: ([^\r\n]*)\r\n")


def batch_text(comm, key, count, title):
    """The sentence of `Operation::SignBatch` with its keys filled in."""
    return 'The program %s asks for %d signatures with the key %s. The program says it is "%s".' % (comm, count, key, title)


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

    def one(self, name):
        raw = self.text(name)
        return None if raw is None else raw.strip()

    def sigs(self, name):
        """The indexes of the signature files of a run."""
        found = []
        for f in os.listdir(self.d):
            m = re.fullmatch(re.escape(name) + r"\.sig(\d+)", f)
            if m:
                found.append(int(m.group(1)))
        return sorted(found)


def blocks(o, name):
    text = o.text(name + ".out")
    return None if text is None else [m.groups() for m in HEAD.finditer(text)]


def comm_of(o, name):
    raw = o.get(name + ".comm")
    try:
        return bytes.fromhex(raw.decode().strip()).rstrip(b"\n").decode("utf-8", "replace")
    except (AttributeError, ValueError):
        return None


def journal(o):
    entries = []
    for line in (o.text("journal.json") or "").splitlines():
        if line.strip():
            try:
                entries.append(json.loads(line))
            except ValueError:
                pass
    return entries


def entries_of(o, name):
    """The sign_batch entries of the run's client (by pid): all of them, so that two for one batch are seen."""
    pid = o.one(name + ".pid")
    return [e for e in journal(o) if e.get("CUSTODIO_OPERATION") == "sign_batch" and pid is not None and e.get("CUSTODIO_PID") == pid]


def reply_problems(o, name, want):
    got = o.one(name + ".reply")
    return [] if got == want else ["%s: the reply is %r, expected %r" % (name, got, want)]


def block_problems(o, name, key, title, account):
    """Exactly one block, for the batch action, with the sentence, the account and nothing else."""
    got = blocks(o, name)
    comm = comm_of(o, name)
    if got is None or comm is None:
        return ["%s: no recording of the agent's terminal or of the client's comm" % name]
    probs = []
    if len(got) != 1:
        probs.append("%s: %d agent block(s), expected 1" % (name, len(got)))
    for i, (action, message, acct) in enumerate(got[:1]):
        if action != BATCH:
            probs.append("%s: block %d is for %s, expected %s" % (name, i + 1, action, BATCH))
        want = batch_text(comm, key, COUNT, title)
        if message != want:
            probs.append("%s: block %d says %r, expected %r" % (name, i + 1, message, want))
        if acct != account:
            probs.append("%s: block %d authenticates %r, expected %r" % (name, i + 1, acct, account))
    return probs


def title_of(o, name):
    raw = o.get(name + ".title")
    return None if raw is None else raw.decode("utf-8")


def signature_problems(o, name):
    probs = []
    got = o.sigs(name)
    if got != list(range(COUNT)):
        probs.append("%s: signature files %r, expected 0..%d" % (name, got, COUNT - 1))
    verdicts = [ln.split() for ln in (o.text(name + ".verify") or "").splitlines() if ln.strip()]
    if [v[0] for v in verdicts if v] != [str(i) for i in range(COUNT)]:
        probs.append("%s: verified %r, expected one verdict per item 0..%d in order" % (name, [v[0] for v in verdicts if v], COUNT - 1))
    for v in verdicts:
        if v[1:] != ["ok"]:
            probs.append("%s: signature %s does not verify against its own item" % (name, v[0]))
    return probs


def entry_problems(o, name, outcome, key):
    es = entries_of(o, name)
    if len(es) != 1:
        return ["%s: %d sign_batch journal entries for the client, expected 1" % (name, len(es))]
    e = es[0]
    probs = []
    if e.get("CUSTODIO_OUTCOME") != outcome:
        probs.append("%s: the entry's outcome is %r, expected %r" % (name, e.get("CUSTODIO_OUTCOME"), outcome))
    if e.get("CUSTODIO_SIGNATURES") != str(COUNT):
        probs.append("%s: the entry's CUSTODIO_SIGNATURES is %r, expected %r" % (name, e.get("CUSTODIO_SIGNATURES"), str(COUNT)))
    if e.get("CUSTODIO_KEY_ID") != key:
        probs.append("%s: the entry's key is %r, expected %r" % (name, e.get("CUSTODIO_KEY_ID"), key))
    title = title_of(o, name)
    if title:
        for field, value in e.items():
            if isinstance(value, str) and title in value:
                probs.append("%s: the title is in the field %s of the entry" % (name, field))
    return probs


def run(case, d, account):
    o = Obs(d)
    probs = []
    if case == "batch-three-asks-once":
        for n in ("rsa", "ec", "dia"):
            probs += reply_problems(o, n, "ok")
            got = blocks(o, n)
            if got is None:
                probs.append("%s: no recording of the agent's terminal" % n)
            elif len(got) != 1 or got[0][0] != BATCH:
                probs.append("%s: %d agent block(s) %r, expected exactly one for %s" % (n, len(got), [g[0] for g in got], BATCH))
        return probs
    if case == "batch-dialog-names":
        for n in ("rsa", "ec"):
            probs += block_problems(o, n, KEYS[n], title_of(o, n), account)
            if title_of(o, n) in (None, ""):
                probs.append("%s: the run sent no title" % n)
        return probs
    if case == "batch-signatures-verify":
        for n in ("rsa", "ec"):
            probs += reply_problems(o, n, "ok") + signature_problems(o, n)
        return probs
    if case == "batch-title-diacritics":
        title = title_of(o, "dia")
        if title != "Contrato Peñíscola.pdf":
            probs.append("dia: the run sent %r, expected 'Contrato Peñíscola.pdf'" % title)
        return probs + reply_problems(o, "dia", "ok") + block_problems(o, "dia", KEYS["dia"], title, account)
    if case in HOSTILE:
        n = HOSTILE[case]
        got = blocks(o, n)
        if got is None:
            probs.append("%s: no recording of the agent's terminal" % n)
        elif got:
            probs.append("%s: %d agent block(s), expected none (a dialog was shown for a refused title)" % (n, len(got)))
        if not o.get(n + ".title"):
            probs.append("%s: the run sent no title" % n)
        if o.sigs(n):
            probs.append("%s: %d signature file(s), expected none" % (n, len(o.sigs(n))))
        es = entries_of(o, n)
        if es:
            probs.append("%s: %d sign_batch journal entries, expected none" % (n, len(es)))
        if o.one(n + ".pid") is None:
            probs.append("%s: no client pid recorded" % n)
        return probs + reply_problems(o, n, "error " + ERR + "InvalidArgs")
    if case == "batch-denied":
        got = blocks(o, "den")
        if not got:
            probs.append("den: no agent block, so the denial was not the person's (an agent that failed to start is not a denial)")
        elif any(g[0] != BATCH for g in got):
            probs.append("den: a block is not for %s: %r" % (BATCH, [g[0] for g in got]))
        if o.sigs("den"):
            probs.append("den: %d signature file(s), expected none" % len(o.sigs("den")))
        return probs + reply_problems(o, "den", "error " + ERR + "PolkitDenied")
    if case == "batch-denied-journal":
        probs += entry_problems(o, "den", "denied", KEYS["den"])
        if o.sigs("den"):
            probs.append("den: a signature was returned")
        return probs
    if case == "batch-journal-signed":
        for n in ("rsa", "ec", "dia"):
            probs += entry_problems(o, n, "signed", KEYS[n])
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
