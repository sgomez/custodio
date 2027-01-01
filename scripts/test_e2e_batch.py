#!/usr/bin/python3 -I
"""F242: container-free check of e2e/batch.py, the judge of the batch-* cases. Usage: test_e2e_batch.py JUDGE.
The accepted set has the shape batch-run.sh records (the agent's terminal per run, the client's reply, the verdicts of `openssl`, the journal as JSON lines); the negative control is a
batch run whose agent output has two blocks and whose second signature does not verify; each rule of the judge gets a copy of the set with one fact broken. Not checked here: the real runs."""
import json
import os
import shutil
import subprocess
import sys
import tempfile

JUDGE = sys.argv[1]
ACCT = "btuser"
BATCH = "com.rfirma.custodio.sign-batch"
ERR = "com.rfirma.Custodio1.Error."
TITLE = "Monthly invoices"
DIA = "Contrato Peñíscola.pdf"
PIDS = {"rsa": 5001, "ec": 5002, "dia": 5003, "ctl": 5004, "esc": 5005, "bidi": 5006, "lf": 5007, "den": 5008}
CASES = ["batch-three-asks-once", "batch-dialog-names", "batch-signatures-verify", "batch-title-diacritics", "batch-title-control", "batch-title-escape", "batch-title-bidi",
         "batch-title-linebreak", "batch-denied", "batch-denied-journal", "batch-journal-signed"]


def agent(msg, action=BATCH):
    return "\x1b[1;31m==== AUTHENTICATING FOR %s ====\r\n\x1b[0m%s\r\nAuthenticating as: %s\r\nPassword: \r\n\x1b[1;31m==== AUTHENTICATION COMPLETE ====\r\n\x1b[0m" % (action, msg, ACCT)


def msg(key, title, count=3):
    return 'The program python3 asks for %d signatures with the key %s. The program says it is "%s".' % (count, key, title)


def put(d, name, text):
    with open(os.path.join(d, name), "wb") as f:
        f.write(text.encode() if isinstance(text, str) else text)


def entry(name, outcome, key="bt-rsa", extra=None):
    e = {"CUSTODIO_OPERATION": "sign_batch", "CUSTODIO_KEY_ID": key, "CUSTODIO_PID": str(PIDS[name]), "CUSTODIO_OUTCOME": outcome, "CUSTODIO_SIGNATURES": "3",
         "MESSAGE": "batch of 3 signatures with %s: %s" % (key, outcome)}
    e.update(extra or {})
    return e


def run_files(d, name, title, key, out, reply, sigs):
    put(d, name + ".out", out)
    put(d, name + ".comm", "707974686f6e330a\n")
    put(d, name + ".rc", "0\n")
    put(d, name + ".reply", reply + "\n")
    put(d, name + ".pid", "%d\n" % PIDS[name])
    put(d, name + ".title", title)
    for i in range(sigs):
        put(d, "%s.sig%d" % (name, i), b"\x01\x02")
    put(d, name + ".verify", "".join("%d ok\n" % i for i in range(sigs)))


def write_journal(d, entries):
    put(d, "journal.json", "".join(json.dumps(e) + "\n" for e in entries))


def good(d):
    os.makedirs(d)
    run_files(d, "rsa", TITLE, "bt-rsa", agent(msg("bt-rsa", TITLE)), "ok", 3)
    run_files(d, "ec", TITLE, "bt-ec", agent(msg("bt-ec", TITLE)), "ok", 3)
    run_files(d, "dia", DIA, "bt-rsa", agent(msg("bt-rsa", DIA)), "ok", 3)
    for n, t in (("ctl", "a\x07b"), ("esc", "a\x1b[2Jb"), ("bidi", "a‮b"), ("lf", "a\nb")):
        run_files(d, n, t, "bt-rsa", "", "error " + ERR + "InvalidArgs", 0)
    run_files(d, "den", "Denied batch", "bt-rsa", agent(msg("bt-rsa", "Denied batch")) * 3, "error " + ERR + "PolkitDenied", 0)
    write_journal(d, [entry("rsa", "signed"), entry("ec", "signed", "bt-ec"), entry("dia", "signed"), entry("den", "denied"),
                      {"CUSTODIO_OPERATION": "sign", "CUSTODIO_KEY_ID": "bt-rsa", "CUSTODIO_PID": "9", "CUSTODIO_OUTCOME": "signed"}])


def edit_journal(d, fn):
    p = os.path.join(d, "journal.json")
    es = [json.loads(ln) for ln in open(p) if ln.strip()]
    write_journal(d, fn(es))


def replace(d, name, old, new):
    p = os.path.join(d, name)
    s = open(p, "rb").read().decode()
    assert old in s, (name, old)
    put(d, name, s.replace(old, new))


def pid_entries(es, name):
    return [e for e in es if e.get("CUSTODIO_PID") == str(PIDS[name])]


def sub(name, fn):
    return lambda es: [fn(e) if e in pid_entries(es, name) else e for e in es]


# (name, case, words the rejection must contain, mutation); the first is the negative control of the contract
BAD = [
    ("control-two-blocks-second-signature-bad", "batch-three-asks-once", "2 agent block(s)",
     lambda d: (put(d, "rsa.out", agent(msg("bt-rsa", TITLE)) * 2), put(d, "rsa.verify", "0 ok\n1 ok\n2 no\n"))),
    ("control-second-signature-bad", "batch-signatures-verify", "does not verify", lambda d: put(d, "rsa.verify", "0 ok\n1 no\n2 ok\n")),
    ("no-block", "batch-three-asks-once", "0 agent block(s)", lambda d: put(d, "ec.out", "")),
    ("other-action", "batch-three-asks-once", "exactly one for", lambda d: put(d, "ec.out", agent(msg("bt-ec", TITLE), "com.rfirma.custodio.sign"))),
    ("reply-error", "batch-three-asks-once", "the reply is", lambda d: put(d, "dia.reply", "error " + ERR + "PolkitDenied\n")),
    ("count-not-3", "batch-dialog-names", "expected", lambda d: put(d, "rsa.out", agent(msg("bt-rsa", TITLE, 2)))),
    ("title-missing", "batch-dialog-names", "expected", lambda d: put(d, "rsa.out", agent("The program python3 asks for 3 signatures with the key bt-rsa."))),
    ("title-altered", "batch-dialog-names", "expected", lambda d: put(d, "ec.out", agent(msg("bt-ec", "Monthly invoice")))),
    ("wrong-key", "batch-dialog-names", "expected", lambda d: put(d, "ec.out", agent(msg("bt-rsa", TITLE)))),
    ("wrong-account", "batch-dialog-names", "authenticates", lambda d: replace(d, "rsa.out", "Authenticating as: btuser", "Authenticating as: root")),
    ("no-comm", "batch-dialog-names", "no recording", lambda d: os.remove(os.path.join(d, "rsa.comm"))),
    ("signature-out-of-order", "batch-signatures-verify", "verified", lambda d: put(d, "ec.verify", "1 ok\n0 ok\n2 ok\n")),
    ("signature-missing", "batch-signatures-verify", "signature files", lambda d: os.remove(os.path.join(d, "rsa.sig2"))),
    ("signature-not-verifying", "batch-signatures-verify", "does not verify", lambda d: put(d, "ec.verify", "0 ok\n1 ok\n2 no\n")),
    ("two-verdicts-only", "batch-signatures-verify", "verified", lambda d: put(d, "ec.verify", "0 ok\n1 ok\n")),
    ("diacritics-altered", "batch-title-diacritics", "expected", lambda d: put(d, "dia.out", agent(msg("bt-rsa", "Contrato Peniscola.pdf")))),
    ("diacritics-refused", "batch-title-diacritics", "the reply is", lambda d: put(d, "dia.reply", "error " + ERR + "InvalidArgs\n")),
    ("diacritics-sent-other", "batch-title-diacritics", "the run sent", lambda d: put(d, "dia.title", "Contrato Peniscola.pdf")),
    ("control-dialog-shown", "batch-title-control", "a refused title", lambda d: put(d, "ctl.out", agent(msg("bt-rsa", "ab")))),
    ("escape-accepted", "batch-title-escape", "the reply is", lambda d: put(d, "esc.reply", "ok\n")),
    ("bidi-wrong-error", "batch-title-bidi", "the reply is", lambda d: put(d, "bidi.reply", "error " + ERR + "Internal\n")),
    ("linebreak-entry", "batch-title-linebreak", "journal entries",
     lambda d: edit_journal(d, lambda es: es + [entry("lf", "signed")])),
    ("linebreak-signature", "batch-title-linebreak", "signature file", lambda d: put(d, "lf.sig0", b"x")),
    ("denied-without-dialog", "batch-denied", "no agent block", lambda d: put(d, "den.out", "")),
    ("denied-returned-signature", "batch-denied", "signature file", lambda d: put(d, "den.sig0", b"x")),
    ("denied-reply-ok", "batch-denied", "the reply is", lambda d: put(d, "den.reply", "ok\n")),
    ("denied-entry-signed", "batch-denied-journal", "outcome", lambda d: edit_journal(d, sub("den", lambda e: dict(e, CUSTODIO_OUTCOME="signed")))),
    ("denied-entry-missing", "batch-denied-journal", "0 sign_batch journal entries", lambda d: edit_journal(d, lambda es: [e for e in es if e.get("CUSTODIO_PID") != str(PIDS["den"])])),
    ("denied-entry-count", "batch-denied-journal", "CUSTODIO_SIGNATURES", lambda d: edit_journal(d, sub("den", lambda e: dict(e, CUSTODIO_SIGNATURES="0")))),
    ("entry-with-title", "batch-journal-signed", "the title is in the field", lambda d: edit_journal(d, sub("dia", lambda e: dict(e, MESSAGE="batch " + DIA)))),
    ("two-entries", "batch-journal-signed", "2 sign_batch journal entries", lambda d: edit_journal(d, lambda es: es + [entry("ec", "signed", "bt-ec")])),
    ("entry-count-2", "batch-journal-signed", "CUSTODIO_SIGNATURES", lambda d: edit_journal(d, sub("rsa", lambda e: dict(e, CUSTODIO_SIGNATURES="2")))),
    ("entry-not-signed", "batch-journal-signed", "outcome", lambda d: edit_journal(d, sub("ec", lambda e: dict(e, CUSTODIO_OUTCOME="denied")))),
    ("entry-is-a-sign", "batch-journal-signed", "0 sign_batch journal entries", lambda d: edit_journal(d, sub("rsa", lambda e: dict(e, CUSTODIO_OPERATION="sign")))),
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
        print("test-e2e-batch: " + f, file=sys.stderr)
    sys.exit(1 if fail else 0)


main()
