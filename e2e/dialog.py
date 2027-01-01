#!/usr/bin/python3 -I
"""Judge of the dialog-* cases (F233). Usage: dialog.py CASE DIR ACCOUNT; prints one problem per line, exit 1 if any.

dialog-run.sh records in DIR what the real `pkttyagent` printed (LABEL.out, raw bytes of its terminal) for a signature by `pkcs11-tool` (sign), a delete, an
import and signatures by copies of `pkcs11-tool` with hostile file names (hostile-NAME; hostile.tsv has "NAME<TAB>printf escapes of the file name"). A signature
also leaves LABEL.comm (hex of /proc/<pid>/comm read while it waited for the agent), LABEL.rc and LABEL.verify (ok when the signature verifies).
The whole agent block is rebuilt from the action id, the F230 sentence, the program and the key, and compared line by line; the value is not searched for.
"""
import os
import re
import sys

KEY = "dlg-key"
HEAD = b"\x1b[1;31m==== AUTHENTICATING FOR %s ====\r\n\x1b[0m"
TAIL = b"\x1b[1;31m==== AUTHENTICATION COMPLETE ====\r\n\x1b[0m"
SIGN = "com.rfirma.custodio.sign"
DELETE = "com.rfirma.custodio.delete-certificate"
IMPORT = "com.rfirma.custodio.import-certificate"
BIDI = re.compile("[‎‏‪-‮⁦-⁩]")
C1 = re.compile("[\u0080-\u009f]")


def expected(action, sentence, account):
    """The lines of the agent block (split at CRLF): the header, the message after the colour reset, the account, the prompt, the tail and the final reset."""
    return [
        "\x1b[1;31m==== AUTHENTICATING FOR %s ====" % action,
        "\x1b[0m" + sentence,
        "Authenticating as: " + account,
        "Password: ",
        "\x1b[1;31m==== AUTHENTICATION COMPLETE ====",
        "\x1b[0m",
    ]


def block(out):
    """The agent block of a recording: from its header to the end of its tail (what the CLI prints around it is not judged)."""
    start = out.find(b"\x1b[1;31m==== AUTHENTICATING FOR ")
    if start < 0:
        return None
    end = out.rfind(TAIL, start)
    if end < 0:
        return out[start:]
    return out[start:end + len(TAIL)]


def judge_block(out, action, sentence, account, what):
    """Problems of a recording: stray bytes first, then the lines against the expected ones."""
    b = block(out)
    if b is None:
        return ["%s: no agent block in the output" % what]
    text = b.decode("utf-8", "replace")
    probs = []
    body = text.replace("\x1b[1;31m", "").replace("\x1b[0m", "")
    if "\x1b" in body:
        probs.append("%s: stray ESC byte in the agent's output" % what)
    if C1.search(body):
        probs.append("%s: stray C1 control in the agent's output" % what)
    if BIDI.search(body):
        probs.append("%s: stray bidirectional control in the agent's output" % what)
    if re.search(r"(?<!\r)\n|\r(?!\n)", text):
        probs.append("%s: extra line break in the agent's output" % what)
    got = text.split("\r\n")
    want = expected(action, sentence, account)
    for i, w in enumerate(want):
        g = got[i] if i < len(got) else None
        if g != w:
            probs.append("%s: line %d is %r, expected %r" % (what, i + 1, g, w))
    if len(got) > len(want):
        probs.append("%s: %d extra line(s), the first is %r" % (what, len(got) - len(want), got[len(want)]))
    return probs


class Obs:
    def __init__(self, d):
        self.d = d

    def get(self, name):
        try:
            with open(os.path.join(self.d, name), "rb") as f:
                return f.read()
        except OSError:
            return None


def signature(o, label, comm, sentence, account):
    probs = []
    out = o.get(label + ".out")
    if out is None:
        return ["%s: no recording" % label]
    got_comm = o.get(label + ".comm")
    if got_comm is None or bytes.fromhex(got_comm.strip().decode() or "00") != comm + b"\n":
        probs.append("%s: the process's comm was %r, expected %r" % (label, got_comm, comm + b"\n"))
    for ext, want in (("rc", b"0"), ("verify", b"ok")):
        v = o.get(label + "." + ext)
        if v is None or v.strip() != want:
            probs.append("%s: %s is %r, expected %r (the request must be decided as with a known program)" % (label, ext, v, want))
    return probs + judge_block(out, SIGN, sentence, account, label)


def decode_escapes(s):
    """What printf %b makes of the table's file names."""
    def one(m):
        t = m.group(1).decode()
        return {"n": b"\n", "r": b"\r"}[t] if t in "nr" else bytes([int(t, 8)])
    return re.sub(rb"\\([nr]|[0-7]{1,3})", one, s.encode("latin-1"))


def run(case, d, account):
    o = Obs(d)
    if case == "dialog-sign-names":
        return signature(o, "sign", b"pkcs11-tool", "The program pkcs11-tool asks to sign with the key %s." % KEY, account)
    if case in ("dialog-delete-names", "dialog-import-names"):
        label, action, sentence = (
            ("delete", DELETE, "The program custodio asks to delete the certificate of the key %s." % KEY)
            if case == "dialog-delete-names"
            else ("import", IMPORT, "The program custodio asks to import a certificate and key.")
        )
        out = o.get(label + ".out")
        return ["%s: no recording" % label] if out is None else judge_block(out, action, sentence, account, label)
    if case == "dialog-hostile-name":
        tsv = o.get("hostile.tsv")
        if tsv is None:
            return ["hostile.tsv: missing"]
        probs = []
        rows = [ln.split("\t", 1) for ln in tsv.decode().splitlines() if ln]
        if not rows:
            probs.append("hostile.tsv: no name")
        for name, esc in rows:
            probs += signature(o, "hostile-" + name, decode_escapes(esc), "An unknown program asks to sign with the key %s." % KEY, account)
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
