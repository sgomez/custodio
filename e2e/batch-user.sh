#!/usr/bin/env bash
# Runs as the account of the batch-* cases (F242) in one logind session (`su -l`) with WORK set by batch-run.sh: no agent is registered in the session, so what asks for the
# account's password is `pkttyagent` (the CLI starts it for import; dialog-pty.py starts it for each client run). Each run of the client (e2e/batch-call.py, a SignBatch of three
# hashes) records DIR/NAME.out (the agent's terminal), .comm, .rc, .reply, .pid, .title, .sigN and .verify, one after another because one session has one agent.
set -euo pipefail
fail() { echo "e2e: FAIL: $*" >&2; exit 1; }
: "${WORK:?}"
D=$WORK/batch
[ -n "${XDG_SESSION_ID:-}" ] || fail "no logind session (XDG_SESSION_ID is empty)"
PW=$D/account.pw
P=$(cat "$PW")
OUT=$D/out.$(id -un)
mkdir -p "$OUT"

import_key() { # ID P12: a key, with the dialog answered; the file's password first
    local id=$1 rc=0
    timeout 150 python3 -I /e2e/cli-pty.py "$D/setup-import-$id.out" "$OUT/setup-import-$id.events" /nonexistent "expect=Password for .*\\.p12: " 'send=e2e-password\n' \
        'expect=AUTHENTICATING FOR' 'expect=Password: ' "send=$P\\n" -- custodio import --id "$id" "$2" > /dev/null 2>&1 || rc=$?
    [ "$rc" = 0 ] || { cat -v "$D/setup-import-$id.out" >&2; fail "the import of $id failed"; }
}
batch() { # NAME KEY KIND TITLE PASSWORD-FILE: one client process under pkttyagent; the files of the run
    local name=$1 key=$2 kind=$3 title=$4 pwfile=$5 i
    DIALOG_PTY_SECONDS=150 timeout 170 python3 -I /e2e/dialog-pty.py "$D" "$name" "$pwfile" -- /usr/bin/python3 -I /e2e/batch-call.py "$D" "$name" "$key" "$kind" "$title" 2>> "$OUT/pty.err" || true
    : > "$D/$name.verify"
    for i in 0 1 2; do
        [ -f "$D/$name.sig$i" ] || continue
        if openssl dgst -sha256 -verify "$D/pub-$kind.pem" -signature "$D/$name.sig$i" "$D/item$i.bin" > /dev/null 2>&1; then echo "$i ok"; else echo "$i no"; fi >> "$D/$name.verify"
    done
}

import_key bt-rsa "$D/rsa.p12"
import_key bt-ec "$D/ec.p12"
batch rsa bt-rsa rsa 'Monthly invoices' "$PW"
batch ec bt-ec ec 'Monthly invoices' "$PW"
batch dia bt-rsa rsa 'Contrato Peñíscola.pdf' "$PW"
# the refused titles: a control character, an escape, a bidirectional override, a line break; no dialog
batch ctl bt-rsa rsa $'a\x07b' "$PW"
batch esc bt-rsa rsa $'a\x1b[2Jb' "$PW"
batch bidi bt-rsa rsa $'a\xe2\x80\xaeb' "$PW"
batch lf bt-rsa rsa $'a\nb' "$PW"
# a denial: the wrong password until polkit gives up
batch den bt-rsa rsa 'Denied batch' "$D/wrong.pw"
echo "batch-user: done"
