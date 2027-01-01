#!/usr/bin/env bash
# Runs as the account of the dialog-* cases (F233) in one logind session (`su -l`) with WORK and MODULE set by dialog-run.sh: no agent is registered in the session, so what asks for the account's
# password is `pkttyagent` (the CLI starts it for the import and the delete; dialog-pty.py starts it for each signing process). PAM service polkit-1 checks the password (dialog-run.sh set it up).
# Records, per run, DIR/LABEL.out (the agent's terminal), .comm, .rc and, for a signature, .verify (ok when the signature verifies with the certificate's key). Root judges all of it with e2e/dialog.py.
set -euo pipefail
fail() { echo "e2e: FAIL: $*" >&2; exit 1; }
: "${WORK:?}" "${MODULE:?}"
D=$WORK/dialog
[ -n "${XDG_SESSION_ID:-}" ] || fail "no logind session (XDG_SESSION_ID is empty)"
PW=$D/account.pw
ID=dlg-key
BIN=$D/bin/$(id -un)
mkdir -p "$BIN"
printf 'the data to sign' > "$BIN/data.bin"
# the account's own copies of pkcs11-tool, one per hostile name: `comm` is the file name of the program (at most 15 bytes) and is reset at every exec, so a copy with that file name is what works
real=$(command -v pkcs11-tool)
cp -L "$real" "$BIN/base"
mkdir -p "$BIN/x"

import() { # the key, through the CLI on a pseudo-terminal: its own pkttyagent
    timeout 150 python3 -I /e2e/cli-pty.py "$D/import.out" "$D/import.events" /nonexistent "expect=Password for .*rsa\\.p12: " 'send=e2e-password\n' \
        'expect=AUTHENTICATING FOR' 'expect=Password: ' "send=$(cat "$PW")\\n" -- custodio import --id "$ID" "$D/rsa.p12" > /dev/null 2>&1 || { cat -v "$D/import.out" >&2; fail "the import failed"; }
}
sign() { # LABEL FILE-NAME: a signature by a copy of pkcs11-tool with that file name, under pkttyagent
    local label=$1 name=$2 exe=$BIN/x/$2 rc=0
    cp "$BIN/base" "$exe"
    rm -f "$BIN/$label.sig"
    timeout 120 python3 -I /e2e/dialog-pty.py "$D" "$label" "$PW" -- "$exe" --module "$MODULE" --token-label "$ID" --label "$ID" --type privkey --sign --mechanism SHA256-RSA-PKCS \
        --input-file "$BIN/data.bin" --output-file "$BIN/$label.sig" 2>> "$D/pty.err" || rc=$?
    rm -f "$exe"
    if [ "$rc" = 0 ] && [ -s "$BIN/$label.sig" ] && openssl dgst -sha256 -verify "$D/pub.pem" -signature "$BIN/$label.sig" "$BIN/data.bin" > /dev/null 2>&1; then echo ok; else echo no; fi > "$D/$label.verify"
}

import
sign sign pkcs11-tool
# hostile names (the label, the file name): one for each class, alone and wrapped in lines that imitate the end of the message
while IFS=$'\t' read -r label name; do
    [ -n "$label" ] || continue
    # the table holds printf escapes; the bytes are made here
    sign "hostile-$label" "$(printf '%b' "$name")"
done < "$D/hostile.tsv"
# the delete: the confirmation, then the password
timeout 150 python3 -I /e2e/cli-pty.py "$D/delete.out" "$D/delete.events" /nonexistent 'expect=recovered' 'send=yes\n' 'expect=AUTHENTICATING FOR' 'expect=Password: ' "send=$(cat "$PW")\\n" \
    -- custodio delete -- "$ID" > /dev/null 2>&1 || { cat -v "$D/delete.out" >&2; fail "the delete failed"; }
echo "dialog-user: done"
