#!/usr/bin/env bash
# Runs as the account of the confirm-* cases (F239) in one logind session (`su -l`) with WORK and MODULE set by confirm-run.sh: no agent is registered in the session, so what asks for the account's password is
# `pkttyagent` (the CLI starts it for confirm, import and delete; dialog-pty.py starts it for each signing process). Records DIR/NAME.out (the terminal), .rc, .comm, .ops and .verify, and DIR/list-STAGE.out.
# The client that must outlive a restart of the service (win) runs in the background, and its restart waits for DIR/gate, made when everything else is recorded.
set -euo pipefail
fail() { echo "e2e: FAIL: $*" >&2; exit 1; }
: "${WORK:?}" "${MODULE:?}"
D=$WORK/confirm
[ -n "${XDG_SESSION_ID:-}" ] || fail "no logind session (XDG_SESSION_ID is empty)"
PW=$D/account.pw
WRONG=$(cat "$D/wrong.pw")
P=$(cat "$PW")
OUT=$D/out.$(id -un)
mkdir -p "$OUT"

cli() { # NAME STEP... -- CMD...: the CLI on a pseudo-terminal with its own pkttyagent; NAME.out and NAME.rc
    local name=$1 rc=0
    shift
    timeout 150 python3 -I /e2e/cli-pty.py "$D/$name.out" "$OUT/$name.events" /nonexistent "$@" > /dev/null 2>&1 || rc=$?
    echo "$rc" > "$D/$name.rc"
}
dlg() { printf '%s\n' 'expect=AUTHENTICATING FOR' 'expect=Password: ' "send=$P\\n"; } # one dialog answered
import_key() { # ID [custodio import options]: a key, with the dialog answered; the file's password first
    local id=$1
    shift
    cli "setup-import-$id" "expect=Password for .*rsa\\.p12: " 'send=e2e-password\n' 'expect=AUTHENTICATING FOR' 'expect=Password: ' "send=$P\\n" -- custodio import --id "$id" "$@" "$D/rsa.p12"
    [ "$(cat "$D/setup-import-$id.rc")" = 0 ] || { cat -v "$D/setup-import-$id.out" >&2; fail "the import of $id failed"; }
}
confirm_to() { # NAME ID POLICY: the dialog answered with the right password
    mapfile -t steps < <(dlg)
    cli "$1" "${steps[@]}" -- custodio confirm "$2" "$3"
}
sign() { # NAME KEY STEPS: one client process under pkttyagent; NAME.out, .comm, .rc, .ops, .verify
    local name=$1 key=$2 script=$3 rc=0 i
    rm -f "$D/$name.ops"
    DIALOG_PTY_SECONDS=150 timeout 170 python3 -I /e2e/dialog-pty.py "$D" "$name" "$PW" -- /usr/bin/python3 -I /e2e/confirm-sign.py "$MODULE" "$key" "$D/data.bin" "$D" "$name" "$script" 2>> "$OUT/pty.err" || rc=$?
    : > "$D/$name.verify"
    if [ -f "$D/$name.ops" ]; then
        while read -r i _; do
            if openssl dgst -sha256 -verify "$D/pub.pem" -signature "$D/$name.sig$i" "$D/data.bin" > /dev/null 2>&1; then echo "$i ok"; else echo "$i no"; fi >> "$D/$name.verify"
        done < "$D/$name.ops"
    fi
}
list_to() { custodio list > "$D/list-$1.out" 2>&1 || { cat -v "$D/list-$1.out" >&2; fail "custodio list failed"; }; }

# the keys: cf-win is the one the background client signs with
for k in cf-set cf-deny cf-flip cf-one cf-win cf-always; do import_key "$k"; done
confirm_to setup-one cf-one 15s
confirm_to setup-win cf-win 15s
# the background client: sign, sign, wait for the gate (the other recordings are done), wait the window, sign, sign, restart, sign: the restart comes seconds after the sign that opened the window
sign win cf-win s,s,g,w,s,s,r,s &
winpid=$!

# confirm-set-15s-asks-once, confirm-set-denied-stays-always
confirm_to set15 cf-set 15s
list_to set15
cli deny --repeat "Password: =$WRONG\\n" 'expect=AUTHENTICATING FOR' -- custodio confirm cf-deny 15s
list_to deny
list_to policy
sign deny-sign cf-deny s
# confirm-always-asks-nothing
confirm_to flip15 cf-flip 15s
cli flipalways -- custodio confirm cf-flip always
list_to flip
# the import with the policy: two dialogs; and the second one denied
mapfile -t steps < <(dlg)
cli imp "expect=Password for .*rsa\\.p12: " 'send=e2e-password\n' "${steps[@]}" 'expect=AUTHENTICATING FOR' "expect=Password: " "send=$P\\n" -- custodio import --id cf-imp --confirm=15s "$D/rsa.p12"
list_to imp
cli impdeny --repeat "Password: =$WRONG\\n" "expect=Password for .*rsa\\.p12: " 'send=e2e-password\n' "${steps[@]}" 'expect=AUTHENTICATING FOR' -- custodio import --id cf-imp2 --confirm=15s "$D/rsa.p12"
list_to impdeny
# the signing runs: one process four times, then another process, then an `always` key three times
sign one cf-one s,s,s,s
sign two cf-one s
sign al cf-always s,s,s
touch "$D/gate"
wait "$winpid" || true
list_to restart
echo "confirm-user: done"
