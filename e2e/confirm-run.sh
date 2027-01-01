#!/usr/bin/env bash
# Root side of the confirm-* cases (F239, SPEC acceptance 6-10): the confirmation policy under the real polkitd and `pkttyagent`. A fresh account imports keys, sets `15s` and `always` with `custodio confirm`, imports with
# `--confirm=15s`, and signs with a client that makes several signatures in one process (e2e/confirm-sign.py), in one login session with no agent but `pkttyagent`; PAM service polkit-1 checks the account's password for
# the session only. This script restarts the service when the client asks (DIR/restart.req) and records the service's journal as JSON. Judged by e2e/confirm.py from the recordings.
set -euo pipefail
fail() { echo "e2e: FAIL: $*" >&2; exit 1; }
: "${WORK:?}"
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=e2e/report.sh
source "$here/report.sh"
MODULE=/usr/lib/custodio/libcustodio_pkcs11.so
D=$WORK/confirm
PAM=/etc/pam.d/polkit-1
ACCOUNT=cfmuser
PWTEXT=cfm-account-pw-4d1a
cleanup() {
    if [ -f "$D/polkit-1.orig" ]; then cp -p "$D/polkit-1.orig" "$PAM"; fi
    if id "$ACCOUNT" > /dev/null 2>&1; then
        loginctl terminate-user "$ACCOUNT" > /dev/null 2>&1 || true
        userdel -r -f "$ACCOUNT" > /dev/null 2>&1 || true
    fi
}
trap cleanup EXIT
command -v custodio > /dev/null || fail "custodio is not installed"
[ -f "$MODULE" ] || fail "no installed module $MODULE"
for t in pkttyagent openssl python3; do command -v "$t" > /dev/null || fail "$t is missing"; done
! id "$ACCOUNT" > /dev/null 2>&1 || fail "the account $ACCOUNT exists before the step"
rm -rf "$D"
mkdir "$D"
chmod 1777 "$D"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$D/rsa.key" 2> /dev/null
openssl req -new -x509 -key "$D/rsa.key" -subj "/CN=f239-confirm" -days 30 -out "$D/rsa.pem"
openssl pkcs12 -export -inkey "$D/rsa.key" -in "$D/rsa.pem" -name cfm -passout pass:e2e-password -out "$D/rsa.p12"
openssl pkey -in "$D/rsa.key" -pubout -out "$D/pub.pem"
rm -f "$D/rsa.key"
printf '%s' "$PWTEXT" > "$D/account.pw"
printf 'wrong-password-not-the-one' > "$D/wrong.pw"
printf 'the data to sign' > "$D/data.bin"
chmod 644 "$D"/*
useradd -m -s /bin/bash "$ACCOUNT"
cp -p "$PAM" "$D/polkit-1.orig"
printf 'auth required pam_unix.so\naccount required pam_unix.so\n' > "$PAM"
echo "$ACCOUNT:$PWTEXT" | chpasswd
journalctl --sync > /dev/null 2>&1 || true
since=$(date +%s)
su -l "$ACCOUNT" -c "WORK=$WORK MODULE=$MODULE timeout 240 bash -x /e2e/confirm-user.sh" > "$D/user.out" 2>&1 &
upid=$!
restarted=
while kill -0 "$upid" 2> /dev/null; do
    if [ -z "$restarted" ] && [ -e "$D/restart.req" ]; then
        old=$(systemctl show -p MainPID --value custodio)
        systemctl reset-failed custodio 2> /dev/null || true
        systemctl restart custodio || fail "systemctl restart custodio failed"
        new=0
        for _ in $(seq 100); do
            new=$(systemctl show -p MainPID --value custodio)
            [ "$new" != 0 ] && [ "$new" != "$old" ] && break
            sleep 0.1
        done
        echo "$old $new" > "$D/restart.pids"
        touch "$D/restart.done"
        restarted=yes
    fi
    sleep 0.1
done
wait "$upid" || {
    tail -n 4 "$D/user.out" | cut -c1-200 >&2
    for f in "$D"/*.log "$D"/out.*/pty.err "$D"/out.*/*.events "$D"/*.out; do [ "$f" = "$D/user.out" ] || [ ! -s "$f" ] || { echo "== $f" >&2; tail -n 12 "$f" | cat -v | cut -c1-250 >&2; }; done
    fail "the session of $ACCOUNT failed"
}
cp -p "$D/polkit-1.orig" "$PAM"
journalctl --sync > /dev/null 2>&1 || true
journalctl _SYSTEMD_UNIT=custodio.service --since "@$since" -o json --no-pager > "$D/journal.json"
# the service keeps the (empty) directory of an account that had keys: it goes with the account
state=$(readlink -f /var/lib/custodio 2> /dev/null || true)
[ -z "$state" ] || rmdir "$state/$(id -u "$ACCOUNT")" 2> /dev/null || true
chmod -R a+rX "$D" 2> /dev/null || true
problems=''
while IFS= read -r c; do
    out=$(python3 -I "$here/confirm.py" "$c" "$D" "$ACCOUNT") || problems="$problems
$c: $out"
    [ -n "$out" ] || case_run "$c"
done < <(grep '^confirm-' "$here/cases.list")
if [ -n "$problems" ]; then
    for f in "$D"/*.out; do [ "$f" = "$D/user.out" ] || { echo "== $(basename "$f")" >&2; cat -v "$f" >&2; }; done
    fail "confirm cases:$problems"
fi
echo "confirm-run: passed"
