#!/usr/bin/env bash
# Root side of the batch-* cases (F242, SPEC acceptance 2-5): a SignBatch of three hashes under the real polkitd and `pkttyagent`. A fresh account imports an RSA 2048 and a P-256 key and
# calls SignBatch with e2e/batch-call.py (the PKCS#11 module and the CLI do not offer batches), in one login session with no agent but `pkttyagent`; PAM service polkit-1 checks the account's
# password for the session only. The service's journal is recorded as JSON. Judged by e2e/batch.py from the recordings.
set -euo pipefail
fail() { echo "e2e: FAIL: $*" >&2; exit 1; }
: "${WORK:?}"
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=e2e/report.sh
source "$here/report.sh"
D=$WORK/batch
PAM=/etc/pam.d/polkit-1
ACCOUNT=btcuser
PWTEXT=bt-account-pw-5e3b
cleanup() {
    if [ -f "$D/polkit-1.orig" ]; then cp -p "$D/polkit-1.orig" "$PAM"; fi
    if id "$ACCOUNT" > /dev/null 2>&1; then
        loginctl terminate-user "$ACCOUNT" > /dev/null 2>&1 || true
        userdel -r -f "$ACCOUNT" > /dev/null 2>&1 || true
    fi
}
trap cleanup EXIT
command -v custodio > /dev/null || fail "custodio is not installed"
for t in pkttyagent openssl python3; do command -v "$t" > /dev/null || fail "$t is missing"; done
python3 -c 'import gi' 2> /dev/null || fail "python3-gi is missing"
! id "$ACCOUNT" > /dev/null 2>&1 || fail "the account $ACCOUNT exists before the step"
rm -rf "$D"
mkdir "$D"
chmod 1777 "$D"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$D/rsa.key" 2> /dev/null
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$D/ec.key" 2> /dev/null
for k in rsa ec; do
    openssl req -new -x509 -key "$D/$k.key" -subj "/CN=f242-batch-$k" -days 30 -out "$D/$k.pem"
    openssl pkcs12 -export -inkey "$D/$k.key" -in "$D/$k.pem" -name "bt$k" -passout pass:e2e-password -out "$D/$k.p12"
    openssl pkey -in "$D/$k.key" -pubout -out "$D/pub-$k.pem"
    rm -f "$D/$k.key"
done
for i in 0 1 2; do printf 'batch item number %s' "$i" > "$D/item$i.bin"; done
printf '%s' "$PWTEXT" > "$D/account.pw"
printf 'wrong-password-not-the-one' > "$D/wrong.pw"
chmod 644 "$D"/*
useradd -m -s /bin/bash "$ACCOUNT"
cp -p "$PAM" "$D/polkit-1.orig"
printf 'auth required pam_unix.so\naccount required pam_unix.so\n' > "$PAM"
echo "$ACCOUNT:$PWTEXT" | chpasswd
journalctl --sync > /dev/null 2>&1 || true
since=$(date +%s)
su -l "$ACCOUNT" -c "WORK=$WORK timeout 400 bash -x /e2e/batch-user.sh" > "$D/user.out" 2>&1 || {
    tail -n 6 "$D/user.out" | cut -c1-200 >&2
    for f in "$D"/*.log "$D"/out.*/pty.err "$D"/out.*/*.events; do [ ! -s "$f" ] || { echo "== $f" >&2; tail -n 12 "$f" | cat -v | cut -c1-250 >&2; }; done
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
    out=$(python3 -I "$here/batch.py" "$c" "$D" "$ACCOUNT") || problems="$problems
$c: $out"
    [ -n "$out" ] || case_run "$c"
done < <(grep '^batch-' "$here/cases.list")
if [ -n "$problems" ]; then
    for f in "$D"/*.out "$D"/*.reply; do [ "$f" = "$D/user.out" ] || { echo "== $(basename "$f")" >&2; cat -v "$f" >&2; }; done
    fail "batch cases:$problems"
fi
echo "batch-run: passed"
