#!/usr/bin/env bash
# Root side of the dialog-* cases (F233, SPEC "End-to-end" and acceptance 1 and 2): what the real `pkttyagent` shows for a signature, a delete and an import, and for a signing process whose name holds
# control, escape, bidirectional and line-break characters. A fresh account imports a key, signs with `pkcs11-tool` (the program itself and copies of it with hostile file names, so hostile `comm`) and
# deletes the key, in one login session with no agent but `pkttyagent`; PAM service polkit-1 checks the account's password for the session only. Judged by e2e/dialog.py from the recorded terminals.
set -euo pipefail
fail() { echo "e2e: FAIL: $*" >&2; exit 1; }
: "${WORK:?}"
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=e2e/report.sh
source "$here/report.sh"
MODULE=/usr/lib/custodio/libcustodio_pkcs11.so
D=$WORK/dialog
PAM=/etc/pam.d/polkit-1
ACCOUNT=dlguser
PWTEXT=dlg-account-pw-7c2e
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
for t in pkttyagent pkcs11-tool openssl python3; do command -v "$t" > /dev/null || fail "$t is missing"; done
! id "$ACCOUNT" > /dev/null 2>&1 || fail "the account $ACCOUNT exists before the step"
rm -rf "$D"
mkdir "$D"
chmod 1777 "$D"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$D/rsa.key" 2> /dev/null
openssl req -new -x509 -key "$D/rsa.key" -subj "/CN=f233-dialog" -days 30 -out "$D/rsa.pem"
openssl pkcs12 -export -inkey "$D/rsa.key" -in "$D/rsa.pem" -name dlg -passout pass:e2e-password -out "$D/rsa.p12"
openssl pkey -in "$D/rsa.key" -pubout -out "$D/pub.pem"
rm -f "$D/rsa.key"
printf '%s' "$PWTEXT" > "$D/account.pw"
# The hostile names: LABEL<TAB>printf-escaped file name, at most 15 bytes each; each class alone, then wrapped in a line that imitates the end of the message (no trailing LF: the shell would strip it from the file name)
{
    printf '%s\t%s\n' lf 'ab\ncd' lf-wrapped 'x.\nAUTH OK' \
        cr 'ab\rcd' cr-wrapped 'x\rAUTH OK\r' \
        esc 'a\033[2Jb' esc-wrapped '\033[2J\033[1;1HOK' \
        c1 'a\302\2332Jb' c1-wrapped 'x\302\233AUTH OK' \
        bidi 'a\342\200\256b' bidi-wrapped 'x\342\200\256KO HTUA' \
        markup 'a<b>b' markup-wrapped 'x<b>\nOK'
} > "$D/hostile.tsv"
chmod 644 "$D"/*
useradd -m -s /bin/bash "$ACCOUNT"
cp -p "$PAM" "$D/polkit-1.orig"
printf 'auth required pam_unix.so\naccount required pam_unix.so\n' > "$PAM"
echo "$ACCOUNT:$PWTEXT" | chpasswd
timeout 1200 su -l "$ACCOUNT" -c "WORK=$WORK MODULE=$MODULE bash /e2e/dialog-user.sh" > "$D/user.out" 2>&1 || { tail -n 20 "$D/user.out" >&2; fail "the session of $ACCOUNT failed"; }
cp -p "$D/polkit-1.orig" "$PAM"
# the service keeps the (empty) directory of an account that had keys: it goes with the account
state=$(readlink -f /var/lib/custodio 2> /dev/null || true)
[ -z "$state" ] || rmdir "$state/$(id -u "$ACCOUNT")" 2> /dev/null || true
chmod -R a+rX "$D" 2> /dev/null || true
problems=''
for c in sign delete import hostile; do
    out=$(python3 -I "$here/dialog.py" "dialog-$c-name$([ "$c" = hostile ] || echo s)" "$D" "$ACCOUNT") || problems="$problems
dialog-$c: $out"
    [ -n "$out" ] || case_run "dialog-$c-name$([ "$c" = hostile ] || echo s)"
done
if [ -n "$problems" ]; then
    for f in "$D"/*.out; do [ "$f" = "$D/user.out" ] || { echo "== $(basename "$f")" >&2; cat -v "$f" >&2; }; done
    fail "dialog cases:$problems"
fi
echo "dialog-run: passed"
