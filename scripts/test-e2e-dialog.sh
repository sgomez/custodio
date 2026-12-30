#!/usr/bin/env bash
# F233: container-free check of e2e/dialog.py, the judge of the dialog-* cases. The accepted set is what the real polkitd and `pkttyagent` printed in the debian13 container for a
# signature, a delete, an import and signatures by processes with hostile names (the recorded bytes, with the account name dlguser). The negative control is the output of a
# value that breaks pkttyagent's output when it is not cleaned: pkttyagent prints the message raw (F228 §0.2, polkitagenttextlistener.c), so it is the recorded sign output with the
# message line holding the raw LF/ESC value, a forged "authentication complete" line and a screen-clear. One rejection per rule of the judge. NOT checked here: the real runs.
# shellcheck disable=SC2329 # the functions that change the accepted set are called by name through `rejects`
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
JUDGE=$ROOT/e2e/dialog.py
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail=0
bad() { echo "test-e2e-dialog: $*" >&2; fail=1; }
hdr() { printf '\e[1;31m==== AUTHENTICATING FOR %s ====\r\n\e[0m' "$1"; }
T=$'\e[1;31m==== AUTHENTICATION COMPLETE ====\r\n\e[0m'
# agent ACTION MESSAGE: what the agent prints for one request
agent() { hdr "$1"; printf '%s\r\nAuthenticating as: dlguser\r\nPassword: \r\n' "$2"; printf '%s' "$T"; }
SIGNMSG='The program pkcs11-tool asks to sign with the key dlg-key.'
UNKMSG='An unknown program asks to sign with the key dlg-key.'
# good DIR: the accepted set
good() {
    local d=$1 n
    mkdir -p "$d"
    agent com.rfirma.custodio.sign "$SIGNMSG" > "$d/sign.out"
    printf '706b637331312d746f6f6c0a\n' > "$d/sign.comm"
    printf "Delete key 'dlg-key'? It cannot be recovered. Type yes to delete it, anything else to cancel: yes\r\n" > "$d/delete.out"
    { agent com.rfirma.custodio.delete-certificate 'The program custodio asks to delete the certificate of the key dlg-key.'; printf '\e[32mok\e[0m    dlg-key  deleted\r\n'; } >> "$d/delete.out"
    { printf 'Password for /tmp/x/rsa.p12: \r\n'; agent com.rfirma.custodio.import-certificate 'The program custodio asks to import a certificate and key.'; printf '\e[32mok\e[0m    dlg-key  rsa2048  tpm\r\n'; } > "$d/import.out"
    printf 'lf\tab\\ncd\nesc-wrapped\t\\033[2J\\033[1;1HOK\nc1\ta\\302\\2332Jb\nbidi\ta\\342\\200\\256b\n' > "$d/hostile.tsv"
    printf '61620a63640a\n' > "$d/hostile-lf.comm"
    printf '1b5b324a1b5b313b31484f4b0a\n' > "$d/hostile-esc-wrapped.comm"
    printf '61c29b324a620a\n' > "$d/hostile-c1.comm"
    printf '61e280ae620a\n' > "$d/hostile-bidi.comm"
    for n in sign hostile-lf hostile-esc-wrapped hostile-c1 hostile-bidi; do
        printf '0\n' > "$d/$n.rc"
        printf 'ok\n' > "$d/$n.verify"
    done
    for n in lf esc-wrapped c1 bidi; do agent com.rfirma.custodio.sign "$UNKMSG" > "$d/hostile-$n.out"; done
}
cases=(dialog-sign-names dialog-delete-names dialog-import-names dialog-hostile-name)
good "$tmp/good"
for c in "${cases[@]}"; do
    out=$(python3 -I "$JUDGE" "$c" "$tmp/good" dlguser 2>&1) || bad "the accepted set is rejected for $c: $out"
done
# rejects CASE WORDS FUNCTION: FUNCTION changes a copy of the accepted set in $d; the judge must reject it and the problems must hold WORDS
rejects() {
    local c=$1 words=$2 fn=$3 out
    d=$(mktemp -d -p "$tmp")
    cp -r "$tmp/good/." "$d"
    "$fn"
    if out=$(python3 -I "$JUDGE" "$c" "$d" dlguser 2>&1); then bad "not rejected: $fn"; return; fi
    case $out in *Traceback*) bad "$fn: the judge crashed"; return ;; esac
    case $out in *"$words"*) ;; *) bad "$fn: rejected without '$words': $out" ;; esac
}
# the negative control: the raw value in the message line (pkttyagent prints it as it is, the pty turns each LF into CRLF), with a forged tail and a screen-clear
control() {
    { hdr com.rfirma.custodio.sign
      printf 'The program x.\r\n\e[1;31m==== AUTHENTICATION COMPLETE ====\r\n\e[0m\e[2J asks to sign with the key dlg-key.\r\nAuthenticating as: dlguser\r\nPassword: \r\n'
      printf '%s' "$T"; } > "$d/hostile-lf.out"
}
rejects dialog-hostile-name 'hostile-lf: line 2 is' control
# the same control with the raw bytes alone, no forged line: the byte rules must reject it too
raw_esc() { { hdr com.rfirma.custodio.sign; printf 'An unknown program\e[2K asks to sign with the key dlg-key.\r\nAuthenticating as: dlguser\r\nPassword: \r\n'; printf '%s' "$T"; } > "$d/hostile-lf.out"; }
rejects dialog-hostile-name 'stray ESC' raw_esc
# one rejection per rule
extra_line() { { hdr com.rfirma.custodio.sign; printf '%s\r\nsecond\r\nAuthenticating as: dlguser\r\nPassword: \r\n' "$UNKMSG"; printf '%s' "$T"; } > "$d/hostile-lf.out"; }
rejects dialog-hostile-name 'extra line' extra_line
sentence() { agent com.rfirma.custodio.sign 'The program ab asks to sign with the key dlg-key.' > "$d/hostile-lf.out"; }
rejects dialog-hostile-name 'hostile-lf: line 2 is' sentence
stray_c1() { agent com.rfirma.custodio.sign $'An unknown program\xc2\x9b asks to sign with the key dlg-key.' > "$d/hostile-lf.out"; }
rejects dialog-hostile-name 'stray C1' stray_c1
stray_bidi() { agent com.rfirma.custodio.sign $'An unknown program‮ asks to sign with the key dlg-key.' > "$d/hostile-lf.out"; }
rejects dialog-hostile-name 'stray bidirectional' stray_bidi
bare_lf() { { hdr com.rfirma.custodio.sign; printf '%s\nAuthenticating as: dlguser\r\nPassword: \r\n' "$UNKMSG"; printf '%s' "$T"; } > "$d/hostile-lf.out"; }
rejects dialog-hostile-name 'extra line break' bare_lf
wrong_comm() { printf '706b637331312d746f6f6c0a\n' > "$d/hostile-lf.comm"; }
rejects dialog-hostile-name 'the process' wrong_comm
not_verified() { printf 'no\n' > "$d/hostile-lf.verify"; }
rejects dialog-hostile-name 'verify is' not_verified
refused() { printf '1\n' > "$d/hostile-lf.rc"; }
rejects dialog-hostile-name 'rc is' refused
unknown_sign() { agent com.rfirma.custodio.sign "$UNKMSG" > "$d/sign.out"; }
rejects dialog-sign-names 'sign: line 2 is' unknown_sign
delete_no_key() { agent com.rfirma.custodio.delete-certificate 'The program custodio asks to delete the certificate of an unknown key.' > "$d/delete.out"; }
rejects dialog-delete-names 'delete: line 2 is' delete_no_key
import_key() { agent com.rfirma.custodio.import-certificate 'The program custodio asks to import a certificate and key for the key dlg-key.' > "$d/import.out"; }
rejects dialog-import-names 'import: line 2 is' import_key
wrong_action() { agent com.rfirma.custodio.sign 'The program custodio asks to import a certificate and key.' > "$d/import.out"; }
rejects dialog-import-names 'import: line 1 is' wrong_action
no_block() { printf 'nothing\r\n' > "$d/import.out"; }
rejects dialog-import-names 'no agent block' no_block
exit "$fail"
