#!/usr/bin/env bash
# Runs as the ordinary user "alice" in a logind session, with WORK and MODULE set by guest.sh.
set -euo pipefail
fail() { echo "e2e: FAIL: $*" >&2; exit 1; }
# shellcheck source=e2e/report.sh
source "$(dirname "${BASH_SOURCE[0]}")/report.sh"
export E2E_DIR=$WORK/agent
mkdir -p "$E2E_DIR"
: > "$E2E_DIR/requests"
echo deny > "$E2E_DIR/mode"
[ -n "${XDG_SESSION_ID:-}" ] || fail "no logind session (XDG_SESSION_ID is empty)"

python3 -I /e2e/agent.py > "$E2E_DIR/agent.log" 2>&1 &
agent=$!
trap 'kill $agent 2>/dev/null || true' EXIT
for _ in $(seq 300); do grep -q registered "$E2E_DIR/agent.log" && break; sleep 0.1; done
grep -q registered "$E2E_DIR/agent.log" || { cat "$E2E_DIR/agent.log" >&2; fail "the agent did not register"; }

requests() { wc -l < "$E2E_DIR/requests"; }
# expect_requests N: the agent was asked exactly N times so far.
expect_requests() { [ "$(requests)" -eq "$1" ] || fail "expected $1 authentication requests, saw $(requests)"; }

# --- Acceptance 1: the user cannot read the key files -------------------------------------------
[ -z "$(find -L /var/lib/custodio -mindepth 1 -maxdepth 3 2>/dev/null | head -n 1)" ] || fail "alice can list the state directory"
if cat /var/lib/custodio/* >/dev/null 2>&1; then fail "alice read a key file"; fi
# -L: the state directory is a symlink into the 0700 /var/lib/private (DynamicUser=); uutils ls (Ubuntu 26.04) exits 0 on an
# unreadable link target unless it must follow the link, and cd fails the same way on every implementation.
if ls -L /var/lib/custodio >/dev/null 2>&1; then fail "alice listed /var/lib/custodio"; fi
if (cd /var/lib/custodio) 2>/dev/null; then fail "alice entered /var/lib/custodio"; fi
if grep -rl "PRIVATE KEY\|PKCS" /var/lib/custodio >/dev/null 2>&1; then fail "alice grepped a key file"; fi
expect_requests 0
case_run "no-key-read"

sig="$WORK/sig.bin"
p11sign() { # key id, mechanism; output in $sig
    rm -f "$sig"
    pkcs11-tool --module "$MODULE" --token-label "$1" --label "$1" --type privkey --sign --mechanism "$2" \
        --input-file "$WORK/data.bin" --output-file "$sig" >"$WORK/p11.log" 2>&1
}

# --- pkcs11-tool --------------------------------------------------------------------------------
pkcs11-tool --module "$MODULE" --list-token-slots 2>&1 | grep -q "rsa1" || fail "pkcs11-tool does not see the token rsa1"

echo approve > "$E2E_DIR/mode"
p11sign rsa1 RSA-PKCS || { cat "$WORK/p11.log" >&2; fail "approved RSA signature failed"; }
[ "$(stat -c %s "$sig")" -eq 256 ] || fail "RSA signature is not 256 bytes"
expect_requests 1
case_run "pkcs11-tool-approve-rsa"

echo deny > "$E2E_DIR/mode"
if p11sign rsa1 RSA-PKCS; then fail "a denied signature succeeded"; fi
[ ! -s "$sig" ] || fail "a denied signature produced output"
expect_requests 2
case_run "pkcs11-tool-deny"

# Second signature asks again: approve once, then sign twice more; each one reaches the agent.
echo approve > "$E2E_DIR/mode"
p11sign rsa1 RSA-PKCS || fail "approved signature (first of two) failed"
expect_requests 3
p11sign rsa1 RSA-PKCS || fail "approved signature (second of two) failed"
expect_requests 4
echo deny > "$E2E_DIR/mode"
if p11sign rsa1 RSA-PKCS; then fail "the second signature reused the previous authorization"; fi
expect_requests 5
case_run "pkcs11-tool-asks-again"

echo approve > "$E2E_DIR/mode"
p11sign ec1 ECDSA || { cat "$WORK/p11.log" >&2; fail "approved ECDSA signature failed"; }
expect_requests 6
case_run "pkcs11-tool-approve-ecdsa"

# --- NSS: modutil and certutil ------------------------------------------------------------------
db=$WORK/nssdb
mkdir -p "$db"
certutil -N -d "sql:$db" --empty-password
# NSS built with p11-kit (Fedora, RHEL) loads every p11-kit module through p11-kit-proxy by itself, so the module is already
# there and a second load by modutil fails (C_Initialize: CKR_CRYPTOKI_ALREADY_INITIALIZED). Add it by hand only when it is not.
if ! modutil -dbdir "sql:$db" -list 2>&1 | grep -qi custodio; then
    modutil -dbdir "sql:$db" -add custodio -libfile "$MODULE" -force > /dev/null
fi
modutil -dbdir "sql:$db" -list 2>&1 | grep -qi custodio || fail "NSS did not load the module"
certutil -L -d "sql:$db" -h all 2>&1 | grep -q "rsa1" || fail "NSS does not list the custodied certificate"

nsssign() { # issues a certificate from the CSR with the custodied key rsa1
    rm -f "$WORK/issued.der"
    certutil -C -d "sql:$db" -c "rsa1:rsa1" -i "$WORK/csr.der" -o "$WORK/issued.der" -v 1 -Z SHA256 \
        >"$WORK/nss.log" 2>&1 < /dev/null
}
before=$(requests)
echo approve > "$E2E_DIR/mode"
nsssign || { cat "$WORK/nss.log" >&2; fail "NSS signing with approval failed"; }
[ "$(requests)" -eq $((before + 1)) ] || fail "NSS signing: expected exactly one request, saw $(( $(requests) - before ))"
openssl x509 -inform DER -in "$WORK/issued.der" -noout -subject | grep -q "e2e subject" || fail "NSS did not produce the certificate"
case_run "nss-approve"

echo deny > "$E2E_DIR/mode"
if nsssign; then fail "NSS signed after a denial"; fi
[ ! -s "$WORK/issued.der" ] || fail "NSS produced a certificate after a denial"
[ "$(requests)" -eq $((before + 2)) ] || fail "NSS deny: the agent was not asked"
case_run "nss-deny"

echo approve > "$E2E_DIR/mode"
nsssign || fail "NSS signing (again) failed"
[ "$(requests)" -eq $((before + 3)) ] || fail "NSS second signature did not ask again"
case_run "nss-asks-again"

# shellcheck source=/dev/null # checked on its own
source "$(dirname "${BASH_SOURCE[0]}")/composed.sh"

# shellcheck source=/dev/null # checked on its own
source "$(dirname "${BASH_SOURCE[0]}")/journal-cases.sh"

echo "user.sh: passed"
