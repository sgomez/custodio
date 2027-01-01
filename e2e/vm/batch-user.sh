#!/usr/bin/env bash
# Runs as alice in one logind session (`su -l`) with WORK and ITEMS set by batch.sh (F242). Her test agent (e2e/agent.py) approves the one dialog of each batch. She imports an RSA 2048 and
# a P-256 key, lists them (list.out: ID, key type, kind), signs a batch of ITEMS items with each (e2e/batch-call.py; DIR/rsa.sigN, rsa.seconds, rsa.reply) and verifies each signature with
# `openssl` (rsa.verify: one `N ok` or `N no` line per signature), then deletes both keys. Root judges it.
set -euo pipefail
fail() { echo "e2e: FAIL: $*" >&2; exit 1; }
: "${WORK:?}" "${ITEMS:?}"
B=$WORK/vmbatch
export E2E_DIR=$B/agent
mkdir -p "$E2E_DIR"
: > "$E2E_DIR/requests"
echo approve > "$E2E_DIR/mode"
[ -n "${XDG_SESSION_ID:-}" ] || fail "no logind session (XDG_SESSION_ID is empty)"
python3 -I /e2e/agent.py > "$E2E_DIR/agent.log" 2>&1 &
agent=$!
trap 'kill "$agent" 2>/dev/null || true' EXIT
for _ in $(seq 300); do grep -q registered "$E2E_DIR/agent.log" && break; sleep 0.1; done
grep -q registered "$E2E_DIR/agent.log" || { cat "$E2E_DIR/agent.log" >&2; fail "the agent did not register"; }
for k in rsa ec; do
    timeout 60 python3 -I /e2e/import.py "$B/$k.p12" "bt-$k" e2e-password > "$B/import-$k.out" || { cat "$B/import-$k.out" >&2; fail "import of bt-$k failed"; }
done
timeout 60 python3 -I /e2e/owner-call.py list > "$B/list.out" || fail "ListKeys gave no reply"
for k in rsa ec; do
    timeout 120 python3 -I /e2e/batch-call.py "$B" "$k" "bt-$k" "$k" 'Monthly invoices' "$ITEMS" || fail "the batch call of bt-$k failed"
    [ "$(cat "$B/$k.reply")" = ok ] || fail "the batch of bt-$k: $(cat "$B/$k.reply")"
    : > "$B/$k.verify"
    for i in $(seq 0 $((ITEMS - 1))); do
        if openssl dgst -sha256 -verify "$B/pub-$k.pem" -signature "$B/$k.sig$i" "$B/item$i.bin" > /dev/null 2>&1; then echo "$i ok"; else echo "$i no"; fi >> "$B/$k.verify"
    done
done
for k in rsa ec; do timeout 60 python3 -I /e2e/delete.py "bt-$k" > /dev/null || fail "delete of bt-$k failed"; done
echo "batch-user: done"
