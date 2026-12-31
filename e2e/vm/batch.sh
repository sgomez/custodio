#!/usr/bin/env bash
# Root side of vm-batch-time (F242, SPEC acceptance 12). Needs WORK, MODULE, E2E_VM=1 and E2E_TPM. In the full VM mode (a virtual TPM at /dev/tpmrm0) alice imports an RSA 2048 and a P-256 key (both
# get the kind tpm), and calls SignBatch with the documented maximum number of items for each (e2e/batch-call.py), her test agent answering the one dialog; the time is taken from the call to the
# reply on a monotonic clock, so the agent's answer is in it. Every signature is verified with `openssl`. The record `ID KIND SIGNATURES VERIFIED SECONDS` is judged by vm_judge_batch_time
# (e2e/vm/judge.sh) against the bound and the batch size that docs/api.md records. The lacking mode reports the case skipped: both keys get the kind encrypted-tpm there (e2e/sign.py, vm-lacking), so no key
# of kind tpm can be made. Both keys are deleted at the end.
set -euo pipefail
fail() { echo "e2e: FAIL: $*" >&2; exit 1; }
: "${WORK:?}" "${MODULE:?}"
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=e2e/report.sh
source "$here/../report.sh"
# shellcheck source=e2e/vm/judge.sh
source "$here/judge.sh"
mode=${E2E_TPM:-swtpm}
if [ -z "${E2E_VM:-}" ] || [ "$mode" != swtpm ]; then
    case_skip vm-batch-time "E2E_TPM=$mode: no key of kind tpm in this mode; the case runs in the full VM mode (SPEC acceptance 12)"
    exit 0
fi
for t in openssl python3; do command -v "$t" > /dev/null || fail "$t is missing"; done
items=$(vm_batch_items) || fail "no batch items line in $VM_API_DOC"
B=$WORK/vmbatch
rm -rf "${B:?}"
mkdir "$B"
chmod 1777 "$B"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$B/rsa.key" 2> /dev/null
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$B/ec.key" 2> /dev/null
for k in rsa ec; do
    openssl req -new -x509 -key "$B/$k.key" -subj "/CN=f242-vm-batch-$k" -days 30 -out "$B/$k.pem"
    openssl pkcs12 -export -inkey "$B/$k.key" -in "$B/$k.pem" -name "bt$k" -passout pass:e2e-password -out "$B/$k.p12"
    openssl pkey -in "$B/$k.key" -pubout -out "$B/pub-$k.pem"
    rm -f "$B/$k.key"
done
for i in $(seq 0 $((items - 1))); do printf 'vm batch item number %s' "$i" > "$B/item$i.bin"; done
chmod 644 "$B"/*
timeout 600 su -l alice -c "WORK=$WORK ITEMS=$items bash /e2e/vm/batch-user.sh" > "$B/alice.out" 2>&1 || { tail -n 20 "$B/alice.out" >&2; fail "alice's session failed"; }
: > "$B/record"
for k in rsa ec; do
    id=bt-$k
    kind=$(awk -F'\t' -v id="$id" '$1 == id { print $3 }' "$B/list.out")
    sigs=$(find "$B" -maxdepth 1 -name "$k.sig*" | wc -l)
    ok=$(grep -c ' ok$' "$B/$k.verify" || true)
    echo "$id ${kind:-none} $sigs $ok $(cat "$B/$k.seconds" 2> /dev/null || echo none)" >> "$B/record"
done
sed 's/^/vm-batch: /' "$B/record" >&2
p=$(vm_judge_batch_time "$B/record")
[ -z "$p" ] || { echo "$p" >&2; fail "vm-batch-time: $p"; }
case_run vm-batch-time
echo "vm-batch: passed"
