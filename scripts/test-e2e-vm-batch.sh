#!/usr/bin/env bash
# F242: container-free check of vm_judge_batch_time (e2e/vm/judge.sh), the judge of vm-batch-time, and of the bound it reads from docs/api.md. The guest records one line per key,
# `ID KIND SIGNATURES VERIFIED SECONDS`; the accepted record is both keys under the bound with every signature verified, the negative control is the same record over the bound
# and each rule has a record with one fact broken. The bound and the batch size come from the `batch time bound` and `batch items` lines of the document, never from the judge.
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail=0
bad() { echo "test-e2e-vm-batch: $*" >&2; fail=1; }
export VM_API_DOC=$ROOT/docs/api.md
# shellcheck source=e2e/vm/judge.sh
source "$ROOT/e2e/vm/judge.sh"
bound=$(vm_batch_bound) || bad "the bound is not read from docs/api.md"
items=$(vm_batch_items) || bad "the batch size is not read from docs/api.md"
[ -n "$bound" ] && [ -n "$items" ] || { echo "test-e2e-vm-batch: no bound or size" >&2; exit 1; }
under=$(awk -v b="$bound" 'BEGIN { printf "%.3f", b / 5 }')
over=$(awk -v b="$bound" 'BEGIN { printf "%.3f", b + 0.001 }')
at=$(awk -v b="$bound" 'BEGIN { printf "%.3f", b }')

rec() { printf 'bt-rsa tpm %s %s %s\nbt-ec tpm %s %s %s\n' "$@"; } # RSA-SIGNED RSA-VERIFIED RSA-SECONDS EC-SIGNED EC-VERIFIED EC-SECONDS
accepts() { # NAME RECORD-FILE
    local out
    out=$(vm_judge_batch_time "$2") || true
    [ -z "$out" ] || bad "$1: the accepted record is rejected: $out"
}
rejects() { # NAME RECORD-FILE WORDS
    local out
    out=$(vm_judge_batch_time "$2") || true
    if [ -z "$out" ]; then bad "$1: not rejected"; elif ! grep -qF -- "$3" <<< "$out"; then bad "$1: rejected without '$3': $out"; fi
}
rec "$items" "$items" "$under" "$items" "$items" "$under" > "$tmp/ok"
accepts accepted "$tmp/ok"
rec "$items" "$items" "$at" "$items" "$items" "$at" > "$tmp/at"
accepts exactly-the-bound "$tmp/at"
rec "$items" "$items" "$under" "$items" "$items" "$over" > "$tmp/over"
rejects control-over-the-bound "$tmp/over" "longer than the bound"
rec "$items" "$items" "$over" "$items" "$items" "$under" > "$tmp/over-rsa"
rejects rsa-over-the-bound "$tmp/over-rsa" "bt-rsa"
sed '/^bt-ec/d' "$tmp/ok" > "$tmp/no-ec"
rejects key-missing "$tmp/no-ec" "bt-ec"
rec "$((items - 1))" "$((items - 1))" "$under" "$items" "$items" "$under" > "$tmp/short"
rejects fewer-signatures "$tmp/short" "signatures"
rec "$((items + 1))" "$((items + 1))" "$under" "$items" "$items" "$under" > "$tmp/long"
rejects more-signatures "$tmp/long" "signatures"
rec "$items" "$((items - 1))" "$under" "$items" "$items" "$under" > "$tmp/unverified"
rejects signature-not-verifying "$tmp/unverified" "verif"
rec "$items" "$items" "$under" "$items" "0" "$under" > "$tmp/none-verified"
rejects none-verified "$tmp/none-verified" "verif"
rec "$items" "$items" "fast" "$items" "$items" "$under" > "$tmp/nan"
rejects time-not-a-number "$tmp/nan" "not a number"
rec "$items" "$items" "" "$items" "$items" "$under" | sed 's/  / /' > "$tmp/empty"
rejects time-missing "$tmp/empty" "bt-rsa"
rec "$items" "$items" "-1" "$items" "$items" "$under" > "$tmp/neg"
rejects time-negative "$tmp/neg" "not a number"
rec "$items" "$items" "$under" "$items" "$items" "$under" | sed 's/^bt-ec tpm/bt-ec encrypted-tpm/' > "$tmp/kind"
rejects key-not-tpm "$tmp/kind" "kind"
{ cat "$tmp/ok"; echo "bt-ec tpm $items $items $under"; } > "$tmp/dup"
rejects key-twice "$tmp/dup" "bt-ec"
: > "$tmp/empty-file"
rejects no-record "$tmp/empty-file" "bt-rsa"
rejects record-missing "$tmp/none" "no record"

# the bound and the size are the document's: an edited copy changes what the judge decides, a removed line leaves it without a bound
doc=$(cat "$ROOT/docs/api.md")
printf '%s\n' "${doc/- batch time bound: \`$bound\` seconds/- batch time bound: \`1\` seconds}" > "$tmp/doc-1"
[ "$(VM_API_DOC=$tmp/doc-1 vm_batch_bound)" = 1 ] || bad "the judge does not read the bound of the document it is given"
rec "$items" "$items" "$at" "$items" "$items" "$at" > "$tmp/at1"
out=$(VM_API_DOC=$tmp/doc-1 vm_judge_batch_time "$tmp/at1") || true
if [ "$bound" -gt 1 ]; then grep -qF "longer than the bound" <<< "$out" || bad "a run of $at s passes a document whose bound is 1 s: $out"; fi
printf '%s\n' "${doc/- batch time bound: \`$bound\` seconds/}" > "$tmp/doc-none"
if VM_API_DOC=$tmp/doc-none vm_batch_bound > /dev/null 2>&1; then bad "a document without the bound line gives a bound"; fi
out=$(VM_API_DOC=$tmp/doc-none vm_judge_batch_time "$tmp/ok") || true
grep -qF "no batch time bound" <<< "$out" || bad "the judge accepts a record when the document has no bound: $out"
printf '%s\n' "${doc/- batch items: \`$items\`/- batch items: \`3\`}" > "$tmp/doc-3"
[ "$(VM_API_DOC=$tmp/doc-3 vm_batch_items)" = 3 ] || bad "the judge does not read the batch size of the document it is given"
out=$(VM_API_DOC=$tmp/doc-3 vm_judge_batch_time "$tmp/ok") || true
grep -qF "signatures" <<< "$out" || bad "a batch of $items is accepted where the document says 3: $out"
[ "$bound" -ge 1 ] && [ "$bound" -le 5 ] || bad "the bound of the document is $bound, expected 1 to 5 seconds"

[ "$fail" = 0 ] && echo "test-e2e-vm-batch: ok"
exit "$fail"
