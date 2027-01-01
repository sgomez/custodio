#!/usr/bin/env bash
# F242: container-free check of e2e/batch.py, the judge of the batch-* cases: one accepted set, the negative control and one rejection per rule (scripts/test_e2e_batch.py).
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
python3 -I "$ROOT/scripts/test_e2e_batch.py" "$ROOT/e2e/batch.py"
echo "test-e2e-batch: ok"
