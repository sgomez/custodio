#!/usr/bin/env bash
# F239: container-free check of e2e/confirm.py, the judge of the confirm-* cases: one accepted set, the negative control and one rejection per rule (scripts/test_e2e_confirm.py).
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
python3 -I "$ROOT/scripts/test_e2e_confirm.py" "$ROOT/e2e/confirm.py"
echo "test-e2e-confirm: ok"
