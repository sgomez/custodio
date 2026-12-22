# Progress

Each session appends one entry at the bottom. Keep entries short: the next session reads them
with an empty context.

## Template

```
### <date> — <feature id> — <attempt n>
- Done:
- Decisions (also in docs/decisions.md if lasting):
- Not done / known issues:
- Next session should:
```

## Sessions

### 2026-12-22 — F215 — attempt 2
- Done: parser, add, remove, `fuzz_flatpak_override` (returns `Result<(), Error>`, asserts inside), fuzz binary, fuzz-smoke list, mutants line. Killed the 12 survivors from attempt 1 (tests for Display, only_dropped, control characters, key directly after header; arithmetic removed). `just quick`, the test file, `just mutants-diff F215` (0 missed), `fuzz-build`, `lint-fuzz`, `fuzz-smoke` pass.
- Decisions: key added after the last key of the first `[System Bus Policy]`; remove drops only the effective (last) duplicate line (pinned in tests/flatpak_override.rs).
- Not done / known issues: none.
- Next session should: nothing for F215; the loop runs the verify.

### 2026-12-22 — F215 — attempt 3
- Done: fixed NEXT_FINDINGS. Amended the contract (own commit): `Record` and `Added` carry `created_group`; remove drops the group header only if Custodio created it and it is then empty, so `disable` after `enable` is byte-identical even with a pre-existing empty `[System Bus Policy]`. Fuzz (a) is strict `remove(add(x)) == x`; `only_dropped` now checks the dropped header's group was only blank lines and the key line was in our group, and compares lines without trimming. Fixtures added to the round-trip test. Reverted the stray `crates/custodiod/fuzz/Cargo.lock` bump (the fuzz build re-bumps it; revert it after each fuzz build). `just quick`, test file, `fuzz-build`, `lint-fuzz`, `fuzz-smoke`, `just mutants-diff F215` (97 caught, 3 unviable, 0 missed) pass.
- Decisions: group removal needs `created_group` (SPEC Design 2.3 conflicts with Acceptance 3 otherwise); later features must store `created_group` in the record.
- Not done / known issues: none.
- Next session should: nothing for F215; the loop runs the verify.

### 2026-12-22 — F215 — attempt 4
- Done: the person chose option (b) (SPEC Design 1.4/2.3, features.json and the contract now say three facts); the code already implements it, nothing to change. Reran `just quick`, the test file (17 pass), `just mutants-diff F215` (97 caught, 3 unviable, 0 missed), the fuzz-smoke list grep. `fuzz-build`, `lint-fuzz`, `fuzz-smoke` passed in attempt 3 on the same code.
- Decisions: none new.
- Not done / known issues: none. NEXT_FINDINGS.md is answered (stale).
- Next session should: nothing for F215; later features store `created_group` in the record.
