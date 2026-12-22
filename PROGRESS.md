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
