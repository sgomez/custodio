# F215 blocked: which SPEC rule wins for a pre-existing empty `[System Bus Policy]`

SPEC Design 2.3 says `disable` removes `[System Bus Policy]` "if that leaves the group empty".
SPEC Acceptance 3 says the file is byte-identical to before `enable`.
For an input that already has an empty `[System Bus Policy]` header, `enable` then `disable` cannot satisfy both.
Neither rule is impossible to ship, so this is a choice for a person.

## Options
- (a) Keep Design 2.3 as written. A pre-existing empty group is dropped, and Acceptance 3 gets an exception for that input.
- (b) Remove the group only if Custodio created it. The record then holds three facts (added the key, created the group,
  created the file). Design 2.3, Design 1.4 and the F215 description change to say so. This is what the code and the
  amended contract (`contracts/F215.md`, `## Amendments`) implement now.
- (c) Another reading you prefer.

## State
The work is committed and passes its checks under (b): `just quick`, `tests/flatpak_override.rs`, `just mutants-diff F215`
(97 caught, 0 missed), `fuzz-build`, `lint-fuzz` and `fuzz-smoke`.
If you pick (b), update SPEC.md and features.json first, then resubmit the amendment. I will also drop the stale
"Untick" line from it.
If you pick (a), the code in `flatpak_override.rs` and the fuzz invariants need to be reverted to the two-fact record.
