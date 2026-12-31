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

### 2026-12-30 — F228 — attempt 1
- Done: `docs/findings/F228.md` and its index line (condensed one F172 line to keep the index under 5000 tokens). Probe on the five targets
  (images `custodio-e2e-<t>`, polkit 126/127/127/125/128): owner annotation enough, `polkit.message` + `$(key)` work, English
  unharmed, nothing escaped by polkitd or pkttyagent. Source read (subagents) for gnome-shell, polkit-kde (QML, AutoText: markup
  active), polkit, udisks, Omarchy (polkit-gnome, markup). TPM timing through `tpm::sign::sign` on swtpm and the Ubuntu 26.04 VM.
- Decisions: Allowed set bars `< > & " $` etc.; bound 64 for names, key id and title; `Maximum: 8` (not 50) because the path
  creates the parent per signature and F111's hardware `CreatePrimary` is 0.49 s (no hardware TPM here; inferred). No BLOCKED.md:
  the variable message works everywhere and the diacritics are inert. A person should check `Maximum: 8` on F111's machine.
- Throw-away code (probe scripts in /tmp/f228, the timing example) is not committed. `pkcheck` takes `-d`, not `--details`.
- Next session should: run the loop's verify; F229 uses the `To see it` section.

### 2026-12-30 — F229 — manual acceptance
- Done: dialogs seen on GNOME Shell 50.0 and Plasma (polkit-kde 6.8.4) in labvm `fedora44`; results in `docs/findings/F228.md`.
- Decisions: gnome-shell clips runs without a space, so the service inserts U+200B after every 20 such characters, in the
  dialog text only. Allowed set, bound 64 and `Maximum: 8` confirmed.
- Not done / known issues: KDE not seen on Bazzite (the lab's is GNOME); batch maximum not measured on a hardware TPM.
- Next session should: apply the U+200B breaks where the message details are built.

### 2026-12-30 — F230 — attempt 1
- Done: `dialog::clean` (set, 64 bound, single spaces, U+200B layout) and `dialog::message` (details of 7 operations, 4 program kinds), tests, fuzz target `dialog_text` (own restatement of the F228 set; checks accepted == spec and unchanged), justfile (`mutants` files, `fuzz-smoke` list). `just quick`, lint-fuzz, fuzz-build, fuzz-smoke passed.
- Decisions: spaces must be single, inside (docs/decisions.md). `message` does not name action ids (SignBatch and change-to-15s actions do not exist yet), so evaluator note 4 does not apply. No fuzz negative control (note 5). Kind words live in the sentence; no `program` detail for unknown.
- Not done: `just mutants-diff F230` (next).
- Next session should: run it and kill survivors.

### 2026-12-30 — F231 — attempt 1
- Done: `program::Identifier::identify` (snap label, Flatpak lookup, `comm`, unknown), `peer_label::snap_claim` (shares `structure` with `check`), `Limiter::run_within`, 18 `program::` tests, justfile `mutants` line. `just quick` green.
- Decisions: a label starting `snap.` that is structurally valid enforce but has no app part, an empty app, an empty or bad name, or a space inside → Unknown (claim without a usable name); `snap.foo.` and `snap.foo` too. `AppIdOutcome::Undetermined` → Unknown (no `comm`); `None` → `comm`.
- `just mutants-diff F231`: 21 mutants, 15 caught, 6 unviable, none survived.
- Next session should: run the verify; F232 wires `identify` into the requests.

### 2026-12-30 — F232 — attempt 1
- Done: `Authorizer`/`ProcessAuthorizer` take `&Details`; sign (bus, snap socket), delete, replace and import send the F230 details
  with the F231 program. `CallerCredentials::pinned_with_label` (default: no label; `BusCredentials` reads `LinuxSecurityLabel` in
  the same `GetConnectionCredentials` call). `Identifier::identify_after` takes the lookup already made (the source is asked once per
  call, for the journal and the name; `NoSource` fills the identifier's slot). New files `dbus/who.rs`, `dbus/request.rs` (split of
  `dbus.rs` for the size gate; both in the `mutants` recipe). 12 `dialog_details::` tests; scripted polkits record details.
- Decisions: a caller with no pinned pidfd is Unknown; the snap socket names only from its label (Firefox snap is the only
  admitted label, so it is always `Snap(firefox)`): amendment commit drops the "Unknown on the snap socket" half of the matrix.
  Real-`comm` tests use a re-executed copy of the test binary that writes `/proc/self/comm` (other processes' `comm` is not writable).
- `just quick`, `just api-contract` pass. `just mutants-diff F232`: 78 mutants, 57 caught, 21 unviable, none survived, 5 min.
- Next session should: run the verify.

### 2026-12-30 — F232 — attempt 2
- Done: fixed NEXT_FINDINGS: `credentials::label_from` strips exactly one trailing NUL (the D-Bus wire form: "non-zero bytes
  … followed by a single zero byte"; dbus-daemon `bus/driver.c` sends `strlen+1`), `None` if empty or a NUL remains. Unit test uses
  the wire form plus `\0`, empty, `x\0y\0`, `x\0\0`, no-NUL cases. The fake credentials return the parsed label, so the NUL lives only in
  the unit test. Dropped the no-op lines and the unused `comm` field; `assert_clean` now bars `"` everywhere (no batch here).
- `just quick`, `just api-contract` pass; `just mutants-diff F232`: 82 mutants, 61 caught, 21 unviable, none survived, 9 min.
- Next session should: run the verify.

### 2026-12-30 — F233 — attempt 1
- Done: `dialog` guest step (`e2e/dialog-run.sh`, `dialog-user.sh`, `dialog-pty.py`, `select.sh`, `guest.sh`), four ids in `e2e/cases.list`. On debian13 the step runs in ~17 s
  (import, one sign, 12 hostile signs, delete); every signature verifies; the processes' `comm` are the hostile names. Agent must be registered for the signer's own pid (polkitd matches `unix-process:<pid>`).
- Found: under `ProtectProc=invisible` the service cannot read another user's `/proc/<pid>/comm`, so every native caller shows "An unknown program" (`docs/findings/F233.md`). BLOCKED.md asks for the choice (loosen unit vs deviation).
- Not done: `e2e/dialog.py`, `scripts/test-e2e-dialog.sh`, contract steps 1–5 not ticked, `just quick` and the five-target runs not run.
- Next session should: read the answer to BLOCKED.md, amend the contract accordingly, then write the judge from the real transcripts (format: `^[[1;31m==== AUTHENTICATING FOR <action> ====`, message line, `Authenticating as: <user>`, `Password: `, `==== AUTHENTICATION COMPLETE ====`).

### 2026-12-30 — F233 — attempt 2
- Done: `e2e/dialog.py` (judge: stray ESC/C1/bidi/extra-break checks, then the six lines of the agent block compared one by one; comm, rc and signature verification for each signature), `scripts/test-e2e-dialog.sh` (accepted set = bytes recorded from the real debian13 run, with the control and 13 one-rule rejections, 0.4 s; in the `test-scripts` list), `dialog-run.sh` reports each case through the judge. All 12 hostile names (6 classes, alone and wrapped) fit 15 bytes and ran on every target; each `comm` read back matched and every signature verified.
- Found: the agent clears ECHO only after printing the prompt, so `dialog-pty.py` waits for that before typing (a typed-early password was echoed and lost: rc 124). A trailing LF in a table name is stripped by `$(...)`, so no wrapped name ends with one. A `prctl` wrapper was not needed: copies of `pkcs11-tool` with the hostile file name keep `comm`.
- Control: pkttyagent prints the message raw (F228 §0.2, source), so the negative-control fixture is a recorded sign transcript whose message line holds the raw LF/ESC value, a forged tail and a screen-clear; the judge rejects it on the line and on the byte rules separately. It is a built fixture, not a new capture. No fallback case: F228 decided none is needed (not tested by grepping the finding).
- `just quick`, `scripts/test-e2e-dialog.sh`, `just e2e-cases <t> 'dialog-*'` on debian13, ubuntu2604, fedora44, alma10, arch all passed (wall of the command incl. setup: 29, 29, 93, 49, 59 s; the step itself ~17 s on debian13, within the 20–40 s plan). Condensed `docs/findings.md` and `e2e/guest.sh` to pass the file-size gate.
- Batch and title e2e cases belong to F234 onwards: their contracts must take them over.
- Next session should: run the verify.

### 2026-12-30 — F234 — attempt 1
- Done: `store/policy.rs` (`Policy`, `PolicyFault`), record version 2 for `15s` (v1 `always` keeps the v0.10.0 bytes, fixtures `tests/fixtures/v0.10.0-*.record` written by v0.10.0), `Record::{policy, policy_fault, with_policy}`, `MAX_FILE`; `audit/policy.rs` (new `MESSAGE_ID` a99eaaba…, `record_policy_fallback` on the sinks, reported on both Sign paths, once per read), catalog both entries, `docs/audit.md` section, docs tests, `AuditError` moved to `audit/error.rs` (size gate), `scripts/test-e2e-catalog.sh` expects six other ids. 11 store unit tests, 7 `policy_store::` tests.
- Decisions (docs/decisions.md): policy in the record, not a sibling file. Downgrade (docs/findings/F234.md): v0.10.0 `ListKeys` fails `Internal` for the whole owner while a `15s` key exists, that key never signs, delete works, this build reads both keys again. A person may want to weigh this against the sibling-file option before F235 ships `15s`.
- `just quick` green; `just mutants-diff F234`: 61 mutants, 47 caught, 14 unviable, none missed; catalog script and the verify greps pass.
- Next session should: run the verify.

### 2026-12-30 — F235 — attempt 1
- Done: `remembered.rs` (`Table<C: Clock>`: `decide` → `Sign`/`Ask(DialogId)`/`AskOnly`/`Wait(Ticket)`; `finish(dialog, Outcome)` and `process_exited` return `Wakeup`s; `key_deleted`, `certificate_replaced`, `policy_changed`) and `remembered/clock.rs` (`Clock`, `BootClock` reading `CLOCK_ID = Boottime`, the one place that names the clock). 37 `remembered::` tests on a manual clock in `tests.rs`, `#[cfg(test)]` only, so it is not in the release build (cfg review, no `nm` check). `rustix` gained the `time` feature. Both files are in the `mutants` line.
- Decisions: an attempt is counted when `decide` returns `Sign`, whatever the signature does later. A dialog open while its key is deleted, replaced or changes policy remembers nothing when it ends (marked stale). A dialog of an exited process is dropped; its late `finish` is a no-op. Waiters are served in order: the ones the approval covers sign, the first beyond it asks, the rest wait for that dialog. The module takes no policy: F237 must never pass an `always` key to `decide`. No `abandon(ticket)` for a waiter whose caller disconnects: F237 may need it, since a drained waiter would burn one count.
- The production-clock test proves the reading path only (before ≤ direct BOOTTIME ≤ after); BOOTTIME vs MONOTONIC is proven by review of `CLOCK_ID`.
- `just quick` green; `just mutants-diff F235`: 49 mutants, 43 caught, 6 unviable, none missed.
- Next session should: run the verify.

### 2026-12-30 — F236 — attempt 1
- Done: `SetKeyPolicy(id, policy)` / `KeyPolicy(id)` (`dbus/policy.rs`), action `com.rfirma.custodio.change-policy` (`POLICY_ACTION_ID`), `KeyStore::set_policy` (`store/rewrite.rs`, atomic rewrite shared with `replace_certificate`), new operation `change_policy` (`PolicyOutcome` in `audit/operation_outcomes.rs`, fields `CUSTODIO_POLICY_OLD/NEW`, catalog both bodies, `docs/audit.md`, `docs/api.md`), client constants, 14 `policy_methods::` tests, `policy::` now five actions / 15 `allow_`, snap socket surface test lists both methods as unknown.
- Decisions: entry is submitted before the policy is stored (as delete); polkit unavailable journals `authorization_unavailable` (the delete/replace rule); an unknown caller gets `AuthorizationUnavailable` with no entry (no key looked up, so no old policy); the catalog bodies of other operations were shortened to pass the 5000-token gate (signing entries untouched).
- `just quick`, `just api-contract`, `scripts/test-docs-api.sh`, `scripts/test-e2e-catalog.sh`, `just bus-policy` pass. `just mutants-diff F236`: 60 mutants, 48 caught, 12 unviable, none missed. Not done: a test for a key "being deleted" (needs a blocking sink; the lock races are tested instead).
- Next session should: run the verify.

### 2026-12-30 — F236 — attempt 2
- Done: fixed NEXT_FINDINGS: `scripts/docs_api_run.py` read journal outcome names only from `audit.rs` and `audit/operation.rs`; they now also come from `audit/operation_outcomes.rs` (`PurgeOutcome`, `PolicyOutcome`), so `changed` and `purged` match `docs/audit.md`. `scripts/test-docs-api.sh`, `scripts/test-e2e-catalog.sh`, `just bus-policy` and `just quick` pass. No product code changed, so the attempt 1 mutants run (60 mutants, none missed) still holds.
- Next session should: run the verify.

### 2026-12-30 — F236 — attempt 3
- Done: fixed NEXT_FINDINGS: `api_contract::the_clients_policy_constants_match_the_live_service` compares `METHOD_SET_KEY_POLICY` / `METHOD_KEY_POLICY` and their argument signatures (`ss→`, `s→s`) with the live introspection, and checks every `POLICIES` entry parses and round-trips through `Policy::wire`. `a_removal_that_fails_…` now also asserts both policy methods give `NoSuchKey` for an unusable key (the `is_unusable` branch).
- Not done on purpose: the "Sign still asks after a denial" check (evaluator note 3: proves nothing before F237). The catalog bodies of other operations were shortened for the 5000-token gate (attempt 1 decision).
- `just quick` passes. Product code is unchanged, so the attempt 1 mutants run (60 mutants, none missed) still holds.
- Next session should: run the verify.

### 2026-12-30 — F237 — attempt 1
- Done (step 1): `remembered/shared.rs` (`Remembered`: the F235 `Table` behind a lock, wakeup slots for waiting calls, a drop guard for dialogs and waiters, a pidfd-watch thread per process that holds something, ends when it exits or holds nothing; `with_clock` and `held` only behind `test-seam`), `remembered/identity.rs` (`identity_of`: pidfs magic check + inode id; unit test: two pidfds agree, two processes differ, a pipe and a file give none), `Table::{abandon, holds}`. Bus `Sign` on a `15s` key with an identity goes through `Remembered::run` (details `SignRemembered`); `always` or no identity asks as before. Delete, replace and a policy change call the table's ending events. `Custodio::with_remembered`. `tests/remembered_sign.rs` registered in `it.rs`: always asks, 15s new connection, count, window, other key, denied remembers nothing (6 tests pass). `tests/audit/bus.rs` gained `Fixture::start_remembering`. The two new files are in the `mutants` line. `just quick` green.
- Not done: steps 2–6. No journal field yet (`Ran::unasked` is computed but not recorded; the `Attempt` tuple does not carry it). The snap socket (`Signing`) does not use the table yet: give `Signing` an `Arc<Remembered>` shared with the bus in `main.rs` and the tests. `docs/decisions.md` entry for "no pidfs → no identity → asks". The signature check against the certificate in the tests. A held-dialog test that advances the clock before approving; drop-guard tests (polkit error, client drop); `main.rs` must pass one `Remembered` to both `Custodio` and `Signing`.
- Next session should: step 2 (other process via re-executed child + fake credentials giving its pidfd as in `dialog_details`, ending events, `SetKeyPolicy`, restart on same state dir), then 3.

### 2026-12-30 — F237 — attempt 2
- Done: step 3 (three at once: approved = 1 dialog; deny-then-approve = 2 questions, one denied, two signed; deny-deny-approve = 3 questions; never two dialogs open, via `Remembered::open_dialogs` behind `test-seam`; held dialog does not delay another key; a waiting call ends when its process exits). Most of step 2: another process (a `sleep` child whose pidfd the fake credentials hand out), delete/replace/import ask, successful delete / replace / policy change end, denied or failed delete/replace and same-policy change do not, exit ends the entry (waited on `held()`). 19 `remembered_sign::` tests pass; `just quick` green.
- Note for tests: the service runs on the test thread's executor, so waits in a test must yield (`wait_for` is async) and calls in other threads get their own connection made beforehand.
- Not done: step 2's "service restart on the same state dir" (the Fixture owns its state dir; needs a fixture that builds a second service on the same store); step 2 test of C's journal field (needs step 5). Steps 4 (snap socket: `Signing` still has no `Arc<Remembered>`; `main.rs` must share one with `Custodio`), 5 (journal field `CUSTODIO_REMEMBERED`, catalog, docs/audit.md, docs_tests), 6 (fixture-seams for custodiod, `custodiod-test-seam-marker`, mutants line, `just mutants-diff F237`). Also open from attempt 1: decisions.md entry "no pidfs → no identity → asks"; drop-guard tests (polkit error, client drop); held-dialog test that advances the clock before approving; signature verified against the certificate.
- Next session should: step 4, then 5 and 6.

### 2026-12-30 — F237 — attempt 3
- Done: step 4 (`Signing` has `remembered: Arc<Remembered>`; `main.rs` shares one table with the bus via `startup::start_sharing`; socket `Sign` on a `15s` key uses `Remembered::run` with the peer pidfd and `SignRemembered`; 4 `remembered_sign::socket::` tests: count, window, other key, other peer, peer exit, details). Step 5: `CUSTODIO_REMEMBERED=yes` (`Entry::with_remembered`, catalog both bodies, `e2e/catalog-text.txt`, `docs/audit.md`, docs tests); bus tests for marks, refused entry (sink fails, attempt stays counted), details. Step 6: `fixture-seams` builds custodiod release and debug+`test-seam` (marker `custodiod-test-seam-marker` in `lib.rs`), `check-fixture-seams.sh` handles both seams, 4 more fixture cases. `docs/decisions.md` entry for the no-pidfs rule. Files split for the size gate.
- Not done: step 2's "service restart on the same state dir" (still unticked); no test of a failed signature *under* an approval (a failed first signature opens none, tested; a key that breaks after approval needs a hook); the drop-guard tests (polkit error, client drop), the held-dialog test that advances the clock before approving, and the unit test of the identity fn noted in the contract's cost section. `just mutants-diff F237` not yet run.
- `just quick`, `just fixture-seams`, `scripts/test-e2e-catalog.sh`, `scripts/test-check-fixture-seams.sh`, 27 `remembered_sign::` tests pass.
- Next session should: the unticked step 2 restart test, the drop-guard and held-clock tests, then `just api-contract` and `just mutants-diff F237`.

### 2026-12-30 — F237 — attempt 4 (findings fix)
- Done: the six findings: failed signature under an approval (marked, counts), unknown stored policy asks every time, delete runs while a dialog is held, no `signed` entry for the waiting call of an exiting process, marks on B/C after a denial, signatures verified against the certificate. Moved restart/held-clock/drop tests to `remembered_sign/dialogs.rs` for the size gate. 38 `remembered_sign::` tests and `just quick` pass.
- Next: `just api-contract`, `scripts/test-e2e-catalog.sh`, `just fixture-seams`, `just mutants-diff F237` (not yet run this attempt).
- Passed on the findings-fix commit: `just api-contract`, `scripts/test-e2e-catalog.sh`, `just fixture-seams`, `just mutants-diff F237` (96 mutants, 61 caught, 35 unviable, 0 survivors).

### 2026-12-30 — F237 — attempt 5 (findings fix)
- Done: the two lifecycle tests no longer sleep 1.3 s; they wait on `Remembered::held_ticks()` (counter behind `test-seam`) to rise by one tick, then assert the watch stays. Passed on this commit: `just quick`, `just fixture-seams`, `just mutants-diff F237` (98 mutants, 63 caught, 35 unviable, 0 survivors).

### 2026-12-30 — F237 — attempt 6 (findings fix)
- Done: the three test gaps. The delete/replace/import test now signs 4 more times without asking and checks the 7th asks (none took a place in the count); the denial test denies the same process on another key and `k` stays usable; new `a_failed_delete_leaves_the_approval_usable` (sink refuses the delete entry after polkit approves). Comment on the `start_remembering` `allow`. Test-only change: no product code touched, so the mutants result of attempt 5 stands. 39 `remembered_sign::` tests and `just quick` pass.

### 2026-12-30 — F238 — attempt 1
- Done: `confirm.rs` (`Policy`, `PolicySetter`, `set_policy` with the `COST` text written before the call, `import_confirm_command`, `retry_command`), parser (`Command::Confirm`, `ImportArgs.confirm`, `--confirm=15s` only, `Wrong::BadValue`), `KeyLister::key_policy` (one read-only `KeyPolicy` per key), `POLICY` column in the table and `policy` line in `list <id>`, `bus.rs` adapters, `WithAgent` for `PolicySetter`, errors (`CliError::Confirm`, `ImportFailure::PolicyNotSet`, exit 1), help entries (`--confirm` shown as `--confirm=15s`), man page, bash/zsh/fish completions, `confirm.rs` on the custodio-cli `mutants` line. 20 tests in `crates/custodio-cli/tests/confirm.rs`.
- Decisions: an unreadable (or unrecognised) policy is shown `unknown`, with a note under the table, and does NOT fail the list (a service older than F236 would otherwise fail every list); the contract's evidence line says "exits as for a key without subject", I took the contract's description ("does not fail the list"). The service's `ImportP12` returns no id, so the order test checks that the policy call carries the id the import call was given (`--id work` for `other.p12`). The completions negative control was dropped (evaluator note 1).
- Existing tests moved to the new column (list, list_view, completions rig, KeyLister fakes, `ImportArgs.confirm: false`).
- Passed on this work: `just quick`; `cargo test -p custodio-cli --test confirm --locked` (20); `cargo test -p custodio-cli --test help --locked`; `just mutants-diff F238` (55 mutants, 50 caught, 5 unviable, 0 missed).
- Not in the verify, re-run with: `cargo nextest run -p custodio-it --test list --test list_view --test completions --test delete --test cli --test import_errors --test import_messages --locked` (81 passed). The bus-level test is `list::confirm_sets_the_policy_by_set_key_policy_and_list_then_shows_it` (method names, `(ss)` signature, NoSuchKey/InvalidArgs mapping) and `list::list_makes_one_list_keys_call_and_one_read_only_key_policy_call_per_key`; completions: `*_offers_the_policy_words_and_the_confirm_value` in bash, zsh and fish.
- Next session should: run the verify.

### 2026-12-30 — F238 — attempt 2 (findings fix)
- Done: the binary-level proof. New `crates/custodio-it/tests/cli_binary.rs` runs the real `custodio-cli` against the rig's bus: `confirm ec 15s` (SetKeyPolicy `(ss)`, cost text, list shows `15s`), `confirm ec always` (no cost text), a denied `confirm` ("was not changed", exit 1, still `always`), `import --confirm=15s` on a `script(1)` pty (ImportP12 then SetKeyPolicy, list shows `15s`), and a denied second dialog (exit 1, names `custodio confirm ec 15s`, key `always`). Rig: `CountingPolkit::deny(suffix)`, `completions_rig::{run, run_typing}`. Contract amended (negative control dropped, unreadable policy exits 0, binary run), commit `docs(F238): amend contract…`.
- Passed: `just quick`; `cargo nextest run -p custodio-it --test cli_binary --test list --test completions --locked`; `cargo test -p custodio-cli --test confirm --test help --locked`. Product code is unchanged, so the attempt 1 mutants run (55 mutants, 0 missed) stands.
- Not in the verify, re-run with: `cargo nextest run -p custodio-it --test cli_binary --test list --test completions --locked`.

### 2026-12-30 — F239 — attempt 1
- Done (steps 1–4): `e2e/confirm.py` (judge), `scripts/test-e2e-confirm.sh` + `scripts/test_e2e_confirm.py` (accepted set, the negative control, 36 rejections; in `just quick`), the guest step `confirm` (`confirm-run.sh` root, `confirm-user.sh` alice, `confirm-sign.py` a ctypes client that signs N times in one process: the module makes one connection per `C_Sign`, `backend.rs` `connect()`), `select.sh`/`guest.sh`, 13 ids in `e2e/cases.list`. `dialog-pty.py` types the password at every prompt and detects the exec by `cmdline` (a Python client keeps the comm of the script's process); `cli-pty.py` types a password only after the prompt cleared ECHO (alma10 lost one). VM: `agent.py` records the message (`messages`), `snap-client.py signn`, `snap-user.sh dialog`, `snap.sh`, `snap.py` judges `snap-dialog-names` (the F233 sentence for a snap: `The snap firefox asks to sign with the key sn-alice-ec.`) and `snap-remembered`, fixtures with one broken fact each in `scripts/test-e2e-vm-snap.sh`, ids in `e2e/vm/cases.list` and the lacking skips.
- Found and fixed (F238's code, `fix(F239)`): `import --confirm=15s` never showed the second dialog on the real polkitd: the policy call started a second `pkttyagent` for the same process while polkitd still held the first. `WithAgent` now keeps the agent of a successful import for the policy call (unit tests in `agent/tests.rs`).
- Environment probe: `podman info` answers and `/dev/kvm` exists in the dev container; `just e2e-cases <t> 'confirm-*'` and `just e2e-vm-cases full 'snap-*'` ran here.
- Passed: `scripts/test-e2e-confirm.sh`, `scripts/test-e2e-vm-snap.sh`, `scripts/test-e2e-vm-cases.sh`; `just e2e-cases <t> 'confirm-*'` on debian13, ubuntu2604, fedora44, alma10, arch (13 ok each; step `confirm` 18–22 s; wall 30–129 s incl. start); `just e2e-vm-cases full 'snap-*'` (14 ok, 2 min 38 s wall).
- Not done (step 6, the checkpoint): `just quick`, `just check`, `just api-contract`, `just fuzz-smoke`, `just package-gates`, `just coverage-gate`, `just e2e` (five targets); the last `just e2e` totals per target vs budgets (debian13 800, ubuntu 530, fedora 570, alma 540, arch 480) are not measured yet; step 5 is ticked only after `just quick`.
- Next session should: `just quick`, then the checkpoint commands one at a time.

### 2026-12-30 — F239 — attempt 1 (checkpoint, part 1)
- `just quick` green; `just check` green on commit 41c97ca (3 min). Found by it and fixed: RUSTSEC-2026-0740 (`cargo update -p zbus`, 6.9.0 → 6.11.1, lock only); README/guide `custodio list` examples lacked the POLICY column (F238); `docs/audit.md` policy-fault query lacked `_UID` and `e2e/jo.py` did not know `CUSTODIO_REMEMBERED` (F235, F237); `scripts/test-e2e-select.sh` lacked the `dialog` group (F233); `guest.sh` size gate (the four root steps share `cstep`); `e2e/vm/gap-map.sh` flaked under `pipefail` (`printf | grep -q`, F168).
- Not run yet: `just api-contract`, `just fuzz-smoke`, `just package-gates`, `just coverage-gate`, `just e2e` (five targets, record each total next to its budget: debian13 800, ubuntu2604 530, fedora44 570, alma10 540, arch 480). The zbus bump changes the lock, so those run on it. Step 6 stays unticked.
- Next session should: those five commands, one at a time, then step 6 and the contract's evidence; then the loop runs the verify.
- Passed on commit 9d22397: `just api-contract`, `just fuzz-smoke` (after fixing the `socket_message` target for `Signing.remembered`, F237), `just package-gates`, `just coverage-gate` (after a test of the `CliError` display, worst CRAP 30.0). Not yet: `just e2e` (five targets) and the evidence runs of step 6.

### 2026-12-30 — F239 — attempt 1 (checkpoint, part 2)
- Passed on commit 618f8ab: `just e2e <target>` on all five, each wall time (budget): debian13 176 s (800), ubuntu2604 150 s (530), fedora44 194 s (570), alma10 185 s (540), arch 169 s (480). `scripts/test-e2e-confirm.sh`, `just quick` green. With the earlier entries (check, api-contract, fuzz-smoke, package-gates, coverage-gate, confirm-* on five targets, snap-* VM cases) step 6 is ticked.
- Next session should: nothing to build; the loop runs the verify.

### 2026-12-30 — F239 — attempt 2 (verify failed in `just e2e`)
- The verify's `just e2e` (six runs at once, host load ~16 on 12 cores) failed on alma10 in `confirm-15s-restart-asks`: the client waited for the gate after its window wait, so the signature after the restart came after the 15 s of the approval before it. Fixed: new step `g` (gate) before `w` in `confirm-sign.py`; `confirm-user.sh` runs `s,s,g,w,s,s,r,s`.
- Load flakes found while re-running, each fixed: `cli-pty.py` typed the `--repeat` password before ECHO was cleared (fedora44 `confirm-import-second-denied`); agent registration waits in the `*-user.sh` scripts are 30 s instead of 5 s (stop at once); `tpm-lib.sh` also accepts `status=217/USER` for the uid-map probe (arch). Commit 17b8cb3.
- Two more flakes seen once each and not reproduced (journalkind `PolkitDenied` after the injection; tpmclear agent log empty for 30 s): host load, not F239 code.
- Passed on 17b8cb3: `just e2e` (all six runs, 228 s wall), `just quick`, `scripts/test-e2e-confirm.sh`.
- Next session should: nothing to build; the loop runs the verify.

### 2026-12-30 — F240 — attempt 1
- Done: `SignBatch` (`dbus/sign_batch.rs`, `entry.rs`, `request.rs`), new polkit action, `docs/api.md` entry, files on the `mutants` line; 17 `sign_batch::` tests (sweeps per mechanism, rejections with literal 9, order, denial/unavailable, injected failures and park via a credentials double, `15s`, `ListKeys` during a batch, snap socket, non-ASCII title).
- Passed on this tree: `just quick`, `sign_batch::` nextest, `just api-contract`, `scripts/test-docs-api.sh`, `just bus-policy`, `just fixture-seams`, `just mutants-diff F240` (0 missed).
- Next: the loop runs the verify.

### 2026-12-30 — F240 — attempt 2 (findings fix)
- Done: the two looping tests in `sign_batch/failures.rs` are now separate tests (3 for denial/challenge/unavailable, 6 for cause × position 0/1/3) over shared `async fn`s; 24 `sign_batch::` tests, parallel. Test-only change: product code untouched, so the attempt 1 mutants run (0 missed) stands.
- Passed: `just quick`, `sign_batch::` nextest.

### 2026-12-31 — F241 — attempt 1
- Done (all five steps): new journal operation `sign_batch` (`SIGN_BATCH_MESSAGE_ID`, field `CUSTODIO_SIGNATURES`; in `Operation::all()/requests()`, `OperationEntry::sign_batch`, catalog both entries, `docs/audit.md`); `dbus/sign_batch.rs` records it; count is the asked number, and on `signed` the number returned. A caller the bus cannot name now leaves no batch entry (the contract's rule; F240 wrote a `sign` entry). `custodio-client`: `METHOD_SIGN_BATCH`, `MAX_BATCH_ITEMS`, `MAX_BATCH_TITLE_LEN` (service reads them from there); `api_contract` compares the doc's `- batch items:` / `- title length:` lines with them (`api_contract::client::*batch*`); `docs/api.md` completed (maximum + F228 measurement, title set, 25 s timeout, dropped call, journal) with a console example for an accepted and a refused title, run by `scripts/test-docs-api.sh` (`SignBatch` added to `docs_api_run.py`'s OPS).
- Tests: `sign_batch_audit::` (13: N=1 and 8 with the `Sign` comparison, denied, challenge, unavailable, failed at item 0/last/middle/no cause, two batches, two dropped-call tests, scan control). F240's entry assertions in `sign_batch::failures` moved there (note 1); rejection tests check zero entries via `Rig::nothing_happened` (incl. the unidentified caller). `app_id_audit` and `dialog_details` gained a `SignBatch` arm (they loop over `Operation::requests()`).
- What a dropped call does (both tests): the service goes on, signs all items, one `signed` entry with the full count, reply dropped. Stated in `docs/api.md`.
- Splits for the 5000-token gate: `audit/operation_results.rs`, `audit/outcome.rs`, `operation_batch_tests.rs`, `tests/api_contract/client.rs`; catalog text condensed; `e2e/catalog-text.txt` follows the signing entry; `test-e2e-catalog.sh` expects 8 other ids. Both new source files are on the `mutants` line.
- Passed on this tree: `just quick`, `sign_batch_audit::`, `api_contract::` + `batch`, `just api-contract`, `scripts/test-docs-api.sh`, `scripts/test-e2e-catalog.sh`, `just mutants-diff F241` (81 mutants, 61 caught, 20 unviable, 0 missed). `test-docs-api.sh` failed once at an `ImportP12` example (line 651) and passed in the next four runs: not reproduced.
- Next: the loop runs the verify.

### 2026-12-31 — F242 — attempt 1
- Done (all nine steps). Containers: guest step `batch` (`batch-run.sh` root, `batch-user.sh` fresh account, `batch-call.py` the client), 11 `batch-*` ids in `e2e/cases.list`, judge `e2e/batch.py`, `scripts/test-e2e-batch.sh` (+ `test_e2e_batch.py`: accepted set, the negative control of the contract, 33 rejections; in `just quick`). Client choice (probe on debian13): GLib D-Bus from python3-gi, because `busctl call` drops the error name; the client runs under `dialog-pty.py` so `pkttyagent` is the only agent; one `sign_batch` entry per run is found by the client's pid. `batch-denied` types a wrong password until polkit denies; the judge requires at least one block. Hostile titles (control, escape, bidi, line break) judge zero blocks, no signature file, no entry, `InvalidArgs`.
- Snap: `snap-unknown-methods` also calls `SignBatch` (`snap-user.sh`, `snap.py`, fixture `um-batch-succeeded`, red first). Note 1 of the evaluator: `just e2e-vm-cases full 'snap-unknown-methods'` passed (2 min 20 s wall).
- VM: `docs/api.md` has `- batch time bound: `5` seconds` (5 s = a fifth of the 25 s timeout, from F228's ~50 ms per signature; never raised to fit); `vm_judge_batch_time` in `e2e/vm/judge.sh` reads the bound and the batch size (`batch items`) from the doc (`VM_API_DOC`, shipped in the payload as `/e2e-docs/api.md`); `scripts/test-e2e-vm-batch.sh` (accepted record, exactly-at-bound, the control over the bound, one rejection per rule, an edited doc changes the decision; in `just quick`); docs check `api_contract::client::the_batch_time_bound_line_is_checked`. New group `vm-batch` (`select.sh`, `guest.sh`, `vm/run.sh` steps, `vm/batch.sh`, `vm/batch-user.sh`); `check-cases.sh` refuses `vm-batch-*` skipped in a full VM run (`scripts/test-e2e-vm-cases.sh` has the rule and its control).
- `lacking`: both keys get `encrypted-tpm` there (`e2e/sign.py` `vm-lacking`, proven by `sign-kind-matches-mode`), so no `tpm` key can be made: `vm-batch-time` is in `e2e/vm/skip.list` with that reason; `just e2e-vm-cases lacking 'vm-batch-*'` passed (skipped, accepted).
- Measured. `vm-batch-time` (full): bt-rsa 0.540 s, bt-ec 0.496 s for 8 signatures each, bound 5 s (the time includes the test agent's answer). Phase `vm-batch` 3 s: the `full` group total is not re-measured (it adds about 3 s to the earlier 503–600 s). Containers, `just e2e-cases <t> 'batch-*'`, step `batch` / wall: debian13 12 s / 76 s, ubuntu2604 13 s / 48 s, fedora44 13 s / 107 s, alma10 11 s / 77 s, arch 13 s / 57 s.
- Size gates: `guest.sh` comments condensed to stay under 5000 tokens; the bound check lives in `api_contract/client.rs`.
- Passed on this tree: `just quick`, `scripts/test-e2e-batch.sh`, `scripts/test-e2e-vm-batch.sh`, `scripts/test-e2e-vm-cases.sh`, `scripts/test-e2e-select.sh`, `scripts/test-e2e-vm-snap.sh`, the five `just e2e-cases <t> 'batch-*'`, `just e2e-vm-cases full 'vm-batch-*'`, `... full 'snap-unknown-methods'`, `... lacking 'vm-batch-*'`.
- Next: the loop runs the verify.

### 2026-12-31 — F243 — attempt 1
- Done (all seven steps). `scripts/test-docs-m9.sh` (+ `scripts/lib/docs_m9.py`, `docs_m9_journalctl.py`): a fixture journal built from the `audit` sources (with decoys: an asked `sign`, a remembered `sign` from another `_UID`, a `sign_batch`), a stand-in `journalctl` that rejects any `NAME=value` the code cannot emit, each query's result checked against a table in the script; the real `custodio-cli` runs the pages' `custodio` commands against `docs_api_server` (key set to `15s` first, then `always` is the effect checked); id table ↔ catalog ↔ code, operations, fields, outcomes of `sign_batch` and `change_policy`, numbers anchored to `` `15s` `` and `` `SignBatch` `` paragraphs. Nine controls on broken copies, run at once, each exit status read on its own, with the first line of each log printed (the reason).
- Pages: `docs/threat-model.md` (reworded rules, M9 In scope / Out of scope / Not guaranteed, section "The 15s policy" with its commands, corrections), `docs/audit.md` (correction, queries for `sign_batch` and `change_policy`), F225 + its index line, README (dialog, `15s` with a console block that runs, `SignBatch` pointer, 0.11.0 link), man page (dialog, `SignBatch`, exit status of `confirm`), `docs/install.md` ("Going back to 0.10.0"), `docs/release-notes-v0.11.0.md` (the release-notes test's default `DOC` moved to it), `CHANGELOG.md` regenerated, justfile registers the new script.
- Found: the dialog names a Flatpak app by its app-id (`The Flatpak app org.mozilla.firefox`, `dialog/message.rs`), so the corrections say that, not "names the proxy".
- Size gate: the threat model passed 5000 tokens, so the three browser-route sections moved to `docs/threat-model-browsers.md` (linked; `scripts/test-docs-threat-model.sh` now checks its blocks and links too); `install.md` and the audit page anchors updated.
- Time: `test-docs-m9.sh` 3 s wall (the builds are cached). `just quick` failed once on a test (377 not run) and passed on the rerun and again unchanged: not reproduced.
- Passed on this tree: `just quick`, `test-docs-m9`, `test-docs-threat-model`, `test-docs-api`, `test-e2e-catalog`, `test-docs-readme`, `test-docs-release-notes` (v0.11.0), `test-docs-install`, `cargo test -p custodio-cli --test help`.
- Next: the loop runs the verify.

### 2026-12-31 — F243 — attempt 2 (verify failed in `just quick`)
- The verify's `just quick` timed out on `custodio-it::delete options_are_usage_errors_before_any_question` (180 s, a dbus monitor line in stderr; host load). Not F243 code: it passes in 0.8 s three times alone. No change made.
- Passed on this tree: `just quick`, `test-docs-m9`, `test-docs-threat-model`, `test-docs-api`, `test-e2e-catalog`, `test-docs-readme`, `test-docs-release-notes` (v0.11.0), `cargo test -p custodio-cli --test help`.
- Next: the loop runs the verify.

### 2026-12-31 — F243 — attempt 3 (findings fix)
- Fixed: `docs/install.md` link to `threat-model-browsers.md#the-registration-command`; `scripts/test-docs-install.sh` now runs `docs_check.py links` on the document (checked red with the old anchor, green with the new one).
- Passed: `just quick`, `scripts/test-docs-install.sh`.
- Next: the loop runs the verify.

### 2026-12-31 — F244 — attempt 1
- Step 1: `busctl --version` systemd 257 (257.13-1~deb13u1); `gdbus` not installed (the variant is a `text` block checked with `bash -n` and the page's links); `openssl` is in the dev container. `SignBatch` example of `docs/api.md` has two hashes; the page builds a third the same way (`openssl dgst -sha256 -binary three.bin | od -An -v -tu1`).
- Done: sections 34 to 38 of `docs/manual-acceptance.md` and the title line; `scripts/test-docs-manual-m9.sh` (+ `scripts/lib/docs_m9_import.md`, the import that section 36 starts from), registered in the justfile list. It runs the console blocks of 34–36 on three fixtures at once (real `custodio-cli` and the test server on a private bus, stand-ins for `sudo`, `dnf`, `rpm-ostree`, `systemctl`, `busctl --system`, `id`, `journalctl` on F243's fixture journal). Signatures are random (ECDSA): their bytes are never compared; `openssl` verifies them against the key derived from the .p12 and the script's own messages (one, two, three), and not against another message. The journal counts are compared with a count the script makes from the fixture entries. Sections 34–36 must have a console block; 37 has none by design.
- Amendment (committed alone): the Flatpak app-id journal fixture dropped from the evidence of acceptance 15, no console block of 35 queries the journal (evaluator note 4).
- Section 35 shows install, reboot, import and refers to steps of 31 and 34 for `enable` and for the D-Bus calls (the commands are run in 34, not repeated). Section 36's person rows (one dialog within 15 s, a reload after 15 s asks again) are in the printed list and in form 38.
- M8 cut needed no change (its sections are bounded to the next number). Time: `test-docs-manual-m9.sh` 3 s wall with the 10 controls (builds cached); M7 and M8 pass.
- Passed on this tree: `just quick`, `test-docs-manual-m9`, `test-docs-manual-m8`, `test-docs-manual-m7`.
- Next: the loop runs the verify.

### 2026-12-31 — F244 — attempt 2 (findings fix)
- Finding 1 (RSA): the badssl.com certificate is RSA 2048, so sections 34 and 35 now have `console for=ec` and `console for=rsa` blocks for the import, `Sign` and `SignBatch`. RSA uses mechanism 1, the SHA-256 `DigestInfo` prefix before each hash, a 256-byte reply, and `openssl dgst -verify` on the raw bytes. The script runs 34 and 35 twice (`DOCS_FOR=ec` on `p256.p12`, `DOCS_FOR=rsa` on `rsa2048.p12`), and 36 once. The signatures verify against the key derived from the `.p12`, and not against another message. New control: the RSA data without the prefix.
- Finding 2: the `gdbus` text block now has `SignBatch` as well (checked with `bash -n`). Its control broke the first line only; now `0,/…/`, because the old one inserted an even number of quotes.
- Finding 3: the `ListKeys` awk picks the key by its id `"ana"`, so other keys do no harm.
- Passed: `just quick`, `test-docs-manual-m9` (3.4 s wall), `test-docs-manual-m8`, `test-docs-manual-m7`.
- Next: the loop runs the verify.

### 2026-12-31 — F245 — attempt 1
- Passed on 2314240 (no fix needed): `just quick` (stamp), `just check` 2 m 52 s, `just api-contract`, `just fuzz-smoke` 65 s (the recipe's `expected` names 20 targets; `cargo fuzz list` reports 1 + 12 + 7 = 20 in the three `fuzz/` dirs, so the contract's "19" was a miscount), `just memory-safety` 81 s.
- Passed on the same tree (no fix): `just package-gates` 3 m 06 s; `just coverage-gate` 3 m 03 s, worst CRAP 30.0 at threshold 30 (1607 functions). No gate config or threshold file changed since 2314240.
- `just e2e` (whole, 6 runs at once) passed: wall 239 s (4 m 06 s); per-target times in `target/e2e/timings.tsv`, all within `budgets.tsv`; 217 cases accounted for.
- `just e2e-vm full` passed: 6 m 39 s wall (budget 700 s); `vm-batch-time` ok: bt-rsa 0.714 s, bt-ec 0.703 s for 8 signatures each, bound 5 s. `just e2e-vm lacking` passed: 2 m 36 s (budget 500 s); `vm-batch-time` skipped by `skip.list`.
- No fix was needed, so no lock, seam, package file or document changed after 2314240 except this file and the contract ticks; the passes above stand for the final commit. Fixes: none.
- Next: the loop runs the verify.

### 2026-12-31 — F246 — manual acceptance
- Done: sections 34 and 36 run by an agent in labvm `fedora44` (GNOME 50.0, native Firefox 150.0, 0.11.0 rpm); filled form in `docs/findings/F246.md`. All pass.
- Fixed: section 36 says Ctrl+Shift+R (F5 20 s after a load signed nothing, so nothing asked) and which dialogs to compare with the journal.
- Not done / known issues: a person has not reviewed the captures yet.
- Next session should: nothing here; a person runs `just milestone pass F246`.

### 2026-12-31 — F247 — manual acceptance
- Done: section 35 (and 36 again) run by an agent in labvm `bazzite`, moved to the KDE image with `rpm-ostree rebase` (Bazzite 45, Plasma 6.8.4, Flathub Firefox 157.0.1, 0.11.0 rpm); filled form in `docs/findings/F247.md`. All pass.
- Not done / known issues: a person has not reviewed the captures yet.
- Next session should: nothing here; a person runs `just milestone pass F247`.

### 2026-12-31 — F248 — manual acceptance
- Done: an agent read the threat model, API, audit page and `CLAUDE.md` rules against `SPEC.md` and corrected the documents; differences and form in `docs/findings/F248.md`. No VM: section 37 runs nothing.
- Not done / known issues: a person has not reviewed the corrections yet (the wording of `CLAUDE.md` 60 and `.claude/agents/evaluator.md` 92 was approved by one).
- Next session should: nothing here; a person runs `just milestone pass F248`.
