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

### 2026-12-22 — F216 — attempt 1
- Done: `flatpak_detect.rs` (paths only, no `Command`), `flatpak_record.rs` (reuses `flatpak_override::Record`; `state_dir`, `read`, `write`), both test files, both in the `mutants` line. `just quick`, both test files, `just mutants-diff F216` (33 caught, 3 unviable, 0 missed) pass.
- Decisions: per the evaluator's notes, no fake-`flatpak`/`PATH` test (needs `set_var`, unsafe); "never runs flatpak" is by construction (paths in, bool out). `XDG_STATE_HOME` with any `..` or under `<home>/.var/app` falls back to the default. An existing state directory keeps its mode. The record file is `flatpak-firefox` (`key=bool` lines, limit 55 bytes = the longest valid record); `state_dir` takes the variable's value as an argument. A link at the state directory is refused by `write` and `read`.
- Not done / known issues: none.
- Next session should: nothing for F216; the loop runs the verify.

### 2026-12-22 — F217 — attempt 1
- Done: `register_flatpak.rs` (copy, both profile roots, override add, record, report lines), `register_command_flatpak` / `run_with` (the old `register_command` / `run` call them with no Flatpak), `Outcome::Note`/`Done`, the binary passes `$XDG_STATE_HOME` and `FlatpakEnv::new` (system root constant; `CUSTODIO_FIXTURE_ROOT` only under `fixture-root`). `tests/register_flatpak_enable.rs` (11 tests, includes one binary run). `just quick`, the flatpak test file, register_snap, register_acceptance, register_native pass. File added to the `mutants` line.
- Decisions: Flatpak profile discovery lives in `register_flatpak.rs` (not `register_discover.rs`): a root, `profiles.ini`, profile dir or db file that is a link or special file is skipped with a warning; a profile whose real path is outside the app dir is skipped. A link or FIFO at the override file or `overrides/` is refused (error line, nothing registered). Order: record written, then override; if the override write fails the record is put back. Copy/profile leftovers on failure are not asserted.
- Not done / known issues: `scripts/test-check-fixture-seams.sh`, `just fixture-seams` and `just mutants-diff F217` not run yet.
- Next session should: run those three, kill survivors with tests, then finish.
- Attempt 1, later: `scripts/test-check-fixture-seams.sh` and `just fixture-seams` pass. `just mutants-diff F217` (8 min): 96 mutants, 56 caught, 17 unviable, 22 missed, 1 timeout. Step 6 of the contract stays unticked. Survivors to kill (narrow reruns: `just mutants-diff F217 -- --re <regex>`):
  - register_cli.rs `register_lines` (the Flatpak restart/`changed` split, `||`, `==`): test the exact restart lines for native-only, Flatpak-only and both changing.
  - register_flatpak.rs: `system_root` (default, fixture-feature branch), `why`, `label` (assert the skip-line texts), `is_real_dir`/`kind_of` NotFound guard, `enable` `!options.remove`/`!module.exists` (test missing module -> error; remove mode -> no Flatpak work), `restore_record` (override write fails after the record was written: record put back, e.g. a directory at the temp name), `read_override` flags and `MAX_FILE_LEN + 1` (an over-limit override is refused, file kept), `write_override` temp is dir/leftover temp file, `profiles` `Ok(None)` arms and `is_dir`/`is_file` guards (a root or profiles.ini that does not exist is silent; a regular file at a root is skipped with a line; TIMEOUT on `is_file` -> true means a FIFO `profiles.ini` hangs: the test of it must not hang the suite), `copy_and_profiles` `!` at the held checks (all profiles held: copy only refreshed, none created).

### 2026-12-22 — F217 — attempt 2
- Done: killed the 22 survivors with tests (`tests/flatpak_enable/more.rs`, split from the main file for the size gate). Code changes to make mutants observable: `read_plain` (open with NOFOLLOW|NONBLOCK, then fstat; also used for `profiles.ini`, so a FIFO there cannot hang), one `system_root()` with the feature as a block. `just quick`, the four test targets, `test-check-fixture-seams.sh`, `just fixture-seams` pass; `just mutants-diff F217` (103 mutants: 86 caught, 17 unviable, 0 missed, 0 timeouts) passed.
- Decisions: none new.
- Not done / known issues: none.
- Next session should: nothing for F217; the loop runs the verify.

### 2026-12-22 — F218 — attempt 1
- Done: `register_flatpak_disable.rs` (new, in the `mutants` line), `flatpak_record::delete`, `run_with` calls `disable` for `remove`; tests in `tests/register_flatpak_disable.rs` + `tests/flatpak_disable/more.rs` (22 cases). `just quick`, both flatpak test files, register_snap, register_acceptance, `just mutants-diff F218` (16 caught, 5 unviable, 0 missed) pass.
- Decisions: a held profile (or any failed step) keeps the copy (`CopyKept`, like the snap): it is still listed; override and record are handled anyway. A malformed/over-limit/linked override is left as is with an error line, record kept, entries and copy still removed. A link/FIFO at the copy path is deleted before `modutil` runs (it would open the FIFO and hang). Record is deleted only if readable; unreadable ones are left. No record + key present: warn line "no record", override untouched. Tests run the command in a thread with a 40 s limit.
- Not done / known issues: none.
- Next session should: nothing for F218; the loop runs the verify. `doctor` (F220) should report the held-profile-with-copy state as above.

### 2026-12-22 — F218 — attempt 2
- Done: NEXT_FINDINGS fixed with tests only (no product change): link at the state directory, link at both profile roots, copy and `custodio/` checked for the uninstalled app, FIFO at `overrides/`; removed the dead `want` column. `just quick` and the disable test file (23 pass) pass; source unchanged, so the attempt 1 mutants result (0 missed) stands.
- Decisions: none new.
- Not done / known issues: none.
- Next session should: nothing for F218; the loop runs the verify.

### 2026-12-22 — F219 — attempt 1
- Done: `register_flatpak_refresh.rs` (walk without following links, `refresh_copy`; `None` when no copy), `refresh_only_command` handles snap then Flatpak copy (one line and one journal entry each, failures joined, status non-zero), `flatpak_refresh_line` ("flatpak copy"), help text, both unit `Description=`s, `check_user_units.py` check, 4 negative controls in `test-user-refresh-units.sh`, `tests/register_flatpak_refresh.rs` (10 tests), file in the `mutants` line. `just quick`, the test file and the units script pass.
- Decisions: a home without a Flatpak copy gets no Flatpak line and no journal entry; a link/non-directory at the app directory or `custodio/` is a failure line (status 1).
- Later: `just mutants-diff F219` (2 min): 21 mutants, 17 caught, 4 unviable, 0 missed after a test for unsearchable directories. All steps ticked.
- Not done / known issues: none.
- Next session should: nothing for F219; the loop runs the verify.

### 2026-12-22 — F220 — attempt 1
- Done: `doctor_flatpak.rs` (new, in the `mutants` line): `Flatpak` facts, the pure `state` decision, `observe` (reuses `firefox_installed`, `register_flatpak::profiles`, `read_plain`, `flatpak_override::parse`, `entry_of`, `copy_state`); `ProfileFact.flatpak`; Flatpak lines come after native/snap ones. Tests: `doctor_flatpak_decide.rs` (6), `doctor_flatpak.rs` (15). The `Case` fixture moved from `doctor_firefox.rs` to `tests/doctor_case/`, and its run now also compares mtimes (`Fx::mtimes`). `just quick`, the four test targets and `just mutants-diff F220` (24 mutants: 7 caught, 17 unviable, 0 missed) pass.
- Decisions: an entry at the copy's path counts as registered even when the copy is gone (`plan` matches the path first), so that fixture names only "copy missing"; "registered at a path that is gone" is an entry at another, missing Custodio path. `PresentElsewhere` and `P11Kit` entries are "not registered" for Flatpak. Both override files are always read; the decision ignores the system one when the user's file has the key. An unreadable file (link, directory, malformed, too large) gives `could not check`. The Flatpak fix is its own string, so a native and a Flatpak failure each print theirs.
- Not done / known issues: none.
- Next session should: nothing for F220; the loop runs the verify.

### 2026-12-22 — F220 — attempt 2
- Done: NEXT_FINDINGS fixed. `observe` now turns a `NotOk` line of the Flatpak discovery (unreadable/unparsable `profiles.ini`) into a profile whose entry is `CouldNot`, so doctor says `could not check` with the "run doctor again" advice instead of "none found". Test `a_malformed_flatpak_profiles_ini_is_could_not_check_not_none_found` (alone, and next to a good profile in the other root). Corrected the attempt 1 sentence on the override files (both are always read). `just quick`, the four test targets, `just mutants-diff F220` (26 mutants: 9 caught, 17 unviable, 0 missed) pass.
- Decisions: the `Warn` skips (link or special file at a root, `profiles.ini` or profile dir) stay silent in doctor, as for native profiles; `planted_links_are_not_followed` already asserts nothing is listed for them.
- Not done / known issues: none.
- Next session should: nothing for F220; the loop runs the verify.

### 2026-12-22 — F221 — attempt 1
- Done: `e2e/flatpak.py` (judge), `scripts/test-e2e-flatpak.sh` (accepted set, starting-state controls and one or more controls per case; in the `quick` list), `e2e/flatpak-run.sh` + `flatpak-user.sh` (fixture `/var/lib/flatpak/app/org.mozilla.firefox/current -> x86_64/stable`, `active` a directory; two accounts via `su -l`; snapshots by root with `runuser -u … modutil -list`), wired in `cases.list`, `select.sh` (`flatpak` phase after doctor), `guest.sh`, `test-e2e-select.sh`. `just e2e-cases <target> 'flatpak-*'` passed on debian13, ubuntu2604, fedora44, alma10, arch (step ~4 s per target, 14 s wall for a single-case run); skip-list grep and `just quick` pass. To stay under the 5000-token gate, a few comments of `guest.sh` were shortened.
- Decisions: the key line is judged as "the original with exactly one `com.rfirma.Custodio1=talk` line removed equals the original" and under `[System Bus Policy]`. Product facts the judge states: `enable`/`refresh`/`disable` exit 0; key `none` exits 0 with a warn line naming the key and `none`; `disable` without a record warns with the key name and removes nothing. The exit trap kills the accounts' user manager (`loginctl terminate-user`) before `userdel`; `cmp` does not exist on arch, so the trap check compares text.
- Not done / known issues: none.
- Next session should: nothing for F221; the loop runs the verify.

### 2026-12-22 — F222 — attempt 1
- Done: `scripts/test-docs-install-flatpak.sh` (new, in the `quick` list; 2 s measured, 7 negative controls; the Bazzite blocks are `console for=flatpak`, so the other document tests skip them); section "### Bazzite with the Flathub Firefox" in `docs/install.md` (layering, `enable`, `disable`, uninstall, why) and the corrected "does not see the module" sentence; README (browsers, Limits); `docs/doctor.md` (Flatpak states in `### profiles`, prose only); `packaging/custodio.1` (enable/disable/refresh/doctor for the Flatpak). `just quick`, the flatpak, readme, install, install-register, fingerprint scripts and the `help` and `setup` test targets pass.
- Decisions: probe showed the output does not depend on a user vs system installation, so the fixture is a user installation. The "disable before uninstall" order is checked at run time (the uninstall effect needs `removed`), not by a parser.
- Not done / known issues: none. The man page content is for the evaluator to read against F217–F219.
- Next session should: nothing for F222; the loop runs the verify.

### 2026-12-22 — F223 — attempt 1
- Done: `docs/threat-model.md` (In-scope bullet, four Not-guaranteed items, section "The Flatpak Firefox", F54 limit removed; condensed other prose to stay under the 5000-token file gate), `docs/audit.md` ("The Flathub Firefox" table: proxy pid, `CUSTODIO_APP_ID=org.mozilla.firefox`, state `read`, transport `bus`; a Not-guaranteed item), `docs/release-notes-v0.10.0.md` + README link, CHANGELOG.md regenerated with `just changelog` (23 lines with F217–F222), `docs/manual-acceptance.md` sections 30 (Fedora 44), 31 (Bazzite, with the final-checks `bash` block), 32 (acceptance 9, a person's) and 33 (form). `scripts/test-docs-manual-m7.sh` cut now ends before `^## 30\. ` (+ one control: heading broken, cut swallows M8). New `scripts/test-docs-manual-m8.sh` (in the `quick` list): sections 30 and 31 each on a fresh fixture, the upgrade stand-in runs the `ExecStart` of the real `data/systemd-user/custodio-refresh.service` and requires the copy stale before the login and renewed after; final checks on clean, pre-existing override, own-files homes and one dirty variant per check (override changed, devices changed, Custodio file under the app dir, override file left where there was none, record left), the check at its page position says `NOT CLEAN`, the other three `clean`. 7 controls (no "deleted check" control: the dirty variants already prove it; added the broken login unit instead).
- Probe: the F222 fixture works unchanged (user Flatpak installation, real `modutil`, overlay module); a write to `/usr/lib/custodio/...` through the overlay in the inner namespace works (the new-build stand-in).
- Measured: m8 ≈ 4 s, m7 ≈ 9 s, threat-model 1 s, api 3 s, notes ≈ 1 s (warm build). `budgets.tsv` has `script * 120` as default, which applies; no m8 row needed.
- Decisions: the m8 `devices` listing prints the profile path relative to `$HOME` so the before/after files compare across copies. The README has no list of document tests to extend.
- Not done / known issues: none.
- Next session should: nothing for F223 after the changelog commit; the loop runs the verify. CHANGELOG.md was regenerated before the F223 commits, so it lacks them (a later regeneration adds them).

### 2026-12-22 — F223 — attempt 2
- Done: NEXT_FINDINGS fixed. Added the control "a check deleted from the final checks" to `test-docs-manual-m8.sh` (8 controls now, the login one stays; the control proves the script reads the checks from the page). One-line cross-reference in the "Transport" section of `docs/audit.md`. `just quick`, m8 and api scripts pass.
- CHANGELOG.md was regenerated and committed in cbc8e54 (`git cliff | diff` differs only by F223's own entries).
- Decisions: the final-check fixtures stay serial (whole script ≈ 4 s).
- Not done / known issues: none.
- Next session should: nothing for F223; the loop runs the verify.

### 2026-12-22 — F224 — attempt 1
- Done: one fix: `mutants.yml:resolve` (closes issues, no build) added to the exempt lists of `check-tpm-install-sync.sh` and `check-shell-install-sync.sh` (4 script tests were red). Then on the final tree: `just check`, `api-contract`, `fuzz-smoke` (19 targets = `cargo fuzz list` 7+1+11, `flatpak_override` included), `memory-safety`, `just e2e` (6 records, each 6 `flatpak-*` run, 0 skipped; wall 217 s; per-target 176–217 s vs rows 480–800; `flatpak` phase 3–5 s), `package-gates` (87 findings, all excepted), `coverage` (107 s), `crap` (worst 28.1 / 30), `e2e-vm full` (331 s, snap step 118 s, 12 snap cases run) and `lacking` (94 s, 12 snap skipped); both VM logs 71 cases accounted for, 0 unknown. All under their rows.
- Unsafe: `forbid(unsafe_code)` present in `custodio-cli` lib.rs:2 and main.rs:2; `git diff <F215 parent>..HEAD -- crates/` adds no `unsafe`.
- Known issue: the first `e2e-vm full` run failed once in `vm-fingerprint-fallback-finger` (events lacked `approved`; sudo password prompt raced), passing on rerun and in `lacking`. M8 does not touch it; likely a timing flake of that case, not fixed here.
- Not claimed: acceptance 7, 8, 9 (a person's). `SPEC_DEVIATIONS.md` does not exist, so no M8 entries.
- Next session should: nothing; the loop runs the verify.

### 2026-12-22 — F224 — attempt 2
- Done: NEXT_FINDINGS fixed. The `vm-fingerprint-*` flake is diagnosed (`docs/findings/F224.md`): reproduced only under host CPU load; two harness races, no product cause. (1) `fingerprint-pty.py` retypes a password the reader's tty flush dropped (only while no output came back for 2 s and echo is off, max 4 writes); (2) `fingerprint.sh` `touch_scan` retries the scan until `/run/fpvirt/sock` accepts. 4 loaded runs of `vm-fingerprint-*`: 12/12 ok each. Commit `fix(F224): wait for the reader and the scan socket...`.
- Rerun on the fixed tree: `e2e-vm full` passed (71 cases accounted for, 12 `snap-*` run, 0 unknown, snap step 103 s) and `e2e-vm lacking` passed (71 accounted for). Other suites passed on attempt 1 and the later change touches only `e2e/vm` fingerprint files and docs; `just quick` passed.
- Not claimed: acceptance 7, 8, 9 (a person's). No `SPEC_DEVIATIONS.md`.
- Next session should: nothing; the loop runs the verify.

### 2026-12-23 — F225 — manual run (with the person, labvm fedora44)
- Done: section 30 passes; the filled form is in `docs/findings/F225.md`. Found and fixed: `enable` and `disable` took every profile the
  Flatpak Firefox had opened for in use, browser closed or not (`lock_state_sandboxed`, tests in `browser_files.rs` and
  `register_flatpak_enable.rs`). The documents said the dialog names `xdg-dbus-proxy`; GNOME's names no program (corrected).
- In the dev container: `just quick` passes; mutants of the diff, `browser_files.rs` included: 3 caught, 4 unviable, 0 missed.
- Not done / known issues: SPEC.md's bullet on the dialog was corrected at the person's request; it needs `just milestone approve spec`. `just e2e` not
  rerun after the fix; the `flatpak-*` cases have no stale `lock`.
- Next session should: F226 on Bazzite, with a package that has this fix.

### 2026-12-23 — F226 — manual run (with the person, labvm bazzite)
- Done: section 31 passes; the filled form is in `docs/findings/F226.md`. The final checks and step 1 of sections 30 and 31 compare `pkcs11.txt`
  instead of `modutil -list` (Bazzite has no `modutil` without the package); `test-docs-manual-m8.sh` has two more variants (a new profile with
  only the NSS module, and with another one). `docs/install.md` and section 31 explain `Transaction in progress` and the empty NSS database.
- Decisions: `disable` does not delete the NSS database `enable` created in a never-opened profile: the person may have used it since.
- Not done / known issues: none.
- Next session should: nothing for F226; acceptance 9 (section 32) is a person's.

### 2026-12-23 — F227 — documents checked (with the person)
- Done: the documents of acceptance 9 compared with the finding, the spec and the code; corrections in `docs/findings/F227.md`. The main one:
  `ListKeys` asks polkit nothing and leaves no entry, and `SPEC.md` and four documents said it did. `SPEC.md` corrected at the person's request.
- Decisions: the person keeps every method reachable from the Flatpak, knowing that listing asks nothing.
- Not done / known issues: `just quick` is red on this host only: 8 of 1674 tests (Custodio is installed; `fish` is not). Not run in the dev
  container. `SPEC.md` needs `just milestone approve spec`; the person's reading is pending.
- Next session should: nothing for F227; the person marks it.
