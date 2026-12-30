# F233 — blocked: native program names cannot be read under the shipped unit

**Fact** (`docs/findings/F233.md`, run in the debian13 container with the real package): `data/custodio.service` sets
`ProtectProc=invisible`. The service (user `custodio`) then cannot open `/proc/<pid>/comm` of any other user's process (ENOENT; the
same read with `ProtectProc=default` returns the name). So SPEC Design 1 item 3 ("native program: its `comm`") never works in the
real service: a real `pkcs11-tool`, `custodio import` and `custodio delete` all show **"An unknown program asks to …"** in the real
`pkttyagent`. F231/F232 passed because their tests inject the `comm` reader. The contract of F233 (`dialog-sign-names` and the
others must show "The program pkcs11-tool …") cannot pass, and acceptance 1 is not met for native programs. Snap (AppArmor label)
and Flatpak (cgroup scan, which does not use `/proc`) are unaffected.

I found no way to read `comm` without `/proc/<pid>` of the caller (pidfd `fdinfo` has only `Pid`; `PIDFD_GET_INFO` has no name;
F30 lists the rest).

**This is a choice between two things SPEC asks for**, so I did not decide it:

1. **Loosen the unit** to `ProtectProc=default` (keep `ProcSubset=pid`): native names work. The service can then list every
   process of every user and read their `cmdline` (world-readable by default). F30 rejected this as the exposure the gate measures
   (SPEC.md:301); `scripts/check-unit-hardening.sh` and the exposure score must change, and the person approves the new score.
2. **Keep the unit, record a deviation** (`SPEC_DEVIATIONS.md`, which does not exist yet): native callers read as "unknown" and
   only snaps and Flatpak apps are named. F233 would then prove the real dialogs (unknown-program sentence, key id, hostile names
   change nothing, Flatpak app named through a fixture scope), and F231's `comm` step stays dead code or is removed.
3. Another way you know to name a native caller without `/proc` access (a small helper with `CAP_SYS_PTRACE`-free access is not
   possible: it needs the same `/proc`; a root helper widens the trusted base more than option 1).

**Question:** which option? Whatever you choose, F231/F232's specification of native names and this contract (`contracts/F233.md`,
steps 3 and 4: "The program pkcs11-tool …") must be amended to it.

**Done and kept** (committed, not yet passing): `e2e/dialog-pty.py` (agent registered for the signer's own pid, comm read while it
waits), `e2e/dialog-user.sh`, `e2e/dialog-run.sh` (12 hostile names that fit in 15 bytes: lf, cr, esc, C1, bidi, markup, each alone
and wrapped; the process's `comm` is recorded; the signature is verified), the `dialog` step in `select.sh`/`guest.sh`, the four ids
in `e2e/cases.list`. Missing: `e2e/dialog.py` (the judge) and `scripts/test-e2e-dialog.sh`, to be written once the expected
sentence for a native program is decided. Real transcripts on debian13 are in the finding's description above; the run takes 30 s
(sign and 12 hostile signs, import, delete).
