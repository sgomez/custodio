# Findings

Research the project relies on: what a tool, library, distribution or client does, proven by its
source or by a command run. One file per feature, `docs/findings/<id>.md`; this page is the index.

Rules:

- A feature writes its findings in its own file, headed `## <id>`. A later feature that finds one
  wrong corrects that file and its index line, and says so in its own file; it never leaves two
  files that contradict each other.
- Conclusion first: what holds, marked **verified** (source read, command run) or **inferred**,
  with the versions. Then the evidence: the command and the lines of output that prove it, never
  the whole output. Many cases go in a table or one line each.
- A manual acceptance run records the date, the machine, the versions and, per step, pass or fail
  with the line that shows it.
- A file stays under 5000 tokens (`scripts/check-files.sh`, in `just quick`), and so does this
  page. Condense; do not split a file to get under the limit.
- Each file has one line below: `- [<id>](findings/<id>.md) — topic: the conclusion still valid`.
  When a finding stops holding (the code, a version or a later finding changed it), fix the file
  and its line. Delete a file only when nothing cites it (`git grep <id>`).
- Not here: decisions (`docs/decisions.md`), how a feature is built (commit), progress
  (`PROGRESS.md`).

## Index

- [F18-always-authenticate](findings/F18-always-authenticate.md) — `CKA_ALWAYS_AUTHENTICATE` per client: no client reliably logs in per signature, so the attribute stays false and `C_Sign` itself asks polkit every time.
- [F18-dbus-in-clients](findings/F18-dbus-in-clients.md) — D-Bus inside NSS/Firefox/LibreOffice: a connection per call, no thread left behind, `pthread_atfork`, so the module is fork- and thread-safe without zbus help.
- [F18-versions](findings/F18-versions.md) — minimum polkit/bus versions: polkit 124+ on a bus with `ProcessFD`; Debian 13, Ubuntu 25.10+, Fedora 41+, RHEL/Alma 10, Arch; 24.04 only with dbus-broker.
- [F21](findings/F21.md) — SoftHSMv2 multi-part signing: raw mechanisms reject `C_SignUpdate`/`C_SignFinal` with `CKR_OPERATION_NOT_INITIALIZED`; Custodio keeps `CKR_OPERATION_ACTIVE` for `C_Sign` after update.
- [F28](findings/F28.md) — pkcs11-tool login and sign flow: input > 1024 bytes goes multi-part, and a denied one-shot composed sign retries multi-part (polkit asked twice); deny tests sign > 1024 bytes.
- [F30](findings/F30.md) — M1 open questions: no signing client sends `CKU_SO` (keep `CKR_SESSION_READ_ONLY_EXISTS`); caller detail only from bus/pidfd, never `/proc`; refused calls: aggregate.
- [F33](findings/F33.md) — acceptance 11 (rFirma 0.17.0, ubuntu2604): RSA main window and P-256 site flow pass; P-256 main window fails because rFirma hard-codes SHA256withRSA.
- [F34](findings/F34.md) — acceptance 12 (LibreOffice, ubuntu2604): RSA and P-256 pass with a dedicated NSS db and CA trusted `C,C,C`; no PIN dialog, only polkit's.
- [F35](findings/F35.md) — acceptance 13 (journal audit after F33/F34): pass; one entry per action, a refused mechanism leaves no entry, `-o verbose` shows the four `CUSTODIO_*` fields.
- [F36](findings/F36.md) — nfpm 2.48 names and dependencies: Arch needs version `X_rc.N` with empty prerelease; rpm depends on `dbus` (not `dbus-daemon`); deb `dbus-system-bus`.
- [F37](findings/F37.md) — glibc ceiling: 2.39 (Ubuntu 24.04, Alma 10); shipped ELFs need at most `GLIBC_2.34`; rpm lists no directories, deb/Arch list parents `0755 root root`.
- [F38](findings/F38.md) — package linters: lintian 2.122.0, rpmlint 2.8.0 (Fedora container only), namcap 3.6.0 (Arch container only); remaining findings are listed literally in `packaging/lint/*.txt`.
- [F41](findings/F41.md) — polkit 124 and `ProcessFD`: polkit 124 (and Ubuntu's 124-2ubuntu1.24.04.4) takes the pidfd from `ProcessFD`; without the key it falls back to an unpinned PID.
- [F42](findings/F42.md) — failing pre-install scripts: dpkg and rpm abort the install; pacman does not, only an alpm PreTransaction hook with `AbortOnFail` can (and not on first install).
- [F44](findings/F44.md) — rpm scriptlets and rpm-ostree: measured `rpm -U` order and `$1`; nfpm cannot write `Requires(pre)`; rpm-ostree never runs removal scriptlets (deviation).
- [F45](findings/F45.md) — e2e in the dev container and per-target images: needs subuid ranges, `SYS_ADMIN`, `unmask=/proc/*`; journald persistent on all images; target quirks (p11-kit-proxy, logind, su-l).
- [F48](findings/F48.md) — Debian/Ubuntu images ship `policy-rc.d` that blocks restarts; Containerfiles remove it; the new binary is checked by device:inode.
- [F49](findings/F49.md) — rpm owns no directory unless told: nfpm `type: dir` entries for rpm; scriptlet output reaches each package tool; apt `remove` leaves state `rc`.
- [F53](findings/F53.md) — `just e2e all` and `check-slow` on a host with podman: pass on six targets; exposure 0.6, mutants none missed, CRAP 30, glibc 2.34.
- [F54](findings/F54.md) — acceptance 12 (Firefox TLS client auth, fedora44, SELinux): pass via p11-kit-proxy; `ausearch` needs `--input-logs` over ssh; Firefox "remember" pitfalls.
- [F55](findings/F55.md) — acceptance 13 on bazzite (rpm-ostree layered): pass; key files show uid 65534 on disk because of the idmapped `DynamicUser` mount (expected).
- [F56](findings/F56.md) — acceptance 14 on omarchy: package and polkit pass; Arch's NSS loads no p11-kit-proxy, so Firefox needs `modutil -add` per profile (decided: documented).
- [F57](findings/F57.md) — acceptance 15 on ubuntu2404: install refused on dbus-daemon 1.14; after switching to dbus-broker 35 everything checked works, nothing broke.
- [F58](findings/F58.md) — Arch alpm hooks: sysusers, catalog, daemon-reload and `dbus-reload` are hooks already; restart via own hook after `dbus-reload`; account in `pre_*` (dbus-daemon inotify).
- [F61](findings/F61.md) — SELinux relabel after the binary move: tmpfiles `Z /var/lib/private/custodio - - -` restores labels only, at boot (and at dnf transaction end); Arch has no old path.
- [F62](findings/F62.md) — SELinux domain after the move, fedora44 and bazzite: pass; `/usr/libexec` runs in `unconfined_service_t`, key files back to `var_lib_t`; ECDSA verify needs `--signature-format openssl`.
- [F67](findings/F67.md) — reading the flatpak app-id: (c) find the pidfd's pid in `cgroup.procs` of the caller's `app.slice` scopes; never loosen the unit; parse `app-flatpak-<E>-<N>.scope` strictly.
- [F68](findings/F68.md) — detection through `xdg-dbus-proxy`: with `--talk` identical to host; without it "not allowed" is indistinguishable from "not installed"; never branch on one error name.
- [F89](findings/F89.md) — CLI polkit agent: no side-effect-free "agent exists" check; run `pkttyagent --fallback --process=PID,START` under `setpriv --pdeathsig=KILL` (needs util-linux).
- [F90](findings/F90.md) — packages for `setpriv`/`pkttyagent`: util-linux (Essential on Debian, explicit on rpm/Arch) and polkit/polkitd.
- [F91](findings/F91.md) — `busctl call` drops the D-Bus error name; e2e reads it with Gio `call_sync` (`Gio.DBusError.get_remote_error`).
- [F97](findings/F97.md) — pkttyagent with real PAM: with `pam_unix` in `polkit-1` the right password passes and a wrong one fails; `pam_permit` images prove nothing.
- [F101](findings/F101.md) — M3 acceptance 14 (client API with busctl, ubuntu2604): pass; on a fresh install `NameHasOwner` is false until bus activation.
- [F102](findings/F102.md) — M3 acceptance 15 (test flatpak, fedora44): pass after `fa76c48` (gdbus; the runtime has no busctl); journal pid is `xdg-dbus-proxy`, app-id state `read`.
- [F103](findings/F103.md) — M3 acceptance 16 (Firefox, LibreOffice, second account, fedora44): pass; `modutil -add` fails on Fedora (`CKR_CRYPTOKI_ALREADY_INITIALIZED` via p11-kit-proxy), harmless.
- [F106](findings/F106.md) — TPM parent: primary recreated each use from the ECC P-256 TCG SRK template; no persistent SRK or NV write; store the parent name next to the blob and compare before `Load`.
- [F107](findings/F107.md) — TPM mechanism parity: way (b) (service pads, `TPM2_RSA_Decrypt` raw) serves every RSA mechanism at the cost of `decrypt`; P-256 needs SHA-256 only; `TpmFilter` simulates lacks.
- [F108](findings/F108.md) — TPM in e2e containers: `swtpm` on a unix socket under `/tmp` (state `/var/tmp`) reached through a test-only `/run` drop-in; host AppArmor confines `swtpm`; no vTPM proxy.
- [F109](findings/F109.md) — `/dev/tpmrm0` under the unit: keep `PrivateDevices=yes`, add `DeviceAllow=/dev/tpmrm0 rw`, `BindPaths=-/dev/tpmrm0`, `SupplementaryGroups=tss` (0.7); package must provide `tss`.
- [F110](findings/F110.md) — `systemd-creds` without root: Varlink `user` scope, no `withKey`, read back PCR mask at byte 48 and refuse nonzero/null; 255 and 257 are deviations (257 PCR 7 verified on Debian 13 by F166, Alma 10 inferred from it); Decrypt error = cannot decrypt.
- [F111](findings/F111.md) — F106/F107 probes on an STM hardware TPM: SHA-512 absent (way (b) still `ready`), P-256 primary 494 ms, RSA 3.7 s, `0x81000001` held by a foreign key.
- [F113](findings/F113.md) — `TPM2_Import` wrap: outer wrap to the P-256 parent (ECDH seed, KDFa, AES-128-CFB, HMAC) with no session and no new crate; imported keys cannot be duplicated.
- [F117](findings/F117.md) — test children and `swtpm`: TSS TCTI sockets leak into forked children (no CLOEXEC); spawn through `closed_fds`; AppArmor blocks signals to `swtpm`; the service's `systemd-creds` spawn is fixed in F118.
- [F118](findings/F118.md) — descriptors of the `systemd-creds` child: a plain `Command` leaks every inherited descriptor; `/usr/bin/bash -c` closes them before `exec` without `unsafe`.
- [M01-acceptance](findings/M01-acceptance.md) — M0/M1 manual run (ubuntu2604): rFirma passes with its own fixes; Firefox snap cannot load the module; Mozilla .deb needs manual registration.
- [acceptance-6-fingerprint](findings/acceptance-6-fingerprint.md) — acceptance 6 with libfprint's virtual device (ubuntu2604): pass; each signature asks for the finger again, unmatched falls back to password.
- [M08-flatpak-route](findings/M08-flatpak-route.md) — Flathub Firefox (Bazzite, Fedora 44): a module copy in `~/.var/app/org.mozilla.firefox/` plus `--system-talk-name` signs, polkit on the proxy each time; Flatpak's p11-kit forwarding carries only trust.
- [F131](findings/F131.md) — e2e TPM: the F108 route works in the final harness on every target (swtpm and none; lacking on debian13); the unit is checked in a transient unit built from its own properties.
- [F134](findings/F134.md) — sign-* e2e: pkcs11-tool cannot do PSS with this module (no public key object), so `e2e/p11-pss.py` calls it; salts 0/hash/max sign, max+1 and a 246-byte RSA-PKCS payload give CKR_DATA_INVALID; `lacking` (RSAPSS removed) leaves both keys `tpm`; no container can give `encrypted-tpm` (systemd's creds daemon skips the TPM in any container, no override in 257)
- [F135](findings/F135.md) — noplain-* e2e: state dir `/var/lib/private/custodio`, one file per key; `check-no-plaintext.sh` runs unchanged in the container via a read-only mount of both script files
- [F136](findings/F136.md) — tpm-dup-* e2e: reading records with tpm2-tools, second swtpm start/stop, the exact tpm2_readpublic/duplicate/load outputs (0x99D, 0x1DF integrity)
- [F137](findings/F137.md) — pcr-* e2e: root extends PCRs and restarts swtpm (startup-clear resets them) and the service from the guest; a PCR-7-policy object fails with 0x99D after the extension, the keys do not
- [F139](findings/F139.md) — injected failures: a stopped systemd-creds.socket gives CredentialsUnavailable; a stale socket TpmFailed/tpm_device; a failing capability query TpmFailed/tpm_error
- [F140](findings/F140.md) — signing after a TPM clear: KeyLost / CKR_DEVICE_ERROR with a journal entry, keys listed and deletable; a second swtpm isolates the clear; one pkcs11-tool run makes two Sign calls
- [F143](findings/F143.md) — tpm-slots-* e2e: TPM2_PT_HR_TRANSIENT_MIN is the reported minimum (3 in swtpm); a handle left loaded shows in handles-transient; only no-leak is the leak proof
- [F144](findings/F144.md) — journal-kind-* e2e: old-format files placed + restart give the purge entries; a flipped record byte gives key_lost, a missing TPM path or stopped credential socket gives temporarily_unavailable, in every mode
- [F145](findings/F145.md) — M4 manual steps: tpm-record-check.sh (authPolicy empty, TPM_RC_POLICY_FAIL, controls), tpm2_pcrextend PCR 7 substitute, check-no-plaintext exits; list prints no weaker sentence
- [F146](findings/F146.md) — parallel e2e flakes: the host's inotify instance limit (128) runs out with 6 containers; bus reloads fail, names stay activatable; run.sh needs 32 per run + 64
- [F147](findings/F147.md) — M4 acceptance 13 (AMD fTPM, ubuntu2604): both keys `tpm`, not duplicable, sign after reboot, upgrade and a PCR 7 extension (no `dbx` offered); Ubuntu's Firefox needs `modutil`.
- [F148](findings/F148.md) — M4 acceptance 14 (VM without a TPM, xubuntu2604): pass; import and list print the `encrypted-host` weaker notice word for word; after a reboot LibreOffice signs with a polkit dialog.
- [F149](findings/F149.md) — M4 acceptance 15 (TPM host and xubuntu2604): pass; a root copy of the state directory holds no private key; M0–M2 top-level key files are not purged by F121 (removed by hand).
- [F150](findings/F150.md) — KVM for the VM target: no `/dev/kvm` in the dev container; `run.sh` adds `--device /dev/kvm --group-add keep-groups`; runners need the `runner` udev rule; trixie package paths.
- [F151](findings/F151.md) — VM boot (Ubuntu 26.04 minimal, swtpm, tpm-crb, OVMF): serial-console channel and `cloud-localds` seed; `libtss2-rc0t64` alone leaves `has-tpm2` partial (needs esys, mu); TPM state survives a power cycle.
- [F152](findings/F152.md) — making the virtual TPM lack RSA: `tpm-filter` cannot sit under QEMU as built (fd on the control channel); an `swtpm` 0.10.2 custom profile works with the kernel, `systemd-creds` and the ECC parent: without `RSA_Decrypt` RSA lacks, without `Sign` P-256 lacks; removing the P-256 curve (`ecc-min-size=384`) breaks the parent and, with `rsa-min-size=3072`, systemd.
- [F153](findings/F153.md) — systemd 259.9 credential header and key ids: id at 0, TPM section at 48 (PCR mask le64), scoped header holds only flags; user-scoped host+tpm2 `ef4ac136...`; default mask 0 (257: 0x80); null refused in user scope.
- [F158](findings/F158.md) — no `gpg-agent` in the dev container, so `gpg` cannot sign or make keys; test fixtures use `scripts/lib/openpgp_ed25519.py`, which `gpgv` accepts.
- [F159](findings/F159.md) — unpacked swtpm 0.10.2 needs both library dirs on LD_LIBRARY_PATH; the lacking profile passes PTM_INIT; a restart on the same state must omit --profile (0x9 otherwise).
- [F161](findings/F161.md) — lacking profile without RSA_Decrypt and Sign: P-256 and RSA lack, TPM, systemd-creds, ECC parent still work
- [F163](findings/F163.md) — tpm2_clear works from the guest (also lacking); PCRs extend through /dev/tpmrm0 and return to the first reading after a power cycle (full and lacking)
- [F164](findings/F164.md) — CI for the VM target: 26.04 ships swtpm 0.10.1 (no pinned deb), package names, KVM udev step, no whole-run time recorded (timeout 60 min)
- [F166](findings/F166.md) — M5 acceptance 17 on Debian 13.7 (systemd 257.13, virtual TPM): a user-scoped credential is `host+tpm2-scoped` with PCR mask `0x80`, PCR 7 confirmed; a minimal install needs libtss2-esys and -mu too
- [F170](findings/F170.md) — socket peer identity: `PrivateUsers=yes` shows peers as 65534, `identity` keeps the real uid and the 0.7 score; zbus p2p server uses `ANONYMOUS`; polkit 124+ accepts `{pidfd, uid}` from the `owner` caller.
- [F171](findings/F171.md) — Firefox snap in the M5 image: snapd and AppArmor ship, rev 9181 / core26 / glibc 2.43, install 50 s for 1.22 GB, cache works but is not needed, only `snap.firefox.firefox` accepted, profiles in `~/snap/firefox/common/.mozilla/firefox/`.
- [F172](findings/F172.md) — native browser profiles and `modutil`: legacy then XDG roots (147+), LibreWolf/Floorp/Waterfox included; `modutil` does not dedupe by library for Custodio's module (rc 22), so the command reads `library=` itself; the write is not atomic: scratch copy and `rename(2)` swap; lock rule; p11-kit when a new database lists `p11-kit-proxy` (Fedora, Alma), not when `nss.config` does (Ubuntu's NSS ignores it, #32).
- [F173](findings/F173.md) — `deb-systemd-invoke restart` skips a static unit that is not running (source lines 114-141), so the deb upgrade restarts the service with `systemctl` after asking `policy-rc.d` itself.
- [F178](findings/F178.md) — module socket client: zbus needs the `p2p` feature; the namespaced child sees a test dir as root-owned; a changed reply signature ends as `Unavailable`; the instance-name grammar is inferred from snapd, not run
- [F180](findings/F180.md) — state directory classification: mountinfo + /sys/dev/block + dm uuid `CRYPT-`, no tool, readable under the unit; everything not proven dm-crypt is unknown.
- [F188](findings/F188.md) — M6 acceptance 19 (Firefox snap rev 8763, ubuntu2604): TLS client auth passes with RSA 2048 and P-256; two dialogs per page load (page and favicon connections).
- [F189](findings/F189.md) — storage classifier flip (`252:0`): not reproduced; the kernel exposes the whole LVM chain before any mount, so `unknown` is kept with an exposed reason (route 2), F180 rules stand.
- [F190](findings/F190.md) — journald storage without root: last valid `Storage=` of the main file + drop-ins (/etc, /run, /usr/local/lib, /usr/lib), `auto` needs `stat /var/log/journal`, 259+ defaults to persistent, `/run/log/journal` proves nothing.
- [F191](findings/F191.md) — completion locations and key ids: bash/fish dirs shared by all formats, zsh differs (.deb `vendor-completions`, .rpm/Arch `site-functions`, parity exception); `custodio __key-ids` with a 2 s timeout inside `custodio`, no polkit.
- [F195](findings/F195.md) — import failures: a MAC-bearing unusable file with a wrong password gives the same `MAC tag mismatch` as a good one; (b) cannot be told there.
- [F199](findings/F199.md) — fprintd packages, module paths and the ctypes PAM client per family; Debian's fprintd profile is off by default
- [F200](findings/F200.md) — VM fingerprint group (Ubuntu 26.04, polkit 127, fprintd 1.94.5): pkexec fails under su so pkttyagent+pkcheck; text agent asks the password once; timeout reports `no-match`; journal key field `CUSTODIO_KEY_ID`.
- [F201](findings/F201.md) — double prompt, switch + override on Ubuntu 26.04: matching finger prompts once, a wrong finger or no touch twice (B 20 s) or four times/40 s (Omarchy-style file); doctor warns on both fprintd lines.
- [F224](findings/F224.md) — VM fingerprint flake: harness races (password flushed by the reader, scan before the socket accepts), fixed by retyping and retrying; no product cause.
- [F225](findings/F225.md) — M8 acceptance 7 on Fedora 44: pass. A Flatpak Firefox leaves `lock` -> `IP:+2` on every exit and pid 2 is always alive on the host, so `.parentlock` decides there; GNOME's polkit dialog names no program.
- [F226](findings/F226.md) — M8 acceptance 8 on Bazzite: pass. `enable` leaves an empty NSS database in a profile never opened; `modutil` comes and goes with the package, so the final checks compare `pkcs11.txt`.
- [F227](findings/F227.md) — M8 acceptance 9, the documents: `ListKeys` asks polkit nothing and leaves no entry, from the Flatpak too; the documents and the spec said otherwise.
- [F228](findings/F228.md) — polkit message: details work for the owner (polkit 125–128); unescaped, so the set bars `< > & $`; bound 64, U+200B every 20; batch max 8.
- [F233](findings/F233.md) — under `ProtectProc=invisible` the service cannot read another user's `/proc/<pid>/comm`: every native caller shows as "An unknown program"; polkitd asks the agent registered for the requesting process.
