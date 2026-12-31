# Manual acceptance steps (M01 acceptance 11 to 13, M2 acceptance 12 to 15, M3 acceptance 14 to 16, M4 acceptance 13 to 15, M7 acceptance 20 to 22, M9 acceptance 14 to 17)

This page has four parts. Sections 1 to 9 are the M01 steps. A person follows them in a graphical Debian 13 or
Ubuntu 26.04 session. They cover the M01 SPEC.md acceptance 11 (rFirma), 12 (LibreOffice) and 13 (the
`journalctl` query). Sections 10 to 15 are the M2 steps for `fedora44`, `bazzite`, `omarchy` and
`ubuntu2404` (the M2 acceptance 12 to 15; the `ubuntu2404` part, section 14, no longer applies: the system is not supported); start at section 10. Sections 16 to 19 are the M3 steps (the M3
acceptance 14 to 16: the client API by hand, a flatpak, Firefox and LibreOffice with a second account); start at
section 16. Sections 20 to 23 are the M4 steps (the M4 acceptance 13 to 15: a hardware TPM, a VM without a TPM and a copy of
the state directory); start at section 20. Section 25 is the M6 step (acceptance 19: the Firefox snap on an Ubuntu 26.04 desktop). Sections 26 to 29 are the M7 steps (acceptance 22: from the package to a signature with a finger and back; acceptance 20 and 21: the reviews of the documents and of the help; and the form to return). Nothing here is automated. Commands that were run while writing this page (openssl, `certutil`, `modutil`, the
`custodio import` flags) say so; everything else is marked **unverified**: adjust it to your NSS,
LibreOffice and rFirma version and write down what you changed.

Write each observation in the tables as you go. Section 9 is the form to return.

## 1. Prerequisites and test material

- A graphical session (GNOME or similar) with a polkit authentication agent running. The dialog
  must appear when a signature is requested; if none appears, stop and note it.
- Two accounts: the person who signs, and an administrator who reads the journal (section 7).
- Packages: `opensc` (`pkcs11-tool`), `libnss3-tools` (`modutil`, `certutil`), `libreoffice-writer`
  and `libreoffice-gnome` or the equivalent for your desktop, `openssl`.
- Record the versions (section 9): OS release, polkit (`pkaction --version`), LibreOffice
  (`soffice --version`), the rFirma build (section 4) and the `.deb` file name.

### Test CA and keys

The commands were run when this page was written; they produce a test CA, an RSA 2048 and a P-256
key, and one `.p12` for each. The certificates are signed by the CA (not self-signed) and carry
`keyUsage=digitalSignature,nonRepudiation`. The `pkcs12 -export` options are those of
`e2e/guest.sh`. `test-password` is a throwaway; `custodio import` asks for it on the terminal.

```sh
mkdir -p ~/custodio-acceptance && cd ~/custodio-acceptance
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ca.key
openssl req -new -x509 -key ca.key -subj "/CN=Custodio test CA" -days 30 \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -out ca.crt
printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,nonRepudiation\n' > leaf.ext
for kind in rsa2048 p256; do
  case $kind in
    rsa2048) genopt=(-algorithm RSA -pkeyopt rsa_keygen_bits:2048) ;;
    p256)    genopt=(-algorithm EC -pkeyopt ec_paramgen_curve:P-256) ;;
  esac
  openssl genpkey "${genopt[@]}" -out $kind.key
  openssl req -new -key $kind.key -subj "/CN=Custodio test $kind" -out $kind.csr
  openssl x509 -req -in $kind.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 30 \
    -extfile leaf.ext -out $kind.crt
  openssl verify -CAfile ca.crt $kind.crt
  openssl pkcs12 -export -inkey $kind.key -in $kind.crt -name $kind \
    -passout pass:test-password -out $kind.p12
done
```

Expected: `rsa2048.crt: OK` and `p256.crt: OK`, and the files `rsa2048.p12` and `p256.p12`.

### Trusting the test CA

Without this, LibreOffice and rFirma report the signatures as not valid. For LibreOffice, trust
the CA in the NSS database it uses (found in section 6; command checked here against a temporary
database):

```sh
certutil -A -d sql:<nssdb dir> -n "Custodio test CA" -t "C,C,C" -i ca.crt
certutil -L -d sql:<nssdb dir>
```

Expected: the CA is listed with trust `C,C,C`. LibreOffice checks the signer as S/MIME (the
middle flag); with `C,,` it reports the signature as not valid. How rFirma trusts a CA (its own store or the
system's) is **unverified**; use what the rFirma documentation says and record it.

## 2. Install the .deb

`just package` writes `target/packages/custodio_0.1.0-1_amd64.deb` (the name is `custodio_<version>-1_<arch>.deb`).
Copy the file the maintainers gave you, or the one built from the milestone commit, and run (unverified here,
there is no graphical session in the build environment):

```sh
sudo apt install ./custodio_0.1.0-1_amd64.deb      # or: sudo dpkg -i custodio_0.1.0-1_amd64.deb
```

Check:

```sh
ls /usr/lib/custodio/libcustodio_pkcs11.so /usr/share/p11-kit/modules/custodio.module
pkaction --action-id com.rfirma.custodio.sign       # the polkit action is installed
systemctl status custodio.service                   # starts on first use (D-Bus activation); may be inactive
```

Expected: the files exist and `pkaction` prints the action. Note any error.

## 3. Import the keys

As the person who signs, in a terminal (the password is asked on the terminal, never as an
argument; the flags equal the usage text of the command: `custodio import [--id <key id>] <file.p12>`):

```sh
custodio import --id rsa2048 rsa2048.p12
custodio import --id p256 p256.p12
pkcs11-tool --module /usr/lib/custodio/libcustodio_pkcs11.so --list-objects
```

Expected: the import asks for the password (`test-password`) and succeeds; the listing shows
a certificate and a key for `rsa2048` and for `p256`. Running `--list-objects` against the installed
module is unverified here. If a polkit dialog appears for a listing, write it down.

## 4. The rFirma build

Acceptance 11 needs a build of rFirma without the two workarounds of the M0 run
(`docs/findings/M01-acceptance.md`):

1. a fallback from `CKM_SHA256_RSA_PKCS` to raw `CKM_RSA_PKCS` over a `DigestInfo` (Custodio offers
   only raw mechanisms for RSA);
2. skipping `C_Login` when the token lacks `CKF_LOGIN_REQUIRED` (Custodio's `C_Login` returns
   `CKR_FUNCTION_NOT_SUPPORTED`).

The rFirma maintainers must provide the build (SPEC open question "Which rFirma build"): either
a release from before the workarounds or a build with them reverted. To confirm the build lacks
them (unverified): ask the maintainers for the commit, or check that it is a release tag older
than the workarounds. A build that works only after one of the two would show up as a failure
in section 5; write the error text.

Record: release or workarounds reverted; version or commit: ______________________

## 5. rFirma run

Open rFirma, select the Custodio module (how: **unverified**, the menu path depends on the build),
and for each key sign a document.

| # | Key | Step | Expected | Result (pass/fail, notes) |
|---|---|---|---|---|
| 1 | RSA 2048 (`rsa2048`) | Certificate listed | the certificate appears in rFirma | |
| 2 | RSA 2048 | Sign, approve | polkit dialog seen, signature made | |
| 3 | RSA 2048 | Sign again, approve | polkit dialog again, signature made | |
| 4 | RSA 2048 | Sign, cancel the dialog | signature fails | |
| 5 | P-256 (`p256`) | Certificate listed | the certificate appears in rFirma | |
| 6 | P-256 | Sign, approve | polkit dialog seen, signature made | |
| 7 | P-256 | Sign again, approve | polkit dialog again, signature made | |
| 8 | P-256 | Sign, cancel the dialog | signature fails | |

While each signature is open, run `pgrep -a rfirma` (unverified: the process name may differ) and
write down the pid and the time of day for section 7. Also write down any PIN or password dialog.

## 6. LibreOffice run

### Register the module in the NSS database LibreOffice uses

Find the database (unverified: depends on the LibreOffice version). Candidates are the profile's
`cert9.db` (for example `~/.config/libreoffice/4/user/`) and the shared `~/.pki/nssdb`. In
LibreOffice, Tools > Options > Security > Certificate shows which directory it uses (**unverified**
menu path). Then, with LibreOffice closed:

```sh
modutil -dbdir sql:<nssdb dir> -add custodio -libfile /usr/lib/custodio/libcustodio_pkcs11.so
modutil -dbdir sql:<nssdb dir> -list
```

The library path equals the one in `/usr/share/p11-kit/modules/custodio.module`. Expected: `-list`
shows a module `custodio`. The two commands were run against a temporary database and the release build of the library when the page
was written (without `-force`, `modutil` asks for confirmation: answer `y`; with `-force` it does not). Trust the CA in this database (section 1).

### Sign ODF documents

For each key: create a Writer document, save it as ODF (`.odt`), then File > Digital Signatures >
Sign Document (**unverified** menu path), choose the certificate of that key, and sign. Save,
close LibreOffice, and reopen the document. Check the signature status.

| # | Key | Step | Expected | Result (pass/fail, notes) |
|---|---|---|---|---|
| 1 | RSA 2048 | Certificate offered in the signing dialog | the certificate of `rsa2048` is listed | |
| 2 | RSA 2048 | Sign, approve | polkit dialog seen, signature made | |
| 3 | RSA 2048 | Save, close, reopen | signature shown as valid | |
| 4 | RSA 2048 | Sign, cancel the dialog | signing fails, no signature added | |
| 5 | P-256 | Certificate offered in the signing dialog | the certificate of `p256` is listed | |
| 6 | P-256 | Sign, approve | polkit dialog seen, signature made | |
| 7 | P-256 | Save, close, reopen | signature shown as valid | |
| 8 | P-256 | Sign, cancel the dialog | signing fails, no signature added | |

Write down the pid of the LibreOffice process during each signature (`pgrep -a soffice`; it may
be `soffice.bin`) and the time.

## 7. Journal comparison

After sections 5 and 6, an administrator runs the query from `docs/audit.md` ("Queries"), with
the window set around the run (replace the two times):

```sh
journalctl _SYSTEMD_UNIT=custodio.service _UID=$(id -u custodio) MESSAGE_ID=29c3d30e6c4242406c6db3f120d36401 \
  --since "YYYY-MM-DD HH:MM" --until "YYYY-MM-DD HH:MM" -o verbose
```

`-o verbose` shows the fields `CUSTODIO_UID`, `CUSTODIO_PID`, `CUSTODIO_KEY_ID`,
`CUSTODIO_OUTCOME` (verified in the F35 run). By key, add `CUSTODIO_KEY_ID=rsa2048`.

Fill in one row per step of sections 5 and 6, and one per journal entry found:

| Step taken (section, #) | Time | Client | Key | Approved / cancelled | Entry found: uid | pid | key | outcome |
|---|---|---|---|---|---|---|---|---|
| | | | | | | | | |

Rule: one entry per signature and per cancellation, none extra, none missing. A signature the
person approved has outcome `signed`; a cancelled one has `denied` (`docs/audit.md`, "Outcomes").
The uid is the person's (`id -u`), the pid is the one from `pgrep`, the key is `rsa2048` or
`p256`. List every mismatch, extra entry and missing entry.

## 8. What to record for the open questions

Write the answers in the blanks; they settle the SPEC open questions.

### PIN dialog in LibreOffice

Did any PIN or password dialog appear, other than the polkit dialog? When (opening the signing
dialog, listing certificates, signing), with what text, and did it accept an empty input?

Answer: ______________________

### LibreOffice with ECDSA

Did LibreOffice sign with the P-256 key? Error text if not; was the signature valid after
reopening? If it did not sign, repeat with a software NSS token holding the same key (import
`p256.p12` into a temporary NSS database with `pk12util -d sql:<dir> -i p256.p12` and sign with
that, **unverified**) to tell a Custodio fault from a LibreOffice one.

Answer: ______________________

### Repeated login and session state

Did any client (rFirma, LibreOffice, `pkcs11-tool`) call `C_Login` twice in a session, and what
happened: did it prompt, fail, or continue? A trace helps: `pkcs11-spy` from `opensc`, via
`PKCS11SPY=/usr/lib/custodio/libcustodio_pkcs11.so` and the spy library as the module (unverified).
Note whether the spy log shows `C_GetSessionInfo` and what state it reported. This run records only what clients do with today's
behaviour; trying `CKR_USER_ALREADY_LOGGED_IN` needs another build and is out of scope. Also
write down whether any client sent `CKU_SO` (visible in the trace).

Answer: ______________________

## 9. Result form

Versions: OS ________ polkit ________ LibreOffice ________ rFirma build ________ .deb ________

| Acceptance | Pass / fail / not run | Notes (reference table rows) |
|---|---|---|
| 11 rFirma, RSA 2048 and P-256 | | |
| 12 LibreOffice, RSA 2048 and P-256 | | |
| 13 journal entries match | | |

Report the filled form, the tables of sections 5 to 7 and the answers of section 8 to the
milestone approver (issue or pull request on the repository). Do not paste key files or
passwords.

## 10. What every run records (M2)

Each M2 run (sections 11 to 14) starts by recording, in the form of section 15, these five items.
The commands are standard tools and **unverified** here: there is no such machine in the build
environment.

| Item | Command |
|---|---|
| OS release | `cat /etc/os-release` (`PRETTY_NAME`, `VERSION_ID`) |
| kernel | `uname -r` |
| bus daemon and version | `busctl status \| head -n 3`, then `dbus-broker --version` or `dbus-daemon --version` (whichever runs) |
| polkit version | `pkaction --version` |
| package file names | the exact file names given to the installer, for example `ls -l custodio*` in the directory used |

Install commands are those of `docs/install.md`, which also explains each message. Packages come from
the maintainers or from `just package` (`target/packages/`); do not rebuild them on the machine.
Test material (CA, `rsa2048.p12`, `p256.p12`) is made as in section 1; import with
`custodio import --id rsa2048 rsa2048.p12` (the password, `test-password`, is asked on the terminal).
Write down the time of day of every signature and cancellation: the audit comparison uses it.

## 11. fedora44, SELinux enforcing (acceptance 12)

Record first (section 10):

```sh
cat /etc/os-release; uname -r; dbus-broker --version; pkaction --version; ls -l custodio*
```

Write the package file names. Fedora's own Firefox (`dnf install firefox` if missing), not a Flatpak
or a download from Mozilla, and its NSS tools (`dnf install nss-tools`).

1. SELinux first, before installing anything. `getenforce` must print `Enforcing`. If not, stop and
   note it: the run does not count. The second command prints the start of the audit window (date and
   time, as `ausearch` reads them); write it down.

   ```sh
   getenforce
   LC_ALL=C date '+%x %T'
   ```
2. Install the `.rpm` (command from `docs/install.md`):

   ```sh
   sudo dnf install ./custodio-0.1.0-1.x86_64.rpm
   ```
3. Import both keys (section 3 of this page, `custodio import`).
4. Firefox lists the certificate without manual registration. Open Firefox; do not run `modutil` and do
   not add the module in Settings > Privacy & Security > Security Devices. Look in
   Settings > Privacy & Security > Certificates > View Certificates > Your Certificates for
   `Custodio test rsa2048` and `Custodio test p256` (**unverified** menu path). If they appear only after
   manual registration, that is a failure of acceptance 12: write the steps you needed in the notes, and do
   not count the run as passed.
5. TLS client authentication: visit a site that asks for a client certificate (a local
   `openssl s_server -Verify 1 -CAfile ca.crt -www` with a server certificate signed by the same CA is
   enough; **unverified**), pick the certificate and check that the page loads.
6. Each signature shows the polkit dialog: repeat step 5 twice for each key, approving; the dialog must
   appear each time. Then repeat once and cancel the dialog: the connection must fail.
7. SELinux denials over the whole run, from the start of step 1 (replace `MM/DD/YY HH:MM:SS` with
   what it printed; checked in the F54 run). `--input-logs` makes `ausearch` read the log even when
   its input is not a terminal (over `ssh`); without it, it reads nothing and prints `<no matches>`. The
   first command must find the polkit authentications of step 6; if it finds none, the query is wrong.

   ```sh
   sudo LC_ALL=C ausearch -m USER_AUTH --input-logs --start MM/DD/YY HH:MM:SS | grep -c USER_AUTH
   sudo LC_ALL=C ausearch -m AVC,USER_AVC --input-logs --start MM/DD/YY HH:MM:SS | grep -Ei 'custodio|polkit|libcustodio_pkcs11'
   sudo LC_ALL=C ausearch -m AVC,USER_AVC --input-logs --start MM/DD/YY HH:MM:SS | grep -c AVC
   ```

   Expected: no line names the service (`custodio`), polkit or the module (`libcustodio_pkcs11`) during import, signing and denial. Any AVC at all: copy it into the notes, with the step it happened in.
   **Fingerprint override label (F199).** The container group cannot show this: its kernel has no SELinux, so it reports "SELinux not enforcing here". On this host
   (`getenforce` prints `Enforcing`, `fprintd` and `fprintd-pam` installed, no `/etc/pam.d/polkit-1`):

   ```sh
   sudo custodio setup fingerprint enable
   ls -Z /etc/pam.d/polkit-1; matchpathcon -n /etc/pam.d/polkit-1; sudo restorecon -n -v /etc/pam.d/polkit-1
   sudo custodio setup fingerprint disable
   ```

   Expected: the two labels are equal, `restorecon -n -v` prints nothing, and `disable` leaves no `/etc/pam.d/polkit-1`. A different label or any output of `restorecon` is a failure of acceptance 17.
8. The audit comparison, the base query of `docs/audit.md` ("Queries") with the window of the run:

   ```sh
   journalctl _SYSTEMD_UNIT=custodio.service _UID=$(id -u custodio) MESSAGE_ID=29c3d30e6c4242406c6db3f120d36401 \
     --since "YYYY-MM-DD HH:MM" --until "YYYY-MM-DD HH:MM" -o verbose
   ```

   Expected: one entry per signature and per cancellation, none extra, none missing; approved ones have
   outcome `signed`. The cancellations alone: the same query with `CUSTODIO_OUTCOME=denied` in place of
   `MESSAGE_ID=...`. Use the table of section 7.

### F61 fedora44: old-path .rpm upgrade, labels

Proves that the service starts from `/usr/libexec/custodio/custodiod` in `unconfined_service_t`, and that key files written by the old
package under `init_t` get the label `var_lib_t` back (F61). Needs the two packages of the milestone commit: the old-path fixture
(`scripts/package-oldpath.sh` writes it to `target/packages-oldpath/`: the current .rpm with the daemon at `/usr/lib/custodio/custodiod`) and the
newer package (`target/packages-next/`, which `just e2e` builds). Copy both to the machine (the old-path fixture has the name of package N, `custodio-0.1.0-1.x86_64.rpm`; the newer one is `custodio-0.1.1-1.x86_64.rpm`). Commands copied from `docs/install.md` and the e2e scripts
are checked; the `ls -Z`, `ps -eZ` and `matchpathcon` lines are **unverified** until this run.

1. Remove any custodio package (`sudo dnf remove custodio`, and `sudo rm -rf /var/lib/private/custodio` on this test machine only), then install the old-path package and import a key:

   ```sh
   sudo dnf install ./custodio-0.1.0-1.x86_64.rpm
   custodio import --id rsa2048 rsa2048.p12
   ps -eZ | grep custodiod
   ls -Z /var/lib/private/custodio
   ```

   Expected: `ps -eZ` shows `system_u:system_r:init_t` for `custodiod` (the old path is `lib_t`), and the key file under
   `/var/lib/private/custodio` has `init_var_lib_t`. Copy both outputs. If you see anything else, stop: the run does not show the problem F61 fixes.
2. Upgrade to the newer package:

   ```sh
   sudo dnf upgrade ./custodio-0.1.1-1.x86_64.rpm
   ls /usr/libexec/custodio/custodiod; ls /usr/lib/custodio/custodiod
   systemctl status custodio --no-pager | grep -E 'Main PID|Active'
   ps -eZ | grep custodiod
   ```

   Expected: the first `ls` finds the file, the second says `No such file or directory`; the service is active with a new main PID; `ps -eZ` shows
   `system_u:system_r:unconfined_service_t`. `ls -Z /var/lib/private/custodio` already shows `var_lib_t`: systemd's rpm file trigger runs `systemd-tmpfiles --create` at the end of the transaction (F62).
3. Restore the labels and check them. The tmpfiles line runs at every boot; to see its effect at once, and to check that nothing but the label changes:

   ```sh
   stat -c '%a %u:%g %s %n' /var/lib/private/custodio /var/lib/private/custodio/*
   sudo systemd-tmpfiles --create /usr/lib/tmpfiles.d/custodio.conf
   stat -c '%a %u:%g %s %n' /var/lib/private/custodio /var/lib/private/custodio/*
   ls -Z /var/lib/private/custodio
   matchpathcon /var/lib/private/custodio
   ```

   Expected: the two `stat` outputs are equal (mode, owner, size); `ls -Z` shows `var_lib_t` (what `matchpathcon` prints as the default); the key listing
   still works (`pkcs11-tool --module /usr/lib/custodio/libcustodio_pkcs11.so --list-objects`). The `stat` and `ls -Z` lines need root (`/var/lib/private` is `0700 root`;
   run them under `sudo sh -c '…'` so the glob expands as root). dnf's file trigger already restored the label, so the boot path is shown on bazzite (next section).
4. Sign with the dialog and cancel it (acceptance 12, steps 5 and 6 of the section above): the dialog appears, approving signs, cancelling fails.
5. Record in `docs/findings/F61.md`: the date, the machine, and for each command above its result with the lines that show it.

## 12. bazzite, the .rpm layered (acceptance 13)

Record first (section 10): `cat /etc/os-release; uname -r; dbus-broker --version; pkaction --version; rpm-ostree status`, and the
package file names of the old and the newer package. Do everything on the host, in a terminal of the
desktop session; do not use a toolbox or distrobox: a signature from inside a toolbox does not count.

1. `getenforce` prints `Enforcing`; write down what `LC_ALL=C date '+%x %T'` prints, the start of the audit
   window (section 11 step 1). Layer the package (`docs/install.md`, rpm-ostree) and reboot into the new deployment:

   ```sh
   getenforce
   LC_ALL=C date '+%x %T'
   sudo rpm-ostree install ./custodio-0.1.0-1.x86_64.rpm
   sudo systemctl reboot
   ```
2. After the reboot, `rpm-ostree status` shows `custodio` as a layered package in the booted deployment. Import both keys.
3. A signature through the module from the host: use the client of your choice (Firefox as in section 11 step 5, or
   `pkcs11-tool --module /usr/lib/custodio/libcustodio_pkcs11.so --sign` with the `rsa2048` key, **unverified**).
   The polkit dialog must appear. Then cancel one: the signature must fail.
4. Replace the layered package with a newer version (**unverified**: it needs a newer `.rpm`, for example
   `custodio-0.1.1-1.x86_64.rpm`) and reboot:

   ```sh
   sudo rpm-ostree uninstall custodio --install ./custodio-0.1.1-1.x86_64.rpm
   sudo systemctl reboot
   ```

   After the reboot, the same keys (`custodio import` again is not allowed) sign: repeat step 3 with the polkit dialog.
5. OS update: `sudo rpm-ostree upgrade`, then `sudo systemctl reboot`. After the reboot, the same keys
   sign again, with the dialog, and a cancel fails. If the upgrade offers nothing, write that and use `rpm-ostree rebase` to another image
   (**unverified**) or mark this step not run.
6. No SELinux denial involves the service, after each reboot and at the end. The flags are those of section 11
   step 7 (checked on Fedora 44, not on bazzite); `MM/DD/YY HH:MM:SS` is what step 1 printed, so the window covers
   the reboots even across midnight. The first command must find authentications (the desktop login after each
   reboot, the polkit dialogs); if it finds none, the query is wrong:

   ```sh
   sudo LC_ALL=C ausearch -m USER_AUTH --input-logs --start MM/DD/YY HH:MM:SS | grep -c USER_AUTH
   sudo LC_ALL=C ausearch -m AVC,USER_AVC --input-logs --start MM/DD/YY HH:MM:SS | grep -Ei 'custodio|polkit|libcustodio_pkcs11'
   ```

   Expected: no line from the second command. Run both after each reboot and at the end, and record the output of each.

### F61 bazzite: old-path .rpm layered with rpm-ostree, labels

The same proof on the image-based system, where `%post` runs in a build root and no scriptlet touches `/var` at deploy time, so only the tmpfiles line
(`/usr/lib/tmpfiles.d/custodio.conf`, run by the boot) can restore the label. Do everything on the host (no toolbox). Commands are **unverified** until this run
(`rpm-ostree install` of a local file and the replace step are the ones section 12 already marks as such).

1. Layer the old-path package and reboot; import a key; look at the domain and the label:

   ```sh
   sudo rpm-ostree install ./custodio-0.1.0-1.x86_64.rpm
   systemctl reboot
   custodio import --id rsa2048 rsa2048.p12
   ps -eZ | grep custodiod
   ls -Z /var/lib/private/custodio
   ```

   Expected: `init_t` and `init_var_lib_t`, as on fedora44 (copy both outputs).
2. Replace it with the newer package, reboot, and check:

   ```sh
   rpm-ostree uninstall custodio --install ./custodio-0.1.1-1.x86_64.rpm
   systemctl reboot
   ls /usr/libexec/custodio/custodiod
   ps -eZ | grep custodiod
   ls -Z /var/lib/private/custodio
   stat -c '%a %u:%g %s %n' /var/lib/private/custodio /var/lib/private/custodio/*
   ```

   Expected: the file exists; `unconfined_service_t`; **after the reboot** `var_lib_t` for the key files (the boot ran `systemd-tmpfiles-setup`), with the same
   mode, owner and size as before the upgrade (take the `stat` line before step 2 too and compare).
3. The same keys still list and sign with the dialog, and a cancel fails (acceptance 12; sections 11 and 12 above): sign twice with the dialog open each time, cancel once.
4. Record in `docs/findings/F61.md`: the date, the machine, and for each command above its result with the lines that show it.

## 13. omarchy (acceptance 14)

Record first (section 10): `cat /etc/os-release; uname -r; dbus-broker --version; pkaction --version; ls -l custodio*`, and the
package file names. A polkit dialog is expected for every signature.

1. Install (command from `docs/install.md`):

   ```sh
   sudo pacman -U custodio-0.1.0-1-x86_64.pkg.tar.zst
   ```
2. Check the polkit agent: Omarchy's Quickshell agent, not polkit-gnome. `pgrep -a quickshell` shows it
   (`quickshell -n -p /usr/share/omarchy/shell` on Omarchy 4.0.6, checked in the F56 run) and `pgrep -a polkit-gnome` shows nothing.
   Write down what runs.
3. Import both keys. Sign with Firefox (section 11 step 5): the Quickshell dialog appears for each signature, a second signature asks again,
   and a cancel makes it fail. Fill the table:

   | # | Key | Step | Expected | Result |
   |---|---|---|---|---|
   | 1 | `rsa2048` | Sign, approve | dialog seen, signature made | |
   | 2 | `rsa2048` | Sign again, approve | dialog again | |
   | 3 | `rsa2048` | Sign, cancel | signature fails | |
4. Firefox lists the certificate and does TLS client authentication (section 11 steps 4 and 5).
5. Manual registration needed: yes / no. If yes, how (the exact steps, for example the module added in Settings >
   Privacy & Security > Security Devices, or `modutil`)? ______________________
   The milestone approver settles the open question from this answer; do not decide it in the notes.

## 14. ubuntu2404 (acceptance 15): no longer applicable

Ubuntu 24.04 (`ubuntu2404`) is no longer a supported system: it has systemd 255, and every package requires systemd 257
or later, so the package manager refuses the installation before the bus is looked at (see "Supported systems" in
`docs/install.md`). The steps of this section (the refusal, the switch to `dbus-broker`, and signing after it) are not
followed any more; they stay in the git history of this page. Leave the row of the result form for `ubuntu2404` as "not run".

## 15. M2 result form

One copy per machine.

Machine ________ OS release ________ kernel ________ bus daemon and version ________ polkit version ________
package file names ________

| Acceptance | Pass / fail / not run | Notes |
|---|---|---|
| 12 fedora44 (SELinux, Firefox, journal) | | |
| 13 bazzite (layering, replace, OS update) | | |
| 14 omarchy (Quickshell, Firefox) | | |
| 15 ubuntu2404 (no longer applicable: systemd 255 is refused by the package manager) | not run | |

Report the filled forms to the milestone approver as in section 9. Do not paste key files or passwords.

## 16. M3 acceptance 14: the client API by hand

A person detects the service, imports a key, lists it, replaces its certificate, signs and deletes it with
`busctl`, following only `docs/api.md`: if a step needs anything that page does not say, write that down as a
failure of acceptance 14. `docs/api.md` gives `busctl` commands only, so there is no `gdbus` variant here. Run the
steps as the one user who signs, in a graphical session with a polkit agent. See each dialog and each error and write
it into the table below. Commands that were not run while writing this page are **unverified**.

Make the files first: the six `openssl` commands of the first block of "Examples" in `docs/api.md` give `demo.p12`
(password `secret`), `renewed.der` (a second certificate for the same key) and `other.der` (a certificate for
another key). Then the `<DER>` argument forms of the commands below are the ones of that page.

1. Detect. Follow the five steps of the "Detection" part of `docs/api.md` in order and write down the result of each.
   With the service running, step 2 is:

   ```sh
   busctl --system call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus NameHasOwner s com.rfirma.Custodio1
   ```

   Expected: `b true`. If it is `false`, do the other steps of "Detection" and write down what they print.
2. List with nothing imported. Dialog: none (`ListKeys` asks polkit nothing). Expected `a(sssay) 0`.

   ```sh
   busctl --system call com.rfirma.Custodio1 /com/rfirma/Custodio1 com.rfirma.Custodio1 ListKeys
   ```
3. Import, and refuse the dialog. Dialog: `com.rfirma.custodio.import-certificate`; press Cancel. Expected error
   `PolkitDenied` (`Call failed: not authorized`). Nothing is imported.

   ```sh
   busctl --system call com.rfirma.Custodio1 /com/rfirma/Custodio1 com.rfirma.Custodio1 ImportP12 says demo $(wc -c < demo.p12) $(od -An -v -tu1 demo.p12) secret
   ```
4. Import with a wrong password: the same command with `wrong` instead of `secret`. Dialog:
   `com.rfirma.custodio.import-certificate`; approve it. Expected error `WrongPasswordOrBadP12`; it is only reported
   after the approval.
5. Import with a bad id: the same command with `'bad id'` instead of `demo`. Dialog: none, the call fails before
   polkit is asked. Expected error `InvalidArgs`.
6. Import, and approve. Dialog: `com.rfirma.custodio.import-certificate`. Expected `s "ecdsa-p256"`. This is the
   command of step 3.
7. Import again with the same id (the command of step 3). Dialog: none. Expected error `KeyIdTaken`.
8. List again (the command of step 2). Expected one key, `demo`, `ecdsa-p256`, with its certificate.
9. Replace the certificate with the certificate of another key, approving the dialog. Dialog:
   `com.rfirma.custodio.replace-certificate`. Expected error `CertificateMismatch`.

   ```sh
   busctl --system call com.rfirma.Custodio1 /com/rfirma/Custodio1 com.rfirma.Custodio1 ReplaceCertificate say demo $(wc -c < other.der) $(od -An -v -tu1 other.der)
   ```
10. Replace the certificate with the right one (`renewed.der` in place of `other.der`), approving the dialog.
    Dialog: `com.rfirma.custodio.replace-certificate`. Expected: no output. List again: the certificate is the new one.
11. Sign, and approve. Dialog: `com.rfirma.custodio.sign`. Expected `ay 64` and 64 bytes. Sign a second time: the
    dialog shows again (nothing is cached).

    ```sh
    digest=$(head -c 32 /dev/zero | od -An -v -tu1)
    busctl --system call com.rfirma.Custodio1 /com/rfirma/Custodio1 com.rfirma.Custodio1 Sign suuuay demo 4161 0 0 32 $digest
    ```
12. Sign with an id you do not have: the command of step 11 with `nobody` instead of `demo`. Dialog: none. Expected
    error `NoSuchKey` (the full name is `com.rfirma.Custodio1.Error.NoSuchKey`).
13. Delete, and refuse the dialog. Dialog: `com.rfirma.custodio.delete-certificate`; press Cancel. Expected error
    `PolkitDenied`; the key is still listed.

    ```sh
    busctl --system call com.rfirma.Custodio1 /com/rfirma/Custodio1 com.rfirma.Custodio1 DeleteKey s demo
    ```
14. Delete, and approve (the command of step 13). Dialog: `com.rfirma.custodio.delete-certificate`. Expected: no
    output; the list (step 2) is empty again.
15. `AuthorizationUnavailable`: not reproduced manually, because it needs polkit to be stopped or unreachable, which
    cannot be done safely on a person's session; the automated tests of the polkit failure cases prove it.

| # (step) | Dialog seen (action) | Error or result seen | Expected | Result (pass/fail, notes) |
|---|---|---|---|---|
| 1 | none | | `b true` | |
| 2 | none | | `a(sssay) 0` | |
| 3 | import-certificate, cancelled | | `PolkitDenied` | |
| 4 | import-certificate, approved | | `WrongPasswordOrBadP12` | |
| 5 | none | | `InvalidArgs` | |
| 6 | import-certificate, approved | | `s "ecdsa-p256"` | |
| 7 | none | | `KeyIdTaken` | |
| 8 | none | | one key listed | |
| 9 | replace-certificate, approved | | `CertificateMismatch` | |
| 10 | replace-certificate, approved | | no output, new certificate | |
| 11 | sign, approved (twice) | | `ay 64`, dialog both times | |
| 12 | none | | `NoSuchKey` | |
| 13 | delete-certificate, cancelled | | `PolkitDenied`, key kept | |
| 14 | delete-certificate, approved | | no output, list empty | |

## 17. M3 acceptance 15: a flatpak calls Custodio

A test application in a flatpak calls Custodio. The manifest the repository ships is
`packaging/flatpak/com.rfirma.CustodioTest.json`; its app-id is `com.rfirma.CustodioTest` and its only extra permission is
`--system-talk-name=com.rfirma.Custodio1` (the permission "From a flatpak" in `docs/api.md` names). The runtime
has no `busctl`, so the application and the steps here use `gdbus`, as "From a flatpak" in `docs/api.md` shows.

Prepare: install `flatpak` and `flatpak-builder` (distribution packages of those names on Fedora), the runtimes from
flathub, and import the key `p256` on the host as in section 3 (`custodio import`).

```sh
flatpak remote-add --user --if-not-exists flathub https://dl.flathub.org/repo/flathub.flatpakrepo
flatpak install --user flathub org.freedesktop.Platform//25.08 org.freedesktop.Sdk//25.08
flatpak-builder --user --install --force-clean build-dir packaging/flatpak/com.rfirma.CustodioTest.json
flatpak run com.rfirma.CustodioTest
flatpak run --command=sh com.rfirma.CustodioTest
```

If `flatpak-builder` stops with `Failure spawning rofiles-fuse` (seen on fedora44), run it again with
`--disable-rofiles-fuse`, after removing `.flatpak-builder` (`fusermount3 -u` any mount left in it), and write that down.

1. Detection. The first command runs the detection steps of the "Detection" part of `docs/api.md` from inside the
   sandbox (the application prints the result of `NameHasOwner` and `ListActivatableNames`). Expected: `(true,)` and
   the name listed, as on the host. Write down the output. A `(false,)` and `not listed` mean the permission is not
   in effect ("From a flatpak" in `docs/api.md`).
2. In the shell of the third command, sign:

   ```sh
   digest="[$(printf 'byte 0x00, %.0s' $(seq 31))byte 0x00]"
   gdbus call --system --dest com.rfirma.Custodio1 --object-path /com/rfirma/Custodio1 --method com.rfirma.Custodio1.Sign p256 4161 0 0 "$digest"
   ```
3. The polkit dialog shows for the action `com.rfirma.custodio.sign`. Write down what it shows, approve it, and
   write down the result (`([byte 0x…, …],)` with 64 bytes).
4. Only after the dialog, an administrator reads the journal. The base query of `docs/audit.md`:

   ```sh
   journalctl _SYSTEMD_UNIT=custodio.service _UID=$(id -u custodio) MESSAGE_ID=29c3d30e6c4242406c6db3f120d36401
   ```

   Find the entry of the signature (add `-o verbose` to see the fields). Expected: `CUSTODIO_APP_ID=com.rfirma.CustodioTest`
   with `CUSTODIO_APP_ID_STATE=read`, and `CUSTODIO_UID` equal to `id -u` of the person who ran the sandbox. The
   `CUSTODIO_PID` is the pid of the `xdg-dbus-proxy`, not of the application (`docs/audit.md`, "Flatpak app-id"); do not
   compare it with the application. By app-id: add `CUSTODIO_APP_ID=com.rfirma.CustodioTest` to the query.

If `CUSTODIO_APP_ID_STATE` is `undetermined` or `none`, or the app-id is another, that is a failure of acceptance 15:
write down the whole entry (without key material).

| # | Step | Expected | Seen | Result (pass/fail, notes) |
|---|---|---|---|---|
| 1 | Detection inside the flatpak | `(true,)`, name listed | | |
| 2 | Sign: dialog action | `com.rfirma.custodio.sign` | | |
| 3 | Sign: result | 64 bytes | | |
| 4 | Journal: app-id | `com.rfirma.CustodioTest`, state `read` | | |
| 5 | Journal: uid | `id -u` of the person | | |
| 6 | Journal: pid | the proxy's, not the application's | | |

## 18. M3 acceptance 16: Firefox, LibreOffice and a second account

Firefox and LibreOffice still sign with a key that the person imported through the M3 service.

1. Import a key as in section 3 (`custodio import`), if it is not still there.
2. Firefox: follow the Firefox steps of `## 11. fedora44, SELinux enforcing (acceptance 12)`
   (the registration and TLS client authentication). Expected: a polkit dialog, then the sign-in works. Write down the dialog.
3. LibreOffice: follow `## 6. LibreOffice run` (registration and "Sign ODF documents"). Expected: a dialog for each
   signature and a valid signature after reopening.
4. Compare the journal with `## 7. Journal comparison`: one entry per signature and per cancellation.
5. A second account on the same machine (another login, with no keys imported): log in as that account, register the
   module as in `## 6. LibreOffice run` in that account's database, and list the tokens:

   ```sh
   modutil -dbdir sql:<nssdb dir> -list
   pkcs11-tool --module /usr/lib/custodio/libcustodio_pkcs11.so --list-objects
   ```

   Expected: no token and no object for the key of the first account, and no certificate offered in Firefox or
   LibreOffice. These listings were not run against the M3 service when the page was written (**unverified**).
6. In the same account, `ListKeys` (the command of section 16, step 2):

   ```sh
   busctl --system call com.rfirma.Custodio1 /com/rfirma/Custodio1 com.rfirma.Custodio1 ListKeys
   ```

   Expected: `a(sssay) 0`, an empty list.

| # | Step | Expected | Result (pass/fail, notes) |
|---|---|---|---|
| 1 | Firefox signs, dialog seen | signature made | |
| 2 | LibreOffice signs, dialog seen | valid signature | |
| 3 | Journal comparison | none extra, none missing | |
| 4 | Second account: token listing | no token | |
| 5 | Second account: `ListKeys` | `a(sssay) 0` | |

## 19. M3 result form

One copy per machine. Machine ________ OS release ________ kernel ________ bus daemon and version ________ polkit
version ________ flatpak version ________

| Acceptance | Pass / fail / not run | Every dialog and every error seen (notes) |
|---|---|---|
| M3 14 client API by hand (section 16) | | |
| M3 15 flatpak, app-id and uid in the journal (section 17) | | |
| M3 16 Firefox, LibreOffice, second account (section 18) | | |

Report the filled forms to the milestone approver as in section 9. Do not paste key files or passwords.

## 20. M4 acceptance 13: hardware TPM

On a machine with a hardware TPM. Needs root, `tpm2-tools` and the repository (the helper script below). Write the
machine's `TPM2TOOLS_TCTI` down if it is not the default (the kernel resource manager `/dev/tpmrm0` is). The commands of
`tpm2-tools` were run while writing this page against a software TPM (`scripts/with-swtpm.sh`); the test of this page runs
them again there. Nothing on this page was run on a hardware TPM, a `fwupd`, a reboot, Firefox or LibreOffice
(**unverified**): adjust and write down what you changed.

1. Import an RSA 2048 and a P-256 `.p12` as in section 3 (`.p12` files of section 1, password asked on the terminal):

   ```sh
   custodio import --id rsa2048 rsa2048.p12
   custodio import --id p256 p256.p12
   custodio list
   ```

   Expected: each import starts with `ok` and ends its first line with the kind `tpm`, with no note under it, and
   `custodio list` shows `tpm` for both keys.

2. As root, with the repository as the current directory, check the stored record of each key (the state directory is
   `/var/lib/private/custodio`, the real directory behind `/var/lib/custodio`, see `docs/install.md`):

   ```sh
   sudo -s
   scripts/tpm-record-check.sh /var/lib/private/custodio rsa2048
   scripts/tpm-record-check.sh /var/lib/private/custodio p256
   ```

   The helper reads the stored record, loads the key under the same parent as the service, prints `tpm2_readpublic` of
   it and runs `tpm2_duplicate` under a policy session on `TPM2_CC_Duplicate`. Expected for each key: the line
   `authPolicy: empty`, the line `tpm2_duplicate: failed with TPM_RC_POLICY_FAIL (0x99D)` and `tpm-record-check: pass`
   (exit 0). Exit 1 means the check failed or a command did not work, exit 2 means bad usage or no record of kind `tpm`
   with that id. Any other error, or any exit other than 0, is a failed step: write the message down. A `tpm2_duplicate`
   that fails with another error is not "fails as expected".
3. Then, in this order, three events. Before and after each one read PCR 7:

   ```sh
   tpm2_pcrread sha256:7
   ```

   - Event 1, reboot: `sudo systemctl reboot`.
   - Event 2, upgrade to the next M4 package: the install steps of `docs/install.md` for the machine's system (section
     "Upgrading": the same command as for a first installation).
   - Event 3, a `fwupd` `dbx` update:

     ```sh
     fwupdmgr refresh
     fwupdmgr get-updates
     fwupdmgr update
     ```

     Where the update list holds no `dbx` update ("UEFI Secure Boot Forbidden Signature Database"), use the substitute
     that changes PCR 7 (it lasts until the next reboot, so it is not a lasting change of the machine):

     ```sh
     tpm2_pcrextend 7:sha256=0000000000000000000000000000000000000000000000000000000000000001
     ```

   After the `dbx` update or the substitute, PCR 7 must differ from the value read before; if it does not,
   the event proved nothing: write that down and do not tick the rows of this event. After a reboot or an upgrade a changed value is
   noted, not required.
4. After each of the three events: `custodio list` still shows both keys with the kind `tpm`, and Firefox and LibreOffice sign
   with both keys after the polkit dialog:
   - Firefox: follow the Firefox steps of `## 11. fedora44, SELinux enforcing (acceptance 12)` (the registration and TLS
     client authentication) once with `rsa2048` and once with `p256`.
   - LibreOffice: follow `## 6. LibreOffice run` ("Sign ODF documents") once with each key.

| Event | Check | Expected | Result (pass/fail, notes) |
|---|---|---|---|
| import | `custodio list`, both keys | the kind `tpm` | |
| import | helper, both keys | `authPolicy: empty`, `TPM_RC_POLICY_FAIL`, exit 0 | |
| reboot | PCR 7 before and after | both values written down | |
| reboot | `custodio list` | both keys, the kind `tpm` | |
| reboot | Firefox, both keys | dialog, then signed | |
| reboot | LibreOffice, both keys | dialog, then valid signature | |
| upgrade | PCR 7 before and after | both values written down | |
| upgrade | `custodio list` | both keys, the kind `tpm` | |
| upgrade | Firefox, both keys | dialog, then signed | |
| upgrade | LibreOffice, both keys | dialog, then valid signature | |
| dbx or substitute | PCR 7 before and after | the value differs | |
| dbx or substitute | `custodio list` | both keys, the kind `tpm` | |
| dbx or substitute | Firefox, both keys | dialog, then signed | |
| dbx or substitute | LibreOffice, both keys | dialog, then valid signature | |

## 21. M4 acceptance 14: a VM without a TPM

In a virtual machine with no TPM (`ls /dev/tpm*` finds nothing). Install as in section 2 and make a `.p12` as in section 1.
Nothing on this page was run in such a VM (**unverified**).

1. Import a key and list it:

   ```sh
   custodio import --id rsa2048 rsa2048.p12
   custodio list
   ```

2. Expected: the import prints the two lines below first, word for word (`kind_note` in `crates/custodio-cli/src/lib.rs`):

   ```text
   warn  rsa2048  rsa2048  encrypted-host
         root, and anyone with a copy of /var/lib, can use this key.
   ```

3. Expected: `custodio list` shows the key's row with the kind `encrypted-host`, and at the foot the note below
   (`WEAKER_NOTE` in `crates/custodio-cli/src/list.rs`). SPEC.md acceptance 14 asks that `custodio list` says the key is
   encrypted and weaker.

   ```text
   Note: encrypted-tpm and encrypted-host keys are files that root can use while the machine runs.
   ```

4. Reboot (`sudo systemctl reboot`), then `custodio list` again: the key is still listed with `encrypted-host`.
5. After the reboot, sign from Firefox (`## 11. fedora44, SELinux enforcing (acceptance 12)`) or from LibreOffice
   (`## 6. LibreOffice run`) with the key: a polkit dialog, then a signature.

| # | Step | Expected | Result (pass/fail, notes) |
|---|---|---|---|
| 1 | Import output | the notice of step 2, word for word | |
| 2 | `custodio list` | `encrypted-host` and the note of step 3 | |
| 3 | After the reboot: `custodio list` | the key, `encrypted-host` | |
| 4 | After the reboot: sign from Firefox or LibreOffice | dialog, then signed | |

## 22. M4 acceptance 15: a copy of the state directory

On both machines (the hardware TPM machine of section 20 and the VM without a TPM of section 21), with the `.p12` of each
imported key and its password. As root, with the repository as the current directory. The check ran for real on a
fixture state directory while writing this page; on the two machines it is **unverified**.

```sh
sudo -s
umask 077
copy=$(mktemp -d /var/tmp/custodio-copy.XXXXXX)
cp -a /var/lib/private/custodio/. "$copy"/
read -rs -p 'password of the .p12: ' pw; echo
printf '%s\n' "$pw" | scripts/check-no-plaintext.sh "$copy" rsa2048.p12
printf '%s\n' "$pw" | scripts/check-no-plaintext.sh "$copy" p256.p12
unset pw
rm -rf "$copy"
```

The usage of the check is `scripts/check-no-plaintext.sh STATE_DIR P12 < password`: the password goes on standard input and
never in an argument. Run the check for every imported `.p12` of the machine: on the VM of section 21 only the `rsa2048.p12` line, since only that key was imported there. The copy and the password must
not reach a log, a terminal recording or a file you keep; the copy is removed by the last line. Expected: exit 0 for each `.p12`.
Exit 1 means a match: the files are named on standard output, and the step failed (write the file names down, never
their content). Exit 3 means the check did not run (a wrong password, a file that is not a `.p12`): it is never a pass, run
it again. Any other exit is also a failed step.

| Machine | `.p12` | Expected | Result (pass/fail, notes) |
|---|---|---|---|
| hardware TPM | `rsa2048.p12` | exit 0 | |
| hardware TPM | `p256.p12` | exit 0 | |
| VM without a TPM | `rsa2048.p12` | exit 0 | |

## 23. M4 result form

One copy per machine. Machine ________ OS release ________ kernel ________ TPM (model, or none) ________ package versions
(before and after the upgrade) ________

| Acceptance | Pass / fail / not run | Every dialog and every error seen (notes) |
|---|---|---|
| M4 13 hardware TPM (section 20) | | |
| M4 14 VM without a TPM (section 21) | | |
| M4 15 copy of the state directory (section 22) | | |

Report the filled forms to the milestone approver as in section 9. Do not paste key files, copies of the state directory or
passwords.

## 24. M5 acceptance 17: the PCR mask on Debian 13

On Debian 13 with a TPM: hardware, or a VM with a virtual TPM (the record of step 5 says which). With the repository as the
current directory, as the user the service seals for (the user of the desktop session; never under `sudo`: the Varlink call
seals for the user who makes it). Run on Debian 13.7 with a virtual TPM (`docs/findings/F166.md`), never on a hardware TPM
(**unverified** there). The
question is which PCR mask systemd 257 puts in a user-scoped credential: `0x80` means PCR 7 is in it (**PCR 7 confirmed**),
`0` means it is not (**PCR 7 refuted**). A reading from a credential that is not TPM-bound says nothing about it (step 4).

1. Check the TPM stack. `libtss2-esys`, `libtss2-rc` and `libtss2-mu` must be installed; a minimal Debian 13 has none of them
   (`sudo apt install libtss2-esys-3.0.2-0t64 libtss2-rc0t64 libtss2-mu-4.0.1-0t64`):

   ```sh
   systemd-analyze has-tpm2; echo "exit status $?"
   ```

   Expected, full support: the first line is `yes`, every flag and library has a `+`, `libtss2-rc.so.0` is listed, and the
   exit status is 0:

   ```text
   yes
   +firmware
   +driver
   +system
   +subsystem
   +libraries
     +libtss2-esys.so.0
     +libtss2-rc.so.0
     +libtss2-mu.so.0
   exit status 0
   ```

   If the first line is not `yes` (`partial` or `no`), or `libtss2-rc.so.0` has a `-`, stop the run: write the output in
   the record and fix the TPM or the library first. Do not seal a credential on a machine without full support.

2. Seal a credential through the call the service makes: `io.systemd.Credentials.Encrypt` on
   `/run/systemd/io.systemd.Credentials`, `scope` `user`, no `withKey`, the plaintext in `data` as base64. The `blob` of the
   reply is the credential, in the format `systemd-creds` writes:

   ```sh
   name=k; plain=foo
   varlinkctl call --json=short unix:/run/systemd/io.systemd.Credentials io.systemd.Credentials.Encrypt "{\"name\":\"$name\",\"data\":\"$(printf %s "$plain" | base64 -w0)\",\"scope\":\"user\"}" > reply.json
   ```

   Then take the blob out of the reply:

   ```sh
   sed -n 's/.*"blob":"\([^"]*\)".*/\1/p' reply.json > pcr.cred
   test -s pcr.cred
   ```

   Expected: no error, and `pcr.cred` is not empty. If `varlinkctl` reports an error, stop and record it. The plaintext is a
   dummy; delete `reply.json` and `pcr.cred` when the run is done.

3. Read the key identifier and the PCR mask with the harness's reader (`e2e/vm/credread.py`, F157). Its identifier table is the
   one of `docs/findings/F153.md` (the same for systemd 257 and 259, F110), so the reading needs no version flag. Do not pass
   `--expect-tpm-bound`: it exits 1 for any mask but 0, and on systemd 257 `0x80` is the expected answer.

   ```sh
   python3 -I e2e/vm/credread.py pcr.cred
   ```

   The documented equivalent, for a machine without the repository: it reads the identifier (bytes 0 to 15) and, for the
   two identifiers that carry a TPM section, the PCR mask (little endian, 8 bytes at offset 48), as in `docs/findings/F153.md`:

   ```sh
   python3 -I -c '
   import base64, struct, sys
   d = base64.b64decode(open(sys.argv[1]).read())
   i = d[:16].hex()
   print("id", i, end="")
   if i in ("93a894094874449090caf2fc93cab553", "ef4ac13679a9480ea7db68897f9f165d"):
       print(" mask 0x%x" % struct.unpack_from("<Q", d, 48)[0], end="")
   print()
   ' pcr.cred
   ```

   The identifiers it prints, in hex:

   | Reader name | Identifier |
   |---|---|
   | `host+tpm2-scoped` | `ef4ac13679a9480ea7db68897f9f165d` |
   | `host+tpm2` | `93a894094874449090caf2fc93cab553` |
   | `host-scoped` | `55b9ed1d38594d43a8319d2ebb332ac6` |
   | `host` | `5a1c6a86df9d4096b1d5a65e0862f19a` |
   | `null` | `058469daf6f54324800549da0f8ea2fb` |

4. Read the result from what the reader printed. A credential that is not TPM-bound is an **invalid reading**: it says nothing
   about PCR 7, so never record it as "PCR 7 refuted". Stop, find out why the daemon sealed without the TPM (step 1, the
   TPM device, `journalctl -u systemd-creds*`), fix it and repeat from step 2.

   | Reader prints | Result |
   |---|---|
   | `host+tpm2-scoped mask 0x80` | PCR 7 confirmed |
   | `host+tpm2-scoped mask 0x0` | PCR 7 refuted |
   | `host+tpm2-scoped mask` with any other value | recorded as found, not confirmed: write the mask down |
   | anything else (`host-scoped`, `host`, `null`, `tpm2`, `host+tpm2`, `unknown ...`, or an error) | invalid reading, repeat |

   `host-scoped` is what the daemon returns when it sees no TPM; `unknown` and exit status 1 mean the identifier is not one of
   `docs/findings/F153.md`.

5. Record in `docs/findings/F166.md` (the rules at the top of `docs/findings.md`): the date, the machine, the systemd version
   (`systemd-analyze --version | head -1`), whether the TPM is hardware or virtual, the output of `has-tpm2`, the key
   identifier, the PCR mask, and the result, "PCR 7 confirmed" or "refuted". An invalid reading is not a result: repeat it.

| # | Step | Expected | Result (pass/fail, notes) |
|---|---|---|---|
| 1 | `systemd-analyze has-tpm2` | `yes`, `libtss2-rc.so.0` with `+` | |
| 2 | `varlinkctl call` Encrypt, scope `user` | a non-empty `pcr.cred` | |
| 3 | `credread.py pcr.cred` | `host+tpm2-scoped mask 0x...` | |
| 4 | the table | PCR 7 confirmed or refuted; anything else repeats | |

## 25. M6 acceptance 19: Firefox snap, TLS client authentication on Ubuntu 26.04

On an Ubuntu 26.04 **desktop** VM with the Firefox snap from the store (not a `.deb` Firefox, not a server image), a person
checks that Firefox completes TLS client authentication through Custodio with an RSA 2048 key and a P-256 key. Nothing
here is run by the build loop. A run is **invalid** if the journal label of a signature is not `snap.firefox.firefox
(enforce)` (the signature then did not come through the snap's socket), if the package was installed from a repository other
than the `.deb` under test, or if Firefox was not the snap (`snap list firefox` fails). An invalid run is repeated, not recorded
as a pass or a fail. The commands marked `sh` run in a plain Linux shell. The commands marked `sh vm` need the VM
(snap, the package, a desktop session).

1. Record the snap revision, with the Firefox snap installed from the store (`sudo snap install firefox` if it is not):

   ```sh vm
   snap list firefox
   ```

   Write the line it prints (name, version, **revision**, channel) in the result form. The route depends on the snapd
   confinement rules of that revision (`docs/threat-model.md`), so a run without a revision proves nothing.

2. Install the package under test (`sudo apt-get install ./custodio_<version>_amd64.deb`; the version is the build's) and, as
   the desktop user (not `root`, not `sudo`) with Firefox closed, register it:

   ```sh vm
   custodio setup browsers enable
   ```

   Expected: `ok` lines for the snap profile (`registered`) and for the module copy (`placed`), as in the README. A `FAIL`
   line that says a browser has the profile open means Firefox was not closed: close it and run again.

3. Make the test material in an empty directory: a test CA, a server certificate for `localhost`, and an RSA 2048 and a
   P-256 client certificate, each with a `.p12` (the same commands as section 1, with a server certificate added):

   ```sh
   openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ca.key
   openssl req -new -x509 -key ca.key -subj "/CN=Custodio test CA" -days 2 \
     -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -out ca.crt
   printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,nonRepudiation\n' > leaf.ext
   printf 'basicConstraints=CA:FALSE\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n' > server.ext
   openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out server.key
   openssl req -new -key server.key -subj "/CN=localhost" -out server.csr
   openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 -extfile server.ext -out server.crt
   for kind in rsa2048 p256; do
     case $kind in
       rsa2048) genopt=(-algorithm RSA -pkeyopt rsa_keygen_bits:2048) ;;
       p256)    genopt=(-algorithm EC -pkeyopt ec_paramgen_curve:P-256) ;;
     esac
     openssl genpkey "${genopt[@]}" -out $kind.key
     openssl req -new -key $kind.key -subj "/CN=Custodio test $kind" -out $kind.csr
     openssl x509 -req -in $kind.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 -extfile leaf.ext -out $kind.crt
     openssl pkcs12 -export -inkey $kind.key -in $kind.crt -name $kind -passout pass:test-password -out $kind.p12
   done
   ```

   Read the type of each client key; the P-256 key must be on `prime256v1` and the RSA key 2048 bits:

   ```sh
   openssl pkey -in rsa2048.key -noout -text | head -n 1
   openssl pkey -in p256.key -noout -text | grep 'ASN1 OID'
   ```

   Expected:

   ```text
   Private-Key: (2048 bit, 2 primes)
   ASN1 OID: prime256v1
   ```

   Import both `.p12` files into Custodio (the password is `test-password`, and a polkit dialog asks for each import), then
   delete nothing yet: the keys stay until step 8.

   ```sh vm
   custodio import rsa2048.p12
   custodio import p256.p12
   ```

4. Start the test server, which requires a client certificate (`-Verify 1`; `-verify_return_error` makes it end the handshake on a certificate that its CA did not sign, which `-Verify` alone does not), in a second terminal in the same directory, and
   leave it running:

   ```sh
   openssl s_server -accept 4433 -cert server.crt -key server.key -CAfile ca.crt -Verify 1 -verify_return_error -www
   ```

   Before Firefox, check the server with `openssl s_client`, which holds the keys as files (it does not use Custodio): it
   must accept a client certificate and refuse a client without one. The server prints `verify return:1` for the client's
   certificate, or `peer did not return a certificate`:

   ```sh
   printf 'GET / HTTP/1.0\r\n\r\n' | openssl s_client -connect localhost:4433 -CAfile ca.crt -cert rsa2048.crt -key rsa2048.key
   printf 'GET / HTTP/1.0\r\n\r\n' | openssl s_client -connect localhost:4433 -CAfile ca.crt -cert p256.crt -key p256.key
   printf 'GET / HTTP/1.0\r\n\r\n' | openssl s_client -connect localhost:4433 -CAfile ca.crt
   ```

   Expected: the first two are accepted (the server names `CN=Custodio test rsa2048` and `CN=Custodio test p256`), the third is
   refused. A server that accepts the third has lost `-Verify 1`: stop the run.

5. In Firefox, trust the test CA (Settings > Privacy & Security > Certificates > View Certificates > Authorities > Import
   `ca.crt`, trust it to identify websites; **unverified** menu path), then open `https://localhost:4433/`. Firefox asks
   which certificate to present: choose `Custodio test rsa2048`. **A polkit dialog appears for each signature**: approve it.
   Expected: the page loads (the server's status page, which lists the cipher and the client certificate). Close the tab, and
   repeat with `Custodio test p256` (open a private window, or restart Firefox, if it remembers the choice). The TLS handshake
   can sign more than once, so several dialogs for one page are normal; write down how many each key showed.

6. Refuse the dialog. Open `https://localhost:4433/` in a new private window, choose either certificate, and refuse (Cancel
   or Deny) the polkit dialog. Expected: the handshake fails and Firefox shows an error page, not the status page. Write down
   the error text (**unverified**: the code may vary with the Firefox revision).

7. Read the journal for the signatures: each one must show the Firefox label and Firefox's pid. The query selects the
   signing entries of the service that came through the socket of the Firefox snap, and prints the label, the pid, the
   outcome and the mechanism:

   ```sh
   journalctl _SYSTEMD_UNIT=custodio.service _UID=$(id -u custodio) CUSTODIO_OPERATION=sign \
     "CUSTODIO_PEER_LABEL=snap.firefox.firefox (enforce)" -o json --output-fields=CUSTODIO_PEER_LABEL,CUSTODIO_PID,CUSTODIO_OUTCOME,CUSTODIO_MECHANISM
   ```

   Expected: one entry for each signature of steps 5 and 6, `CUSTODIO_PEER_LABEL` equal to `snap.firefox.firefox (enforce)`,
   `CUSTODIO_OUTCOME` `signed` for the approved ones and `denied` for the refused one, `CUSTODIO_MECHANISM` an RSA mechanism for the first
   key and `ECDSA` for the second (`docs/audit.md` lists the values), and `CUSTODIO_PID` the pid of Firefox. Find the pid while
   Firefox is running with `ps -C firefox -o pid,args` and compare (**unverified** which of the processes signs; the entries
   all name one pid, and it is one of the Firefox processes). A signature that is missing from the journal, or has another
   label, fails the run.

8. Record the result form. Stop the server with Ctrl+C. Delete the test keys when done:

   ```sh vm
   custodio list
   ```

   Delete the two test keys with `custodio delete <id>` (each asks for the password of the polkit dialog) and remove the test
   directory.

| # | Step | Expected | Result (pass/fail, notes) |
|---|---|---|---|
| 1 | `snap list firefox` | the Firefox snap, its revision written down | |
| 2 | `custodio setup browsers enable` | the snap profile registered, the module copy placed | |
| 3 | `openssl pkey -text` on both client keys | RSA 2048 and `prime256v1` | |
| 4 | `s_client` against the server | both certificates accepted, none refused | |
| 5 | Firefox with the RSA 2048 key | the page loads, a polkit dialog for each signature | |
| 6 | Firefox with the P-256 key | the page loads, a polkit dialog for each signature | |
| 7 | the dialog refused | the handshake fails | |
| 8 | the journal query | every signature with the Firefox label and Firefox's pid | |

## 26. M7 acceptance 22: from the package to a signature with a finger, and back

On Ubuntu 26.04 with a **real fingerprint reader** and **no Custodio installed**, a person uses only the documents
([docs/guide-ubuntu-2604.md](guide-ubuntu-2604.md), [docs/fingerprint.md](fingerprint.md), [docs/doctor.md](doctor.md) and
[docs/install.md](install.md)) and does the steps below, writing in the form of section 29 the line that shows each result. Nothing
here is run by the build loop on a real system. `scripts/test-docs-manual-m7.sh` runs every `console` block of this section as
written on a fixture system (the real `dpkg`, the real `custodio` on private buses, a fake fprintd), so the output under a command is what a
correct system prints. Three things are a person's and are not verified by that run: the certificate you import is the file you
exported from Firefox, not the test file the script uses; every touch of the reader; and every site and Firefox window. Where a
line below differs from your screen, write the difference in the form: it is a place where the documents were not enough. Home directory
names are `/home/ana`: yours is your own.

1. Download `custodio_0.9.0-1_amd64.deb` and install it. You must see the install notice:

```console
$ sudo apt-get install ./custodio_0.9.0-1_amd64.deb
custodio: Custodio's dialogs ask for your password; the fingerprint is off.
custodio: to let a finger answer them, and every other polkit dialog, run: sudo custodio setup fingerprint enable
custodio: to check the setup at any time, run: custodio doctor
```

2. Run `custodio doctor`. It must name what is missing. Enrol a finger with your desktop if the first lines say none is enrolled
   (the reader and the finger are a person's). If the `polkit` line says `on for the whole system (/etc/pam.d/common-auth), sudo too`,
   the finger is on for everything already: run `sudo pam-auth-update --disable fprintd` (step 3 of the guide) and `custodio doctor`
   again, so that the line says `FAIL  polkit  off` as below:

```console fails=yes
$ custodio doctor
Fingerprint (optional)
  ok    reader          1 reader
  ok    finger          1 finger enrolled
  FAIL  polkit          off
        Fix: sudo custodio setup fingerprint enable
Browsers
  FAIL  Firefox         abcd1234.default-release: not registered
  FAIL  Firefox (snap)  efgh5678.default: the snap's copy of the module is missing
        Fix: custodio setup browsers enable, then restart the browsers
System
  ok    journal         persistent
  ok    key storage     on an encrypted disk

3 problems.
```

3. Turn the fingerprint on:

```console
$ sudo custodio setup fingerprint enable
ok    polkit  finger on for every polkit dialog
      Three wrong fingers, or 30 s without a touch, fall back to the password.
      sudo and the login are unchanged.
      On GNOME the finger may also unlock the lock screen (org.gnome.login-screen enable-fingerprint-authentication); Custodio leaves that setting alone.
      Undo: sudo custodio setup fingerprint disable
```

   Then run `pkexec true` in a terminal: the dialog must take your finger. Run `sudo true`: it must still ask for your password. Both
   are a person's (a finger at a screen).

4. In Firefox export your certificate (Settings, Privacy & Security, Certificates, View Certificates, Your Certificates, Backup) as `ana.p12` into the
   directory you are in, with a password, and import it; a `.p12` you already have does as well. Use **your file** in this command; approve the
   dialog with your finger:

```console
$ custodio import --id ana ana.p12
warn  ana  ecdsa-p256  encrypted-host
      Root, and anyone with a copy of /var/lib, can use this key.
      Delete the original: shred -u ana.p12
      Restart Firefox, and any program using Custodio, to see the key.
```

   On your machine the first line may differ (a TPM key says `ok` and `tpm`, with only the two steps under it); write what you see.
   Do not restart Firefox yet: it sees the key after step 5. Delete the certificate from Firefox's own store (Your Certificates, Delete), so
   that in step 5 Firefox can only sign through Custodio.

5. Close Firefox completely, register the module, open Firefox again, and sign in with your finger at a real site that requires a
   client certificate (a person's). Several dialogs for one page are normal: Firefox signs once per connection. With no certificate of your
   own, the public one of badssl.com (https://badssl.com/certs/badssl.com-client.p12, password `badssl.com`) imported in step 4 signs you in at
   https://client.badssl.com/, which turns green:

```console
$ custodio setup browsers enable
ok    Firefox         abcd1234.default-release: registered
ok    Firefox (snap)  module copy: placed
ok    Firefox (snap)  efgh5678.default: registered
      Restart the browsers to see the change.
```

6. List the keys and try the completion:

```console
$ custodio list
ana  ecdsa-p256  encrypted-host  always  custodio test p256  2126-10-03

Note: encrypted-tpm and encrypted-host keys are files that root can use while the machine runs.
```

```console
$ source /usr/share/bash-completion/completions/custodio
$ COMP_WORDS=(custodio li) COMP_CWORD=1
$ _custodio; echo "${COMPREPLY[@]}"
list
```

   In a new terminal type `custodio`, a space and `li`, and press Tab: it must complete to `list` (a person's key press).

7. Run `custodio doctor` again, with the finger enabled and Firefox registered: every line must say `ok`, except `key storage`, which
   says `warn` with a fix when the disk is not encrypted; the exit status (`echo $?`) must be 0 (the screen of your machine; the fixture
   of the script cannot show it).

8. The way back. Delete the key, close Firefox, undo the registration and the fingerprint, and remove the package, in this order:

```console
$ custodio delete ana
ok    ana  deleted
      Restart Firefox, and any program using Custodio, to see the change.
```

```console
$ custodio setup browsers disable
ok    Firefox         abcd1234.default-release: removed
ok    Firefox (snap)  efgh5678.default: removed
ok    Firefox (snap)  module copy: removed
      Restart the browsers to see the change.
```

```console
$ sudo custodio setup fingerprint disable
ok    polkit  off, polkit asks for the password only
      Undo: sudo custodio setup fingerprint enable
```

```console
$ sudo apt-get remove custodio
custodio: the signing keys are still on disk in /var/lib/custodio (the real directory is /var/lib/private/custodio).
custodio: the account custodio was kept too, because the keys belong to its uid.
custodio: deleting that directory by hand destroys the keys for good; they cannot be exported or recreated.
```

```console
$ sudo apt-get purge custodio
custodio: the signing keys are still on disk in /var/lib/custodio (the real directory is /var/lib/private/custodio).
custodio: the account custodio was kept too, because the keys belong to its uid.
custodio: deleting that directory by hand destroys the keys for good; they cannot be exported or recreated.
```

9. The final checks. Removal and purge keep the state directory and the `custodio` account, and nothing else. Save this as `final-checks.sh`
   and run it with `bash final-checks.sh`: each line says `clean` or `NOT CLEAN`, and the exit status is 0 only when all are clean.
   Write the output in the form. Setting `R` to another root, as the script of this page does on a fixture, checks that root instead.

```bash
R=${R:-}
KEPT="$R/var/lib/private/custodio $R/var/lib/custodio"
rc=0
check() { # check NAME COMMAND...: clean when the command succeeds
    local name=$1; shift
    if "$@"; then echo "clean: $name"; else echo "NOT CLEAN: $name"; rc=1; fi
}
polkit_file_absent() { [ ! -e "$R/etc/pam.d/polkit-1" ]; }
# Every profile directory that custodio setup browsers enable writes to; a glob that matches nothing stays as written and grep -s skips it.
no_profile_entry() {
    local c=${XDG_CONFIG_HOME:-$HOME/.config}
    ! grep -qsi custodio "$HOME"/.mozilla/firefox/*/pkcs11.txt "$c"/mozilla/firefox/*/pkcs11.txt \
        "$HOME"/snap/firefox/common/.mozilla/firefox/*/pkcs11.txt "$HOME"/.thunderbird/*/pkcs11.txt "$c"/thunderbird/*/pkcs11.txt \
        "$HOME"/.librewolf/*/pkcs11.txt "$HOME"/.config/librewolf/librewolf/*/pkcs11.txt "$HOME"/.floorp/*/pkcs11.txt "$HOME"/.waterfox/*/pkcs11.txt
}
no_module_copy() { [ ! -e "$HOME/snap/firefox/common/libcustodio_pkcs11.so" ] && [ -z "$(find "$R/usr" -name 'libcustodio_pkcs11*' 2> /dev/null)" ]; }
# The home directory is not searched: the package writes there only the two things above, and other files may be named custodio.
nothing_else_left() {
    local f k keep extra=
    for f in $(find "$R/etc" "$R/usr" "$R/var" "$R/run" -iname '*custodio*' 2> /dev/null); do
        keep=
        for k in $KEPT; do case $f in "$k" | "$k"/*) keep=1 ;; esac; done
        [ -n "$keep" ] || extra="$extra $f"
    done
    [ -z "$extra" ] || { echo "left:$extra"; return 1; }
}
check "/etc/pam.d/polkit-1 is absent" polkit_file_absent
check "no Custodio entry in the browser profiles" no_profile_entry
check "no copy of the module" no_module_copy
check "nothing left beyond the state directory" nothing_else_left
exit "$rc"
```

## 27. M7 acceptance 20: the documents against the design

A person reads [docs/fingerprint.md](fingerprint.md), the lock-screen and Firefox-restart parts of it, [docs/doctor.md](doctor.md),
[docs/guide-ubuntu-2604.md](guide-ubuntu-2604.md) and [docs/threat-model.md](threat-model.md), and checks, with SPEC.md's Design 5 and the Threat
model's "Not guaranteed" list open, that every item is present and agrees with [docs/api.md](api.md), [docs/audit.md](audit.md) and the
report in `docs/reports/polkit-fingerprint.md`. Write in the form of section 29 each place where an item is missing, wrong or says something another document
contradicts, with the file and the line. Nothing is run here.

```text
Items to find: how to turn it on and off; exactly what it changes (one file, every polkit action, not sudo, not the login);
the fallback to the password; each limit of "Not guaranteed"; what to do when enable refuses; the lock screen of GNOME;
the Firefox restart; every check of doctor with its fix; Debian 13 and Alma 10 not run in a VM.
```

## 28. M7 acceptance 21: the help alone

A person who has not read the documents runs `custodio --help` and then the help of each command (the `--help` option of each), reading
nothing else, and says for each command whether the help is enough to use it. Write in the form each command whose help was not enough
and what was missing.

```text
custodio --help
custodio import --help
custodio list --help
custodio delete --help
custodio setup --help
custodio setup browsers --help
custodio setup browsers enable --help
custodio setup browsers disable --help
custodio setup browsers refresh --help
custodio setup fingerprint --help
custodio setup fingerprint enable --help
custodio setup fingerprint disable --help
custodio doctor --help
```

## 29. M7 result form

One copy per reader. Reader (the model of the person's machine and reader: make, model) ________ Ubuntu release ________ Custodio package
version ________ polkit, fprintd, libfprint and libpam-fprintd versions ________

| Step of section 26 | Pass / fail | The line on the screen that shows it |
|---|---|---|
| 1 install and notice | | |
| 2 doctor names what is missing | | |
| 3 enable; pkexec takes the finger; sudo asks the password | | |
| 4 import with the finger | | |
| 5 setup browsers enable; sign in at a site with the finger | | |
| 6 list and the completion | | |
| 7 doctor reports nothing to fix | | |
| 8 delete, setup browsers disable, setup fingerprint disable, remove, purge | | |
| 9 final checks (paste the output of final-checks.sh) | | |
| 20 documents against the design (section 27) | | |
| 21 the help alone (section 28) | | |

Every place the documents were not enough (file, step, what you needed and did not find):

________

Report the filled form to the milestone approver as in section 9. Do not paste key files, passwords or the `.p12`.

## 30. M8 acceptance 7: Fedora 44, the Flathub Firefox

On Fedora 44 with the Flathub Firefox (`flatpak install flathub org.mozilla.firefox`, run it once so that it has a profile) and **no
Custodio installed**, a person uses only the documents ([docs/install.md](install.md), [docs/doctor.md](doctor.md) and
[docs/audit.md](audit.md)) and does the steps below, writing in the form of section 33 the line that shows each result. Nothing here
is run by the build loop on a real system. `scripts/test-docs-manual-m8.sh` runs every `console` block of sections 30 and 31 as written on
a fixture system (the real `custodio-cli` and `modutil` on a user Flatpak installation, stand-ins for `sudo`, `dnf`, `rpm-ostree`,
`systemctl` and `flatpak`), so the output under a command is what a correct system prints. These are a person's and the script does not
run them: the certificate you import, the polkit dialogs and the denial of one, Firefox and the site client.badssl.com, the reboot, and
the journal. Where a line below differs from your screen, write the difference in the form: it is a place where the documents were
not enough. Home directory names are `/home/ana`: yours is your own.

1. Write down what the system has before Custodio, in the directory you will stay in (section 31 uses the same two files for its final
   checks). The override is empty when the app has none:

```console
$ flatpak override --user --show org.mozilla.firefox > override.before
```

```console
$ for f in $(find ~/.var/app/org.mozilla.firefox -name pkcs11.txt | sort); do echo "${f#$HOME/}"; cat "$f"; done > devices.before
```

2. Install the package ([docs/install.md](install.md), Fedora):

```console
$ sudo dnf install ./custodio-0.10.0-1.x86_64.rpm
```

3. Import a certificate (a person's): `custodio import --id ana ana.p12`, approving the polkit dialog. With no certificate of your own, the
   public one of badssl.com (https://badssl.com/certs/badssl.com-client.p12, password `badssl.com`) signs you in at
   https://client.badssl.com/. Write the first line it prints in the form.
4. Close Firefox completely and register Custodio in it, as yourself:

```console
$ custodio setup browsers enable
ok    Firefox (Flatpak)  override ~/.local/share/flatpak/overrides/org.mozilla.firefox: allowed Custodio (com.rfirma.Custodio1=talk)
ok    Firefox (Flatpak)  module copy: placed
ok    Firefox (Flatpak)  abcd1234.default-release: registered
ok    Firefox (Flatpak)  efgh5678.default: registered
      Restart the Flatpak Firefox to see the change.
```

   Your profile names differ from `abcd1234.default-release` and `efgh5678.default`; the lines of your profiles are what you write in the
   form. A profile listed twice, once for each root of `~/.var/app/org.mozilla.firefox/`, is normal when both exist.
5. Start Firefox again and open https://client.badssl.com/ (a person's). Approve the polkit dialog: the page must turn green. Several
   dialogs for one page are normal: Firefox signs once per connection. Then close Firefox completely, open the page again and **deny
   the first dialog**: no page shows, and the connection fails, after up to 30 s with a time-out error. Write what the dialog said (GNOME's
   names no program).
6. Run `custodio doctor` (a person's: it asks the system bus). The line of each Flatpak profile must say `ok`. Then read the journal entry
   of the signature, with the command below, and write in the form the `CUSTODIO_PID` and the `CUSTODIO_APP_ID` of the entry. The pid must
   be the one of the app's `xdg-dbus-proxy` (`pgrep -a xdg-dbus-proxy` lists the proxies; write what you used to tell which one is the
   app's), the app-id must be `org.mozilla.firefox`, and `CUSTODIO_APP_ID_STATE` must be `read` and `CUSTODIO_TRANSPORT` `bus`
   ([docs/audit.md](audit.md#the-flathub-firefox)):

```text
journalctl -o verbose --since "10 min ago" _SYSTEMD_UNIT=custodio.service CUSTODIO_OPERATION=sign CUSTODIO_APP_ID=org.mozilla.firefox
```

## 31. M8 acceptance 8: Bazzite, the Flathub Firefox, from the package to the way back

On Bazzite with the Flathub Firefox (it ships with the image) and **no Custodio installed**, a person uses only
[docs/install.md](install.md) (the section "Bazzite with the Flathub Firefox"), [docs/doctor.md](doctor.md) and this page, and does the
steps below, writing in the form of section 33 the line that shows each result. What the script runs and what is a person's is as in section 30.
Two more are a person's here: the reboots and the upgrade of a package that is really newer. The script stands in for the login after the
upgrade by running the command of the shipped unit `custodio-refresh.service`.

1. Before anything, in the directory you will stay in, write down the app's override and its security devices (the same two files as
   step 1 of section 30; skip them if you already did on this machine and nothing changed):

```console
$ flatpak override --user --show org.mozilla.firefox > override.before
```

```console
$ for f in $(find ~/.var/app/org.mozilla.firefox -name pkcs11.txt | sort); do echo "${f#$HOME/}"; cat "$f"; done > devices.before
```

   `pkcs11.txt` is the list of security devices of a profile. A profile Firefox never opened has none.
2. Layer the package and reboot (a person's reboot):

```console
$ sudo rpm-ostree install ./custodio-0.10.0-1.x86_64.rpm
$ sudo systemctl reboot
```

3. After the reboot, import a certificate as in step 3 of section 30 (a person's), close Firefox and register it:

```console
$ custodio setup browsers enable
ok    Firefox (Flatpak)  override ~/.local/share/flatpak/overrides/org.mozilla.firefox: allowed Custodio (com.rfirma.Custodio1=talk)
ok    Firefox (Flatpak)  module copy: placed
ok    Firefox (Flatpak)  abcd1234.default-release: registered
ok    Firefox (Flatpak)  efgh5678.default: registered
      Restart the Flatpak Firefox to see the change.
```

4. Start Firefox and sign in at https://client.badssl.com/ with polkit asking (a person's), as in step 5 of section 30.
5. Upgrade the layered package to a newer build (a person needs a newer `.rpm`, for example `custodio-0.10.0-2.x86_64.rpm`) and reboot.
   The copy of the module in the app is renewed at login, with no command of yours. If `rpm-ostree` says `Transaction in progress`,
   Bazzite is updating itself: wait, repeat the command, and reboot only when it has worked (the same in steps 2 and 7):

```console
$ sudo rpm-ostree uninstall custodio --install ./custodio-0.10.0-2.x86_64.rpm
$ sudo systemctl reboot
```

6. After the reboot and the login, `cmp /usr/lib/custodio/libcustodio_pkcs11.so ~/.var/app/org.mozilla.firefox/custodio/libcustodio_pkcs11.so`
   must print nothing (a person's). It proves the renewal only if the module of the newer build is a different file. Start Firefox and sign in again at https://client.badssl.com/ with polkit asking: signing still
   works. Write the two results in the form.
7. The way back, with the browsers closed: undo the registration **before** you remove the package, then remove it and reboot:

```console
$ custodio setup browsers disable
ok    Firefox (Flatpak)  abcd1234.default-release: removed
ok    Firefox (Flatpak)  efgh5678.default: removed
ok    Firefox (Flatpak)  module copy: removed
ok    Firefox (Flatpak)  override ~/.local/share/flatpak/overrides/org.mozilla.firefox: removed com.rfirma.Custodio1 for Custodio
      Restart the Flatpak Firefox to see the change.
```

```console
$ sudo rpm-ostree uninstall custodio
$ sudo systemctl reboot
```

8. The final checks. The app's override and security devices are as they were, no Custodio file is left under
   `~/.var/app/org.mozilla.firefox/`, and no override file or record is left. A profile Firefox never opened keeps the empty NSS database
   that `enable` created in it, and counts as clean while it lists only the module of NSS itself. Save this as `final-checks.sh`, run it with
   `bash final-checks.sh` in the directory with `override.before` and `devices.before`: each line says `clean` or `NOT CLEAN`, and the
   exit status is 0 only when all are clean. Write the output in the form.

```bash
APP=$HOME/.var/app/org.mozilla.firefox
OVERRIDE=$HOME/.local/share/flatpak/overrides/org.mozilla.firefox
STATE=${XDG_STATE_HOME:-$HOME/.local/state}/custodio
rc=0
check() { # check NAME COMMAND...: clean when the command succeeds
    local name=$1; shift
    if "$@"; then echo "clean: $name"; else echo "NOT CLEAN: $name"; rc=1; fi
}
devices() {
    local f
    for f in $(find "$APP" -name pkcs11.txt | sort); do
        # A list that was not there before is fine with only the internal module of NSS (an empty library).
        if ! grep -qxF "${f#$HOME/}" devices.before && [ "$(grep '^library=' "$f")" = "library=" ]; then continue; fi
        echo "${f#$HOME/}"; cat "$f"
    done
}
override_as_before() { flatpak override --user --show org.mozilla.firefox | cmp -s - override.before; }
devices_as_before() { devices | cmp -s - devices.before; }
no_file_in_app() { [ -z "$(find "$APP" -iname '*custodio*' 2> /dev/null)" ]; }
# An override that was empty before has no file now, and the state directory holds no record.
nothing_left() {
    { [ -s override.before ] || [ ! -e "$OVERRIDE" ]; } && [ -z "$(find "$STATE" -type f 2> /dev/null)" ]
}
check "the override of the app is as before" override_as_before
check "the security devices are as before" devices_as_before
check "no Custodio file under ~/.var/app/org.mozilla.firefox" no_file_in_app
check "no override file and no record left" nothing_left
exit "$rc"
```

## 32. M8 acceptance 9: the documents against the finding and the spec

A person reads [docs/threat-model.md](threat-model.md) and [docs/audit.md](audit.md) against `docs/findings/M08-flatpak-route.md` and the
"Not guaranteed" list of the M8 specification, and writes in the form of section 33 each place where an item is missing, wrong or
contradicted by another document, with the file and the line. Nothing is run here.

```text
Items to find: every method reachable from the Flatpak (five), each with its own dialog except `ListKeys`, against list and sign on the snap socket;
the journal has the pid of xdg-dbus-proxy, GNOME's dialog names no program, and the app-id org.mozilla.firefox is a record; the copy can be rewritten by the sandboxed
app; the route rests on Flatpak behaviour and its failure shows as the module listed with no token; one permission, one app, one user;
disable restores what enable changed; the record lives outside the sandbox; the files under ~/.var/app/org.mozilla.firefox are hostile
input; failure is closed; for a Flatpak call, the pid is the proxy's, CUSTODIO_APP_ID=org.mozilla.firefox,
CUSTODIO_APP_ID_STATE=read, CUSTODIO_TRANSPORT=bus; no sentence says a Flatpak Firefox is unsupported or sees no slot.
```

## 33. M8 result form

One copy per machine (Fedora 44 for section 30, Bazzite for section 31). Fedora release or Bazzite image (`cat /etc/os-release`,
`rpm-ostree status` on Bazzite) ________ Flatpak (`flatpak --version`) ________ Firefox (`flatpak info org.mozilla.firefox`, version and
commit) ________ Custodio package version before and, on Bazzite, after the upgrade ________ polkit (`pkaction --version`) ________

| Step | Pass / fail | The line on the screen that shows it |
|---|---|---|
| 30.1 / 31.1 override and security devices written down | | |
| 30.2 install | | |
| 30.3 import | | |
| 30.4 setup browsers enable | | |
| 30.5 sign in with the dialog; one dialog denied and the connection fails | | |
| 30.6 doctor says `ok`; journal entry: pid of the proxy, `org.mozilla.firefox` | | |
| 31.2 layer and reboot | | |
| 31.3 import, enable | | |
| 31.4 sign in with polkit asking | | |
| 31.5 upgrade to the newer build and reboot | | |
| 31.6 copy renewed at login; signing still works | | |
| 31.7 setup browsers disable, remove the package | | |
| 31.8 final checks (paste the output of final-checks.sh) | | |
| 32 documents against the finding and the spec | | |

Every place the documents were not enough (file, step, what you needed and did not find):

________

Report the filled form to the milestone approver as in section 9. Do not paste key files, passwords or the `.p12`.

## 34. M9 acceptance 14: Fedora 44, GNOME, native Firefox and a D-Bus client

On Fedora 44 with GNOME and the native Firefox (`dnf install firefox`), **no Custodio installed**, a person uses
[docs/install.md](install.md), [docs/api.md](api.md) and [docs/audit.md](audit.md) and does the steps below, writing in the form of
section 38 the line on the screen that shows each result. Nothing here is run by the build loop on a real system.
`scripts/test-docs-manual-m9.sh` runs every `console` block of sections 34 to 36 as written on a fixture (the real `custodio-cli` and the
real service type on a private bus with a polkit that approves, stand-ins for `sudo`, `dnf`, `rpm-ostree`, `systemctl` and `journalctl`), so
the output under a command is what a correct system prints, and it verifies the signatures with `openssl` against the key's own certificate.
These are a person's and the script does not run them: the certificate you import, the polkit dialogs and what each one says, Firefox and
https://client.badssl.com/, the real journal and the real versions. The signatures change on every run, so the page prints only the fixed
part of the reply; the proof of a signature is `Verified OK`. Home directory names are `/home/ana`: yours is your own.

1. Install the package ([docs/install.md](install.md), Fedora):

```console
$ sudo dnf install ./custodio-0.11.0-1.x86_64.rpm
```

2. Import a certificate (a person's: approve the polkit dialog). With no certificate of your own, the public one of badssl.com
   (https://badssl.com/certs/badssl.com-client.p12, password `badssl.com`) signs you in at https://client.badssl.com/. Use `--id ana`
   and write the first line it prints in the form (the kind of your machine may differ from the one shown):

```console for=ec
$ custodio import --id ana ana.p12
warn  ana  ecdsa-p256  encrypted-host
      Root, and anyone with a copy of /var/lib, can use this key.
      Delete the original: shred -u ana.p12
      Restart Firefox, and any program using Custodio, to see the key.
```

The certificate of badssl.com is RSA 2048, so with it the first line is `warn  ana  rsa2048  encrypted-host` and steps 5 and 6 are
the RSA blocks below (`for=rsa`), not the ECDSA ones. Use the pair of your key's type:

```console for=rsa
$ custodio import --id ana ana.p12
warn  ana  rsa2048  encrypted-host
      Root, and anyone with a copy of /var/lib, can use this key.
      Delete the original: shred -u ana.p12
      Restart Firefox, and any program using Custodio, to see the key.
```

3. Close Firefox completely, run `custodio setup browsers enable` ([docs/install.md](install.md)), start Firefox and open
   https://client.badssl.com/ (a person's). Approve the dialog: the page must turn green. Read in the dialog the program (Firefox)
   and the key (`ana`) and write both in the form.
4. Take the public key of the key `ana` from the service (the command picks the key by its id, so other keys on the machine do no harm). The check
   after it derives the same key from the file you imported:

```console
$ busctl --system call com.rfirma.Custodio1 /com/rfirma/Custodio1 com.rfirma.Custodio1 ListKeys | awk '{ for (i = 3; i <= NF; i++) if ($i == "\"ana\"") { for (j = 1; j <= $(i + 3); j++) printf "\\%03o", $(i + 3 + j); exit } }' | xargs -0 printf > listed.der
$ openssl x509 -inform der -in listed.der -pubkey -noout > pub.pem
```

5. `Sign` one hash with a D-Bus client (`busctl`, or `gdbus` in step 7). A polkit dialog appears (a person's): read the program, which is
   `busctl`, and the key `ana`, write them in the form, and approve. The reply is 64 bytes; the signature is verified with `openssl`
   ([docs/api.md](api.md) explains each line):

```console for=ec
$ printf 'one' > one.bin
$ digest=$(openssl dgst -sha256 -binary one.bin | od -An -v -tu1)
$ sig=$(busctl --system call com.rfirma.Custodio1 /com/rfirma/Custodio1 com.rfirma.Custodio1 Sign suuuay ana 4161 0 0 32 $digest)
$ echo "$sig" | cut -d' ' -f1,2
ay 64
$ set -- $sig; shift 2
$ printf 'asn1=SEQUENCE:s\n[s]\nr=INTEGER:0x%s\ns=INTEGER:0x%s\n' "$(printf '%02x' "${@:1:32}")" "$(printf '%02x' "${@:33:32}")" > sign.cnf
$ openssl asn1parse -genconf sign.cnf -noout -out sign.der
$ openssl dgst -sha256 -verify pub.pem -signature sign.der one.bin
Verified OK
```

   With an RSA key (`rsa2048`) the call is the same with mechanism 1 (`CKM_RSA_PKCS`) and the data is the SHA-256 `DigestInfo`: the 19
   bytes of its prefix and then the digest ([docs/api.md](api.md), "Hashing stays in the client"). The reply is 256 bytes, the signature
   itself, and `openssl` verifies it as it is:

```console for=rsa
$ printf 'one' > one.bin
$ prefix='48 49 48 13 6 9 96 134 72 1 101 3 4 2 1 5 0 4 32'
$ digest=$(openssl dgst -sha256 -binary one.bin | od -An -v -tu1)
$ sig=$(busctl --system call com.rfirma.Custodio1 /com/rfirma/Custodio1 com.rfirma.Custodio1 Sign suuuay ana 1 0 0 51 $prefix $digest)
$ echo "$sig" | cut -d' ' -f1,2
ay 256
$ set -- $sig; shift 2
$ printf "$(printf '\\%03o' "$@")" > sign.sig
$ openssl dgst -sha256 -verify pub.pem -signature sign.sig one.bin
Verified OK
```

6. `SignBatch` of three hashes with the title `Contrato Peñíscola.pdf` ([docs/api.md](api.md)). One dialog appears for the three signatures
   (a person's): read in it the count, which must be 3, and the title, which is the program's words and not Custodio's, and write both in
   the form. Approve. The reply holds three signatures and each is verified:

```console for=ec
$ printf 'two' > two.bin; printf 'three' > three.bin
$ d1=$(openssl dgst -sha256 -binary one.bin | od -An -v -tu1); d2=$(openssl dgst -sha256 -binary two.bin | od -An -v -tu1); d3=$(openssl dgst -sha256 -binary three.bin | od -An -v -tu1)
$ reply=$(busctl --system call com.rfirma.Custodio1 /com/rfirma/Custodio1 com.rfirma.Custodio1 SignBatch suuuaays ana 4161 0 0 3 32 $d1 32 $d2 32 $d3 'Contrato Peñíscola.pdf')
$ echo "$reply" | cut -d' ' -f1,2
aay 3
$ set -- $reply; shift 2
$ for n in 1 2 3; do shift; printf 'asn1=SEQUENCE:s\n[s]\nr=INTEGER:0x%s\ns=INTEGER:0x%s\n' "$(printf '%02x' "${@:1:32}")" "$(printf '%02x' "${@:33:32}")" > sig$n.cnf; openssl asn1parse -genconf sig$n.cnf -noout -out sig$n.der; shift 64; done
$ for pair in 1:one 2:two 3:three; do openssl dgst -sha256 -verify pub.pem -signature sig${pair%%:*}.der ${pair##*:}.bin; done
Verified OK
Verified OK
Verified OK
```

   With an RSA key the batch is the same, each hash with the `$prefix` before it (51 bytes each), and each signature is 256 bytes:

```console for=rsa
$ prefix='48 49 48 13 6 9 96 134 72 1 101 3 4 2 1 5 0 4 32'
$ printf 'two' > two.bin; printf 'three' > three.bin
$ d1=$(openssl dgst -sha256 -binary one.bin | od -An -v -tu1); d2=$(openssl dgst -sha256 -binary two.bin | od -An -v -tu1); d3=$(openssl dgst -sha256 -binary three.bin | od -An -v -tu1)
$ reply=$(busctl --system call com.rfirma.Custodio1 /com/rfirma/Custodio1 com.rfirma.Custodio1 SignBatch suuuaays ana 1 0 0 3 51 $prefix $d1 51 $prefix $d2 51 $prefix $d3 'Contrato Peñíscola.pdf')
$ echo "$reply" | cut -d' ' -f1,2
aay 3
$ set -- $reply; shift 2
$ for n in 1 2 3; do shift; printf "$(printf '\\%03o' "${@:1:256}")" > sig$n.sig; shift 256; done
$ for pair in 1:one 2:two 3:three; do openssl dgst -sha256 -verify pub.pem -signature sig${pair%%:*}.sig ${pair##*:}.bin; done
Verified OK
Verified OK
Verified OK
```

7. The same two calls with `gdbus`, if that is the client you have (a person's: this block is checked only for its syntax and its link,
   [docs/api.md](api.md)). The hash is the `$digest` of step 5, as a list of bytes:

```text
gdbus call --system --dest com.rfirma.Custodio1 --object-path /com/rfirma/Custodio1 --method com.rfirma.Custodio1.Sign ana 4161 0 0 "[$(echo $digest | tr ' ' ',')]"
bytes() { echo "[$(echo $* | tr ' ' ',')]"; }
gdbus call --system --dest com.rfirma.Custodio1 --object-path /com/rfirma/Custodio1 --method com.rfirma.Custodio1.SignBatch ana 4161 0 0 "[$(bytes $d1),$(bytes $d2),$(bytes $d3)]" 'Contrato Peñíscola.pdf'
```

   `$d1`, `$d2` and `$d3` are those of step 6. With an RSA key use mechanism 1 and put `$prefix` before each hash. The output is the same data
   as `busctl` prints, in GVariant text: convert it to bytes and verify it as above.

   Write the versions in the form (`busctl --version` or `gdbus` from `gio`, `firefox --version`, `pkaction --version`, `gnome-shell --version`).

## 35. M9 acceptance 15: Bazzite, KDE Plasma, the Flatpak Firefox

As section 34, on Bazzite with KDE Plasma and the Flathub Firefox (it ships with the image), **no Custodio installed**. The dialog names the
Flatpak app by its app-id, `org.mozilla.firefox`, which is what you write in the form for the program of the Firefox dialog. What the script
runs and what is a person's is as in section 34.

1. Layer the package and reboot ([docs/install.md](install.md), Bazzite):

```console
$ sudo rpm-ostree install ./custodio-0.11.0-1.x86_64.rpm
$ sudo systemctl reboot
```

2. After the reboot import a certificate as in step 2 of section 34 (a person's):

```console for=ec
$ custodio import --id ana ana.p12
warn  ana  ecdsa-p256  encrypted-host
      Root, and anyone with a copy of /var/lib, can use this key.
      Delete the original: shred -u ana.p12
      Restart Firefox, and any program using Custodio, to see the key.
```

With the RSA certificate of badssl.com the first line is:

```console for=rsa
$ custodio import --id ana ana.p12
warn  ana  rsa2048  encrypted-host
      Root, and anyone with a copy of /var/lib, can use this key.
      Delete the original: shred -u ana.p12
      Restart Firefox, and any program using Custodio, to see the key.
```

3. Close Firefox completely and run `custodio setup browsers enable` as in step 4 of section 31. Open https://client.badssl.com/ in the
   Flatpak Firefox (a person's) and approve the dialog: the page turns green. Read the program in the dialog (`org.mozilla.firefox`) and the key.
4. Do steps 4 to 7 of section 34 on this machine (the pair of blocks of your key's type), with `busctl` (on KDE the dialog is Plasma's, and what it names may differ: write what you
   read). The dialog of the batch shows the count 3 and the title. Write the versions in the form (`rpm-ostree status` for the image,
   `plasmashell --version`, `flatpak info org.mozilla.firefox`, `flatpak --version`, `pkaction --version`).

## 36. M9 acceptance 16: the 15s policy at client.badssl.com

With the key `ana` of section 34 and the Firefox of that section. Nothing is remembered until you choose it. Set the policy (a person's:
approve the polkit dialog; the command says what it costs):

```console
$ custodio confirm ana 15s
For 15 seconds after you approve one signature, a compromised program, or any code in the same process, can sign anything with this key, unseen.
A Flatpak's processes share that approval.
A polkit rule added meanwhile applies only from the next dialog.
ok    ana  approval remembered for 15 seconds
```

1. Close Firefox completely and open https://client.badssl.com/ (a person's). Count the dialogs: **one**, if the page loads within 15 seconds
   (a page may make several connections; the first approval covers the signatures of the next 15 seconds or 6 signatures). Write the number.
2. Wait more than 15 seconds and reload the page with Ctrl+Shift+R (a person's). A **second** dialog must appear. Write the total number of
   dialogs. A plain reload may sign nothing, and then nothing asks ([F246](findings/F246.md)).
3. Count the journal entries of `Sign` made without asking, and all those of `Sign`. The numbers below are those of the test fixture; yours are
   what you write in the form (a person's: the real journal):

```console
$ journalctl -b -o json _SYSTEMD_UNIT=custodio.service _UID=$(id -u custodio) CUSTODIO_OPERATION=sign | wc -l
4
$ journalctl -b -o json _SYSTEMD_UNIT=custodio.service _UID=$(id -u custodio) CUSTODIO_OPERATION=sign CUSTODIO_REMEMBERED=yes | wc -l
2
```

   The entries made without asking are the second number; the first minus the second are the ones that were asked. The dialogs you
   counted, with those of `Sign` in section 34 if it was the same boot, must match the entries that were asked ([docs/audit.md](audit.md#remembered-approval)).
4. Return the key to `always`:

```console
$ custodio confirm ana always
ok    ana  asks every time
$ custodio list | grep '^ana '
ana  ecdsa-p256  encrypted-host  always  custodio test p256  2126-10-03
```

   The line of your key shows `always` in the fourth column; the rest is your key's.

5. Reload the page again with Ctrl+Shift+R, several times (a person's): **every** signature must ask again. Write what you saw.

## 37. M9 acceptance 17: the documents against the specification

A person reads [docs/threat-model.md](threat-model.md), [docs/api.md](api.md), [docs/audit.md](audit.md) and the reworded rules in
`CLAUDE.md` against the threat model of the M9 specification, and writes in the form of section 38 each place where an item is missing,
wrong or contradicted by another document, with the file and the line. Nothing is run here.

```text
Items to find: every signature asks polkit, a SignBatch once for its closed list of hashes; the only remembered approval is that of a key whose owner
chose 15s, 15 seconds or 6 signatures, for the same process, key and method Sign, ended by a restart; the remembered approval is not for SignBatch,
import, deletion or replacement; the dialog of a batch shows the count and the title as the program's words, never as Custodio's; the journal marks
a signature made without asking (CUSTODIO_REMEMBERED=yes) and a batch has its own operation and count; a change of policy is an entry; filter by the
service's uid, since any process can write the same fields; `15s` is the owner's risk and what it exposes is said; no rule says "never cache an
authorization" without its one exception; no sentence contradicts another document.
```

## 38. M9 result form

One copy per machine (Fedora 44 GNOME for section 34, Bazzite KDE for section 35; the numbers of section 36 on either). OS or image
(`cat /etc/os-release`, `rpm-ostree status` on Bazzite) ________ Desktop and its version ________ Firefox (version; on Bazzite
`flatpak info org.mozilla.firefox`) ________ Flatpak (Bazzite, `flatpak --version`) ________ polkit (`pkaction --version`) ________
Custodio package (`rpm -q custodio`) ________ D-Bus client (`busctl --version`, or the `gdbus` version) ________

| Step | Pass / fail | The line on the screen that shows it |
|---|---|---|
| 34.1 / 35.1 install | | |
| 34.2 / 35.2 import | | |
| 34.3 / 35.3 Firefox signs in at client.badssl.com; program and key read in the dialog | | |
| 34.5 `Sign`: program and key read in the dialog; `Verified OK` | | |
| 34.6 `SignBatch`: count 3 and the title read in the dialog; three `Verified OK` | | |
| 34.7 `gdbus` variant, if used | | |
| 35.4 steps 4 to 7 of section 34 on KDE | | |
| 36 one dialog on a load within 15 s | | |
| 36 a reload after 15 s asks again | | |
| 36 number of dialogs | | |
| 36 number of journal entries made without asking (`CUSTODIO_REMEMBERED=yes`) | | |
| 36 after `confirm ana always`, every signature asks again | | |
| 37 documents against the specification | | |

Every place the documents were not enough (file, step, what you needed and did not find):

________

Report the filled form to the milestone approver as in section 9. Do not paste key files, passwords or the `.p12`.
