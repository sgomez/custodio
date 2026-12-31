# Threat model

This is the threat model of Custodio as released. To report a vulnerability, see [SECURITY.md](../SECURITY.md). For how to use the product, see the [README](../README.md).

## What is protected, and from whom

Custodio keeps the private key of a certificate in a service of its own, under its own uid, and asks you through polkit
before every use of it, with one exception you choose per key (the [`15s` policy](#the-15s-policy)). The thing it protects is **the use of your keys without your knowledge**. The threat it is
built against is a process running as you, an AI agent with a shell or a script that went wrong included, that signs, imports,
deletes or replaces something **by mistake**, or that looks for ways around the dialog (reading the keyring, finding
a `.p12`). Such a process cannot read or copy the key, cannot sign without a polkit approval (for that call, for the closed list of one
`SignBatch`, or, for a key whose owner chose `15s`, within the remembered approval), and cannot sign without leaving an entry in
the journal.

Each key belongs to the uid that imported it. Another uid cannot list it, sign with it, delete it or learn that it exists:
to that caller it looks exactly like a key that does not exist.

## In scope

- **A process of the user that signs by mistake.** Every `Sign` and every `SignBatch` calls polkit, except a `Sign` within a
  remembered approval of a `15s` key; one approval of a `SignBatch` covers its closed list. Every import, deletion and
  certificate replacement needs a polkit approval for that call. An authorization is never cached, except the remembered
  approval of a key whose owner chose `15s`, within the limits below. No signature, import, deletion or replacement happens
  without a journal entry, and a process of the user cannot remove or rewrite the service's entries.
- **A request the person did not mean to approve.** The dialog of a signature, a batch, a deletion and a replacement names the
  calling program and the key; the dialog of an import names the program. A batch has a dialog of its own that says how many
  signatures it approves.
- **Untrusted text in the dialog.** The program's name (a process name and a Flatpak app-id are chosen by the caller), the batch
  title and the key id are hostile input. None of them can change the rest of the dialog in GNOME Shell, KDE's agent or
  `pkttyagent`: markup, line breaks, control and bidirectional characters, escape sequences and length were run.
- **The program never decides an authorization.** It is shown as a hint. It changes neither the polkit action, nor the subject
  polkit is asked about, nor the result. A program that cannot be identified is shown as unknown, and the request proceeds
  exactly as if it had been identified.
- **The service gets no new privilege for this.** It names the program with what any unprivileged process can read; of another
  user's `/proc/<pid>` it reads only `comm`. Its unit gains no capability and loosens one setting, `ProtectProc=default`.
- **A batch is a closed list.** One approval covers exactly the items of one `SignBatch` call: all known before the dialog, at
  most 8 items, signed in order or not at all, and kept for nothing else. A batch leaves one journal entry with its count; a
  failed batch is never recorded as signed.
- **A remembered approval is narrow.** It exists only for a key whose owner chose `15s`, after a polkit approval of a `Sign`
  whose dialog said so. It covers only further `Sign` calls from the same pinned process with the same key, ends 15 seconds
  after the approval or after 6 signatures, whichever comes first, and lives only in the service's memory. Any other process,
  key or operation asks, and a denied, cancelled or failed dialog remembers nothing. Each signature under it is journalled and
  marked as made without asking.
- **Changing a key to `15s` needs polkit,** under an action of its own that an administrator can deny. Going back to `always`
  asks nothing: it only removes a convenience. Every change is journalled.
- **Another uid.** Ownership follows the uid the bus reports. A caller cannot list, sign with, delete, replace the certificate of, or
  learn whether there is a key of another uid. The service tries no import password before polkit approves, so import is no oracle.
- **Hostile input.** A client may send arbitrary or malformed PKCS#11 input, sizes and call sequences, and may shape everything the
  service reads about it, such as the contents and type of `/.flatpak-info` in its own mount namespace. The parsers are bounded and fuzzed.
- **Reading the state directory.** Root, a backup of `/var/lib` and a copy of the disk can read `/var/lib/custodio`. For a `tpm` key
  nothing there, alone or with anything else on the disk, lets anyone rebuild the key or use it on another machine; the TPM's export
  commands fail for it.
- **Storage downgrade.** The service never stores a key with weaker protection than the machine can give without saying
  so: an import that needs `encrypted-tpm` fails rather than storing a host-bound credential under that kind, and the kind
  is always visible (`custodio import` prints it, `custodio list` shows it).
- **Firmware updates.** No credential is bound to a PCR, so a firmware or `dbx` update does not make a key unusable.
- **Installing where authorization is weak.** Where the system bus lacks `ProcessFD`, polkit falls back to process ids,
  which can be raced. The packages refuse such a system, and the service refuses to sign on one if it was installed anyway.
- **The package lifecycle.** An upgrade, reinstall, removal or purge does not delete, rewrite, re-own or loosen the
  state directory or the key files, and the maintainer scripts, which run as root, do not read, copy or log key material.
- **The Firefox snap socket** ([browser routes](threat-model-browsers.md#the-firefox-snap-socket)): a peer that is not the Firefox snap, a call beyond listing and signing, a socket
  replaced by the snap, and a peer that exhausts the service.
- **The Flatpak Firefox** ([browser routes](threat-model-browsers.md#the-flatpak-firefox)): every signature, import, deletion and replacement asks polkit about the process the bus pins, the app's
  `xdg-dbus-proxy`; the app-id is a record, never an authorization. One permission, one app, one user. `disable` restores what `enable`
  changed. Failure is closed.
- **The registration command** ([browser routes](threat-model-browsers.md#the-registration-command)): it writes only to the user's files named there.
- **The fingerprint command** ([docs/fingerprint.md](fingerprint.md)). `custodio setup fingerprint enable` writes one file,
  `/etc/pam.d/polkit-1`, and only when the vendor file it includes exists; on a system it does not know it refuses rather than guesses. It
  must not lock anyone out of polkit (a failed or missing finger falls back to the password), never destroys a file it did not write,
  and writes atomically with the mode, owner and label of the other files in `/etc/pam.d/`.
- **`custodio doctor`** ([docs/doctor.md](doctor.md)) changes nothing: it reads and reports. It needs no root and opens no polkit
  dialog; asking fprintd may start it through bus activation.
- **Certificate text.** Subject and issuer names in a `.p12` are chosen by whoever made the file: they are printed as data, never
  interpreted.
- **The shell completions** ask nothing of polkit, write nothing and fail silently: a completion never shows a dialog, and an
  absent or slow service gives no candidates and no error.

## Out of scope

Custodio does not defend against:

- **A hostile process running as your uid, outside any sandbox.** It can register its own polkit authentication agent
  and answer the dialog itself, replace the module copy in your home, edit your browser profiles and drive the browser.
- **Root controlling the running machine.** Root can use a key of any kind while the machine runs, and can read an
  `encrypted-tpm` or `encrypted-host` key from the service's memory.
- **Physical access, a compromised kernel,** attacks on the TPM or its bus (interposers, fault injection), firmware TPM
  vulnerabilities and TPM side channels.
- **Tampering with the journal by root** or a group allowed to change journal files; the Linux audit subsystem; forwarding entries.
- **A compromise of snapd, of AppArmor or of the snap's publisher,** and a snap whose confinement was loosened (devmode, classic
  confinement). Escapes from the Flatpak sandbox, flaws in `bubblewrap`, `xdg-dbus-proxy` or Flatpak, and a compromise of Flathub or
  Mozilla's build.
- **fprintd, libfprint and the reader's driver.** Whether a finger is matched, and by what, is theirs. Custodio only asks PAM.
- **An administrator who edits PAM after `enable`.** A file that was edited is the administrator's: Custodio does not touch it again,
  and a change that removes the vendor include or the fingerprint line is theirs to answer for.
- **A compromised package.** The maintainer scripts and the files the package installs run as root; a package that was tampered
  with can do anything root can.
- **A hostile package mirror,** the integrity of package downloads, and an administrator who deliberately switches the
  system bus to a daemon that lacks `ProcessFD` after installing.

- **An administrator's polkit rules that grant Custodio's actions without asking,** agents other than GNOME Shell's, KDE's and
  `pkttyagent` (nothing is guaranteed for them), and **the content of what is signed,** which the service never sees.

## Not guaranteed

- **That the program named is the program that asks.** Only a snap's AppArmor label is hard to imitate. A Flatpak app-id comes
  from a cgroup scope name that a process of the user can create ([docs/audit.md](audit.md#flatpak-app-id)); a native process
  sets its own name. The dialog names it as a hint, not proof.
- **That the title describes what is signed.** The service sees only hashes; a batch's title is the client's word, shown as such.
- **That a remembered approval signs only what you meant.** For the 15 seconds after an approval on a `15s` key (or until 6
  signatures), a compromised program, or any code in the same process, can sign anything with that key without a dialog: the
  service sees only a hash. For a Flatpak the process is its `xdg-dbus-proxy`, so every process in that sandbox shares the
  approval. Polkit is not asked meanwhile, so a rule an administrator adds applies only from the next dialog. This is the cost you
  accept by choosing `15s`; `custodio confirm`, the README and the release notes say so.
- **That an administrator's denial of the `15s` action changes existing keys.** It stops new changes to `15s`; keys that already
  have it keep it until their owner sets `always` or deletes them.
- **That one batch approval is one document.** A batch is that many signatures approved at once, and a substituted hash in it is
  as invisible as in a single `Sign`. The dialog cannot prove what is being signed. The module hashes inside the client's process, so a client can hand
  the service any hash, and the dialog shows no file: it names the program and the key, and you approve a signature, or the
  signatures of a batch, by them.
- **That an entry identifies a person.** It records the uid and pid of the calling process at the time; a pid can be reused. Rate
  limiting, a full disk, volatile storage or rotation can drop entries after submission, and any local process can write entries with
  the same text: only the journal's trusted fields (unit, sender uid) show that one came from the service (`docs/audit.md`).
- **That the app-id is authentic.** For a flatpak caller it is a record, never an authorization; the pid in such an entry is the proxy's.
- **That root cannot use a `tpm` key.** It can: the key has no PIN and no PCR policy, by design, because polkit is the barrier to use.
  Whoever can talk to the TPM and read the state directory can sign on that machine, but cannot copy the key.
- **That the encrypted kinds protect as much as a TPM key.** They do not. `encrypted-tpm` and `encrypted-host` are decrypted in the
  service's memory to sign, so root can take the key. An `encrypted-host` key protects against almost nothing beyond a copy of the state
  directory alone: a backup of `/var/lib` or a disk copy carries the key and the host key together. Import falls back to these kinds
  without asking.
- **That a decrypted key never reaches a disk.** The encrypted kinds need encrypted swap and, if the machine hibernates, an encrypted
  hibernation image: the service decrypts a key in memory to sign, and swap or a hibernation image holds memory in the clear unless it is
  encrypted. The service sets its core limit to 0 and its dumpable flag off at start (no core file, no apport or systemd-coredump
  report with its memory), and its unit sets `LimitCORE=0` and `MemorySwapMax=0`; hibernation writes all memory, so these do not help
  there. Root reading the running service's memory stays excluded.
- **That keys survive a TPM clear.** A TPM clear, some firmware updates of firmware TPMs or a replaced motherboard change the TPM's
  owner hierarchy, and every key wrapped under it is lost; the only recovery is importing the `.p12` again. Keys bound to the host key
  are lost with it or with a change of machine id.
- **Erasure.** Deleting a key removes it and its file from the state directory; copies of its bytes may survive in filesystem
  blocks, snapshots and backups.
- **Ownership across uid reuse.** Ownership follows the numeric uid: if a removed account's uid is given to someone else, the new
  account owns the old keys.
- **SELinux confinement.** Custodio ships no SELinux policy and gets no protection from it.
- **Import.** The `.p12` and its password pass through your session and, once, the service's memory. If the original `.p12` stays
  on disk, Custodio protects nothing: delete it after importing.
- **Platforms.** `encrypted-tpm` was run end to end on a virtual TPM on Ubuntu 26.04, not on real firmware, and not on Fedora or Arch. On
  Debian 13 (run) and RHEL/Alma 10 (inferred, not run), with systemd 257, the daemon binds user credentials to a PCR when a TPM is
  present, the service refuses them, and `encrypted-tpm` is unavailable. A systemd older than 257 is not supported.
- **That the override covers only Custodio.** With `custodio setup fingerprint enable`, the finger answers every polkit action, not only
  Custodio's: `pkexec`, software installation, disk management and the actions that ask for an administrator accept it too.
  Custodio cannot narrow it: PAM has one service for polkit.
- **That a finger is as strong as a password.** It is weaker: a fingerprint can be copied from surfaces, some readers are fooled by a
  copy, and it can be taken from a person who is asleep or coerced. Keep the fingerprint off if you need the password barrier.
- **That a finger at the machine cannot approve a remote request.** On Ubuntu the polkit helper is socket activated, so an authentication
  started from an ssh session also asks for the finger, and a touch on the local reader approves it. On Fedora `pam_fprintd` skips remote
  sessions (observed; the reason is inferred).
- **The login and lock screens.** They are not Custodio's. On Ubuntu, and on any GNOME where
  `org.gnome.login-screen enable-fingerprint-authentication` keeps its default `true`, enrolling a finger is enough for the lock
  screen to accept it, with or without Custodio's override. [docs/fingerprint.md](fingerprint.md#the-gnome-lock-screen-on-ubuntu)
  says how to turn it off. Fedora and Bazzite keep it off (authselect); Omarchy uses a separate file.
- **That the password path survives a vanished vendor file.** If the file `/etc/pam.d/polkit-1` includes disappears (a polkit package that
  moves it), polkit's password path fails while the finger works. `sudo` is unaffected, so the system can be recovered. `custodio doctor`
  detects it; nothing watches between its runs.
- **Debian 13 and Alma 10 with a finger.** The runs with a virtual fingerprint sensor were made on Ubuntu 26.04, Fedora 44, Bazzite and
  Omarchy ([report](reports/polkit-fingerprint.md)), not on them; where their polkit keeps its PAM file was not checked. On them `enable`
  proceeds only when the vendor file is at `/usr/lib/pam.d/polkit-1` and there is no `/etc/pam.d/polkit-1`, and refuses otherwise.
- **That the Flatpak Firefox reaches no more than the snap.** It reaches every method (`ImportP12`, `ListKeys`, `DeleteKey`,
  `ReplaceCertificate`, `Sign`), each behind its own polkit dialog except `ListKeys`; the snap socket offers list and
  sign only. A compromised Firefox can read your keys' ids and certificates unseen, and ask to delete a key, lost if you approve.
  Narrowing it would mean deciding on the app-id; any native program of yours reaches every method.
- **That the dialog or the journal names Firefox.** The dialog names the Flatpak app by its app-id, a hint read from a
  cgroup scope name; the journal has the pid of `xdg-dbus-proxy`, and `org.mozilla.firefox` as the record
  `CUSTODIO_APP_ID` ([docs/audit.md](audit.md#the-flathub-firefox)).
- **That the Flatpak's copy of the module is safe from the app.** The sandboxed app can rewrite `~/.var/app/org.mozilla.firefox/custodio/`, as the
  snap can its copy; it gets only what it already has, since it runs that code itself.
- **That the route lasts.** It rests on Flatpak behaviour that a later Flatpak or Flathub manifest may change. If it breaks, nothing is
  exposed: Firefox's security devices list the module with no token. The service shows no error.
- **One dialog per page.** TLS client authentication signs once per handshake. With an `always` key each signature asks, so a
  page with several connections shows several dialogs; with a `15s` key the first asks and the others within the approval do not.

## The 15s policy

Each key has a policy: `always` (the default, every `Sign` asks) or `15s`. `custodio confirm KEY 15s` sets it after a polkit
dialog and says what it costs; `custodio list` shows it. After you approve a `Sign` with a `15s` key, the same process can sign
again with that key for 15 seconds or 6 signatures, whichever ends first, without a dialog. Nothing else is remembered (not another process, key, `SignBatch`, import, deletion or replacement), and a restart ends it.

To see them, filter by the service's uid and the field of the entry:

```bash
journalctl _SYSTEMD_UNIT=custodio.service _UID=$(id -u custodio) CUSTODIO_OPERATION=sign CUSTODIO_REMEMBERED=yes
journalctl _SYSTEMD_UNIT=custodio.service _UID=$(id -u custodio) CUSTODIO_OPERATION=change_policy
```

The second lists every change of a policy. Any process can write a line with the same fields: the filter on `_UID` is what shows
the service wrote it ([docs/audit.md](audit.md#remembered-approval)). To end the exposure of a key, return it to `always`:

```bash
custodio confirm ana always
```


## Full-disk encryption

Without it, whoever takes the machine, or its disk and TPM together, can use the keys: a `tpm` key cannot be copied out of the TPM, but
the TPM signs for whoever holds the machine, and the other kinds are files anyone who can read the disk can try to use. Full-disk
encryption (LUKS, also under LVM) keeps a stolen disk or powered-off machine from being used, and it is yours to set up.

At start the service checks, without an external tool, whether the block devices under its state directory include dm-crypt, and journals
the result. `custodio import` and `custodio list` warn on standard error when it is `not-encrypted` or `unknown`; the warning blocks
nothing. `unknown` on a disk the service cannot classify (btrfs, a filesystem's own encryption, a network filesystem) is a reason to look,
not proof of a problem. The rules are in the [README](../README.md#full-disk-encryption) and `docs/findings/F180.md`.
