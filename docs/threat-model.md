# Threat model

This is the threat model of Custodio as released; it stands alone. To report a vulnerability, see [SECURITY.md](../SECURITY.md). For how to use the product, see the [README](../README.md).

## What is protected, and from whom

Custodio keeps the private key of a certificate in a service of its own, under its own uid, and asks you through polkit
before every use of it. The thing it protects is **the use of your keys without your knowledge**. The threat it is
built against is a process running as you, an AI agent with a shell or a script that went wrong included, that signs, imports,
deletes or replaces something **by mistake**, or that looks for ways around the dialog (reading the keyring, finding
a `.p12`). Such a process cannot read or copy the key, cannot sign without a polkit approval for that one call, and cannot
sign without leaving an entry in the journal.

Each key belongs to the uid that imported it. Another uid cannot list it, sign with it, delete it or learn that it exists:
to that caller it looks exactly like a key that does not exist.

## In scope

- **A process of the user that signs by mistake.** Every signature, import, deletion and certificate replacement needs a polkit
  approval for that call, never reused for a later one. None happens without a journal entry, and a process of the user cannot remove
  or rewrite the service's entries.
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
- **The Firefox snap socket** (below): a peer that is not the Firefox snap, a call beyond listing and signing, a socket
  replaced by the snap, and a peer that exhausts the service.
- **The Flatpak Firefox** (below): every signature, import, deletion and replacement asks polkit about the process the bus pins, the app's
  `xdg-dbus-proxy`; the app-id is a record, never an authorization. One permission, one app, one user. `disable` restores what `enable`
  changed. Failure is closed.
- **The registration command** (below): it writes only to the user's files named there.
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

## Not guaranteed

- **Intent.** The dialog cannot prove what is being signed. The module hashes inside the client's process, so a client can hand
  the service any hash, and the dialog shows no key or file: you approve "a signature" by the calling program.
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
- **That the dialog or the journal names Firefox.** GNOME's dialog names no program; the journal has the pid of `xdg-dbus-proxy`, and `org.mozilla.firefox` only
  as the record `CUSTODIO_APP_ID` ([docs/audit.md](audit.md#the-flathub-firefox)).
- **That the Flatpak's copy of the module is safe from the app.** The sandboxed app can rewrite `~/.var/app/org.mozilla.firefox/custodio/`, as the
  snap can its copy; it gets only what it already has, since it runs that code itself.
- **That the route lasts.** It rests on Flatpak behaviour that a later Flatpak or Flathub manifest may change. If it breaks, nothing is
  exposed: Firefox's security devices list the module with no token. The service shows no error.
- **Several dialogs per page.** TLS client authentication signs once per handshake, and each signature asks.

## The Firefox snap socket

The Firefox snap is confined by AppArmor. It cannot call the service on the system bus, and it sees its own base's
`/usr`, not `/usr/lib/custodio`. For it the service listens on one more socket, `/run/snap.firefox/custodio.sock`, and
`custodio setup browsers enable` places a copy of the module in `~/snap/firefox/common/` that connects there. The report is
[docs/reports/firefox-snap.md](reports/firefox-snap.md).

**What the service checks.** On every connection it reads from the kernel the peer's credentials, its pidfd and its security
label, once per connection, and serves the connection only if all three exist and the label is exactly one plain AppArmor
profile of the `firefox` snap in enforce mode. An unconfined process, a process of another snap, a stacked label
(`snap.firefox.firefox//&unconfined`, which is what a user's process gets by entering the profile with `aa-exec`), a child
profile, an SELinux context, a peer with a uid that does not map to the real one: refused before any call, whatever the uid, root
included. The socket offers `ListKeys` and `Sign` only; import, delete and certificate replacement fail as unknown methods and ask
nothing. Every signature asks polkit about the peer itself, pinned by its pidfd, and nothing the peer sends (a pid, uid, label or
name) is trusted. Connections, message size and handshake time are bounded, so a peer cannot stop the service from serving the
bus or other peers.

**The socket cannot be replaced by the snap.** AppArmor lets the snap write in `/run/snap.firefox/`, so the directory is
owned by root, mode 0755, and the service refuses to serve a socket whose directory is not owned by root and writable by
root alone. DAC then stops the snap from replacing the socket.

**The undocumented snapd rule.** The snap reaches the socket because snapd's AppArmor template gives every strict snap the rule
`/run/snap.@{SNAP_INSTANCE_NAME}/** mrwklix` for its own scratch directory (since snapd 2.36.1, 2018). No snapd documentation promises
it, and it is not a supported interface. The supported ones cannot carry this: `dbus` needs a slot that is a snap and a plug from
Mozilla, and `pkcs11` is Ubuntu Core only.

**If snapd changes the rule,** the connection is denied and the module's copy finds no service. Nothing is exposed: the failure is closed.
It shows as **the registered copy sees no slot**: Firefox's security devices list the module and no token, and no key is offered. The
service shows no error; the end-to-end test on Ubuntu 26.04 detects the day it changes. Only the `firefox` snap gets a socket: Chromium,
Thunderbird and a parallel instance (`firefox_x`) see no slot. The Flatpak Firefox has its own route, below.

**What stays true even with the socket working.** A compromised Firefox snap can list your keys unasked and request
signatures; each signature shows a polkit dialog, as on the bus, and if you approve one without reading it you have authorized the snap.
The module copy in the snap is code in your home that the browser loads as you, so its integrity rests on your account: a hostile process
of your uid can replace it (out of scope above). The socket exposes no more than the bus does to a caller with your uid.

## The Flatpak Firefox

The Flathub Firefox (`org.mozilla.firefox`, as on Bazzite) can neither read `/usr/lib/custodio` nor reach the system bus. As you, never
as root, `custodio setup browsers enable` adds `com.rfirma.Custodio1=talk` under `[System Bus Policy]` in
`~/.local/share/flatpak/overrides/org.mozilla.firefox`, places a copy of the module in `~/.var/app/org.mozilla.firefox/custodio/` and
registers it in each profile of both profile roots.

**Who the caller is.** The bus pins the proxy, so polkit is asked about its process and the journal has its pid.
The app-id comes from a cgroup scope name, goes to the journal as `CUSTODIO_APP_ID` and decides nothing.

**What the command grants.** One permission, to one app, for you. It never touches a system-wide override, another app, another key,
or a value you set for this key (`none`, `see` or `own` stays, and the command says so). `disable` removes the key only if `enable`
added it and it is still `talk`, and deletes the override file only if `enable` created it and nothing else is in it. What `enable` added
is recorded under `$XDG_STATE_HOME/custodio/` (default `~/.local/state/custodio/`), out of the sandbox's reach, so it cannot make
`disable` leave the permission behind.

**Hostile input.** The app writes under `~/.var/app/org.mozilla.firefox/`, so what the command reads there is untrusted; the rules of the
registration command apply (bounded and fuzzed parsers, no symlink followed into a write, profile lock, atomic writes, only Custodio's
entries touched). System-wide overrides are out of scope.

## The registration command

`custodio setup browsers enable` writes into the home of the user who runs it, and touches only that user's browser profiles (Firefox, its
derivatives, the Firefox snap and the Flatpak Firefox), the snap directory `~/snap/firefox/common/`, and for the Flatpak its `custodio/`
directory, its user override and the record of what was added. It refuses to run as root or under `sudo`, does not edit a profile a
running browser holds (it tells you to close it), writes the module copy and each profile through a scratch copy and `rename(2)`, changes
only entries that point to a Custodio module, and uses NSS's `modutil` to write the NSS database.

A copy left in `~/snap/firefox/common/` after the package is removed is inert: the socket is gone, so the browser sees no slot. Run
`custodio setup browsers disable` before you uninstall. Do not load the module through the Firefox "Browse" button: it goes through the
document portal and the snap is then denied access to the file.

## Full-disk encryption

Without it, whoever takes the machine, or its disk and TPM together, can use the keys: a `tpm` key cannot be copied out of the TPM, but
the TPM signs for whoever holds the machine, and the other kinds are files anyone who can read the disk can try to use. Full-disk
encryption (LUKS, also under LVM) keeps a stolen disk or powered-off machine from being used, and it is yours to set up.

At start the service checks, without an external tool, whether the block devices under its state directory include dm-crypt, and journals
the result. `custodio import` and `custodio list` warn on standard error when it is `not-encrypted` or `unknown`; the warning blocks
nothing. `unknown` on a disk the service cannot classify (btrfs, a filesystem's own encryption, a network filesystem) is a reason to look,
not proof of a problem. The rules are in the [README](../README.md#full-disk-encryption) and `docs/findings/F180.md`.
