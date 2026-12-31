# Custodio client API

The interface a client sees on the system bus. Service `com.rfirma.Custodio1`, object `/com/rfirma/Custodio1`,
interface `com.rfirma.Custodio1`. `just api-contract` checks the items below (methods, arguments, results,
properties, error names, storage kinds, polkit actions) against the running service, the error type, the client's
constants and the shipped policy file;
the prose is not checked.

Key ids are 1 to 59 bytes of `[A-Za-z0-9_-]` and do not end in `-cert`. Mechanisms are the PKCS#11 numbers:
`CKM_RSA_PKCS` 0x0001, `CKM_RSA_PKCS_PSS` 0x000D, `CKM_ECDSA` 0x1041; hashes (PSS only) `CKM_SHA256` 0x0250,
`CKM_SHA384` 0x0260, `CKM_SHA512` 0x0270.

## Detection

How a client finds out whether Custodio can be used. Each example below is run by `scripts/test-docs-api.sh` on a private
bus, as written, with `--system` pointed at that bus; the results shown are what it checks. Use the steps in order:

1. Connect to the system bus. Inside flatpak the bus socket is the one of `xdg-dbus-proxy`. A failure to connect is not
   a Custodio problem.
2. `NameHasOwner` of `com.rfirma.Custodio1` is `true`: Custodio is installed and running. Go on to call it.
3. `false`: look for the name in `ListActivatableNames`. If it is listed, Custodio is installed but not running: go to
   step 4. If it is not listed, Custodio is not installed, or the sandbox does not let the application see it (see
   "From a flatpak"): tell the person to install Custodio and, inside flatpak, to check the permission below.
4. Call `StartServiceByName` with the name and flags 0 (or just make the call: the bus starts the service). A result of
   `1` or `2` means it started. Treat any error as not activatable and show its name and message to the person; do not
   rely on one error name, because the name depends on the bus (see below).
5. After that, every error comes from Custodio and is one of the names under "Errors", not a detection result.

On a host where the service is not installed, the steps give this (dbus-daemon shown; `ServiceUnknown` is the error name):

```console server=absent fails=yes
$ busctl --system call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus NameHasOwner s com.rfirma.Custodio1
b false
$ busctl --system call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus ListActivatableNames | grep -qF '"com.rfirma.Custodio1"' || echo not listed
not listed
$ busctl --system call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus StartServiceByName su com.rfirma.Custodio1 0
Call failed: The name com.rfirma.Custodio1 was not provided by any .service files
```

And when the service runs:

```console
$ busctl --system call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus NameHasOwner s com.rfirma.Custodio1
b true
```

### The three situations

| Situation | `NameHasOwner` | `ListActivatableNames` | `StartServiceByName` |
|---|---|---|---|
| Running | `true` | lists the name | `2` (already running) |
| Installed, not activatable | `false` | lists the name | an error (see below) |
| Not installed, or blocked by the sandbox | `false` | does not list the name | `ServiceUnknown` |

What "not activatable" looks like depends on the bus, so branch only on the failure: `ServiceUnknown` or `NameHasNoOwner`
(dbus-broker), `org.freedesktop.systemd1.UnitMasked` or `org.freedesktop.systemd1.NoSuchUnit` (dbus-daemon under
systemd), or no reply at all (dbus-daemon, a unit that fails to start; the call times out after 25 s). On a bus without
systemd that runs the activation file, `org.freedesktop.DBus.Error.Spawn.ChildExited`. `GetNameOwner` fails with
`NameHasNoOwner` whenever the service does not run. The message text is for people and is not part of the interface.

### From a flatpak

A sandboxed application sees only the bus names it is allowed to talk to. Give it the permission with the
`finish-args` entry `--system-talk-name=com.rfirma.Custodio1`, or for one user:

```sh
flatpak override --user --system-talk-name=com.rfirma.Custodio1 org.example.App
```

With the permission, through the proxy every step above gives the same result as on the host, including the error
names. Without it, the name is blocked by the sandbox and absent from `ListActivatableNames`: `NameHasOwner` is `false`
and a call fails as `ServiceUnknown`, never as `AccessDenied`. A service that is absent and a service that is blocked
look the same through the proxy, so the client cannot tell them apart; when the name is missing from the list inside
flatpak, tell the person both causes and name the permission as the one to check.

## Calling with gdbus

The `org.freedesktop.Platform` flatpak runtime ships `gdbus` and `dbus-send`, not `busctl` (`docs/findings/F102.md`). With
`gdbus` the detection and a `Sign` are (`gdbus` reads the argument types from introspection; `$digest` is the GVariant
text of the bytes, such as `[byte 0x00, byte 0x00, …]`):

```sh
gdbus call --system --dest org.freedesktop.DBus --object-path /org/freedesktop/DBus --method org.freedesktop.DBus.NameHasOwner com.rfirma.Custodio1
gdbus call --system --dest org.freedesktop.DBus --object-path /org/freedesktop/DBus --method org.freedesktop.DBus.ListActivatableNames
gdbus call --system --dest com.rfirma.Custodio1 --object-path /com/rfirma/Custodio1 --method com.rfirma.Custodio1.Sign p256 4161 0 0 "$digest"
```

They print `(true,)`, a tuple of an array of names, and `([byte 0x…, …],)` with the signature's bytes.

## Properties

None.

## Methods

### Method `ListKeys`

`(key id, key type, storage kind, DER certificate)` for every key of the caller, and no other. The owner is the
uid the bus reports for the calling connection (checked against its `ProcessFD`); no method takes an owner or a
uid. The key type is `rsa2048` or `ecdsa-p256`, as `ImportP12` returns it. The storage kind is the one stored with
the key (see "Storage kinds"); it is read from the record, so listing never opens the TPM or the credential
service and shows the kind of a key that can no longer be used as well. Asks no polkit. If the caller cannot be identified
the call fails as `AuthorizationUnavailable`, never with an empty list. A key whose certificate cannot be read
fails the call as `Internal` instead of being left out.

One method gives everything a client lists (the PKCS#11 module needs nothing else), so there is no separate
method for certificates.

- out: `a(sssay)`
- bounds: none.

### Method `StateStorage`

Whether the state directory of the service is on an encrypted device: `encrypted` (every path from its filesystem to the
physical devices goes through dm-crypt), `not-encrypted` (a chain read completely that ends at physical devices with no
dm-crypt in it) or `unknown` (anything else: a chain the service cannot read, LVM or RAID it does not classify, a
filesystem's own encryption, a network, overlay or in-memory filesystem). `unknown` is never reported as `encrypted`. The
service finds it once, when it starts, with the access its unit has and no external tool (`docs/findings/F180.md`), and
journals it (`CUSTODIO_STATE_STORAGE`, see `docs/audit.md`); the call returns that value. Read-only: it asks no polkit,
writes no journal entry and changes nothing. Bus only; the snap socket does not serve it. A client that gets
`UnknownMethod` is talking to a service that predates it and shows nothing.

- out: `s`
- bounds: none.

### Method `StateStorageReason`

Why `StateStorage` is `unknown`: one of the values below, found at the same time as `StateStorage` (once, at start) and
returned by every call. The empty string when `StateStorage` is `encrypted` or `not-encrypted`, so a value is present
exactly when the answer is `unknown`. Added after `StateStorage`; names and values are only added, none changed. Read-only:
it asks no polkit, writes no journal entry and changes nothing. Bus only; the snap socket does not serve it. A client that
gets `UnknownMethod` is talking to a service that predates it and shows nothing. The values:

- reason `no-mount`: no mount covers the state directory, or the mount table cannot be read. Check that the service runs with its unit and that `/proc` is available to it.
- reason `not-block-filesystem`: the state directory is on a filesystem that is not on one block device (tmpfs, overlay, a network filesystem, btrfs, or an anonymous device). The service cannot tell whether it is encrypted; keep the state directory on a local ext4, xfs or similar filesystem.
- reason `sysfs-incomplete`: the device tree under `/sys/dev/block` is missing or unreadable for this device, or loops or is too deep. A device that is still being set up (a device-mapper node whose `dm/` directory does not exist yet) shows this; read it again after a restart of the service.
- reason `layer-not-classified`: a layer the service does not classify is in the chain (RAID that is not all encrypted, a device-mapper device that is neither LVM nor dm-crypt, a disk with no hardware link or with devices stacked on it).
- reason `members-disagree`: the members of an LVM or RAID layer are not all alike (some encrypted, some not).
- reason `fscrypt-not-excluded`: the filesystem may encrypt the directory itself (fscrypt), or the check could not be made.
- reason `state-dir-unresolved`: the state directory itself cannot be resolved (the directory is not there).

- out: `s`
- bounds: none.

### Method `ImportP12`

Imports a `.p12` as key `id` of the caller; returns the key type and the storage kind that was chosen. A different user may use the same `id`;
`KeyIdTaken` is only for the caller's own ids.

The order is fixed: (1) the arguments are checked against the bounds below (`InvalidArgs`); (2) the caller is
identified; (3) the caller's own ids are checked (`KeyIdTaken`); (4) polkit is asked once, with
`AllowUserInteraction`, under the action `com.rfirma.custodio.import-certificate` (`PolkitDenied`, or
`AuthorizationUnavailable` if polkit cannot be asked); (5) only after approval is the `.p12` decoded with the
password (`WrongPassword`, `UnreadableP12`, `WrongPasswordOrBadP12`, `UnsupportedKeyType`, `CertificateMismatch`) and stored. So a wrong password
is reported as `PolkitDenied` or `AuthorizationUnavailable` when polkit refuses, and the `.p12` is never opened
without approval. Every call asks again; nothing is cached. A refused call changes nothing.

Once the caller is identified and owns no such id, every call leaves exactly one import entry in the journal (see
`docs/audit.md`), recorded before the reply. If the entry cannot be recorded, the imported key and its certificate
are removed again and the call fails with `AuditUnavailable`: a key is never kept without its entry.

- in `id`: `s`
- in `p12`: `ay`
- in `password`: `s`
- out: `(ss)`, the key type and the storage kind chosen for the key (see "Storage kinds").
- bounds: `id` as above; the password is at most 1024 bytes; RSA 2048 or ECDSA P-256 with one private key and a
  certificate.
- p12 size: `1048576` bytes at most.

### Method `DeleteKey`

Deletes the caller's key `id` together with its certificate. Nothing is kept: afterwards `ListKeys` does not show
the id, `Sign` fails as `NoSuchKey`, neither file is left in the state directory and the id can be imported again.

The order is fixed: (1) `id` is checked against the bounds below (`InvalidArgs`); (2) the caller is identified
(`AuthorizationUnavailable`); (3) the id is looked up among the caller's keys only: a missing id and another user's
id both fail as `NoSuchKey`, with no polkit call; (4) polkit is asked once, with `AllowUserInteraction`, under the
action `com.rfirma.custodio.delete-certificate` (`PolkitDenied`, or `AuthorizationUnavailable` if polkit cannot be
asked); (5) the key is made unusable, the journal entry is submitted, and only then the key file is removed, then
the certificate. Every call asks again; nothing is cached. A denied or unavailable polkit leaves the key and the
certificate in place. Once polkit has been asked (and also when the caller is unknown, once `id` is valid) the call
leaves exactly one entry, whatever the outcome. If the entry cannot be submitted the call fails as
`AuditUnavailable` and the key is as it was: listed, signing, both files untouched. While the entry is pending
`Sign` and a second `DeleteKey` fail as `NoSuchKey`, `ListKeys` omits the id and `ImportP12` of it still fails as
`KeyIdTaken`.

The key goes first, so a failure never leaves a key without its certificate. If the key could not be removed,
both files stay and the call fails as `Internal`. If the certificate could not be removed after the key went, the
call fails as `Internal`; the id is no longer listed and `Sign` fails as `NoSuchKey`, but a leftover certificate
still counts as taken for `ImportP12`. A `DeleteKey` after the service restarts removes the leftover certificate (a
certificate without a key is found by the lookup), as it does for one left over some other way, such as a crash. Anything in the area that is not a plain file of the service
is never touched; such an entry keeps the id taken until an administrator removes it. A key whose removal failed
after the entry went out stays unusable (not listed, `NoSuchKey` for `Sign` and `DeleteKey`) until the service
restarts, though its files may still be there.

Deletes of one id run one at a time, from the lookup to the end: the second one waits, and asks polkit only if the
key is still there once the first has finished. Of two simultaneous deletes of one id exactly one succeeds and the
other fails as `NoSuchKey`. A `Sign` that
already found the key when the delete finishes completes with it; one that looks up later fails as `NoSuchKey`.

- in `id`: `s`
- bounds: `id` as above.

### Method `ReplaceCertificate`

Replaces the certificate stored for the caller's key `id` with another DER X.509 certificate for the same public
key. The key itself is not changed. Afterwards `ListKeys` shows the new certificate with the same id and key type.

The order is fixed: (1) `id` is checked against the bounds below, and `certificate` against the size bound and
against parsing as exactly one DER X.509 certificate, no trailing bytes (`InvalidArgs`), before the caller, any
key, any file or polkit is touched; (2) the caller is identified (`AuthorizationUnavailable`); (3) the id is
looked up among the caller's keys only: a missing id, another user's id and a key a `DeleteKey` has made unusable
all fail as `NoSuchKey`, with no polkit call; (4) polkit is asked once, with `AllowUserInteraction`, under the
action `com.rfirma.custodio.replace-certificate` (`PolkitDenied`, or `AuthorizationUnavailable` if polkit cannot be
asked); (5) the public key of the certificate is compared with the public key of the stored private key: a
certificate for another key, or for a key of another type (including P-384, Ed25519 and RSA of other sizes), fails as
`CertificateMismatch` and nothing changes; (6) the certificate is stored. Every call asks again; nothing is cached.
A refused call changes nothing. There are no chain, revocation or date checks, and no check of key usage or subject:
an expired or self-signed certificate for the key is accepted, and so is the certificate already stored.

The replacement is atomic: the new certificate is written to a temporary file, synced, and renamed over the old one,
so a concurrent `ListKeys` sees the old or the new certificate, never an error or a missing one. If anything fails
before the rename the old certificate stays and no temporary file is left; a failure of the final directory sync
comes after the rename (the new certificate is in place). Either way the call fails as `Internal`. A replace and a
`DeleteKey` of one id never run at the same time (the second waits for the first); a replace that finds the key gone
fails as `NoSuchKey` and leaves no certificate behind.

Once polkit has been asked, the call leaves exactly one journal entry (`replace_certificate`), submitted after the
store and before the reply, and the call fails as `AuditUnavailable` with the old certificate put back if the entry
cannot be submitted. If that restore fails too, the reply is still `AuditUnavailable`. See `audit.md`.

- in `id`: `s`
- in `certificate`: `ay`
- bounds: `id` as above; one DER X.509 certificate, nothing else.
- certificate size: `16384` bytes at most.

### Method `KeyPolicy`

The policy of the caller's key `id`: `always` (every signature asks, as before) or `15s` (the owner chose to remember an
approval for 15 seconds; see `SetKeyPolicy`). A new key is `always`. The policy is stored with the key, so it survives a
restart of the service, and it goes with the key when the key is deleted. A stored policy this version cannot read is
reported as `always`. Asks no polkit and leaves no journal entry, like `ListKeys`; `ListKeys` does not show it.

The order is fixed: (1) `id` is checked against the bounds below (`InvalidArgs`); (2) the caller is identified
(`AuthorizationUnavailable`); (3) the id is looked up among the caller's keys only: a missing id, another user's id and
a key being deleted all fail as `NoSuchKey`.

- in `id`: `s`
- out: `s`
- bounds: `id` as for `DeleteKey`.

### Method `SetKeyPolicy`

Sets the policy of the caller's key `id` to `policy`, which is exactly `always` or `15s` (anything else is
`InvalidArgs`; the case matters). Neither this method nor `KeyPolicy` is served on the snap socket: there they fail as
unknown methods.

The order is fixed, as for `KeyPolicy`: (1) the arguments (`InvalidArgs`); (2) the caller (`AuthorizationUnavailable`);
(3) the key among the caller's keys (`NoSuchKey`), with no dialog; (4) the rule below.

- From `always` to `15s`: polkit is asked once, with `AllowUserInteraction`, under the action
  `com.rfirma.custodio.change-policy`; the dialog names the program, the key and what `15s` allows. If the person
  approves, the policy is stored; if not, the call fails as `PolkitDenied` and the key stays `always`; if polkit cannot
  be asked, as `AuthorizationUnavailable` and nothing changes. The approval is never kept: every change to `15s` asks.
- From `15s` to `always`: nothing is asked. A key can always be made stricter.
- The policy the key already has: nothing is asked, nothing is written, no journal entry is left, and the call succeeds.

Every change, and every change to `15s` that polkit denied or could not decide, leaves one `change_policy` journal entry
with the old and the new policy (see `docs/audit.md`). The entry is submitted before the policy is stored: if it cannot be
submitted the call fails as `AuditUnavailable` and the policy is as it was. Changes and deletes of one key run one at a
time.

**What `15s` allows.** After polkit approves a `Sign` with the key and it signs, the same process can `Sign` again with that
key without a dialog, for 15 seconds from the approval or 6 signatures in all, whichever ends first; failed attempts count.
Nothing else is covered: another process, another key and every other method ask. It also ends when the process exits, the key
is deleted, its certificate replaced or its policy changed, or the service restarts. During that time a compromised program, or
any code in the same process, can sign anything with the key unseen; for a flatpak the process is its `xdg-dbus-proxy`, shared
by the whole sandbox. See the [threat model](threat-model.md#the-15s-policy).

- in `id`: `s`
- in `policy`: `s`
- out: nothing
- bounds: `id` as for `DeleteKey`; `policy` is `always` or `15s`.

### Method `Sign`

Signs `data` with the caller's key `id`, after polkit approves this one call. The key is looked up among the
caller's keys first: a missing id and another user's id both fail as `NoSuchKey`, with no polkit call. Every call
that finds the key asks polkit, except one within the remembered approval of a `15s` key (see `SetKeyPolicy`). A `Sign`
that arrives while the dialog of the same process and `15s` key is open waits for its answer instead of showing another.

- in `id`: `s`
- in `mechanism`: `u`
- in `hash`: `u`
- in `salt_len`: `u`
- in `data`: `ay`
- out: `ay`
- bounds: `id` as above; `data` at most 1024 bytes; `mechanism` one of the three above; `hash` is 0 unless the
  mechanism is `CKM_RSA_PKCS_PSS`, where it must be one of the three hashes; `salt_len` is 0 unless PSS.

A TPM-protected key signs inside the TPM; an encrypted key is decrypted for this one signature and dropped. If the
key can no longer be used the call fails `KeyLost`; if the TPM or the credential service is not usable right now it
fails `TemporarilyUnavailable`. Either way the key is left as it is.

### Method `SignBatch`

Signs a closed list of `items` with the caller's key `id`, all or none, after polkit approves this one list. It is for a
program that has several documents to sign for one person at one moment: one dialog covers the whole list, and the dialog
says how many signatures it approves and the `title` the program gave (a title is what the program says, not something
Custodio checked). Nothing is kept: the next batch asks again, a batch never uses or creates the remembered approval of
a `15s` key, and it does not change what an approved `Sign` of the same key allows. Not served on the snap socket: there
it fails as an unknown method and asks nothing.

The order is fixed: (1) every argument is checked and any failure rejects the whole call as `InvalidArgs`; (2) the caller
is identified (`AuthorizationUnavailable`); (3) the key is looked up among the caller's keys only (`NoSuchKey`, the same
for a missing id, another user's id and a key being deleted); (4) one polkit question, with interaction, under the action
`com.rfirma.custodio.sign-batch`; nothing before (4) shows a dialog. If the person denies, `PolkitDenied`; if polkit cannot
be asked, `AuthorizationUnavailable`; nothing is signed in either case. After approval the items are signed in order. The
first item that fails ends the call with the error `Sign` reports for it (`KeyLost`, `TemporarilyUnavailable`, `Internal`)
and no signature is returned. If the journal cannot record the call, `AuditUnavailable` and no signature. A batch
leaves one journal entry of its own (see Journal below).

The reply is the signatures in the order of `items`.

**Maximum.** A batch has at most 8 items. The limit is what a person can check in one dialog, and it keeps the call
short: `docs/findings/F228.md` measured the service's signing path on a virtual TPM at a median of 11.5 ms (RSA 2048) and
8.1 ms (P-256) per signature on swtpm, and 50 / 42 ms per signature (0.51 s and 0.42 s for 10) on a virtual TPM seen
through `/dev/tpmrm0` in a VM. No hardware TPM was available to measure. The hardware number is an inference, said as
such: a person's laptop took 494 ms for the `CreatePrimary` the path repeats on every signature, so a batch of 8 should
take about 4 s there (**inferred**, not measured) and one of 50 at least 25 s. Send more than 8 and the whole call is
`InvalidArgs`.

**Time.** The end-to-end case `vm-batch-time` signs a full batch of 8 with an RSA 2048 and a P-256 key on a virtual TPM in the Ubuntu 26.04 VM, answers the dialog with a test agent, and fails if the call, from the request to the reply, takes longer than the `batch time bound` below: 5 seconds, a fifth of the 25 s default timeout, so that most of it stays for a person (the measurement above is about 0.4 s for 8 signatures). The bound is never raised to fit a measured run.

**Title.** The title is for the dialog only; it is never written to the journal and nothing is checked about what it
claims. Send none (the empty string) or prepare one to fit: at most 64 characters (Unicode scalars) of ASCII letters and
digits, single spaces (none leading, trailing or next to another), `. , _ - ( ) [ ] : ; + @ # ' / ! ?` and precomposed
Latin letters with diacritics (`á ñ ü ç`, U+00C0 to U+024F except U+00D7 and U+00F7). Anything else fails the whole call as
`InvalidArgs`, before polkit is asked. A title that passes is shown as given (a run of 20 characters without a space
gets an invisible break in the dialog only). The examples below ("Examples") run an accepted title and a refused one.

**Timeout.** The call has to be made with a timeout longer than the default of 25 s of libdbus, sd-bus and GDBus. That
timeout also runs while the person answers the dialog, then the signatures are made, so a call with the default can fail
on the client with a timeout while the person is still reading, or while the batch is signing. Give it the time a person
needs to answer plus a few seconds per signature (the PKCS#11 module and the CLI use their `Sign` timeout).

**A client that stops waiting.** The service does not notice that a caller went away. A batch whose client stopped
waiting (its timeout expired, the call was dropped or the connection closed) goes on, and the person's dialog stays up
until it is answered: after an approval the service signs all the items, records one `sign_batch` entry and drops the
reply, so the signatures are made and nobody receives them; if the dialog is denied it records `denied`. The tests that
show it are `sign_batch_audit::a_client_that_stops_waiting_while_the_dialog_is_open_still_gets_its_batch_signed_and_recorded`
(the client stops waiting while the dialog is open; after the answer, the batch has 3 signatures made and one entry
`signed` with a count of 3) and `sign_batch_audit::a_client_that_stops_waiting_after_the_approval_still_gets_its_batch_signed_and_recorded`
(the client stops waiting while the second of three signatures is being made: all 3 are made, one entry `signed` with a
count of 3). A client that stopped waiting must therefore not assume nothing was signed: ask the person, or list the
journal (`docs/audit.md`).

**Journal.** Every `SignBatch` that reached polkit leaves exactly one entry of the operation `sign_batch` (its own
`MESSAGE_ID`), with the caller, key, mechanism, transport and outcome of a `sign` entry and `CUSTODIO_SIGNATURES`, the
number of signatures asked for. The outcome is `signed` only if every signature was made, and then the count is the number
returned; a denied batch and one with a failed item are never `signed` and return none. A call refused before polkit (a bad
argument, a caller the bus cannot identify, `NoSuchKey`) leaves no `sign_batch` entry. The title is not in it.

- in `id`: `s`
- in `mechanism`: `u`
- in `hash`: `u`
- in `salt_len`: `u`
- in `items`: `aay`
- in `title`: `s`
- out: `aay`
- bounds: `id`, `mechanism`, `hash` and `salt_len` as for `Sign`, and each item as `data` of `Sign` (at most 1024 bytes);
  `items` has at least 1 and at most 8 entries (`docs/findings/F228.md`: what a person can check in one dialog);
  `title` is empty (none) or up to 64 characters of letters and digits, single spaces, `. , _ - ( ) [ ] : ; + @ # ' / ! ?`
  and precomposed Latin letters with diacritics; a line break, a control character, markup or anything else is
  `InvalidArgs`.
- batch items: `8`
- title length: `64`
- batch time bound: `5` seconds

## Socket transport

Confined browsers (snaps) cannot reach the system bus, so `custodiod` also serves a Unix socket per snap, passed by
systemd (`/run/snap.firefox/custodio.sock` for Firefox). The peer connects with a peer-to-peer D-Bus connection (no bus,
no `Hello`), authenticates with `ANONYMOUS` and calls the same object path and interface (`com.rfirma.Custodio1`) as
on the bus. The key owner is always the uid the kernel reports for the connection, never a value in the handshake or an
argument. `Sign` asks polkit about the peer's process, with the same exception for a `15s` key as on the bus.

Which transport a client uses is decided by one variable. The PKCS#11 module, when `SNAP_INSTANCE_NAME` is set (even
empty), connects to `/run/snap.$SNAP_INSTANCE_NAME/custodio.sock` and never touches the bus; unset, it uses the bus. An
invalid instance name (snapd's grammar: `<snap>` or `<snap>_<key>`), a missing socket, a refused connection or a
directory that is not owned by root or is writable by group or others gives no slots, with no fallback to the bus. A
connection is opened for each call and closed after it.

Only two methods are served there; every other method, interface or path fails with the standard
`org.freedesktop.DBus.Error.UnknownMethod`, `UnknownInterface` or `UnknownObject`, asks no polkit, writes no journal
entry and changes nothing. Arguments, results and errors of the two are those of the bus methods above.

- socket method `ListKeys`
- socket method `Sign`

Bounds (a peer that hits one has its connection closed, and no other connection is touched):

- socket connections: `32` at once per socket. A browser needs one or two; the bound keeps the threads and descriptors
  of a flood small. One peer can use every slot: the bound is not per user, so a peer that fills it keeps others out
  until it leaves, while connections already open and the bus keep working.
- socket message size: `4096` bytes, header included. It is the largest message that can carry a legal `Sign` (an id of
  at most 59 bytes and at most 1024 bytes of data), which is what the bus accepts for that method.
- socket handshake time: `10` seconds from accept to `BEGIN`.
- socket idle time: `300` seconds from the end of the previous message (or of the handshake), measured from the start
  of a message, so sending one byte at a time does not extend it. It is long because a `Sign` waits for the user to
  answer the polkit dialog while the peer is silent.
- socket refusal log: at most `10` lines per `60` seconds in the service log (journald), each without label bytes; the
  next line reports how many were suppressed. Journal entries of signatures are not affected.

## Errors

Every failure is one of these names, with a fixed message that repeats nothing the caller sent. A client library
gives the name; `busctl` prints only `Call failed: ` and the message. The messages are different for every name, so the
`Message` of an item tells which one `busctl` showed. Branch on the name, never on the message. Unless an item says
otherwise, the call changed nothing.

- error `com.rfirma.Custodio1.Error.InvalidArgs`: a bad key id, mechanism, hash, salt length, an argument too
  large, or a `certificate` that is not exactly one DER X.509 certificate. Message `invalid arguments`.
- error `com.rfirma.Custodio1.Error.NoSuchKey`: the caller has no key with this id (also another user's id); `Sign`, `SignBatch`, `DeleteKey`, `ReplaceCertificate`, `KeyPolicy` and `SetKeyPolicy`. Message `no such key`.
- error `com.rfirma.Custodio1.Error.KeyIdTaken`: `ImportP12` with an id the caller already uses. Message `a key with this id already exists`.
- error `com.rfirma.Custodio1.Error.PolkitDenied`: polkit refused the call (`Sign`, `SignBatch`, `ImportP12`, `DeleteKey`, `ReplaceCertificate` or `SetKeyPolicy`). Message `not authorized`.
- error `com.rfirma.Custodio1.Error.AuthorizationUnavailable`: polkit could not be asked or the caller could not
  be identified. Message `authorization unavailable`.
- error `com.rfirma.Custodio1.Error.WrongPassword`: `ImportP12` only: the `.p12` has a MAC and it does not verify with the password. Ask for the password again. Message `wrong password for the .p12 file`.
- error `com.rfirma.Custodio1.Error.UnreadableP12`: `ImportP12` only: the `.p12` is not readable PKCS#12 whatever the password, or it is readable and holds no usable key and certificate (no private key, several private keys, or a key without a certificate). Export the file again. Message `unreadable .p12 file or no usable key and certificate`.
- error `com.rfirma.Custodio1.Error.WrongPasswordOrBadP12`: `ImportP12` only: the `.p12` has no MAC and does not decrypt, so a wrong password and a damaged file cannot be told apart. Message `wrong password or unreadable .p12 file`. The two errors above were added later under the compatibility rule; a client that does not know them treats them like this one.
- error `com.rfirma.Custodio1.Error.UnsupportedKeyType`: the key is neither RSA 2048 nor ECDSA P-256. Message `unsupported key type`.
- error `com.rfirma.Custodio1.Error.CertificateMismatch`: the certificate does not belong to the private key (`ImportP12`, `ReplaceCertificate`). Message `certificate does not match the key`.
- error `com.rfirma.Custodio1.Error.AuditUnavailable`: the audit record could not be written, so nothing was done (an imported key is removed again; a key being deleted is restored; a replaced certificate is put back; a policy is not changed). Message `audit unavailable`.
- error `com.rfirma.Custodio1.Error.TpmFailed`: `ImportP12` only: the TPM is present but failed or cannot be used (it could not be opened, answered with an error, or its owner hierarchy is unusable). Nothing was stored, and the key was not stored in a weaker form instead. Message `the TPM failed or cannot be used`.
- error `com.rfirma.Custodio1.Error.CredentialsUnavailable`: `ImportP12` only: the credential service is down or refused to encrypt the key, so it was not stored. Message `the credential service is unavailable`.
- error `com.rfirma.Custodio1.Error.KeyLost`: `Sign` and `SignBatch` only: the stored key can no longer be used, because its TPM blob does not load (the TPM was cleared or replaced, or the stored key is damaged) or its credential cannot be decrypted (the TPM was cleared, or the host key changed). Retrying does not help. Nothing is changed or deleted: the key stays listed and `DeleteKey` removes it. Message `the stored key can no longer be used`.
- error `com.rfirma.Custodio1.Error.TemporarilyUnavailable`: `Sign` and `SignBatch`: the TPM or the credential service cannot be used right now (absent, failing, or not serving the mechanism). The key is intact and signs again once the service is back. Message `the key cannot be used right now, try again later`.
- error `com.rfirma.Custodio1.Error.Internal`: any other failure (store, key, signing, a delete that could not remove a file, a replace that could not store the certificate or whose key cannot be decrypted, which changes nothing). Message `internal error`.

## Polkit actions

Every call that changes a key or signs asks polkit once, and asks again on the next call. Two do not ask: a `Sign` within the
remembered approval of a `15s` key, and a change of policy to `always`. Nothing else is remembered. The
question is asked with interaction allowed, so the person's polkit agent shows an authentication dialog (`auth_self`:
the person proves who they are; no administrator is needed). The read-only methods ask nothing and show no dialog. A call that
fails on its arguments or on an unknown key id fails before polkit is asked, so it shows no dialog either.

| Method | Action | Dialog | It names |
|---|---|---|---|
| `ListKeys`, `KeyPolicy`, `StateStorage`, `StateStorageReason` | none | no dialog | |
| `ImportP12` | `com.rfirma.custodio.import-certificate` | dialog on every call | the program |
| `DeleteKey` | `com.rfirma.custodio.delete-certificate` | dialog on every call | the program and the key |
| `ReplaceCertificate` | `com.rfirma.custodio.replace-certificate` | dialog on every call | the program and the key |
| `SetKeyPolicy` | `com.rfirma.custodio.change-policy` | dialog on every change to `15s`; none to `always` | the program, the key and what `15s` allows |
| `Sign` | `com.rfirma.custodio.sign` | dialog on every call, except within the remembered approval of a `15s` key | the program and the key; for a `15s` key, that the approval lasts 15 seconds |
| `SignBatch` | `com.rfirma.custodio.sign-batch` | one dialog on every call, for the whole list | the program, the key, the number of signatures and the title, as the program's words |

The program is a hint, not proof: a native process chooses its own name and a flatpak app-id can be imitated. One that cannot
be identified is shown as unknown, and the request goes on the same.

- action `com.rfirma.custodio.sign`: asked on every `Sign` not covered by a remembered approval, `auth_self`, never kept by polkit.
- action `com.rfirma.custodio.sign-batch`: asked once on every `SignBatch`, for the whole list, `auth_self`, never kept.
- action `com.rfirma.custodio.import-certificate`: for importing a certificate, `auth_self`, never kept.
- action `com.rfirma.custodio.delete-certificate`: for deleting a certificate, `auth_self`, never kept.
- action `com.rfirma.custodio.replace-certificate`: for replacing a certificate, `auth_self`, never kept.
- action `com.rfirma.custodio.change-policy`: for changing a key's policy to `15s`, `auth_self`, never kept.

If the person cancels or fails the dialog the call fails as `PolkitDenied`; if polkit cannot be asked at all, as
`AuthorizationUnavailable`. Neither is a reason to retry in a loop: each retry shows a new dialog.

## Ownership

Every key belongs to the uid the bus reports for the calling connection. No method takes an owner or a uid argument,
so a client cannot name one. Consequences for a client:

- `ListKeys` shows the caller's keys only. Another user's key is neither listed nor reachable.
- Another user's id is `NoSuchKey` for every method that takes the id of a stored key, exactly like an id that does not
  exist, so a client learns nothing about other users' ids. Two users may use the same id; `KeyIdTaken` is only for the
  caller's own ids.
- Two programs of one user share the user's keys. A key is not tied to the program that imported it.
- The owner is the user of the process on the bus, not the user who approves in the dialog. A caller the service
  cannot identify gets `AuthorizationUnavailable`, never an empty list.

## What is journalled

Each of `sign`, `sign_batch`, `import`, `delete`, `replace_certificate` and `change_policy` leaves an entry in the systemd journal, written by the
service before it replies, so the person who runs the machine can see what was done with their keys. An entry names
the user and process of the caller (`CUSTODIO_UID`, `CUSTODIO_PID`), the key id (`CUSTODIO_KEY_ID`), the operation,
and the outcome, and never holds a key, a password or the data signed. A signature made without asking has
`CUSTODIO_REMEMBERED=yes`. An entry also records, in `CUSTODIO_APP_ID_STATE` and
`CUSTODIO_APP_ID`, the flatpak app-id of the caller when the service could read one. The app-id is a record to search
by: it is not authenticated, and it never changes what the service allows. For a flatpak caller `CUSTODIO_PID` is the
pid of the proxy. If an entry cannot be written the call fails as `AuditUnavailable` and changes nothing. The fields,
outcomes and queries are in [audit.md](audit.md).

## Hashing stays in the client

The service signs the bytes it is given and never hashes `data`; the client prepares them for the mechanism, as with
PKCS#11. `Sign` takes at most 1024 bytes.

- `CKM_ECDSA`: `data` is the digest (for example 32 bytes of SHA-256). The result is the raw `r || s`, 64 bytes for
  P-256, not the DER form that `openssl` reads; the example below converts it.
- `CKM_RSA_PKCS`: `data` is the whole `DigestInfo` the client built: the DER prefix of the hash followed by the digest
  (for SHA-256 the 19 bytes `30 31 30 0d 06 09 60 86 48 01 65 03 04 02 01 05 00 04 20`, then the 32-byte digest). The
  service adds only the PKCS#1 v1.5 padding.
- `CKM_RSA_PKCS_PSS`: `data` is the digest, `hash` names the hash that made it (its length must match) and `salt_len` is
  the salt length. MGF1 uses the same hash. The service does the PSS padding and never hashes the message.

## Storage kinds

Every key has exactly one storage kind, chosen at import and never changed afterwards. `ImportP12` returns it next to
the key type and `ListKeys` returns it for every key. The values are chosen once and only added to (see the
compatibility rule below): a client that meets a kind it does not know shows the string as it is and does not fail.
`just api-contract` checks this list against the kinds the running service returns and the kinds `custodio-client`
knows.

- kind `tpm`: the private key exists only inside the TPM; the state directory holds a blob that only this TPM can load.
- kind `encrypted-tpm`: the key is a file encrypted with `systemd-creds` under a key bound to this machine's TPM.
- kind `encrypted-host`: the key is a file encrypted with `systemd-creds` under the host key.

What each protects against, and from whom:

- **`tpm`** protects against copying. Nobody can take the key off the machine, not even root: a backup, a copy of
  the disk or of `/var/lib` carries a blob the TPM of another machine cannot load. It does not stop root, or any
  code running as the service, from asking the TPM to sign while the machine runs; polkit is what stands before a signature.
  Clearing or replacing the TPM destroys the key (`KeyLost` at `Sign`); keep the `.p12` to import it again.
- **`encrypted-tpm`** protects against a copy of the files. The key is decrypted in the service's memory to sign, so
  root, while the machine runs, can take it. A backup or a copy of the disk alone cannot be decrypted without
  this machine's TPM. Clearing the TPM makes the key unreadable (`KeyLost`).
- **`encrypted-host`** protects against little beyond a copy of the state directory alone. The key is decrypted in
  the service's memory to sign, so root can take it, and the host key lives on the same disk: anyone with a backup
  or a copy of `/var/lib` has both the encrypted key and the key to open it.

Both encrypted kinds also assume that the decrypted key never reaches a disk in the clear: use encrypted swap and, if the
machine hibernates, an encrypted hibernation image (the swap area holds it). Without them, a copy of the swap area or of the
image can carry a key the service had decrypted. The service helps but does not replace that: it sets its own core limit to 0
and marks itself non-dumpable when it starts, so a crash writes no core file and no crash report whatever the unit and the core
handler say, and its unit sets `LimitCORE=0` and `MemorySwapMax=0`, so the service's memory is not swapped out by the
kernel. A `tpm` key is never in the service's memory and needs none of this.

When each is chosen. After polkit approves the import and the `.p12` is opened, the service picks the first that fits:

1. `tpm`, when a TPM is reachable and supports the key's algorithm and every hash the mechanisms for that key type
   need (see "TPM capabilities").
2. `encrypted-tpm`, when a TPM is reachable but lacks one of those capabilities.
3. `encrypted-host`, when the machine has no TPM device.

Only "no TPM" and "lacks" choose a weaker kind. Any other failure ends the import with `TpmFailed` (the TPM exists but
cannot be opened, answered with an error, or its owner hierarchy is unusable) or `CredentialsUnavailable`, stores
nothing and never falls through to a weaker kind: a fault never makes the service silently store a key with less
protection than the machine can give. The kind is always visible, in the import result and in `ListKeys`.

On Debian 13 (systemd 257) `encrypted-tpm` is unavailable when a TPM is present. The credential service there binds a
user-scoped credential to PCR 7 (mask `0x80`), verified in `docs/findings/F166.md` on Debian 13.7, and the caller cannot
change that. The service refuses a credential with a nonzero PCR mask, so `ImportP12` ends in `CredentialsUnavailable`
and never in a weaker kind; without a TPM the credential is bound to the host and `encrypted-host` is chosen. Alma 10
also has systemd 257: it is inferred from the Debian 13 reading, not run.

## TPM capabilities

The service keeps a key in the TPM only when the TPM has everything the key type needs. It asks the TPM once, with
`TPM2_GetCapability` and `TPM2_TestParms` (nothing is created in the TPM), and sorts it into one of four results: *absent*
(the platform exposes no TPM device), *lacks* (the TPM answered and these items are absent, each named), *ready*, or an
*error* (a device that cannot be opened, a TPM error with its response code, or an owner hierarchy the service cannot use:
an authorization value is set, or the hierarchy is disabled). An error is never read as absent or as lacking, and it
wins when both apply. The list comes from `docs/findings/F107.md`, as the decisions "TPM parent" and "the service
pads" in `docs/decisions.md` narrow it: the parent of every TPM key is an ECC P-256 primary with AES-128-CFB and a SHA-256
name, RSA keys carry `sign|decrypt` and the service pads, P-256 keys sign with `TPM2_Sign`. SHA-384 and SHA-512 are on no
list: a TPM without SHA-512 (the hardware TPM of F111) is *ready*.

| Item | Query | Why | RSA 2048 | ECC P-256 |
|---|---|---|---|---|
| `algorithm ECC` | `GetCapability(ALGS)`, `0x0023` | the parent | yes | yes |
| `curve NIST P-256` | `GetCapability(ECC_CURVES)`, `0x0003` | the parent | yes | yes |
| `name algorithm SHA-256` | `GetCapability(ALGS)`, `0x000b` | the parent's name | yes | yes |
| `algorithm AES` | `GetCapability(ALGS)`, `0x0006` | the parent's symmetric | yes | yes |
| `parent template ECC P-256 AES-128-CFB` | `TestParms` | the parent | yes | yes |
| `command CreatePrimary` | `GetCapability(COMMANDS)` | the parent | yes | yes |
| `command Import` | `GetCapability(COMMANDS)` | importing a key | yes | yes |
| `command Load` | `GetCapability(COMMANDS)` | loading a key | yes | yes |
| `algorithm RSA` | `GetCapability(ALGS)`, `0x0001` | the key | yes | no |
| `rsa2048 null scheme` | `TestParms` | the key | yes | no |
| `command RSA_Decrypt` | `GetCapability(COMMANDS)` | the raw operation | yes | no |
| `ECDSA with SHA-256 on P-256` | `TestParms` | the key | no | yes |
| `command Sign` | `GetCapability(COMMANDS)` | the signature | no | yes |

An item made of another is not asked and not named when that one is absent: the curve is folded into `algorithm ECC`;
the parent template is folded into `algorithm ECC`, `curve NIST P-256` and `algorithm AES`; `rsa2048 null scheme` into
`algorithm RSA`; `ECDSA with SHA-256 on P-256` into `algorithm ECC`, `curve NIST P-256` and `name algorithm SHA-256`.
`TestParms` counts a combination as absent only for the response codes "type", "scheme", "hash" and "curve" (the
parameter number and the `P` bit are ignored, so `0x1C3` is a hash); any other code is an error.

## Compatibility rule

What `docs/audit.md` fixes for the journal, see [its compatibility rule](audit.md#compatibility-rule): documented names
are only added to, never changed, and a client parses fields, not `MESSAGE`. For this interface the same holds as far
as this document promises it: the method, argument, error and action names listed here keep their names and meaning,
and new ones may appear, so handle an error name you do not know as a failure of the call.

A copy of the PKCS#11 module outlives updates (it is code in the user's home that no update replaces), so a future
incompatible change of a method, a signature or an error name must give an old copy no slots and a journal entry, never
a wrong signature. The module's side is already so: a reply whose signature it does not expect is a failure of the call
(no slots, `CKR_DEVICE_ERROR` on sign), never a guessed value. `crates/custodio-it/tests/module_compat.rs` pins the
calls this release's module makes.

## Examples

One short `busctl` example per operation, in the order that carries state from one to the next. Each block is run by
`scripts/test-docs-api.sh` against the service on a private bus with a scripted polkit, and the lines after a command
are what it must print. On a real machine the commands read the same with the real polkit, which shows its dialog.
`<DER>` stands for a certificate: the byte count, then that many decimal bytes starting `48 130`. A key is owned by
the calling user, so run them as one user.

First the files the examples use: a P-256 key, a `.p12` for it (password `secret`), a second certificate for the
same key, and a certificate for another key.

```console
$ openssl ecparam -name prime256v1 -genkey -noout -out demo.key
$ openssl req -new -x509 -key demo.key -subj /CN=demo -days 30 -out demo.pem
$ openssl pkcs12 -export -inkey demo.key -in demo.pem -passout pass:secret -out demo.p12
$ openssl pkcs12 -export -nomac -inkey demo.key -in demo.pem -passout pass:secret -out demo-nomac.p12
$ openssl req -new -x509 -key demo.key -subj /CN=renewed -days 60 -outform der -out renewed.der
$ openssl ecparam -name prime256v1 -genkey -noout -out other.key
$ openssl req -new -x509 -key other.key -subj /CN=other -days 30 -outform der -out other.der
```

`ListKeys` with nothing imported yet: an empty array, no dialog.

```console op=ListKeys
$ busctl --system call com.rfirma.Custodio1 /com/rfirma/Custodio1 com.rfirma.Custodio1 ListKeys
a(sssay) 0
```

`ImportP12` takes the id, the bytes of the file and the password, and returns the key type and the storage kind (`busctl` prints the two strings of the `(ss)` struct without the parentheses). A refused dialog is
`PolkitDenied`:

```console op=ImportP12 polkit=deny action=com.rfirma.custodio.import-certificate error=PolkitDenied
$ busctl --system call com.rfirma.Custodio1 /com/rfirma/Custodio1 com.rfirma.Custodio1 ImportP12 says demo $(wc -c < demo.p12) $(od -An -v -tu1 demo.p12) secret
Call failed: not authorized
```

If polkit cannot be asked, the call fails as `AuthorizationUnavailable`:

```console op=ImportP12 polkit=unreachable action=com.rfirma.custodio.import-certificate error=AuthorizationUnavailable
$ busctl --system call com.rfirma.Custodio1 /com/rfirma/Custodio1 com.rfirma.Custodio1 ImportP12 says demo $(wc -c < demo.p12) $(od -An -v -tu1 demo.p12) secret
Call failed: authorization unavailable
```

A wrong password is only reported after the person approved. When the file has a MAC that does not verify, it is `WrongPassword`:

```console op=ImportP12 polkit=approve action=com.rfirma.custodio.import-certificate error=WrongPassword
$ busctl --system call com.rfirma.Custodio1 /com/rfirma/Custodio1 com.rfirma.Custodio1 ImportP12 says demo $(wc -c < demo.p12) $(od -An -v -tu1 demo.p12) wrong
Call failed: wrong password for the .p12 file
```

A file that is not PKCS#12 is `UnreadableP12`, whatever the password:

```console op=ImportP12 polkit=approve action=com.rfirma.custodio.import-certificate error=UnreadableP12
$ busctl --system call com.rfirma.Custodio1 /com/rfirma/Custodio1 com.rfirma.Custodio1 ImportP12 says demo 3 1 2 3 secret
Call failed: unreadable .p12 file or no usable key and certificate
```

A file without a MAC that does not decrypt stays `WrongPasswordOrBadP12`:

```console op=ImportP12 polkit=approve action=com.rfirma.custodio.import-certificate error=WrongPasswordOrBadP12
$ busctl --system call com.rfirma.Custodio1 /com/rfirma/Custodio1 com.rfirma.Custodio1 ImportP12 says demo $(wc -c < demo-nomac.p12) $(od -An -v -tu1 demo-nomac.p12) wrong
Call failed: wrong password or unreadable .p12 file
```

A bad id is `InvalidArgs`, before polkit is asked (no action):

```console op=ImportP12 polkit=approve error=InvalidArgs
$ busctl --system call com.rfirma.Custodio1 /com/rfirma/Custodio1 com.rfirma.Custodio1 ImportP12 says 'bad id' $(wc -c < demo.p12) $(od -An -v -tu1 demo.p12) secret
Call failed: invalid arguments
```

The import that works:

```console op=ImportP12 polkit=approve action=com.rfirma.custodio.import-certificate
$ busctl --system call com.rfirma.Custodio1 /com/rfirma/Custodio1 com.rfirma.Custodio1 ImportP12 says demo $(wc -c < demo.p12) $(od -An -v -tu1 demo.p12) secret
ss "ecdsa-p256" "encrypted-host"
```

The same id again is `KeyIdTaken`, also before polkit is asked:

```console op=ImportP12 polkit=approve error=KeyIdTaken
$ busctl --system call com.rfirma.Custodio1 /com/rfirma/Custodio1 com.rfirma.Custodio1 ImportP12 says demo $(wc -c < demo.p12) $(od -An -v -tu1 demo.p12) secret
Call failed: a key with this id already exists
```

`ListKeys` now shows the key with its certificate (`<DER>`):

```console op=ListKeys
$ busctl --system call com.rfirma.Custodio1 /com/rfirma/Custodio1 com.rfirma.Custodio1 ListKeys
a(sssay) 1 "demo" "ecdsa-p256" "encrypted-host" <DER>
```

`ReplaceCertificate` takes the id and one DER certificate for the same key. A certificate for another key is
`CertificateMismatch`:

```console op=ReplaceCertificate polkit=approve action=com.rfirma.custodio.replace-certificate error=CertificateMismatch
$ busctl --system call com.rfirma.Custodio1 /com/rfirma/Custodio1 com.rfirma.Custodio1 ReplaceCertificate say demo $(wc -c < other.der) $(od -An -v -tu1 other.der)
Call failed: certificate does not match the key
```

The right certificate returns nothing:

```console op=ReplaceCertificate polkit=approve action=com.rfirma.custodio.replace-certificate
$ busctl --system call com.rfirma.Custodio1 /com/rfirma/Custodio1 com.rfirma.Custodio1 ReplaceCertificate say demo $(wc -c < renewed.der) $(od -An -v -tu1 renewed.der)
```

`SetKeyPolicy` makes the key remember an approval for 15 seconds (polkit asks once, under its own action);
`KeyPolicy` reads it back and asks nothing:

```console op=SetKeyPolicy polkit=approve action=com.rfirma.custodio.change-policy
$ busctl --system call com.rfirma.Custodio1 /com/rfirma/Custodio1 com.rfirma.Custodio1 SetKeyPolicy ss demo 15s
```

```console op=KeyPolicy
$ busctl --system call com.rfirma.Custodio1 /com/rfirma/Custodio1 com.rfirma.Custodio1 KeyPolicy s demo
s "15s"
```

Back to `always` asks nothing:

```console op=SetKeyPolicy
$ busctl --system call com.rfirma.Custodio1 /com/rfirma/Custodio1 com.rfirma.Custodio1 SetKeyPolicy ss demo always
$ busctl --system call com.rfirma.Custodio1 /com/rfirma/Custodio1 com.rfirma.Custodio1 KeyPolicy s demo
s "always"
```

`Sign` with `CKM_ECDSA` (4161): the client makes the SHA-256 digest with `openssl`, the service signs those 32 bytes, and
the client turns the raw `r || s` into the DER signature that `openssl` verifies against the certificate `ListKeys`
returned. The check succeeds only if the service did not hash the digest again.

```console op=Sign polkit=approve action=com.rfirma.custodio.sign
$ printf 'hello' > message.bin
$ digest=$(openssl dgst -sha256 -binary message.bin | od -An -v -tu1)
$ sig=$(busctl --system call com.rfirma.Custodio1 /com/rfirma/Custodio1 com.rfirma.Custodio1 Sign suuuay demo 4161 0 0 32 $digest)
$ echo "$sig" | cut -d' ' -f1,2
ay 64
$ set -- $sig; shift 2
$ printf 'asn1=SEQUENCE:s\n[s]\nr=INTEGER:0x%s\ns=INTEGER:0x%s\n' "$(printf '%02x' "${@:1:32}")" "$(printf '%02x' "${@:33:32}")" > sig.cnf
$ openssl asn1parse -genconf sig.cnf -noout -out sig.der
$ busctl --system call com.rfirma.Custodio1 /com/rfirma/Custodio1 com.rfirma.Custodio1 ListKeys | awk '{ for (i = 7; i <= NF; i++) printf "\\%03o", $i }' | xargs -0 printf > listed.der
$ openssl x509 -inform der -in listed.der -pubkey -noout > pub.pem
$ openssl dgst -sha256 -verify pub.pem -signature sig.der message.bin
Verified OK
```

An id the caller does not have is `NoSuchKey`, before polkit is asked:

```console op=Sign polkit=approve error=NoSuchKey
$ busctl --system call com.rfirma.Custodio1 /com/rfirma/Custodio1 com.rfirma.Custodio1 Sign suuuay nobody 4161 0 0 32 $(openssl dgst -sha256 -binary message.bin | od -An -v -tu1)
Call failed: no such key
```

`SignBatch` with a title that passes (`Contrato Peñíscola.pdf`: the allowed set of the method's section), one dialog for
the two signatures; the reply is two signatures:

```console op=SignBatch polkit=approve action=com.rfirma.custodio.sign-batch
$ printf 'one' > one.bin; printf 'two' > two.bin
$ d1=$(openssl dgst -sha256 -binary one.bin | od -An -v -tu1)
$ d2=$(openssl dgst -sha256 -binary two.bin | od -An -v -tu1)
$ busctl --system call com.rfirma.Custodio1 /com/rfirma/Custodio1 com.rfirma.Custodio1 SignBatch suuuaays demo 4161 0 0 2 32 $d1 32 $d2 'Contrato Peñíscola.pdf' | cut -d' ' -f1,2
aay 2
```

A title with markup is refused, and the same call with no title (`''`) would have been accepted:

```console op=SignBatch polkit=approve error=InvalidArgs
$ busctl --system call com.rfirma.Custodio1 /com/rfirma/Custodio1 com.rfirma.Custodio1 SignBatch suuuaays demo 4161 0 0 1 32 $(openssl dgst -sha256 -binary message.bin | od -An -v -tu1) '<b>x</b>'
Call failed: invalid arguments
```

`DeleteKey`. A refused dialog leaves the key:

```console op=DeleteKey polkit=deny action=com.rfirma.custodio.delete-certificate error=PolkitDenied
$ busctl --system call com.rfirma.Custodio1 /com/rfirma/Custodio1 com.rfirma.Custodio1 DeleteKey s demo
Call failed: not authorized
```

An approved one removes the key and its certificate, and returns nothing:

```console op=DeleteKey polkit=approve action=com.rfirma.custodio.delete-certificate
$ busctl --system call com.rfirma.Custodio1 /com/rfirma/Custodio1 com.rfirma.Custodio1 DeleteKey s demo
```

Afterwards the list is empty again:

```console op=ListKeys
$ busctl --system call com.rfirma.Custodio1 /com/rfirma/Custodio1 com.rfirma.Custodio1 ListKeys
a(sssay) 0
```
