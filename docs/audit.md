# Audit entries

`custodiod` writes one journal entry for every request to sign, sign a batch, import a key, delete a key, replace a
certificate or change a key's policy that reaches authorization, whatever the result, and for every signature made under a
remembered approval and every change of policy to `always`, which ask nothing; `CUSTODIO_OPERATION` says which
(`sign`, `sign_batch`, `import`, `delete`, `replace_certificate` or `change_policy`). At start-up it also writes one entry for every key of the
earlier storage format that it removes (`purge`, see "purge" below). A request refused before that leaves no entry: invalid arguments, and a key id the caller does not have
(missing, or another user's: `NoSuchKey`, no polkit call), and, for an import, an id the caller already has
(`KeyIdTaken`, no polkit call). A request whose caller the bus cannot name gets an
entry without uid and pid, except `sign_batch` and `change_policy`, which leave none. This page
is the interface administrators can rely on when they search, alert on or forward these entries.

## Compatibility rule

Names, identifier and priorities are only added to, never changed: a field, outcome value or
`MESSAGE_ID` that is documented here keeps its name and meaning; new ones may appear.
The text of `MESSAGE` is for people; parse the fields instead.

## Identifier

`MESSAGE_ID` identifies the kind of entry, one per operation:

| Operation | `MESSAGE_ID` |
|---|---|
| `sign` | `29c3d30e6c4242406c6db3f120d36401` |
| `sign_batch` | `b3a7d90c5e1f4286a0c9e47d12f85b36` |
| `import` | `4c7163ce45d0b9faf8e7c38d098bdb22` |
| `delete` | `13d1a981ea8f64fc1a6f390bee7fd66c` |
| `replace_certificate` | `336e0b53720a735afb179ebc7f779ed6` |
| `change_policy` | `5e2c9b7d1f8a4036b9d4e7a1c3f60285` |
| `purge` | `8e1f5a6c0b3d4972a4c6d58f31b7e902` |
| state directory storage (start-up) | `5b0d7a2e91c34f68b3e4a7d1c09f2e86` |
| key policy could not be used | `a99eaaba746a475bbb41680f4a5b3ed2` |

A journal catalog (`/usr/lib/systemd/catalog/custodio.catalog`, shipped by the package) explains each in
`journalctl -x`. Entries written before `CUSTODIO_OPERATION` existed are signing entries without it; the
signing `MESSAGE_ID` never changed.

## State directory storage

At start, after the purge and before the service takes its bus name, `custodiod` writes one entry with
`MESSAGE_ID=5b0d7a2e91c34f68b3e4a7d1c09f2e86` and the field `CUSTODIO_STATE_STORAGE`: `encrypted`, `not-encrypted` or
`unknown` (see `StateStorage` in `docs/api.md`). `PRIORITY` is `6` for `encrypted` and `4` otherwise;
`SYSLOG_IDENTIFIER` is `custodiod`. It has no caller, key or operation field. If the entry cannot be submitted the
service logs that on standard error and still starts; the bus method still answers. Query it with
`journalctl _SYSTEMD_UNIT=custodio.service MESSAGE_ID=5b0d7a2e91c34f68b3e4a7d1c09f2e86`.

## Key policy that could not be used

Each key has a confirmation policy, `always` or `15s`, stored with its record. A key with no policy, or written by an
earlier version, is `always`. If the stored policy is not one this build knows (`CUSTODIO_POLICY_FAULT` is `unknown`) or
is not a policy at all (`unreadable`), the key is read as `always` and stays usable: it is never read as `15s`. The
service writes one entry with `MESSAGE_ID=a99eaaba746a475bbb41680f4a5b3ed2`, `PRIORITY` `4`, `SYSLOG_IDENTIFIER`
`custodiod`, `CUSTODIO_OWNER_UID`, `CUSTODIO_KEY_ID` and `CUSTODIO_POLICY_FAULT`. It has no caller or operation field. The
entry repeats on every `Sign` with the same broken key, because the key is read again each time. If it cannot be
submitted the service logs that on standard error and goes on. Query it with:

```sh
journalctl _SYSTEMD_UNIT=custodio.service _UID=$(id -u custodio) MESSAGE_ID=a99eaaba746a475bbb41680f4a5b3ed2
```

## Fields

| Field | Meaning | Present |
|---|---|---|
| `MESSAGE` | Text of the entry; see the shapes below | always |
| `MESSAGE_ID` | The identifier above | always |
| `PRIORITY` | Syslog priority; see the outcomes | always |
| `SYSLOG_IDENTIFIER` | `custodiod` | always |
| `CUSTODIO_UID` | User id of the calling process, decimal, as the bus reported it | absent when the bus named no caller; absent from `purge` entries, which have no caller |
| `CUSTODIO_PID` | Process id of the calling process, decimal | omitted when the bus named no caller; omitted from `purge` entries |
| `CUSTODIO_OWNER_UID` | User id that owned the purged key, decimal | `purge` entries, absent for a key of the M0–M2 layout, which had no owner; and the entry of a key policy that could not be used, where it is the owner of that key |
| `CUSTODIO_KEY_ID` | Id of the key that was asked for | always |
| `CUSTODIO_OPERATION` | What was asked: `sign`, `sign_batch`, `import`, `delete`, `replace_certificate`, `change_policy` or `purge` (not asked: done at start-up) | always |
| `CUSTODIO_OUTCOME` | Result, one of the values of the operation below | always |
| `CUSTODIO_MECHANISM` | Signature mechanism, one of the values below | `sign` and `sign_batch` entries only; omitted when it was not known |
| `CUSTODIO_APP_ID_STATE` | Which flatpak app-id case the entry records: `read`, `none` or `undetermined`; see "Flatpak app-id" | always |
| `CUSTODIO_APP_ID` | The flatpak app-id of the caller, validated | omitted unless `CUSTODIO_APP_ID_STATE` is `read` |
| `CUSTODIO_TRANSPORT` | How the request reached the service: `bus` (the system bus) or `socket` (a snap socket); see "Transport" | every request entry (sign, sign_batch, import, delete, replace_certificate, change_policy); omitted from `purge` entries, which are not requests |
| `CUSTODIO_PEER_LABEL` | The security label of the peer of a socket request, e.g. `snap.firefox.firefox (enforce)`; only a label that passed the exact check of the socket, so it holds no control character | `socket` entries only; omitted from `bus` entries |
| `CUSTODIO_REMEMBERED` | `yes` on a signature made without asking, under the remembered approval of a `15s` key (see "Remembered approval") | `sign` entries only, and only those made without asking; the approving signature and every asked one omit it |
| `CUSTODIO_STORAGE_KIND` | How the key is protected in the store: `tpm`, `encrypted-tpm` or `encrypted-host`; see "Storage kind" | import entries that stored a key, and sign and sign_batch entries when the key's record was read (also when the request was denied or failed); omitted otherwise, never guessed |
| `CUSTODIO_CAUSE` | Why the request failed, one of the causes under "Causes" | import entries with the outcome `storage_failure`, and sign and sign_batch entries with the outcome `signing_failed` whose key is lost or temporarily unusable; omitted otherwise |
| `CUSTODIO_SIGNATURES` | The number of signatures of a `SignBatch`: the number asked for, which on `signed` is also the number returned; a denied or failed batch returned none | `sign_batch` entries only |
| `CUSTODIO_POLICY_OLD` | The key's policy before the request: `always` or `15s` | `change_policy` entries only |
| `CUSTODIO_POLICY_NEW` | The policy the request asked for: `always` or `15s`; stored only when the outcome is `changed` | `change_policy` entries only |
| `CUSTODIO_KEY_TYPE` | Type of the imported key: `rsa_2048` or `ecdsa_p256` | import entries only; omitted when the file did not get far enough to have one (an unreadable file, a wrong password, a refusal before decoding) |

## Flatpak app-id

Every entry of every operation says in `CUSTODIO_APP_ID_STATE` what Custodio found out about the flatpak
application the caller runs in. There are three cases, and every entry has exactly one:

| `CUSTODIO_APP_ID_STATE` | `CUSTODIO_APP_ID` | Meaning |
|---|---|---|
| `read` | the app-id, e.g. `org.example.App` | The caller's cgroup scope names a flatpak application and the name is a valid flatpak app-id |
| `none` | omitted | No app-id: the caller is not in a flatpak scope, so it is not sandboxed as far as this check can see |
| `undetermined` | omitted | The app-id could not be determined: the scope is not readable or its name is not a valid app-id, the lookup failed or took longer than 1 s (the bound, `LOOKUP_DEADLINE`), the caller has no pinned process, the bus named no caller, or no source is configured |

Only an app-id that passed flatpak's naming rules is copied into an entry. Any other text, whatever it
looks like, is not copied anywhere in the entry: not in a field and not in `MESSAGE`. The app-id is
recorded and nothing more. It never changes the result of the request, the polkit action or the subject
polkit is asked about, and it is not used to allow or deny. The lookup runs once per request that leaves an
entry with a caller, adds at most 1 s to it, and a failing lookup is `undetermined`, never an error.

- **The source is the caller's cgroup scope.** The process the bus pinned for the caller is looked for in the
  scopes of the caller's `app.slice` (`app-flatpak-<app-id>-<n>.scope`, which flatpak creates), and of the
  `app-<app-id>.slice` in it where systemd 263 and later put them, and the name of the scope that lists it gives
  the app-id. `/.flatpak-info` is not used.
- **The app-id is not authenticated.** A process outside flatpak that can create a scope of that name in the
  user's `app.slice` can make its entries say any valid app-id. The field is a record to search by, not an
  authorization and not proof of who called. `none` is a best-effort finding: it does not prove that the
  caller is not sandboxed.
- **The pid of a flatpak caller is the proxy's.** A sandboxed application reaches the bus through
  `xdg-dbus-proxy`, so for a flatpak caller `CUSTODIO_PID` (and the process the app-id is looked up for) is the
  pid of the proxy, not of the application. `CUSTODIO_UID` is the user's.

### The Flathub Firefox

For a call from the Flathub Firefox (`custodio setup browsers enable` registers its copy of the module) the entry names the proxy as the
caller and Firefox only as a record. The journal fields say:

| Field | Value for a call from `org.mozilla.firefox` |
|---|---|
| `CUSTODIO_PID` | the pid of the app's `xdg-dbus-proxy`, not of Firefox; polkit is asked about that process. The dialog names the Flatpak app by its app-id (`The Flatpak app org.mozilla.firefox`), a hint read from the scope name, as in the next row |
| `CUSTODIO_UID` | the user's uid |
| `CUSTODIO_APP_ID_STATE` | `read` |
| `CUSTODIO_APP_ID` | `org.mozilla.firefox` |
| `CUSTODIO_TRANSPORT` | `bus` |

Search for the app's calls with `journalctl _SYSTEMD_UNIT=custodio.service _UID=$(id -u custodio) CUSTODIO_APP_ID=org.mozilla.firefox`.
An entry with the state `none` or `undetermined` for a call you made from the Flatpak means the app-id could not be read: the call still
asked polkit, and only the record is missing. The Flatpak can call every method; the read-only ones (`ListKeys`, `KeyPolicy`, `StateStorage`, `StateStorageReason`) ask nothing and leave no entry, the others each have their own.

## Transport

`CUSTODIO_TRANSPORT` is `bus` for a call on the system bus and `socket` for a call on a snap socket (`Sign`
only, for now). A call from the Flathub Firefox is a `bus` entry (see "The Flathub Firefox"). Entries written before the field existed are bus entries without it. On a socket entry:

- `CUSTODIO_UID` and `CUSTODIO_PID` are what the kernel reports for the connection's peer
  (`SO_PEERCRED`), never something the peer sent. The pid is the one the connecting process had in the
  service's pid namespace, and a pid can be reused once the process has exited: search by it only together
  with the time of the entry.
- `CUSTODIO_PEER_LABEL` is the peer's security label (`SO_PEERSEC`).
- `CUSTODIO_APP_ID_STATE` is `undetermined`: the flatpak lookup applies to bus callers only.

A socket entry:

```text
MESSAGE=signature made: uid 1000 pid 4242 key my-key
CUSTODIO_UID=1000
CUSTODIO_PID=4242
CUSTODIO_OPERATION=sign
CUSTODIO_OUTCOME=signed
CUSTODIO_APP_ID_STATE=undetermined
CUSTODIO_TRANSPORT=socket
CUSTODIO_PEER_LABEL=snap.firefox.firefox (enforce)
```

Both fields were added under the compatibility rule above: no documented name changed, and the `MESSAGE` text is
the same on both transports.

## Outcomes

Each operation has its own outcomes; an outcome is only written with its operation. The key id of
`CUSTODIO_KEY_ID` is the one asked for. No entry carries the `.p12` file, a password, certificate bytes,
data or a signature.

### sign

| Outcome | Priority | Meaning |
|---|---|---|
| `signed` | 6 | Authorized and signed |
| `denied` | 5 | polkit denied the request |
| `authorization_unavailable` | 4 | polkit could not decide, or the caller was unknown (including a bus reply without a `ProcessFD` that names the `ProcessID`); nothing was signed |
| `signing_failed` | 3 | Authorized, but signing failed; `CUSTODIO_CAUSE` says why when the key is lost or temporarily unusable |

### sign_batch

One entry for every `SignBatch` that reached polkit. A call refused before polkit (a bad argument, a caller the bus
could not name, no such key) leaves no `sign_batch` entry. The outcomes and priorities are those of `sign`, and the
entry has the fields of a `sign` entry (key, mechanism, caller, app-id, storage kind, cause, transport) plus
`CUSTODIO_SIGNATURES`. `signed` means every signature was made, and the count is the number returned; `denied`,
`authorization_unavailable` and `signing_failed` mean none was returned, and the count is the number asked for. The
title of the call is never written. To list them:

```sh
journalctl _SYSTEMD_UNIT=custodio.service _UID=$(id -u custodio) CUSTODIO_OPERATION=sign_batch
```

| Outcome | Priority | Meaning |
|---|---|---|
| `signed` | 6 | Authorized and every signature was made |
| `denied` | 5 | polkit denied the request; nothing was signed |
| `authorization_unavailable` | 4 | polkit could not decide; nothing was signed |
| `signing_failed` | 3 | Authorized, but a signature failed; the batch returned none. `CUSTODIO_CAUSE` says why as for `sign` |

### import

| Outcome | Priority | Meaning |
|---|---|---|
| `stored` | 6 | Authorized, decoded and stored |
| `denied` | 5 | polkit denied the request |
| `authorization_unavailable` | 4 | polkit could not decide, or the caller was unknown; nothing was stored |
| `wrong_password` | 4 | Authorized, but the password did not open the file (the MAC does not verify, or a file without a MAC does not decrypt); nothing was stored |
| `unreadable_file` | 4 | Authorized, but the file is not readable PKCS#12 whatever the password, or holds no usable key and certificate (none, several, or a key without a certificate); nothing was stored. Added later under the compatibility rule |
| `unsupported_key` | 4 | Authorized, but the file holds no key of a supported type; nothing was stored |
| `storage_failure` | 3 | Authorized and decoded, but the key could not be stored; `CUSTODIO_CAUSE` says why |

An import that stored a key carries its kind in `CUSTODIO_STORAGE_KIND`. An import that stored nothing has no kind: it
either never chose one or chose one and stored nothing, and the field is omitted rather than guessed. A failed
import still has its `CUSTODIO_KEY_TYPE` when the file was decoded.

### delete

| Outcome | Priority | Meaning |
|---|---|---|
| `deleted` | 6 | Authorized; the key was made unusable and this entry submitted before any file was removed |
| `denied` | 5 | polkit denied the request |
| `authorization_unavailable` | 4 | polkit could not decide, or the caller was unknown; nothing was deleted |
| `storage_failure` | 3 | Reserved: delete never emits it |

A delete that reaches polkit leaves exactly one entry. After an approval the order is fixed: the key is
first made unusable (`Sign` then fails as `NoSuchKey`, and `ListKeys` omits it), then the entry is
submitted, and only then are the files removed. If the entry cannot be submitted, the key is restored
(listed, signs, both files untouched) and the call fails as `AuditUnavailable`; this holds for every
outcome. A deleted key therefore never lacks an entry. Delete never emits `storage_failure`: the entry is
submitted before the removal, so a removal that fails afterwards (`Internal`) cannot change it. The key then
stays unusable until the service restarts, because an entry already said `deleted`. A crash between the
entry and the removal leaves the files in place with a `deleted` entry; this is accepted, see "Not
guaranteed". A call that fails before polkit is asked (invalid id, no such key) leaves no entry. Deletes of
one key run one at a time.

### replace_certificate

| Outcome | Priority | Meaning |
|---|---|---|
| `replaced` | 6 | Authorized and replaced |
| `denied` | 5 | polkit denied the request |
| `authorization_unavailable` | 4 | polkit could not decide, or the caller was unknown; nothing changed |
| `certificate_mismatch` | 4 | Authorized, but the certificate does not belong to the key; nothing changed |
| `storage_failure` | 3 | Authorized, but the certificate could not be stored |

A replace that reaches polkit leaves exactly one entry. After an approval the order is fixed: the key is
read again and its public key compared with the certificate's, the new certificate is stored (atomically),
then the entry is submitted, still under the lock of that key, and only then does the call reply. If the
entry cannot be submitted, the old certificate (read before the store) is put back, atomically like the
replace, and the call fails as `AuditUnavailable`; this holds for every outcome, so a replaced certificate
never lacks an entry. The outcome `storage_failure` covers every failure after the approval that is not a mismatch:
the store cannot replace the certificate, the key or its certificate cannot be read, the key is of a type
the comparison does not support (the reply is `Internal`), and a key or certificate that vanished after the
lookup (the reply is then `NoSuchKey` or `Internal`, as without the entry). A call that fails before polkit
is asked (invalid arguments, no such key) leaves no entry. Replaces and deletes of one key run one at a
time, and a `ListKeys` while the entry is pending may show either certificate. The entry never holds the
old or the new certificate, only the fields above. Queries by outcome are under "By outcome" below.

### change_policy

| Outcome | Priority | Meaning |
|---|---|---|
| `changed` | 6 | The policy was changed (to `15s` after an approval, to `always` with no question) |
| `denied` | 5 | polkit denied the change to `15s`; the policy stays as it was |
| `authorization_unavailable` | 4 | polkit could not decide a change to `15s`; nothing changed |

`SetKeyPolicy` leaves one entry for every change and for every change to `15s` that polkit denied or could not
decide, with the policy before and after in `CUSTODIO_POLICY_OLD` and `CUSTODIO_POLICY_NEW` (for `denied` and
`authorization_unavailable`, the new one is the one that was asked for, not stored). A request for the policy the key
already has asks nothing, changes nothing and leaves no entry; a call that fails before polkit is asked
(invalid arguments, unknown caller, no such key) leaves none either. The entry is submitted before the policy is
stored, still under the lock of that key: if it cannot be submitted the policy is not stored and the call fails as
`AuditUnavailable`. Changes and deletes of one key run one at a time. `KeyPolicy` asks no polkit and leaves no entry. To list
the changes:

```sh
journalctl _SYSTEMD_UNIT=custodio.service _UID=$(id -u custodio) CUSTODIO_OPERATION=change_policy
```

### purge

| Outcome | Priority | Meaning |
|---|---|---|
| `purged` | 4 | A key of the earlier storage format, found at start-up, was removed; this entry is submitted before any of its files is removed |

When `custodiod` starts and finds key files of the earlier format (no record magic; a key file named by its
id and the same name plus `-cert`), it removes them before it takes its bus name or answers any call, and leaves one entry per
key: the owner in `CUSTODIO_OWNER_UID`, the id in `CUSTODIO_KEY_ID`. A key and its certificate file are one entry.
M3 kept these files in the owner's directory; M0–M2 kept them at the top of the state directory, with no owner,
and their entries have no `CUSTODIO_OWNER_UID` (`MESSAGE` says `no owner`).
The entry never holds file content (none is read). It is submitted before the files are removed, so a crash
between the two can repeat the entry on the next start but never lose one. If the entry cannot be submitted, the
key is not removed and the service does not start. A start that finds nothing of the earlier format writes
nothing, so a second start purges nothing. The removal follows the store's rules: a symlink, a file of another
owner or a wrong type is refused, not repaired, and the service does not start. The same ids can be imported
again afterwards.

An orphan certificate file of the earlier format (`<id>-cert` with no key file `<id>` of that format) is listed as
the key `<id>`. If a key of the current format named `<id>` exists, the entry names an id that is still in use:
only the old certificate file was removed and the current key is untouched.

## Storage kind

`CUSTODIO_STORAGE_KIND` holds the kind of the stored record, the same string `ImportP12` and `ListKeys` return (see
`docs/api.md`). The values are only added to:

| Kind | Meaning |
|---|---|
| `tpm` | The key is a blob wrapped by the TPM; the private key never leaves it |
| `encrypted-tpm` | The key is encrypted by the credential service under a key bound to the TPM |
| `encrypted-host` | The key is encrypted by the credential service under the host key |

## Causes

`CUSTODIO_CAUSE` is chosen from the typed error, never copied from a tool's output, a response code, a path or the
input, so it holds one of the values below and nothing else. The values of the two operations are different, so a value
names its operation. The priority is that of the outcome the entry has; a cause does not change it. An entry whose
failure has no cause listed here has no `CUSTODIO_CAUSE`.

### import causes

For an import with the outcome `storage_failure`; nothing was stored.

| Cause | Priority | Meaning |
|---|---|---|
| `tpm_device` | 3 | The TPM device is there and cannot be used: no resource manager, it cannot be opened, or it is gone |
| `tpm_owner` | 3 | The owner hierarchy cannot be used: it has an authorization value or it is disabled |
| `tpm_error` | 3 | The TPM answered with an error, or the connection failed, in a query or in the import |
| `tpm_key` | 3 | The TPM refused the key itself: a type, size or exponent it does not take |
| `credentials_unavailable` | 3 | The credential service is not available: the socket or the tool is missing, or it cannot encrypt here |
| `credentials_refused` | 3 | The credential service refused the request, or made a credential that must not be kept |
| `binding_mismatch` | 3 | The credential is bound to something else than the kind chosen |
| `store` | 3 | The key store refused the record |
| `internal` | 3 | A fault of the service itself: a value that does not fit, or no credential service configured |

The TPM causes correspond to the D-Bus error `TpmFailed` and the credential causes and `binding_mismatch` to
`CredentialsUnavailable`. A TPM error in the query and one in the import are both `tpm_error`.

### sign causes

For a signature, or a batch, with the outcome `signing_failed`.

| Cause | Priority | Meaning |
|---|---|---|
| `key_lost` | 3 | The key no longer loads or decrypts (a cleared TPM, a changed host key, a damaged blob); it cannot sign again here. The D-Bus error is `KeyLost` |
| `temporarily_unavailable` | 3 | The TPM or the credential service cannot be used now; the same request can work later. The D-Bus error is `TemporarilyUnavailable` |

Any other failure after the approval (the D-Bus error `Internal`) is `signing_failed` without a cause.

## Mechanisms

`CUSTODIO_MECHANISM` holds one of:

- `rsa_pkcs`
- `rsa_pkcs_pss_sha256`
- `rsa_pkcs_pss_sha384`
- `rsa_pkcs_pss_sha512`
- `ecdsa`

## Message text

The shape is `<what happened>: uid <uid> pid <pid> key <key id>`. Signing examples:

```text
signature made: uid 1000 pid 4242 key my-key
signing failed after approval: uid 1000 pid 4242 key my-key
signature denied: uid 1000 pid 4242 key my-key
authorization unavailable, no signature: uid 1000 pid 4242 key my-key
authorization unavailable, no signature: uid unknown pid unknown key my-key
```

Batch (outcomes as for a signature):

```text
batch signed: uid 1000 pid 4242 key my-key
batch signing failed after approval, no signature returned: uid 1000 pid 4242 key my-key
batch denied: uid 1000 pid 4242 key my-key
batch authorization unavailable, no signature: uid 1000 pid 4242 key my-key
```

Import:

```text
key imported: uid 1000 pid 4242 key my-key
import denied: uid 1000 pid 4242 key my-key
import authorization unavailable, nothing stored: uid 1000 pid 4242 key my-key
import failed, wrong password: uid 1000 pid 4242 key my-key
import failed, unsupported key: uid 1000 pid 4242 key my-key
import failed after approval, key not stored: uid 1000 pid 4242 key my-key
```

Delete:

```text
key deleted: uid 1000 pid 4242 key my-key
delete denied: uid 1000 pid 4242 key my-key
delete authorization unavailable, nothing deleted: uid 1000 pid 4242 key my-key
delete failed after approval, key not removed: uid 1000 pid 4242 key my-key
```

Purge:

```text
key of the earlier format purged: owner uid 1000 key my-key
```

Change policy:

```text
key policy changed: uid 1000 pid 4242 key my-key
key policy change denied: uid 1000 pid 4242 key my-key
key policy change authorization unavailable, nothing changed: uid 1000 pid 4242 key my-key
```

Replace certificate:

```text
certificate replaced: uid 1000 pid 4242 key my-key
certificate replacement denied: uid 1000 pid 4242 key my-key
certificate replacement authorization unavailable, nothing changed: uid 1000 pid 4242 key my-key
certificate replacement refused, certificate does not match the key: uid 1000 pid 4242 key my-key
certificate replacement failed after approval, nothing changed: uid 1000 pid 4242 key my-key
```

The text of `MESSAGE` does not change with the kind or the cause; they are in their own fields.

When the bus names no caller, `uid unknown pid unknown` stands for the numbers, as in the last signing example.

## Queries

The fields `_SYSTEMD_UNIT` and `_UID` are trusted: journald sets them from the sender, and
a process cannot choose them. Fields that start with `CUSTODIO_`, and `MESSAGE_ID`, are set
by the sender, so any process can write them. A query that must match only entries of
`custodio.service` therefore names the unit and the service user.
`_UID` is that of the `custodio` system user (declared in `data/sysusers.d/custodio.conf`);
`id -u custodio` prints it.

All signing entries of the service:

```sh
journalctl _SYSTEMD_UNIT=custodio.service _UID=$(id -u custodio) MESSAGE_ID=29c3d30e6c4242406c6db3f120d36401
```

By operation (`sign`, `sign_batch`, `import`, `delete`, `replace_certificate`, `change_policy` or `purge`):

```sh
journalctl _SYSTEMD_UNIT=custodio.service _UID=$(id -u custodio) CUSTODIO_OPERATION=sign
journalctl _SYSTEMD_UNIT=custodio.service _UID=$(id -u custodio) CUSTODIO_OPERATION=sign_batch
journalctl _SYSTEMD_UNIT=custodio.service _UID=$(id -u custodio) CUSTODIO_OPERATION=import
journalctl _SYSTEMD_UNIT=custodio.service _UID=$(id -u custodio) CUSTODIO_OPERATION=delete
journalctl _SYSTEMD_UNIT=custodio.service _UID=$(id -u custodio) CUSTODIO_OPERATION=replace_certificate
journalctl _SYSTEMD_UNIT=custodio.service _UID=$(id -u custodio) CUSTODIO_OPERATION=change_policy
journalctl _SYSTEMD_UNIT=custodio.service _UID=$(id -u custodio) CUSTODIO_OPERATION=purge
```

By the uid of the caller:

```sh
journalctl _SYSTEMD_UNIT=custodio.service _UID=$(id -u custodio) CUSTODIO_UID=1000
```

By the owner of a purged key:

```sh
journalctl _SYSTEMD_UNIT=custodio.service _UID=$(id -u custodio) CUSTODIO_OPERATION=purge CUSTODIO_OWNER_UID=1000
```

By key:

```sh
journalctl _SYSTEMD_UNIT=custodio.service _UID=$(id -u custodio) CUSTODIO_KEY_ID=my-key
```

By flatpak app-id (the id is the value of `CUSTODIO_APP_ID`):

```sh
journalctl _SYSTEMD_UNIT=custodio.service _UID=$(id -u custodio) CUSTODIO_APP_ID=org.example.App
```

By app-id case: the callers whose app-id was read, those that are not in a flatpak scope, and those whose
app-id could not be determined:

```sh
journalctl _SYSTEMD_UNIT=custodio.service _UID=$(id -u custodio) CUSTODIO_APP_ID_STATE=read
journalctl _SYSTEMD_UNIT=custodio.service _UID=$(id -u custodio) CUSTODIO_APP_ID_STATE=none
journalctl _SYSTEMD_UNIT=custodio.service _UID=$(id -u custodio) CUSTODIO_APP_ID_STATE=undetermined
```

By outcome (add `-o json` for the fields):

```sh
journalctl _SYSTEMD_UNIT=custodio.service _UID=$(id -u custodio) CUSTODIO_OUTCOME=denied
```

A replace that was refused because the certificate belongs to another key:

```sh
journalctl _SYSTEMD_UNIT=custodio.service _UID=$(id -u custodio) CUSTODIO_OPERATION=replace_certificate CUSTODIO_OUTCOME=certificate_mismatch
```

By storage kind (`tpm`, `encrypted-tpm` or `encrypted-host`), here the imports that stored a key under the host key:

```sh
journalctl _SYSTEMD_UNIT=custodio.service _UID=$(id -u custodio) CUSTODIO_OPERATION=import CUSTODIO_STORAGE_KIND=encrypted-host
```

By cause, here an import that failed because the credential service was unavailable:

```sh
journalctl _SYSTEMD_UNIT=custodio.service _UID=$(id -u custodio) CUSTODIO_OPERATION=import CUSTODIO_CAUSE=credentials_unavailable
```

An import that failed after approval, with the cause in the fields (add `-o json`):

```sh
journalctl _SYSTEMD_UNIT=custodio.service _UID=$(id -u custodio) CUSTODIO_OPERATION=import CUSTODIO_OUTCOME=storage_failure
```

A signature that failed because the key is lost, and one that failed for a reason that may pass:

```sh
journalctl _SYSTEMD_UNIT=custodio.service _UID=$(id -u custodio) CUSTODIO_OPERATION=sign CUSTODIO_CAUSE=key_lost
journalctl _SYSTEMD_UNIT=custodio.service _UID=$(id -u custodio) CUSTODIO_OPERATION=sign CUSTODIO_CAUSE=temporarily_unavailable
```

## Remembered approval

A key whose policy is `15s` is signed again without asking by the same process, for 15 s from the approval or 6
signatures in all, whichever ends first ([docs/api.md](api.md#method-setkeypolicy) says what else ends it). The approving signature is an ordinary `signed` entry. Each signature made without asking is a
`sign` entry like any other (outcome `signed`, or `signing_failed` if the signature fails) with `CUSTODIO_REMEMBERED=yes`.
An entry without the field was asked for. The entry is recorded before the signature is returned; if it cannot be, the
call fails with `AuditUnavailable` and the attempt still counts.

```sh
journalctl _SYSTEMD_UNIT=custodio.service _UID=$(id -u custodio) CUSTODIO_OPERATION=sign CUSTODIO_REMEMBERED=yes
```

## Not guaranteed

- **A crash during a delete.** The `deleted` entry is submitted before the files are removed. If
  the service dies between the two, the key is still stored although an entry says `deleted`.
  Removal after the entry is the choice that keeps a deleted key from ever lacking one.
- **A crash during a purge.** The `purged` entry is submitted before the files are removed. If the service dies
  between the two, the next start finds the files and writes the entry again; an entry can be repeated, a purged
  key never lacks one.
- **A failed restore after a replace.** If the entry cannot be submitted and the old certificate cannot
  be put back either, the call still fails as `AuditUnavailable`, but the new certificate may stay in place
  without an entry. A crash between the store and the restore has the same effect.
- **Identity of a person.** `CUSTODIO_UID` and `CUSTODIO_PID` name the calling process only.
  They do not say who sat at the keyboard, and a shared account looks like one user.
- **A true app-id.** See "Flatpak app-id": the value is read from a cgroup scope name, and a process that
  can create such a scope can choose it.
- **That an entry names Firefox.** For a call from the Flathub Firefox the pid is the proxy's, and the entry's process is
  `xdg-dbus-proxy`. `org.mozilla.firefox` is the record in `CUSTODIO_APP_ID`, read from a scope name as above.
- **Pid reuse.** A process id is reused after the process exits; `CUSTODIO_PID` may no longer
  belong to the process that asked when you read the entry. Use it with the timestamp.
- **Rate limiting.** journald may drop or delay entries when a service logs too much
  (`RateLimitBurst=`), and Custodio does not retry. The caller is told when an entry could not be
  handed over, but a dropped entry inside journald is not reported.
- **Volatile storage.** If `/var/log/journal` does not exist, the journal lives in memory and
  is lost at reboot. Forward or persist it if you need a record.
- **Imitation by other processes.** Any process can write a journal entry with the same
  `MESSAGE_ID` and `CUSTODIO_*` fields. Only the fields that start with an underscore are set by
  journald; always include `_SYSTEMD_UNIT` and `_UID` in a query, as above.
