# Custodio v0.11.0 — release notes

This release makes the polkit dialog say which program asks and with which key, adds a way to sign several documents with one
question, and lets you choose, key by key, to be asked less often. Custodio still keeps your signing keys in a service with its
own uid and asks you through polkit before it uses them. What it is, and what it protects you from, is in the
[README](../README.md) and the [threat model](threat-model.md). The previous release is described in
[the notes of the release before this one](release-notes-v0.10.0.md).

## Supported systems

- Debian 13
- Ubuntu 26.04
- Fedora 44
- RHEL/Alma 10
- Arch

x86_64, one package per family (`.deb`, `.rpm`, Arch `.pkg.tar.zst`). Each needs systemd 257 or later, polkit 124 or
later and a system bus that provides `ProcessFD`. [docs/install.md](install.md) has the install command for each.

## What is new

- **The dialog names the program and the key.** A signature asks "The program rfirma asks to sign with the key ana". The dialog of
  a deletion and of a replacement names them too, and the dialog of an import names the program. If the program cannot be
  identified the dialog says it is unknown, and the request goes on exactly as if it had been identified. The name is a hint, not
  proof: a process chooses its own name, and a Flatpak's app-id comes from a cgroup scope name. It never changes the polkit
  action, the subject polkit is asked about, or the result. What the program (or a batch title) sends cannot change the rest of
  the dialog in GNOME Shell, KDE's agent or `pkttyagent`. To read the name the service needs `ProtectProc=default` in its unit,
  the only setting loosened; it reads only the `comm` of another user's process.
- **A policy per key: `15s`.** `custodio confirm KEY 15s` sets it after a polkit dialog of its own, which an administrator can
  deny, and prints what it costs before it asks. After you approve one signature with that key, the same process can sign again
  with it for 15 seconds or 6 signatures, whichever ends first, without a dialog. `custodio confirm KEY always` goes back and
  asks nothing; `custodio list` shows each key's policy; `custodio import --confirm=15s` sets it on import. A key keeps the
  default, `always`, unless you choose. The cost is real: during that time a compromised program, or any code in the same
  process, can sign anything with that key, unseen. Signatures made without asking are marked `CUSTODIO_REMEMBERED=yes` in the
  journal ([docs/audit.md](audit.md#remembered-approval)).
- **`SignBatch` for clients.** A program with several documents to sign at one moment sends them as one list of at most 8 items
  with a title. One dialog approves the whole list and says how many; the signatures are made in order or not at all, and the
  approval is kept for nothing else. It has its own action, `com.rfirma.custodio.sign-batch`, and its own journal operation,
  `sign_batch`, with the number of signatures. The command line has no command for it. See [docs/api.md](api.md).
- **The rules, reworded.** "Every signature calls polkit" is now: every `Sign` and every `SignBatch` calls polkit, except a `Sign`
  within a remembered approval of a `15s` key, and one approval of a `SignBatch` covers its closed list. "Never cache an
  authorization" is now: never, except the remembered approval of a key whose owner chose `15s`, within the limits above. The
  [threat model](threat-model.md#the-15s-policy) says each limit and what is not guaranteed.
- **The documents.** The [audit entries](audit.md) list the new operations `sign_batch` and `change_policy`, their fields and
  `MESSAGE_ID`s, and the new journal entry for a stored policy this build cannot read.

To see what the dialog and the policy do in Firefox: with a `15s` key, a page that opens several connections asks once if it
loads within the time, and a reload after it asks again. With an `always` key every signature asks, as before.

## Firefox needs a restart

Firefox reads the list of keys from Custodio's module when it starts. After `custodio import` or `custodio delete`, quit Firefox
completely and start it again, or the new key does not show (or the deleted one still shows) in its certificate dialog.

## Known limits

The limits are in the [threat model](threat-model.md#not-guaranteed). In short for this release: the program the dialog names is
a hint; the title of a batch is the client's word, and a batch of several items is that many signatures you approve at once; a
remembered approval lets the same process sign anything with that key for its few seconds, and a Flatpak's processes share it;
an administrator's denial of the `15s` action stops new changes but does not change keys that already have it. The limits of the
previous releases stand.

## Upgrading

An upgrade changes no key. Keys imported before it are `always`. After an upgrade, `custodio setup browsers enable` brings the
copy of the module the snap runs up to date:

```console
$ custodio setup browsers enable
ok    Firefox         abcd1234.default-release: registered
ok    Firefox (snap)  module copy: placed
ok    Firefox (snap)  efgh5678.default: registered
      Restart the browsers to see the change.
```

## Downgrading to 0.10.0

A key set to `15s` is stored in a record that 0.10.0 does not read. If you install 0.10.0 over this release while any key is on
`15s`: `ListKeys`, and so `custodio list` and the keys Firefox shows, fails for you with an internal error, even for your `always`
keys; `Sign` with the `15s` key asks polkit and then fails; `DeleteKey` of the `15s` key works, and brings listing back; keys on
`always` sign. Nothing is lost, and this release reads the same keys again. To avoid all of it, set every key to `always` first
(`custodio confirm KEY always`, which asks nothing) and then downgrade. The evidence is in `docs/findings/F234.md`.
