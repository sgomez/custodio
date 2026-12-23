# Custodio — Milestone 8: The Firefox Flatpak

M8 builds on the code of M0–M7 (`docs/milestones/`, `docs/findings.md`, `docs/decisions.md`, `docs/api.md`, `docs/audit.md`,
`docs/threat-model.md`, `docs/doctor.md`). Everything they established stays true unless this document says otherwise. Features
are numbered from F215. The registration commands are `custodio setup browsers enable`, `disable` and `refresh` (M7).

## Problem

The Flathub Firefox (`org.mozilla.firefox`) sees no Custodio slot (F54). On image-based systems such as Bazzite every browser
is a Flatpak, so there Custodio is of no use in the browser. The investigation `docs/findings/M08-flatpak-route.md` found a
route and ran it on Bazzite and Fedora 44:

- a copy of the module in `~/.var/app/org.mozilla.firefox/custodio/`, registered in the app's profiles;
- the per-user override `--system-talk-name=com.rfirma.Custodio1` for that app.

With both, client.badssl.com signed in, polkit asked at every signature, a denial failed the connection, and without the
override the service saw no call. Flatpak's own p11-kit forwarding carries only the CA trust module and is not a route. Today
a person can do all of this by hand; M8 makes `custodio setup browsers` do it and undo it.

## Threat model

M0–M7's threat model holds. M8 adds no operation on keys and no change to polkit actions or the never-cache rule.

- **In scope (new):**
  - **Every signature, import, deletion and replacement from the Flatpak asks polkit about the process the bus pins**, which is
    the app's `xdg-dbus-proxy`. The app-id stays a record in the journal and is never an authorization.
  - **The command grants one permission, to `org.mozilla.firefox` and the invoking user only**: the key
    `com.rfirma.Custodio1=talk` in `[System Bus Policy]` of `~/.local/share/flatpak/overrides/org.mozilla.firefox`. It never
    touches a system-wide override, another app, another key of that file, or a value the person set for that key.
  - **`disable` restores what `enable` changed.** It removes the permission only if `enable` added it and it is still
    `talk`, and it deletes the override file only if `enable` created it and nothing else is left in it.
  - **Where the record lives.** What `enable` added is recorded outside the sandbox's reach, under
    `$XDG_STATE_HOME/custodio/` (default `~/.local/state/custodio/`). The Flathub Firefox has no access to the home
    directory, so the sandbox cannot make `disable` leave the permission behind.
  - **Files under `~/.var/app/org.mozilla.firefox/` are hostile input:** the sandboxed app writes there. The existing rules
    of the registration command apply (bounded and fuzzed parsers, no symlink followed into a write, profile lock respected,
    atomic writes, only Custodio's entries touched), and so does the snap copy's handling of its target.
  - **Failure is closed.** If Flatpak, the runtime or Firefox breaks the route, the result is no slot or no key, never a
    signature without polkit.
- **Out of scope:** what M0–M7 exclude, in particular a hostile process of the user's uid outside any sandbox. Also escapes
  from the Flatpak sandbox, flaws in `bubblewrap`, `xdg-dbus-proxy` or Flatpak, a compromise of Flathub or Mozilla's build,
  and overrides an administrator sets system-wide.
- **Not guaranteed (the documents say each one):**
  - **The Flatpak Firefox reaches every method of the service** (`ImportP12`, `ListKeys`, `DeleteKey`, `ReplaceCertificate`,
    `Sign`), each behind its own polkit dialog except `ListKeys`, which asks nothing and leaves no journal entry. The snap
    socket offers only list and sign. A person decided to keep it so, and confirmed it knowing that listing asks nothing (F227):
    narrowing it would need a decision based on the app-id, and any native program of the user already reaches every
    method. A compromised Firefox can ask to delete a key; the dialog says so, and the key is lost if the person approves.
  - **Neither the dialog nor the journal's pid names Firefox.** GNOME's dialog names no program (F225); the pid is
    `xdg-dbus-proxy`'s, and the journal's app-id says `org.mozilla.firefox`.
  - **The module copy can be rewritten by the sandboxed app**, as the snap's can. A compromised Firefox that rewrites it gets
    only what it already has, because it runs that code in its own process.
  - **The route rests on Flatpak behaviour** that a later Flatpak or Flathub manifest may change. The documents name it and
    how its failure shows: the module is listed in Firefox's security devices with no token.

## Goal

On Bazzite and Fedora 44 with the Flathub Firefox, a person following only the documentation installs Custodio, runs
`custodio setup browsers enable`, restarts Firefox and signs in to a site with a client certificate, polkit asking at every
signature. `custodio setup browsers disable` then leaves the app's override and profiles as they were.

## Design

### 1. `enable`

When `org.mozilla.firefox` is installed, `enable` covers it next to the native browsers and the snap. It is installed when
`/var/lib/flatpak/app/org.mozilla.firefox/current/active` or `~/.local/share/flatpak/app/org.mozilla.firefox/current/active`
exists. The command reads these paths and does not run `flatpak`. When the app is absent the command does nothing for it, as
for an absent snap.

1. **The copy.** It copies the installed module to `~/.var/app/org.mozilla.firefox/custodio/libcustodio_pkcs11.so`, the
   same way it keeps the snap's copy.
2. **The profiles.** It registers that copy in every profile under the two roots
   `~/.var/app/org.mozilla.firefox/.mozilla/firefox` and `~/.var/app/org.mozilla.firefox/config/mozilla/firefox`, with the
   discovery, lock rule and NSS tooling of the native and snap profiles (F172). A root without `profiles.ini` is skipped. The
   registered path is the copy's path under `$HOME`, which the sandbox sees at the same place.
3. **The permission.** It adds `com.rfirma.Custodio1=talk` to the user override file, creating the file or the group if
   they are missing, and keeps every other byte of the file.
   - If the key is already `talk`, the command records that it did not add it.
   - If the key has any other value (`none`, `see`, `own`), the person set it: the command leaves it, says that the Flatpak
     cannot reach Custodio until they change it, and registers nothing for the app.
4. **The record.** It records in `$XDG_STATE_HOME/custodio/` whether it added the key, whether it created the group and
   whether it created the file.
5. **The message.** It tells the person to restart the Flatpak Firefox.

A second run changes nothing and succeeds.

### 2. `disable`

1. It removes the profile entries that point at a Custodio module.
2. It removes the copy, and its directory if it is then empty.
3. Following the record:
   - it removes the key, if the command added it and it is still `talk`;
   - it removes `[System Bus Policy]`, if Custodio created it and that leaves the group empty;
   - it removes the file, if the command created it and it is then empty.
4. It deletes the record.

Without a record it removes nothing from the override, and says so. A value the person changed in between stays.

### 3. `refresh` and the package

`refresh` renews the Flatpak copy when it exists and differs from the installed module, as it does for the snap. The
existing `custodio-refresh.service` (at login) and `custodio-refresh.path` (on a change of the installed module) run it.
After an rpm-ostree upgrade the login run covers it (finding, conclusion 11; a person confirms it in acceptance 8). Their
descriptions now name the Flatpak too. The package scripts never run `flatpak` and never write in a home or under
`/var/lib/flatpak/`. Removing the package does not undo a registration (rpm-ostree runs no removal scripts, F44), so the
documents say to run `disable` first. An override left behind names a service that is gone, which fails closed.

### 4. `doctor`

The `profiles` check lists the Flatpak profiles like the others, read-only. A profile is `FAIL` when:

- the module is not registered in it;
- the copy is missing or older than the installed module;
- the app lacks the permission.

The effective value is the user override's if it has the key, else the system override's
(`/var/lib/flatpak/overrides/org.mozilla.firefox`). The fix is `custodio setup browsers enable` and a restart of the
Flatpak Firefox.

### 5. Documentation

- The README's list of supported browsers.
- `docs/install.md`: a section for Bazzite with the Flathub Firefox. It covers:
  - layering the `.rpm` and rebooting;
  - `enable` and the Firefox restart;
  - the way back: `disable` before removing the package.
- `docs/threat-model.md` and `docs/audit.md`: the "Not guaranteed" items above, and who the caller is.
- `docs/doctor.md`, the man page, the release notes and the changelog.
- The steps and form for acceptance 7 and 8 in `docs/manual-acceptance.md`.

A test runs every command the documents show. A person checks the prose.

## Language and harnesses

Rust, as before. Every M0–M7 harness stays blocking at its threshold:

- the tests;
- `cargo-mutants`, coverage and CRAP;
- fuzzing, Miri and ASan on the FFI;
- the linters;
- the unit, bus and package checks;
- the documents' command tests;
- commitlint.

M8 adds:

- **Unit tests** for every decision without a system:
  - is the app installed;
  - the override edits: missing file, empty file, file with other groups and keys, key already `talk`, key `none`, the
    removal cases of Design 2, and the bytes kept;
  - the record;
  - each `doctor` state.
- **Integration tests** of `enable`, `disable` and `refresh` against fixture homes with a Flatpak installation tree, the
  app's data directory and an override file, including symlinks and special files planted in the app's data directory.
  Seams that point the command at a fixture never ship, as in M7.
- **Fuzzing** of the override file parser.
- **End-to-end:** on every container target, `enable`, `disable` and `refresh` with a fixture Flatpak installation (no real
  sandbox). The override and the profiles' module lists are checked byte for byte before and after. A real sandbox signing
  through the route is checked by hand (acceptance 7 and 8). The bus path of a flatpak caller is already covered by the
  `appid-*` cases.

## Scope

- The Flathub Firefox in `enable`, `disable`, `refresh` and `doctor`.
- The documents of Design 5.
- The manual acceptance.

## Out of scope

- Other Flatpak browsers, Thunderbird, and Firefox branches other than `stable`.
- System-wide overrides, or any change as root to Flatpak.
- Narrowing the methods a bus caller reaches.
- A p11-kit or smart-card portal.
- Changing `custodio.service`.
- Making Firefox see key changes without a restart.

## Acceptance

Automated:

1. `enable` on a fixture home with the app installed:
   - places the copy;
   - registers it in every profile under both roots;
   - adds only `com.rfirma.Custodio1=talk` to the override, every other byte kept;
   - writes the record.

   A second run changes nothing. With the app absent it does nothing for it.
2. With the key already `talk`, `enable` adds nothing and records so. With the key `none`, `enable` leaves it, registers
   nothing for the app and says why.
3. `disable` after `enable` leaves the override byte-identical to before `enable`, or absent if it was absent, when nothing
   else changed it in between. It also leaves the profiles' module lists as before, and no Custodio file under
   `~/.var/app/org.mozilla.firefox/`. A key the person held before `enable`, and an entry or value they changed in between,
   survive.
4. A planted symlink or special file in the app's data directory never makes the command write outside it. A profile held
   by a running Firefox is not edited.
5. `refresh` renews a stale Flatpak copy and leaves a home without one untouched.
6. `doctor` reports each Flatpak state of Design 4 with its fix, and writes nothing.

Manual, by a person with labvm:

7. **Fedora 44, Flathub Firefox.** Using the documents:
   - install the package, import a certificate, run `enable`, restart Firefox;
   - sign in to client.badssl.com, approving the polkit dialog;
   - deny one dialog and see the connection fail;
   - see `doctor` report the profile `ok` and the journal entry with the proxy's pid and `org.mozilla.firefox`.
8. **Bazzite, Flathub Firefox, no Custodio installed.** Using only the documents:
   - layer the `.rpm` and reboot, import a certificate, `enable`, sign in to client.badssl.com with polkit asking;
   - upgrade the layered package to a newer build and reboot: the copy is renewed at login and signing still works;
   - `disable`, remove the package;
   - record that `flatpak override --user --show org.mozilla.firefox` and the security devices are as before, and that no
     Custodio file is left under `~/.var/app/org.mozilla.firefox/`.

   The form records the versions and every place the documents were not enough.
9. A person checks `docs/threat-model.md` and `docs/audit.md` against the finding and this spec's "Not guaranteed".

## Open questions

- **A user installation of the app** (`flatpak install --user`): detection covers it, the investigation did not run it.
  The integration tests cover the path; acceptance does not require it.
