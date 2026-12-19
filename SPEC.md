# Custodio — Milestone 8: The Firefox Flatpak

M8 builds on the code of M0–M7 (specs and results in `docs/milestones/`, `docs/findings.md` and
`docs/findings/`, `docs/decisions.md`, `docs/decisions/packaging.md`, `docs/api.md`, `docs/audit.md`,
`docs/threat-model.md`, `docs/install.md`, `docs/doctor.md`). Everything those milestones established
stays true unless this document says otherwise. This milestone's features are numbered from F215.

The idea names the registration command `custodio register` and `register --remove`. M7 renamed them,
with no alias: they are `custodio setup browsers enable`, `disable` and `refresh` (M7 SPEC, Design 3).
This spec uses the current names; it means the same commands the idea means.

## Problem

The Firefox Flatpak from Flathub (`org.mozilla.firefox`) sees no Custodio slot. F54 saw it on Fedora 44,
where the GNOME dock starts the Flatpak rather than `/usr/bin/firefox`, and the README and
`docs/threat-model.md` state it as a limit. On image-based systems such as Bazzite, every browser is a
Flatpak and layering a native browser is unusual, so on those systems Custodio is no use in the browser
at all. Those are exactly the desktops where a person cannot easily follow the native-Firefox route.

Nobody knows yet whether there is a route. What is known before the investigation, all **read or
reported, not run here**:

- Flatpak runs a `p11-kit server` on the host for every sandbox, but its session helper starts it with a
  hard-coded provider, `p11-kit-trust.so`, and the URI `pkcs11:model=p11-kit-trust?write-protected=yes`.
  Inside the sandbox it replaces the runtime's trust module with `p11-kit-client.so` and writes a
  `pkcs11.conf` that turns off the user's p11-kit configuration ("the host modules don't work in the
  runtime") (`flatpak` source, `session-helper/flatpak-session-helper.c` and `common/flatpak-run.c`, main
  branch). So Flatpak's own forwarding seems to carry the CA trust store only.
- A community workaround runs the host's per-user `p11-kit-server.socket`, exposes its socket to the app
  with `flatpak override --user --filesystem=xdg-run/p11-kit/pkcs11`, and loads the runtime's
  `p11-kit-client.so` in the browser. Mozilla bug 2056881 (Fedora 44, Firefox Flatpak 152, runtime
  `org.freedesktop.Platform` 25.08) reports that this works for an eID card once `p11-kit-client.so` is
  added by hand. Flatpak's maintainers declined to document it as a supported route and pointed to a
  portal that does not exist yet (flatpak issue 5756).
- Custodio's service already serves flatpak callers on the system bus through `xdg-dbus-proxy` when the
  app has `--system-talk-name=com.rfirma.Custodio1` (`docs/api.md`, "From a flatpak"; F68; F102, where a
  test flatpak signed with a polkit dialog per call and the journal recorded the proxy's pid and the
  app-id).
- The shipped module needs at most `GLIBC_2.34` (F37). The Flathub runtimes ship newer glibc. Whether the
  module needs anything else the runtime lacks has not been checked.

This matters now because 0.9.0 is the release people install, and Bazzite (F55, F62) is one of the
systems it supports.

## Threat model

The threat model of M0–M7 holds (`docs/threat-model.md`). M8 adds no operation on keys and no change
to polkit actions or the never-cache rule. It adds a way for one sandboxed application to reach the
service. It also lets the registration command change that application's per-user Flatpak permissions.

- **In scope (new):**
  - **Every signature from the Flatpak asks polkit about a process the service pins.** The service
    pins it by the pidfd the bus or the socket gives. Nothing the sandbox sends (a pid, uid, app-id,
    path or name) is trusted for authorization. The app-id stays a record in the journal and is never
    an authorization (`docs/audit.md`, "Flatpak app-id").
  - **The registration command grants only what the route needs, to `org.mozilla.firefox` and the
    invoking user only.** It changes only that app's per-user override (`flatpak override --user`).
    It never changes a system-wide override, another app's permissions, the app's other permissions or
    the person's own entries in the same override. It writes only inside that app's per-user data
    directory (`~/.var/app/org.mozilla.firefox/`) and that override. The existing rules of the
    registration command still apply here: no root, no `sudo`, profile lock respected, writes atomic,
    only Custodio's entries touched (`docs/threat-model.md`, "The registration command").
  - **`disable` restores what `enable` changed, permission included.** After `disable`, the app's
    effective Flatpak permissions and its NSS module list are what they were before `enable`. Nothing
    Custodio wrote stays under `~/.var/app/org.mozilla.firefox/`. A permission or entry that the person
    had before `enable`, or added afterwards, is left alone.
  - **Failure is closed.** If a later Flatpak, runtime or Firefox breaks the route, the result is no
    slot or no key, never a signature without polkit.
  - **Files read from the app's data directory and the override file are hostile input.** The sandboxed
    app can write its own data directory. Every parser of what the command and `doctor` read there is
    bounded and fuzzed. A symlink or special file planted there is never followed into a write outside
    it.
- **Out of scope:** everything M0–M7 exclude, in particular a hostile process of the user's uid outside
  any sandbox (it can edit overrides and profiles and replace the module copy), escapes from the Flatpak
  sandbox, and flaws in `bubblewrap`, `xdg-dbus-proxy`, `p11-kit` or Flatpak itself. Also out: a
  compromise of Flathub, Mozilla's build or the runtime; permissions the person or an administrator grants
  by hand; system-wide overrides set by an administrator.
- **Not guaranteed (the documents must say each one that applies to the chosen route):**
  - **Code inside the Firefox Flatpak can use the route.** A compromised Firefox, or anything else
    running in its sandbox, can list the person's keys and ask for signatures, each with a polkit
    dialog, as with the snap.
  - **Which methods the sandbox reaches.** The snap socket offers only `ListKeys` and `Sign`. A route
    over the system bus offers the sandbox every method the bus offers a caller of the same uid
    (import, delete, certificate replacement too), each still behind polkit. The finding states what
    the chosen route exposes, and the threat model says it (Open questions).
  - **What the dialog and the journal name.** With a bus route the caller is `xdg-dbus-proxy`, not
    Firefox. With a p11-kit route it is a host `p11-kit server` process, and there may be no app-id.
    The threat model and `docs/audit.md` say which process it is for the chosen route.
  - **The route rests on Flatpak behaviour** that Flathub's Firefox manifest or Flatpak may change. The
    documents name the behaviour the route needs and how a person sees its failure (as M6 did for the
    snapd rule).
  - **The module copy is code in the person's home that the sandboxed app can write.** The browser
    loads it as the person, so its integrity rests on the account and on the sandboxed app. A
    compromised Firefox that rewrites the copy only gets what it already had (it runs that code in its
    own process).

## Goal

On Bazzite with the Flathub Firefox, a person following only the documentation can install Custodio,
register it, sign in to a real site with polkit asking at every signature, and then undo everything,
leaving Firefox's permissions and profile as they were. If no route holds, the investigation proves it
from source or runs, and the README, `docs/threat-model.md` and `custodio doctor` say so.

## Design

The architecture stays: `custodiod` on the system bus and the Firefox snap socket, the documented API,
per-uid ownership, polkit on every sign, import, delete and replace with nothing cached, one journal
entry per authorized call, the module and the CLI as clients of the documented API.

### 1. Investigation first

The first features of the milestone answer the questions below, each by running it in a lab VM (Bazzite
and Fedora 44, through labvm) or by reading the source of Flatpak, p11-kit, `xdg-dbus-proxy`, the
runtime or the Firefox Flatpak manifest. Nothing may rest on a guess. The answers go in
`docs/findings/<id>.md` under the rules of `docs/findings.md`, with the versions of Flatpak, the
runtime, Firefox, p11-kit, polkit and the bus. No building feature starts before the finding that
chooses the route is committed.

1. **Which PKCS#11 modules the Flatpak Firefox loads, and from where.** Does it load modules through
   the runtime's p11-kit (`p11-kit-proxy`), through the profile's `pkcs11.txt` under
   `~/.var/app/org.mozilla.firefox/`, or both? Which profile root does it use there (the legacy
   `.mozilla` root or an XDG one, F172)? Is the absolute path in a `pkcs11.txt` entry resolved at the
   same path inside the sandbox?
2. **Flatpak's p11-kit forwarding.** Can the host `p11-kit server` that Flatpak starts carry a host
   module, or only the trust module? Can a person configure it without root? Confirm or refute the
   source reading in Problem by a run.
3. **A copy of the module in the sandbox's reach**, as with the snap's copy in
   `~/snap/firefox/common/`. Does it load? Check the runtime's glibc and libraries against what the
   module links, and whether `~/.var/app/<id>/` is mounted in a way that allows loading code. Does it
   reach the service through `xdg-dbus-proxy` with `--system-talk-name=com.rfirma.Custodio1` and no
   other permission?
4. **A Custodio-owned p11-kit server.** Can a host `p11-kit server` that serves only Custodio's module,
   on a socket the app reaches through one narrow `--filesystem` override, give Firefox a working slot
   through the runtime's `p11-kit-client.so`? Can it do so without root, and without exposing the
   person's other host modules?
5. **A socket of Custodio's own**, as with the snap. Record whether the service can tell the Flatpak
   Firefox apart from any other process of the uid without trusting the app-id. If it can only do so
   by trusting the app-id, the route is rejected here and not built.
6. **For each route that works:** which process polkit and the journal see as the caller (the proxy, a
   host `p11-kit server`, or Firefox), with `CUSTODIO_PID`, `CUSTODIO_APP_ID_STATE` and the polkit
   subject shown. Which service methods the sandbox can reach. What changes in
   `docs/threat-model.md` and `docs/audit.md`.
7. **The permission's lifecycle.** How a single per-user override entry can be added and later removed
   so that the override is exactly as before. The flatpak CLI's negative options (`--no-…`) may write
   an explicit deny rather than remove the entry, which is not "as before". Record whether Flathub's
   Firefox already holds any permission the route needs.
8. **An automated sandbox.** Can the end-to-end suite (container targets or the VM target) run a
   Flatpak sandbox that loads the registered module the way Firefox does and signs through the chosen
   route? If not, why not.

**Choosing the route.** A route holds only if all of these are true:

- every signature asks polkit about a pinned process;
- the app-id is not used to authorize anything;
- it needs no root, no new privileged component and no loosening of `custodio.service` (F67 rejected
  that already);
- the only new permission is per-user and for `org.mozilla.firefox` only;
- it fails closed;
- a real-site TLS client authentication passed with it on Bazzite and Fedora 44 in the investigation.

Among the routes that hold, prefer, in this order:

1. the copy of the module over the system bus (questions 1 and 3), because the service already serves
   that path and records the app-id;
2. the Custodio-owned p11-kit server (question 4).

The finding states the choice and why the others were rejected. Choosing any other route, or a route that
needs a broader permission than those two, is a decision for a person: the builder writes `BLOCKED.md`.

### 2. If a route holds: registration

`custodio setup browsers enable` covers the Flatpak Firefox as it covers the snap:

- It acts when `org.mozilla.firefox` is installed, per-user or system-wide. If it is not installed, the
  command does nothing for it. Whether the command says so is the same rule it applies to an absent snap.
- It puts what the route needs where the sandbox reaches it, inside `~/.var/app/org.mozilla.firefox/`:
  the module copy for the bus route, or nothing beyond the profile entry for the p11-kit route.
- It registers the module in each of the app's profiles there with the same discovery, lock rule, scratch
  copy and `rename(2)` swap, and NSS tooling as the native and snap profiles (F172).
- It grants the route's one permission with a per-user override for that app.
- It tells the person to restart the Flatpak Firefox, because overrides and modules take effect at the
  next start.
- On a second run it changes nothing and succeeds.
- `disable` removes all of it: the profile entries pointing at a Custodio module, the copy and the
  permission. It removes the permission only if `enable` added it. A permission the person already held
  before `enable` stays. How the command knows which case it is in (a record of what it added, kept
  where only the person's account writes, or something better from the finding) is for the contract.
  After `disable`, the override shows the same effective permissions as before `enable`. If the override
  file did not exist before, it does not exist after, unless the person added something else in between,
  which stays.
- `refresh` keeps the Flatpak copy fresh after a package upgrade, as for the snap, through the existing
  per-user trigger (`custodio-refresh.service` and `custodio-refresh.path`). An upgrade by rpm-ostree
  takes effect at the next boot, and the refresh must happen then too.
- If the route needs a host process of the person's (question 4), the package ships it as a per-user
  systemd unit that `enable` starts and `disable` stops and removes from the person's configuration. It
  runs only Custodio's module and listens only where the override exposes.
- The package never runs `flatpak override`, never writes a system-wide override and never touches a
  person's home. Removing the package does not undo a person's registration. The documents say to run
  `custodio setup browsers disable` first (rpm-ostree never runs removal scripts, F44). An override left
  behind names a service that is gone, so it fails closed. The documents say so.
- Other Flatpak browsers, other branches of the Firefox app than the one tested, and system-wide
  overrides are not handled.

`custodio doctor`'s check 4 (the module in Firefox) covers the Flatpak profiles, read-only like
everything else in `doctor`. It reports registered, not registered, a stale copy, and the permission
missing or present. An unregistered Flatpak profile counts as the native and snap ones do.

Prior art worth copying: the M6 snap copy and refresh trigger; Flatpak's `flatpak override` keyfile
format and its `--show`; the community `p11-kit-server.socket` workaround (only as evidence for
question 4, not as a route to copy wholesale: it exposes every host module).

### 3. If no route holds: the documented limit

- The README and `docs/threat-model.md` state that the Flathub Firefox cannot use Custodio. They say
  why, in a sentence per rejected route, with a link to the finding that proves it, and they say that a
  native Firefox can, including how a person gets one on an image-based system such as Bazzite.
- `custodio doctor` says so when `org.mozilla.firefox` is installed (per-user or system-wide): one line
  saying that it cannot use Custodio and that a native Firefox can, with the documented step. That line
  is a warning and does not make the exit status non-zero by itself. Without the app installed, it
  prints nothing about it.
- `custodio setup browsers enable` changes nothing for the Flatpak and says, when the app is installed,
  that it is not supported, naming the document.

### 4. Documentation

The documents are in English and linked from the README. A test runs every command they show, as
written, as in M6 and M7. A person checks the prose; no test greps its wording.

- If a route holds:
  - an end-to-end guide for Bazzite with the Flathub Firefox: layering the `.rpm` with rpm-ostree and
    rebooting, importing a certificate, `custodio setup browsers enable`, restarting Firefox, signing in
    to a site, and the way back (`disable` before removing the package, removing the layered package,
    what is left);
  - updates to `docs/install.md`, `docs/api.md` and `docs/audit.md` (who the caller is),
    `docs/threat-model.md` (the route, the permission, what the sandbox reaches, what the dialog names,
    how failure shows), `docs/doctor.md`, the man page and the README's list of supported browsers.
- In every case: the changelog and release notes, and the manual acceptance steps and form for
  Acceptance 17 or 18 in `docs/manual-acceptance.md`.

## Language and harnesses

Rust for the product, as before. Every harness of M0–M7 stays and keeps blocking the merge at the same
thresholds:

- unit, integration and end-to-end tests (the container suite on every target, the VM suite for the
  release);
- `cargo-mutants` with no surviving mutant, coverage and the CRAP gate;
- `cargo-fuzz`, and Miri and AddressSanitizer on the FFI layer;
- `rustfmt`, and `clippy` with the service's restriction lints;
- `cargo-machete` and `cargo-deny`;
- `taplo`, `typos`, `shellcheck`, `actionlint` and `zizmor`;
- the systemd exposure score and the unit and bus-policy checks;
- the package gates (parity, lint, glibc ceiling, snap-base fit), the API contract check and the
  documents' command tests;
- commitlint, with `just` as the entry point.

The test pyramid holds. M8 adds the following, all blocking, for the branch that applies:

- **Unit tests** for every decision that needs no system: is the app installed, from fixture
  installation trees; does a profile entry or a copy belong to Custodio; the override edits (add to a
  missing, empty or populated override; remove only Custodio's entry; keep the person's entries and an
  entry the person held before); each `doctor` state for the Flatpak; and, if no route holds, the
  `doctor` line and the `enable` notice.
- **Integration tests** of `setup browsers enable`, `disable` and `refresh` against fixture homes with a
  Flatpak data directory and an override file, including planted symlinks and special files. Any seam
  that points the command at a fixture never ships, with a check that the shipped binary has none, as
  M7 required.
- **Fuzzing** of every new parser of what the command or `doctor` reads from the app's data directory or
  the override file.
- **Package checks:** the glibc ceiling and any library the module links are checked against the
  runtime the Flathub Firefox uses, if the finding shows that matters. No package script runs `flatpak`
  or writes under `/var/lib/flatpak/` or a home. A per-user unit, if the route needs one, passes the
  unit checks.
- **End-to-end:** if the finding for question 8 shows the suite can run a Flatpak sandbox, a test signs
  from inside it through the registered module and the chosen route. The test checks that a polkit
  request was made for that call and that a denial fails the signature. It checks the journal entry's
  pid and app-id state as the finding predicts. A negative control (the same sandbox without the
  permission) sees no key and makes no signature. The test also proves that `disable` leaves the override
  and the profile's module list as before. If the suite cannot run a sandbox, the finding says why, and
  the manual acceptance covers it instead.
- **Supply chain:** no new crate outside the `cargo-deny` policy. Runtimes and apps a test installs come
  from Flathub with Flatpak's signature checks on, and the run records their commits.

## Scope

- The investigation and its findings: the eight questions, on Bazzite and Fedora 44.
- If a route holds: the Flatpak Firefox in `custodio setup browsers enable`, `disable` and `refresh`,
  including the permission and the refresh trigger; `doctor`'s check 4 for the Flatpak; the documents of
  Design 4; the automated sandbox test, or the finding that rules it out.
- If no route holds: the documented limit, the `doctor` line and the `enable` notice.
- The manual acceptance steps and form.

## Out of scope

- Other Flatpak browsers (Chromium, LibreWolf, Brave and others), Thunderbird, and Flatpak branches of
  Firefox other than the stable one from Flathub.
- System-wide overrides, and any change made as root to Flatpak, the runtime or `/etc`.
- A PKCS#11 or smart-card portal, and any change to Flatpak, p11-kit or the Firefox manifest upstream.
  Filing an issue upstream is allowed.
- Changing `custodio.service`'s hardening, and any new privileged component.
- A Flatpak or snap package of Custodio itself.
- Narrowing the methods a bus caller reaches, unless a person decides it (Open questions).
- Making Firefox see key changes without a restart.

## Acceptance

Investigation (checked by a person against the finding):

1. A finding answers each of the eight questions of Design 1. Each answer is marked verified (run or
   source read, with versions and the lines that show it) or inferred. Nothing is guessed. Bazzite and
   Fedora 44 were both run.
2. The finding names the chosen route and checks it against every criterion of "Choosing the route", or
   says that no route holds and why each route failed. Before any building feature, it is committed and
   listed in `docs/findings.md`.

If a route holds, automated:

3. `custodio setup browsers enable` on a fixture home with the Flatpak Firefox installed registers the
   module in every profile under `~/.var/app/org.mozilla.firefox/`. It places the route's file, if any,
   and adds exactly the route's one permission to that app's per-user override. It changes nothing
   outside the app's data directory and that override. A second run changes nothing and succeeds. With
   the app absent it does nothing for it.
4. `custodio setup browsers disable` afterwards leaves the override byte-identical to before `enable`
   (or absent, if it was absent), and the profiles' module lists as before. It leaves no Custodio file
   under the app's data directory. A permission the person held before `enable` and an entry the person
   added in between both survive.
5. A planted symlink or special file in the app's data directory or in place of the override never makes
   the command write outside them. The command refuses or skips, as its contract says. A profile held by
   a running Firefox is not edited, as for native profiles.
6. After the installed module changes, the per-user trigger updates the Flatpak copy (if the route has
   one), and it does so at boot after an rpm-ostree upgrade.
7. `custodio doctor` reports the Flatpak profiles' states (registered, not registered, stale copy,
   permission missing) with their fixes, and writes nothing.
8. No package script runs `flatpak` or writes under `/var/lib/flatpak/` or a home. Any per-user unit the
   route needs passes the unit checks.
9. If the suite can run a sandbox (finding, question 8): a signature from inside a Flatpak sandbox
   through the registered module asks polkit once and succeeds when approved. A denial fails it. The
   journal entry has the pid and app-id state the finding predicts. Without the permission, the sandbox
   sees no key and the service sees no call.

If a route holds, manual:

10. A person checks `docs/threat-model.md`, `docs/audit.md`, `docs/api.md` and the guide against the
    finding and the Threat model's "Not guaranteed": the caller polkit sees, the methods the sandbox
    reaches, the permission and how failure shows.
11. If acceptance 9 could not be automated, a person signs from the Flatpak Firefox on Fedora 44 and
    records the polkit dialog, a denial and the journal entry.
12. On Bazzite with the Flathub Firefox and no Custodio installed, a person uses only the documentation.
    They layer the `.rpm` and reboot, then import a certificate. They run `custodio setup browsers
    enable`, restart Firefox, and sign in to a real site that requires a client certificate, with polkit
    asking at each signature. They deny one dialog and see the connection fail. They see `custodio
    doctor` report nothing to fix for Firefox. Then they run `custodio setup browsers disable` and remove
    the package. They record that `flatpak override --user --show org.mozilla.firefox` and the
    profile's security devices are as before, and that no Custodio file is left under
    `~/.var/app/org.mozilla.firefox/`. The form records the Bazzite, Flatpak, runtime and Firefox
    versions and every place the documentation was not enough.

If no route holds:

13. With the Flatpak Firefox installed in a fixture system, `custodio doctor` prints the line that it
    cannot use Custodio and that a native Firefox can, with the documented step. This line alone does
    not make the exit status non-zero. Without the app, the line is absent.
14. `custodio setup browsers enable` with the app installed changes nothing for it and says it is not
    supported, naming the document.
15. Every command shown in the README and `docs/threat-model.md` on this topic runs as written in a
    test.
16. A person checks that the README and `docs/threat-model.md` state the limit, name each rejected
    route with the reason and link the finding.

In every case:

17. The release notes and changelog say what changed for the Flatpak Firefox.
18. `docs/manual-acceptance.md` has the steps and form for acceptance 12 or for acceptances 13 to 16,
    whichever branch applies.

## Open questions

- **Which route, if any.** Settled by the investigation (Design 1). The spec pre-approves only the
  two routes it names. Anything else goes to a person.
- **Methods the sandbox reaches over the bus.** With the bus route, the Flatpak Firefox can call
  import, delete and certificate replacement as well as list and sign, each behind polkit. The snap
  socket offers only list and sign. Restricting a flatpak caller to list and sign would rely on the
  app-id scope. That would be a denial based on the app-id, not an authorization, but it still changes
  what the service allows by app-id, and `docs/api.md` says the app-id never does. Settled by a person
  after the finding reports what is reachable. Until then the documents state the difference and the
  service is unchanged.
- **Undoing the permission exactly.** Can the flatpak CLI remove a single override entry, or must the
  command edit the keyfile itself (and does Flatpak lock it)? How does `disable` know that `enable` added
  the permission? Settled by the finding for question 7 and the contract.
- **Profile root inside the sandbox.** Legacy `.mozilla`, the XDG root of Firefox 147 and later, or
  both, under `~/.var/app/org.mozilla.firefox/`. Settled by question 1.
- **rpm-ostree upgrades and the refresh trigger.** Whether the existing path and login triggers fire
  after a reboot into a new deployment with a changed module. Settled by a run on Bazzite.
- **Whether the end-to-end suite can run a Flatpak sandbox**, which needs unprivileged user namespaces
  for `bubblewrap` inside the containers or the VM target and a Flathub runtime download. Settled by
  question 8. A negative answer is acceptable if the finding explains it.
- **Flathub Firefox moving to a new runtime.** The module must keep loading after the app changes
  runtime. Whether a package gate can check this, or only `doctor` and a person can, is settled by the
  finding for question 3.
