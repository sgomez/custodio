# Custodio — Milestone 9: A dialog that says who asks, signing in batches, and a remembered approval

M9 builds on the code of M0–M8 (specs and results in `docs/milestones/`, `docs/findings.md` and `docs/findings/`,
`docs/decisions.md`, `docs/api.md`, `docs/audit.md`, `docs/threat-model.md`). Everything they established stays true unless
this document says otherwise. Features are numbered from F228. The source of the batch method is issue #71
(`https://github.com/sgomez/custodio/issues/71`); where this document and the issue differ, this document decides.

This spec changes two rules that every earlier milestone kept: "every signature calls polkit" and "never cache an
authorization". Section "Decisions for the person approving this spec" lists them with the other choices a person must
confirm.

## Problem

**The dialog says nothing a person can check.** On GNOME Shell 50 the polkit dialog of every signature reads "Authentication
is required to sign with a key held by Custodio" (F225), whoever asks and whatever key. Delete, replace and import are just as
fixed. A person who has two keys, or who has a browser and a script open at once, cannot tell from the dialog which program
asks or for which key, so they can approve a request they did not mean to.

**Several signatures give several identical dialogs, which teaches people to approve without reading.**

- A client that signs several documents, such as rFirma with an `afirma://` batch, calls `Sign` once per document. Twenty
  documents mean twenty identical dialogs after the person has already said yes once (issue #71).
- Firefox signs once per TLS handshake, and a page opens several. Measured on 2026-12-29 and 30 with Firefox 162 and
  client.badssl.com: two or three signatures per load (F225 saw four dialogs for one sign-in), no TLS session resumed, and
  one PKCS#11 session per signature. Neither the module nor the service can tell which signatures belong to one page. A key
  in Firefox's own store signs as many times, silently. A person who sees three identical dialogs per page learns to click
  through them.

**Why now.** The product is public (v0.10.0), it reaches the Flatpak and snap browsers, and the rFirma integration is the
next client. The dialog is the only barrier Custodio puts between a process and a signature. A barrier that people learn to
click through is weaker than one that asks less often but says what it approves.

## Threat model

`docs/threat-model.md` holds, with the changes below. It is updated in this milestone to say all of them.

### In scope (new or changed)

- **A request the person did not mean to approve.** The dialog of sign, batch sign, delete and replace names the calling
  program and the key; the dialog of import names the calling program. A dialog for a batch cannot be mistaken for the dialog
  of one signature, and says how many signatures it approves.
- **Untrusted text in the dialog.** Everything the dialog shows that the caller can influence is hostile input:
  - the program's name (a process name and a Flatpak app-id are chosen by the caller);
  - the batch title the client sends;
  - the key id (bounded to `[A-Za-z0-9_-]` already).

  None of them can change the rest of the dialog, in any supported agent (GNOME Shell, KDE's agent, `pkttyagent`). That
  covers markup, line breaks, control and bidirectional characters, escape sequences and length. What is inert in each agent
  is established by the investigation (Design 1), not assumed.
- **The program never decides an authorization.** It is shown as a hint. It changes neither the polkit action, nor the
  subject polkit is asked about, nor the result. A program that cannot be identified is shown as unknown, and the request
  proceeds exactly as if it had been identified.
- **The service gets no new privilege.** It identifies the program with what any unprivileged process can read. It never
  reads another user's `/proc/<pid>/exe` (that would need `CAP_SYS_PTRACE` or similar), and its unit gains no capability for
  this. The unit is loosened in one setting only, `ProtectProc=default`, because `invisible` hides the `comm` of native
  callers (`docs/findings/F233.md`). `ProcSubset=pid` and every other setting stay, and of another user's `/proc/<pid>` the
  service reads only `comm`.
- **A batch is a closed list.** One approval covers exactly the items of one `SignBatch` call: all known before the dialog,
  bounded in number, signed in order or not at all. Nothing of it is kept for the next call.
- **A remembered approval is narrow.**
  - It exists only for a key whose owner chose `15s`, after a polkit approval of `Sign` whose dialog said so.
  - It covers only further `Sign` calls from the same pinned process, with the same key.
  - It ends 15 seconds after the approval, or earlier after a maximum number of signatures.
  - It lives only in the service's memory.
  - Any other process, key or operation asks.
  - A denied, cancelled or failed dialog remembers nothing.
- **Changing a key to `15s` needs polkit,** under an action of its own that an administrator can deny. Going back to
  `always` asks nothing, because it only removes a convenience.
- **Every signature is still journalled.** A batch leaves one entry with its count, and a failed batch is never recorded as
  signed. A signature made under a remembered approval is marked as made without asking.

### Out of scope

What M0–M8 exclude, in particular a hostile process running as the user outside any sandbox. Such a process can register
its own polkit agent, so neither a better dialog nor a shorter window stops it. Also out of scope:

- an administrator's polkit rules that grant Custodio's actions without asking;
- agents other than GNOME Shell's, KDE's and `pkttyagent` (the investigation records what it can about others, such as the
  Omarchy agent of M2, but nothing is guaranteed for them);
- the content of what is signed, which the service never sees.

### Not guaranteed (the documents say each one)

- **That the program named is the program that asks.** Only a snap's AppArmor label is hard to imitate. A Flatpak app-id
  comes from a cgroup scope name that a process of the user can create (`docs/audit.md`). A native process sets its own
  name. The dialog is a hint, not proof, and says so in the documents.
- **That the title describes what is signed.** The service sees only hashes. The title is the client's word, and the
  dialog presents it as such.
- **That a remembered approval signs only what the person meant.** For the 15 seconds after an approval on a `15s` key, a
  compromised program, or any code running in the same process, can sign anything with that key without a dialog: the
  service sees only a hash. For a Flatpak the process is its `xdg-dbus-proxy`, so every process in that sandbox shares the
  remembered approval. Within that window polkit is not asked, so a polkit rule an administrator adds meanwhile applies only
  from the next dialog. This is the cost a person accepts by choosing `15s` for a key, and the documents and the command
  that sets it say so.
- **That an administrator's denial of the `15s` action changes existing keys.** It stops new changes to `15s`; keys that
  already have it keep it until their owner sets `always` or deletes them.
- **That one batch approval is one document.** A batch of N items is N signatures the person approves at once, and a
  substituted hash inside it is as invisible as in a single `Sign`.

## Goal

On GNOME and KDE, a person who signs from Firefox and from a D-Bus client reads in the dialog which program asks and with
which key. A batch of several hashes asks once, says how many, and returns signatures that verify. With a `15s` key, loading
client.badssl.com in Firefox asks once if the page loads within the time, and a reload after it asks again. With an
`always` key every signature asks, as today.

## Design

### 0. Investigation first

Before anything that depends on it is built, one investigation answers the three questions below. Each answer comes from
running it or reading the source, never from a guess, and each goes into `docs/findings/` under the rules of
`docs/findings.md`.

1. **A message per request.** Does polkit's `details` mechanism work for Custodio's service on every supported polkit
   version (Debian 13, Ubuntu 26.04, Fedora 44, RHEL/Alma 10, Arch)? The mechanism is the `polkit.message` key, optionally
   `polkit.gettext_domain`, and `$(key)` substitution. Custodio's service is not root but is the action's owner through
   `org.freedesktop.policykit.owner`.

   Already known from the source (`docs/reports/polkit-custodian-linux.md` section 5, and polkit's
   `polkitbackendinteractiveauthority.c` on its main branch): polkit rejects a check that carries details unless the caller
   is root or an owner of the action; `polkit.message` replaces the action's message; `$(key)` is filled from the details.
   To confirm by running it on each version:
   - that the owner annotation the policy already has is enough;
   - what each of GNOME Shell, KDE's agent and `pkttyagent` shows for the message;
   - that a session whose locale has no Custodio translation shows the English text unharmed. Shipping translations is out
     of scope, but the design must not prevent them later, and the finding says how they would work.

   Prior art worth copying: udisks passes `polkit.message` with `polkit.gettext_domain` and fills the device name through
   `$(…)`, so the translatable sentence is fixed and only the variable is inserted. Confirm in udisks' source before
   relying on it.
2. **Forgery.** For each of the three agents, which characters and lengths in a substituted value can change how the rest of
   the dialog reads. Cover markup (KDE's agent is Qt; check whether its labels interpret rich text), line breaks, C0 and C1
   control characters and terminal escape sequences (`pkttyagent` writes to a terminal), the bidirectional controls,
   combining characters, `$` and `$(…)` (polkit's own substitution, also inside an inserted value) and length (wrapping,
   truncation, pushing the buttons or the program's name out of sight). The result is the allowed set and the length bound
   of Design 2. The set must include the precomposed Latin letters with diacritics (`á`, `ñ`, `ü`, `ç`…), spaces and the
   usual punctuation of a file name; if an agent cannot show them safely, a person decides before the title is built.
3. **Batch time.** How long the signing of a batch takes with a `tpm` key, RSA 2048 and P-256. Measure on a virtual TPM and
   on at least one hardware TPM (the machine of F111, if available), and compare with the usual D-Bus client timeout (25 s
   in libdbus, sd-bus and GDBus). The client's timeout also covers the time the person takes to answer the dialog, so the
   signing must take a small share of it. This bounds the maximum batch size (Design 4).

**If the variable message does not work on some supported version or agent,** the fallback there is a fixed message per
action (the `SignBatch` action's own message says that several signatures are approved, without the number). A person then
decides whether that is enough for that platform. The decision, and a `SPEC_DEVIATIONS.md` entry if the acceptance cannot be
met there, follow `CLAUDE.md`.

### 1. Who asks: identifying the program

The service finds the program itself, from what the kernel and the bus report for the process it already pins. The pinned
process is the bus caller's `ProcessFD`, or the snap socket peer's pidfd. It never takes the program from an argument, the
handshake or anything the client sends. In order:

1. **A snap.** The pinned process's AppArmor label names a snap: the label the bus reports for the connection, or
   `SO_PEERSEC` on the snap socket. The program is the snap's name, taken only from a label that is exactly a snap
   profile in enforce mode, the rule the snap socket already applies.
2. **A Flatpak.** The cgroup scope lookup already used for `CUSTODIO_APP_ID` (`docs/audit.md`) reads a valid app-id. The
   program is the app-id.
3. **A native program.** The pinned process's name as the kernel reports it to any process of the system (its `comm`).
   This is readable without privilege, and the process sets it itself.
4. **Unknown,** in every other case:
   - nothing could be read;
   - the value fails the cleaning of Design 2;
   - the read cannot be tied to the pinned process. A name read by pid is used only if the pinned process is still the
     process with that pid after the read, so a reused pid never lends its name;
   - the lookup exceeds a short bound. The existing app-id lookup's 1 s bound is the model; the whole identification adds
     no more than that.

The dialog says which of the three kinds it is (for example "the snap …", "the Flatpak app …", "the program …"), because
only the first is hard to imitate. The exact wording is the builders'; it must keep the three kinds and "unknown" visibly
different. Identification never fails a request: its worst outcome is "unknown". It adds no journal field in this milestone
(the existing app-id and peer label fields stay as they are).

### 2. What the dialog says

Every Custodio action gets a message that the service fills in for each request through polkit's details (Design 0.1). The
sentence is fixed per action, and translatable later; only the values below are inserted. A value is inserted only after
cleaning, and every value has the bound from the investigation.

| Operation | Action | The dialog names |
|---|---|---|
| `Sign`, key `always` | `com.rfirma.custodio.sign` | program, key id |
| `Sign`, key `15s` | `com.rfirma.custodio.sign` | program, key id, and that the approval is remembered for 15 seconds for this program and key |
| `SignBatch` | its own action (Design 4) | program, key id, the number of signatures, and the title if one was given, as the program's words |
| `DeleteKey` | `com.rfirma.custodio.delete-certificate` | program, key id |
| `ReplaceCertificate` | `com.rfirma.custodio.replace-certificate` | program, key id |
| `ImportP12` | `com.rfirma.custodio.import-certificate` | program |
| change to `15s` | its own action (Design 5) | program, key id, and what `15s` allows |

- **The key** is shown by its id, which the person chose at import and `custodio list` shows. The certificate's subject is
  not shown (see Open questions).
- **Cleaning.** The investigation fixes one allowed set of characters and one length bound that are inert in all three
  agents. A program name that fails them is shown as unknown.
- **The title** of a batch is the client's text. A title that fails the allowed set or the length bound rejects the call
  as `InvalidArgs` before the dialog; the service never rewrites it. The length bound is at most 80 characters, lower if
  the investigation says so. `docs/api.md` gives the set and the bound, so that a client can prepare a title that passes
  or send none. The title is shown as a quotation attributed to the program (for example: *the program
  "rfirma" says it is "Contrato de alquiler"*), never as Custodio's own statement. The empty title means none, and then the
  dialog shows no title line.
- The policy file's `<message>` of each action stays a correct, complete sentence. It is what a platform on the fallback
  shows, and what polkit shows if the details are missing.

### 3. `Sign` and the other existing methods

`Sign`, `ImportP12`, `DeleteKey`, `ReplaceCertificate` and `ListKeys` keep their D-Bus signatures, errors, order of checks
and journal entries. What changes:

- the dialogs, as in Design 2;
- `Sign` on a `15s` key, as in Design 5;
- a `DeleteKey` or `ReplaceCertificate` that succeeds ends every remembered approval of that key (Design 5).

The snap socket keeps offering `ListKeys` and `Sign` only; `Sign` there gets the new dialog and the `15s` behaviour.

### 4. `SignBatch`

A new method on the system bus, added under the compatibility rule of `docs/api.md`. It is not served on the snap socket,
where it fails as an unknown method like every other method there.

- **Arguments:** the key id, mechanism, hash and salt length (shared by every item, with `Sign`'s meaning and bounds),
  the list of items to sign (`aay`, each item within `Sign`'s `data` bound), and the title (`s`, empty for none). The
  result is the list of signatures (`aay`), in the order of the items. The argument order is the one just given; the method
  name is `SignBatch`.
- **Order of checks**, as in issue #71:
  1. Every argument, title included. An empty list, a list over the maximum, any bad item or a bad title rejects the whole
     call as `InvalidArgs`.
  2. The caller.
  3. The key, among the caller's keys only (`NoSuchKey`).
  4. One polkit question, with interaction allowed.

  Nothing before step 4 shows a dialog.
- **The maximum** is 50 items, lowered before release if the measurement of Design 0.3 shows that a full batch on a
  hardware TPM takes more than a small share of the 25 s client timeout. It is never raised in this milestone. The value
  and the measurement that justifies it go in `docs/api.md` and the finding.
- **Its own polkit action** (`auth_self`, never kept, owned by the service's user like the others). An administrator can
  deny batches without denying `Sign`.
- **All or none.** The items are signed in order after the approval. If any signature fails, the call fails with that
  item's error, as `Sign` would report it, and returns no signature. A denied or unavailable polkit signs nothing.
- **Nothing is kept.** The approval covers this call only. The next `SignBatch` or `Sign` asks again, also on a `15s` key: a
  batch neither uses nor creates a remembered approval.
- **The journal:** one entry per batch that reaches polkit, in a new operation documented in `docs/audit.md`. It names the
  caller, key, transport and outcome like a signing entry, and the number of signatures asked for. It is recorded as
  signed only when every signature was made, and then its count is the number returned. A failed or denied batch is never
  recorded as signed. The title is never written to the journal.
- **The rest of the service keeps serving** while a batch signs. Other callers' requests may wait for the TPM, as they do
  behind a single `Sign`, but the bus stays responsive.
- **The client's timeout** also runs while the person answers the dialog, so `docs/api.md` tells clients to call with a
  longer timeout than the 25 s default, and what happens to a batch whose client stopped waiting.
- `custodio-client` and `docs/api.md` gain the method; `just api-contract` covers it. The PKCS#11 module does not use it.

### 5. A confirmation policy per key

Each key has a policy, `always` or `15s`. Prior art: the YubiKey "cached" touch policy (one touch is accepted for 15 s),
which is per key, not per program.

- **Storage.** The policy is stored with the key in the state directory and survives restarts and package upgrades.
  A key written by an earlier version, or with no policy, reads as `always`. A policy that is unreadable or unknown reads
  as `always` and is journalled; it is never read as `15s`, and it never makes the key unusable. A new import is `always`.
  A deleted key's policy goes with it, and a new key with the same id does not inherit it.
  Today's record reader refuses a version or trailing bytes it does not know, so a key in `always` keeps exactly the bytes
  that v0.10.0 writes and reads. How a `15s` policy is stored is the builders' choice; the documents say what v0.10.0 does
  with such a key after a downgrade, checked by running it, and that setting `always` first avoids any problem.
- **Belongs to the key, not to a program.** The service cannot tell a native browser reliably, so it never chooses the
  policy by program.
- **Behaviour of `15s`.**
  - A `Sign` that polkit approves, and that then signs successfully, opens a remembered approval for that key and that
    pinned process. A failed signature opens none.
  - For 15 seconds from the moment polkit approved, a further `Sign` from the same pinned process with the same key signs
    without asking.
  - Signing never extends the time.
  - The time is measured on a clock that keeps running during suspend, so a suspend never extends it.
  - An approval covers at most 6 signatures in total, the approved one included. Every attempt under it counts, failed ones
    too. This value is proposed for the person approving this spec to confirm: Firefox opens at
    most 6 HTTP/1.1 connections to one server by default (`network.http.max-persistent-connections-per-server`), and each
    signs once. The measurements show two or three signatures per load and F225 saw four, so a quick reload may fit in the
    same approval.
- **Same process.** The process is the one the service pins for the request (the bus's `ProcessFD`, or the socket peer's
  pidfd), never a pid alone. It is compared in a way that a reused pid cannot match. For a Flatpak it is the app's
  `xdg-dbus-proxy`. A new D-Bus connection or socket connection from the same process still matches, because Firefox
  opens one per signature. The same uid and the same key owner are also required.
- **What ends a remembered approval:**
  - the 15 seconds, or the maximum count;
  - the exit of the process;
  - the key's deletion or certificate replacement;
  - any change of the key's policy;
  - a restart of the service.

  Remembered approvals live only in the service's memory, are never written to disk, and are never shared between keys or
  processes.
- **A `Sign` that arrives while a dialog is open** for the same pinned process and the same `15s` key waits for its result
  instead of showing a second dialog. If that `Sign` is approved and signs, the waiting ones use the remembered approval,
  within its time and count. Otherwise nothing was approved for them: they ask, one dialog at a time, and the first
  approval serves those still waiting. A waiting call never delays another process, key or operation, and ends without
  signing if its process exits.
- **What always asks:** another process, another key, and any operation other than `Sign` (`SignBatch` included). A
  denied, cancelled or unavailable dialog remembers nothing and ends nothing that exists.
- **Changing the policy** is a new D-Bus method on the bus, taking the key id and the policy. `ImportP12` and `ListKeys`
  keep their signatures, so the policy is read by a further new read-only method that asks no polkit, like `ListKeys`.
  Neither method is served on the snap socket. The method names are the builders', documented in `docs/api.md`.
  - Order: arguments, caller, the key among the caller's keys (`NoSuchKey`, no dialog).
  - To `15s` from `always`: one polkit question under a new action of its own (`auth_self`, never kept).
  - To `always`: no question.
  - Setting the policy a key already has changes nothing and asks nothing.
  - Every change, and every denied change to `15s`, leaves a journal entry (a new operation in `docs/audit.md`) with the old
    and new policy.
- **The journal** of a signature made without asking is a signing entry like any other, plus a field that marks it as
  made under a remembered approval. The approved signature that opened the window is an ordinary approved entry.
- **The command line** (provisional names from the idea; the builders may refine them only through the CLI's help and
  completion conventions of M7):
  - `custodio confirm <id> 15s|always` sets the policy. Before setting `15s` it states the cost in the Not guaranteed list.
  - `custodio import --confirm=15s` imports, then sets the policy: two dialogs. If the second is denied, the key stays
    imported as `always` and the command says so with a non-zero exit.
  - `custodio list` shows each key's policy.

### 6. Documents and rules reworded

- `CLAUDE.md` and `docs/threat-model.md`:
  - "Every signature calls polkit" becomes: every `Sign` and every `SignBatch` calls polkit, except a `Sign` within a
    remembered approval of a `15s` key. One approval of a `SignBatch` covers its closed list.
  - "Never cache an authorization" becomes: never, except the remembered approval of a key whose owner chose `15s`,
    within the limits of Design 5.
- `docs/api.md`: the new methods, actions, bounds and the dialog per operation.
- `docs/audit.md` and the journal catalog: the new operations, fields and `MESSAGE_ID`s.
- The README, the man page, the release notes and the changelog.
- `docs/manual-acceptance.md`: the steps and forms of the manual acceptance below.
- Corrections where the documents say that the dialog names no program (`docs/threat-model.md`, `docs/audit.md`, F225's
  note) and "Several dialogs per page".

A test runs every command the documents show; a person checks the prose.

## Language and harnesses

Rust, as before. Every M0–M8 harness stays blocking at its threshold:

- the tests;
- `cargo-mutants`, coverage and CRAP;
- fuzzing, Miri and ASan on the FFI;
- the linters and supply-chain checks;
- the unit, bus and package checks, `just api-contract`;
- the documents' command tests;
- commitlint.

M9 adds, all blocking:

- **Unit tests** for every decision that needs no system:
  - program identification from each kind of input, and every route to "unknown";
  - cleaning and the bounds (title rejected, name made unknown);
  - the message built for each operation and policy;
  - `SignBatch` argument checks and the order of checks;
  - the stored policy (absent, old, unknown, each value), and that a key in `always` has the bytes of v0.10.0;
  - the remembered approval's state machine: calls waiting for an open dialog, time, count, the same process versus another, key, operation, denial, every
    event that ends it, and a clock that is controllable in tests. Seams that control the clock never ship, as in M7.
- **Fuzzing** of the cleaning of the program name and the title, with a property that nothing outside the allowed set or
  over the bound ever reaches polkit's details.
- **Bus integration tests** with the scripted polkit:
  - the details sent for each operation;
  - one polkit question per batch;
  - all-or-none with a failure injected at an item;
  - the journal entries;
  - the policy methods;
  - remembered approvals across new connections from one process, and refused for a second process.
- **End-to-end** on the container targets with a real `polkitd` and `pkttyagent` (as the CLI cases already use):
  - the text agent shows the program, key and count for a sign, a batch and a delete;
  - a title and a process name containing control, escape, bidirectional and line-break characters cannot change the
    lines around them.
- **Negative control** for the forgery check: a value that is known to break the text agent's output when not cleaned must
  make that check fail.
- **The VM target** (Ubuntu 26.04 with a virtual TPM) measures a full batch with a `tpm` key and fails if it exceeds the
  bound chosen in Design 4, run at the checkpoint and the last feature as in M5.

## Scope

Built in this order. The batch goes last because nothing uses it until rFirma does.

- The investigation of Design 0 and its findings.
- Program identification and the per-request dialog for every action.
- The per-key confirmation policy: storage, the remembered approval, its action, the bus methods, the journal, the CLI.
- `SignBatch` with its action, bound, journal and documents.
- The rewording and documents of Design 6.
- The manual acceptance on GNOME and KDE.

## Out of scope

- Remembering an approval for longer than 15 seconds, by program, or by default.
- The site in Firefox's dialogs (PKCS#11 does not carry it).
- Batches through the PKCS#11 module or the snap socket; changing the policy over the snap socket.
- The rFirma side of batches.
- Shipping translations of the messages (the design must allow them later).
- New journal fields for the program's name.
- Agents other than GNOME Shell's, KDE's and `pkttyagent`, beyond recording what the investigation sees.
- Any new privilege or capability for the service.

## Acceptance

Automated:

1. For each of sign, delete and replace on the bus, the polkit details carry the program and the key id; for import, the
   program. For a call from a fixture Flatpak scope the program is the app-id. For a native process it is its process name.
   When the name cannot be read or fails cleaning it is unknown, and the request is decided exactly as with a known
   program.
2. A process whose name or title contains markup, line breaks, C0/C1 controls, escape sequences, bidirectional controls or
   excess length gets no such character into the details: the name becomes unknown and the title fails the call as
   `InvalidArgs` with no dialog. The end-to-end test with `pkttyagent` shows the lines around the value unchanged.
3. `SignBatch` with N valid items (N from 1 to the maximum) asks polkit once and returns N signatures in order, each
   verifying against the key's certificate, for `CKM_ECDSA`, `CKM_RSA_PKCS` and `CKM_RSA_PKCS_PSS`. Two batches in a row ask
   twice.
4. An empty batch, a batch over the maximum, a bad item, a bad title, and another user's or a missing key id fail with
   `InvalidArgs` or `NoSuchKey` and ask nothing. A denied dialog, or an injected failure at any item, returns no signature
   and leaves one batch entry that is not recorded as signed.
5. A successful batch leaves exactly one journal entry, with its count and without the title. `SignBatch` on the snap socket
   fails as an unknown method and asks nothing.
6. With an `always` key, every `Sign` asks.
7. With a `15s` key, after one approved `Sign`:
   - the same process signs again without a dialog, over a new connection, until 15 s from the approval or 6 signatures in
     all, whichever comes first;
   - then it asks;
   - each signature made without asking is marked in the journal.

   Three `Sign` calls of one process sent at once show one dialog if it is approved. If it is denied, the denied call fails
   and the other two ask for themselves.
8. A remembered approval is not used by another process (another process of the same user included), by another key, or
   by `SignBatch`, delete, replace or import. It ends at once when the key's policy changes, the key is deleted or its
   certificate replaced, the process exits, or the service restarts. A denied dialog remembers nothing.
9. Changing a key to `15s` asks polkit under its own action, and a denial leaves it `always`. Changing to `always` asks
   nothing. Each change leaves a journal entry. The policy survives a restart of the service; a record without a policy
   reads as `always`. `custodio list` shows it, and `custodio import --confirm=15s` gives two dialogs and reports a denied
   second one.
10. The dialog of a `15s` key's `Sign` differs from an `always` key's, and says that the approval will be remembered.
11. `ImportP12`, `ListKeys` and `Sign` keep their signatures: `just api-contract` and the module compatibility test pass
    unchanged for them.
12. On the VM target, a full batch with a `tpm` key signs within the bound recorded in `docs/api.md`.

Manual, by a person, each with a form recording the versions and the line on the screen that shows the result:

13. **Investigation.** The findings of Design 0 exist, each answer run or read from the source. A person reads them and
    confirms the allowed set, the title bound and the batch maximum, or decides the fallback where the variable message does
    not work.
14. **GNOME (Fedora 44).** Signing from native Firefox at client.badssl.com and from a D-Bus client (`busctl` or `gdbus`,
    `Sign` and `SignBatch` of three hashes), the person reads in each dialog the program and the key. The batch dialog says 3
    and its title as the program's words, and the three signatures verify.
15. **KDE Plasma (Bazzite).** The same as 14, with its Flatpak Firefox.
16. **The `15s` policy in Firefox.** With a `15s` key, loading client.badssl.com asks once when the page loads within the
    time. A reload after the 15 seconds asks again. With the key set back to `always`, every signature asks. The person
    records the number of dialogs and of journal entries marked as made without asking.
17. A person checks `docs/threat-model.md`, `docs/api.md`, `docs/audit.md` and the reworded rules in `CLAUDE.md` against this
    spec's threat model.

## Decisions for the person approving this spec

The idea proposes these and this spec adopts them; approving the spec confirms them:

- One approval may cover a closed list (`SignBatch`). The rules are reworded as in Design 6.
- An approval may be remembered for 15 seconds, only for a key whose owner chose `15s`. The rules are reworded as in
  Design 6.
- Batch maximum 50, to be lowered (never raised) by the measurement.
- `SignBatch` and the change to `15s` each have their own polkit action.
- One journal entry per batch with its count; the title is never journalled.
- At most 6 signatures per remembered approval, the approved one included (this spec's proposal; the idea left it open).
- An invalid title fails the call rather than being rewritten (this spec's reading of "bounded and cleaned").

## Open questions

- **Whether the variable message works everywhere.** Settled by Design 0.1 on each supported version. Where it does not, a
  person decides whether the fixed fallback is enough.
- **The exact allowed character set and the length bound** for inserted values. Latin letters with diacritics are required
  (a title such as "Contrato Peñíscola.pdf" must not make a batch fail); what else is allowed is settled by Design 0.2. If
  an agent cannot show those letters safely, a person decides.
- **What native Firefox's process name is** when it signs. Expected `firefox`: the snap's signing process had that name in
  F188, and so has the parent process of the native Firefox 162 on Ubuntu 26.04. Confirmed by acceptance 14.
- **Whether the dialog should also show the certificate's subject** next to the key id. It would help a person with
  several certificates, but it is text chosen by whoever made the `.p12`, so it needs the same cleaning. Left out of M9;
  settled by a person after reading the forgery finding.
- **The exact batch maximum and the 6-signature count**, both confirmed or changed by a person: the first from the measured
  time, the second from the Firefox measurements in acceptance 16.
- **The hardware TPM for the measurement.** If no hardware TPM is available, the maximum rests on the virtual TPM and the
  finding says so; a person decides whether that is enough.
