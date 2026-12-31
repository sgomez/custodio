Milestone: M9

M9 makes the polkit dialog say who asks and with which key, lets a client sign a closed list of hashes with one
approval (issue #71), and lets a person choose, key by key, that an approval is remembered for 15 seconds. Today the dialog is a fixed text (seen in F225, GNOME), so a person can approve a request they did
not mean to; and a client that signs several documents, such as rFirma with an `afirma://` batch, shows one identical
dialog per document, which teaches people to approve without reading. Firefox does the same on a site that asks for a
client certificate: it signs once per TLS connection, several per page.

Investigate first; the rest depends on it. Answer by running it or by reading the source, never by guessing, and record
it in `docs/findings/`.
- Whether a message per request (polkit's details, `polkit.message`) works for a caller that is not root but owns the
  action, on the supported polkit versions, and how the GNOME, KDE and text agents show it, translations included.
- Whether text chosen by a client can forge the rest of the dialog in any of those agents (markup, line breaks, control
  and bidirectional characters, length).
- How long a batch takes with a `tpm` key, against the usual D-Bus client timeout. This bounds the maximum.
If the variable message does not work somewhere, a fixed message there is the fallback, and a person decides whether it
is enough.

The dialog.
- Sign, delete and replace name the calling program and the key; import names the program.
- The program is found by the service, never taken from an argument: the snap from its AppArmor label, a Flatpak from
  its app-id, a native program from its process name. Only the first is hard to imitate, so the wording is a hint and
  not proof, and the program never decides an authorization. If it cannot be found, the dialog says it is unknown. The
  service gets no new privilege for this (reading another user's `/proc/<pid>/exe` would need one).

`SignBatch`, as issue #71 describes it: arguments, caller and key are checked before the dialog; one polkit question for
the whole list; all signatures in order or none; nothing kept for the next call; system bus only. `Sign` keeps its
signature. Proposed answers to the issue's open decisions, for a person to confirm in the spec:
- One approval may cover a closed list. "Every signature calls polkit" in `CLAUDE.md` and `docs/threat-model.md` is
  reworded to say so.
- At most 50 items, to adjust with the measured time.
- Its own polkit action, so that an administrator can deny batches alone.
- One journal entry per batch, with the number of signatures; a failed batch is never recorded as signed.
The dialog says how many signatures are approved. A client may also give a title for what is signed; the service only
sees hashes, so the dialog presents it as the program's word, bounded and cleaned, and the journal does not keep it.

A confirmation policy per key, as YubiKey's "cached" touch policy, for the several dialogs per page in Firefox. Measured
on 2026-12-29 and 30 with Firefox 162 and client.badssl.com: two or three signatures per load, as many with a key of
Firefox's own store (silently), no TLS session resumed, and one PKCS#11 session per signature, so neither the module nor
the service can tell which signatures belong to one page.
- Two values only: `always`, the default and today's behaviour, and `15s`. It belongs to the key, not to a program: the
  service cannot tell a native browser reliably.
- With `15s`, an approved `Sign` lets the same process sign again with the same key for 15 seconds from the approval,
  without asking. Signing does not extend the time, and a maximum number of signatures (to settle in the spec) ends it
  early. Another process, another key, or any other operation, `SignBatch` included, asks. The process is the one the
  service already pins, never a pid alone; for a Flatpak it is its `xdg-dbus-proxy`.
- A denied dialog remembers nothing. Remembered approvals live only in the service's memory and end with the process,
  the key, a change of policy or a restart of the service.
- The dialog of a `15s` key says that the approval will be remembered, and the journal marks each signature made without
  asking.
- Provisional command line: `custodio confirm <id> 15s|always`, `custodio import --confirm=15s` (import, then the policy:
  two dialogs) and a line in `custodio list`. On D-Bus a new method; `ImportP12` and `ListKeys` keep their signatures.
- Changing to `15s` asks polkit under an action of its own, which an administrator can deny (this does not change keys
  that already have it); going back to `always` asks nothing.
- It works over the snap socket too, where the policy cannot be changed.
- "Never cache an authorization" in `CLAUDE.md` and `docs/threat-model.md` becomes: never, except for a key whose owner
  chose it, within these limits. The threat model states the cost: for those 15 seconds a compromised program can sign
  anything with that key unseen, because the service sees only a hash.

Out: remembering an approval for longer or by default, the site in Firefox's dialogs (PKCS#11 does not carry it), batches through
the PKCS#11 module or the snap socket, and the rFirma side.

Done when, on GNOME and KDE, a person signing from Firefox and from a D-Bus client reads in the dialog which program asks
and with which key, and a batch of several hashes asks once, says how many, and returns signatures that verify. With a `15s` key, loading client.badssl.com in Firefox asks
once if the page loads within the time, and a reload after it asks again; with an `always` key every signature asks.

Earlier milestones are archived in docs/milestones/; build on the code that already exists.
Number this milestone's features from F228.
