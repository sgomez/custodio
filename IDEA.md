Milestone: M9

M9 makes the polkit dialog say who asks and with which key, and lets a client sign a closed list of hashes with one
approval (issue #71). Today the dialog is a fixed text (seen in F225, GNOME), so a person can approve a request they did
not mean to; and a client that signs several documents, such as rFirma with an `afirma://` batch, shows one identical
dialog per document, which teaches people to approve without reading.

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
  reworded to say so; "never cache an authorization" stays.
- At most 50 items, to adjust with the measured time.
- Its own polkit action, so that an administrator can deny batches alone.
- One journal entry per batch, with the number of signatures; a failed batch is never recorded as signed.
The dialog says how many signatures are approved. A client may also give a title for what is signed; the service only
sees hashes, so the dialog presents it as the program's word, bounded and cleaned, and the journal does not keep it.

Out: a grace window that reuses an approval, the site in Firefox's dialogs (PKCS#11 does not carry it), batches through
the PKCS#11 module or the snap socket, and the rFirma side.

Done when, on GNOME and KDE, a person signing from Firefox and from a D-Bus client reads in the dialog which program asks
and with which key, and a batch of several hashes asks once, says how many, and returns signatures that verify.

Earlier milestones are archived in docs/milestones/; build on the code that already exists.
Number this milestone's features from F228.
