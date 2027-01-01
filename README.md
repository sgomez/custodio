# Custodio

A Linux system service that keeps your signing keys out of your reach and asks you through
polkit before every signature, and tells you which program asks.

A key in a `.p12` file or an NSS database can be used by any process running as you, an AI agent
with a shell included, without you noticing. Custodio imports the `.p12` into a service with its
own uid, so your processes can ask it to sign but cannot read or copy the key. Every signature,
import, deletion and certificate replacement needs your approval for that one call, and leaves an
entry in the journal. The one exception is a key you set to `15s` yourself (see below). Each key belongs to the user who imported it.

Programs use it as a PKCS#11 token: Firefox, LibreOffice and anything else that speaks PKCS#11.
Keys are RSA 2048 or ECDSA P-256.

It stops a process running as you from signing by mistake. It does not protect against an attacker
running as the same uid, against root, or your intent: the dialog cannot prove what is being
signed. What it protects, from whom and what it leaves out is in the [threat model](docs/threat-model.md); to
report a vulnerability, see [SECURITY.md](SECURITY.md). Roadmap in [docs/milestones.md](docs/milestones.md); what the first public release contains is in the
[release notes](docs/release-notes-v0.8.0.md) (and [0.9.0](docs/release-notes-v0.9.0.md), [0.10.0](docs/release-notes-v0.10.0.md), [0.11.0](docs/release-notes-v0.11.0.md)), and the steps a person checks it by in
[docs/manual-acceptance.md](docs/manual-acceptance.md).

## Names

- System D-Bus name: `com.rfirma.Custodio1`
- polkit actions: `com.rfirma.custodio.sign`, `com.rfirma.custodio.import-certificate`,
  `com.rfirma.custodio.delete-certificate`, `com.rfirma.custodio.replace-certificate`

## Installing and removing

Administrators: see [docs/install.md](docs/install.md) for installing on each supported system, the system bus
requirement, upgrading, what removal leaves behind, and the journal setting the audit trail needs.

To let a finger answer the polkit dialogs, see [docs/fingerprint.md](docs/fingerprint.md). To see what is missing on your system, run `custodio doctor`; every check and its fixes are in [docs/doctor.md](docs/doctor.md). A guide from the package to your first signature and back, on Ubuntu 26.04, is [docs/guide-ubuntu-2604.md](docs/guide-ubuntu-2604.md).

## Using it

Import a `.p12` file. The command asks for the file's password on the terminal, then polkit asks you to approve:

```console
$ custodio import --id ana ana.p12
warn  ana  ecdsa-p256  encrypted-host
      Root, and anyone with a copy of /var/lib, can use this key.
      Delete the original: shred -u ana.p12
      Restart Firefox, and any program using Custodio, to see the key.
```

If the import fails, the error says what to do. "wrong password for the .p12 file": retype the password. "the .p12
file cannot be used": the file is not readable or does not hold exactly one private key with its certificate; export it
again (see below). "wrong password, or the .p12 file is damaged": a file with no integrity check, where the two cannot be
told apart; do both.

### Export a certificate from Firefox

In Firefox, open Settings, Privacy & Security, Certificates, View Certificates, Your Certificates. Select the certificate,
choose Backup, and give a password. Firefox writes a `.p12` file with the private key and its certificate. Import that
file as above. Export one certificate at a time: a file with several keys is refused.

Delete the original after the import, as it says: whoever can read that file can use the key without Custodio. If you
lose the key in Custodio, only the original `.p12` brings it back; Custodio cannot export it.

`custodio list` shows your keys, each with its storage kind:

```console
$ custodio list
ana  ecdsa-p256  encrypted-host  always  custodio test p256  2126-10-03

Note: encrypted-tpm and encrypted-host keys are files that root can use while the machine runs.
```

Each row is a key: its id, key type, storage kind, its confirmation policy (`always`, or `15s` once you have run `custodio confirm`), the common name of its certificate and the day its certificate expires,
followed by `expired` once it has, or `expires soon` within 30 days. On a terminal a header row (ID, TYPE, STORAGE,
POLICY, SUBJECT, EXPIRES) comes first; a script gets the rows only. Text from a certificate is shown with its control characters
escaped, so it cannot change your screen. `custodio list ana` shows that one key in full, and `custodio list -v` every
key: the whole subject, the issuer, the serial number, the start and end of the validity and the SHA-256 fingerprint of
the certificate.

### What the dialog shows

The polkit dialog names the program that asks and the key, for example "The program rfirma asks to sign with the key ana".
A batch of signatures has its own dialog, which says how many documents it approves, with the title the program gave it; the
dialog of an import names the program. The program's name is a hint, not proof: a process chooses its own name, so read it as
you would read a caller id, and refuse what you did not start. If the program cannot be identified the dialog says it is
unknown, and the request is treated the same way. Nothing the program sends can change the rest of the dialog.

### The `15s` policy

By default every signature asks (`always`). For a key you use in bursts, such as a client certificate in Firefox, you can set
the policy `15s`: after you approve one signature, the same program can sign again with that key for 15 seconds or 6
signatures, whichever ends first, without a dialog. It costs this: during that time a compromised program, or any code in the
same process, can sign anything with that key, unseen, because the service sees only a hash; a Flatpak's processes share the
approval, and a polkit rule an administrator adds meanwhile applies only from the next dialog. `custodio confirm` says so before
it asks, and asks polkit to approve the change; going back to `always` asks nothing. Signatures made without asking are
marked in the journal ([docs/audit.md](docs/audit.md#remembered-approval)).

```console
$ custodio confirm ana 15s
For 15 seconds after you approve one signature, a compromised program, or any code in the same process, can sign anything with this key, unseen.
A Flatpak's processes share that approval.
A polkit rule added meanwhile applies only from the next dialog.
ok    ana  approval remembered for 15 seconds
$ custodio confirm ana always
ok    ana  asks every time
```

If polkit denies the change, `custodio confirm` says the policy was not changed and exits with status 1.

### Deleting a key

`custodio delete <key id>` asks you to type `yes` and then polkit. You only see and sign with your own keys. Over SSH or on
a console without a graphical polkit agent, `import` and `delete` ask for the password on the terminal. Details in
`man custodio`.

```console
$ custodio delete ana
ok    ana  deleted
      Restart Firefox, and any program using Custodio, to see the change.
$ custodio list
You have no keys in the custodio service.
Import one with: custodio import <file.p12>
```

### Storage kinds

Every key has one of three kinds, and `custodio list` shows it:

- `tpm`: the private key is inside the TPM and cannot be copied out of it, not even by root. Whoever has the running
  machine can still ask the TPM to sign, which is why every signature goes through polkit.
- `encrypted-tpm`: a file in `/var/lib/custodio`, encrypted with a key bound to this machine's TPM. The service
  decrypts it in its memory to sign, so root can use it while the machine runs.
- `encrypted-host`: a file in `/var/lib/custodio`, encrypted with a key of this host, for a machine with no TPM.
  The service decrypts it in its memory to sign; root, and anyone with a copy of `/var/lib`, can use it.

Import falls back to the encrypted kinds without asking: for your own certificate a working import beats a refusal. It
is not silent, because the command prints the kind, as above, and `custodio list` shows it for every key later. A
`tpm` key is only possible on a machine whose TPM supports the key type (`docs/api.md`, "TPM capabilities").

## Registering your browsers

Programs sign through the PKCS#11 module, which p11-kit loads where the system supports it. Firefox keeps its own
list of modules in each profile, so it must have Custodio registered. Close Firefox and run, as yourself (not as root
and not with `sudo`: it writes into your home):

```console
$ custodio setup browsers enable
ok    Firefox         abcd1234.default-release: registered
ok    Firefox (snap)  module copy: placed
ok    Firefox (snap)  efgh5678.default: registered
      Restart the browsers to see the change.
```

It finds the profiles of Firefox, its derivatives, the Firefox snap and the Flathub Firefox (`org.mozilla.firefox`, branch
`stable`), and prints what it did in each. For the Flatpak it also allows the app to talk to the service, which needs a restart
of that Firefox; [docs/install.md](docs/install.md) ("Bazzite with the Flathub Firefox") shows the output. Run it again
whenever you like: what is already registered stays as it is. A profile that a running browser holds is skipped: its
line is `FAIL`, with the fix under it, and the command exits with an error.

To remove the registration, run this before you uninstall the package:

```console
$ custodio setup browsers disable
ok    Firefox         abcd1234.default-release: removed
ok    Firefox (snap)  efgh5678.default: removed
ok    Firefox (snap)  module copy: removed
      Restart the browsers to see the change.
```

Always use these two commands. Do not load the module through Firefox's "Browse" button in the device manager: the
button goes through the document portal and the snap is then denied access to the file.

### Limits

- The Firefox snap route is not a supported snapd interface. The snap is given a copy of the module and a socket that
  its confinement happens to allow; a snapd update may close it. The [threat model](docs/threat-model.md) says what
  that depends on and how it shows.
- Supported: Firefox and its derivatives, the Firefox snap, and the Flathub Firefox (`org.mozilla.firefox`, `stable`). Not
  supported: Chromium, Thunderbird as a Flatpak, any other Flatpak browser, or another branch of the Flathub Firefox.
- Mozilla's own Firefox build on Fedora and RHEL/Alma uses its bundled NSS and does not see Custodio. Register it by
  hand as [docs/install.md](docs/install.md) ("Firefox") describes. Their packaged Firefox needs nothing: the
  system NSS loads p11-kit, which already shows Custodio, and `custodio setup browsers enable` says so and leaves those profiles alone.
- TLS client authentication signs once per connection a page opens. With an `always` key each signature shows a polkit
  dialog, which can be several for one page; with a `15s` key the first asks and the others within the approval do not.
- A lost key needs the original `.p12`.

## Full-disk encryption

Custodio keeps its keys under `/var/lib/custodio`. A `tpm` key cannot be copied out of the TPM, but whoever takes the
machine can still ask the TPM to sign with it, and the other kinds (`encrypted-tpm`, `encrypted-host`) are files that
anyone who can read the disk can try to use. Full-disk encryption (LUKS, also under LVM) is what keeps a stolen disk
or a stolen powered-off machine from being used.

When it starts, the service checks, with no external tool, whether the block devices under its state directory include
dm-crypt, and journals the result (`CUSTODIO_STATE_STORAGE`, see [docs/audit.md](docs/audit.md)). `custodio import` and
`custodio list` print a warning on standard error when the result is `not-encrypted`, or `unknown` (a chain the service
cannot read, RAID or dm-integrity it does not classify, a network, overlay or in-memory filesystem, a filesystem's own
encryption such as fscrypt or ZFS native encryption, btrfs). The warning blocks nothing and names `custodio doctor`,
whose key storage check says what to do. Encrypt the disk that holds
`/var/lib/custodio` with your distribution's installer or `cryptsetup`; `unknown` on an encrypted disk the service
cannot classify is a reason to look, not proof of a problem. The rules are in `docs/findings/F180.md`.

## Writing a client

Client authors: see [docs/api.md](docs/api.md) for detecting the service (on the host and from a flatpak), every
method with its arguments, bounds, results and errors, the polkit dialogs, ownership, what is journalled, and a
`busctl` example per operation. A client that has several documents to sign at one moment calls `SignBatch` (at most 8 items and
a title): one dialog approves the whole list and says how many; the details are in the document, and the command line has no
command for it.

## Development

Linux only. Install [mise](https://mise.jdx.dev), rustup and the system packages the package tests
need (Debian/Ubuntu: `rpm libarchive-tools zstd python3-yaml`), activate mise in your shell
(`eval "$(mise activate bash)"` or `zsh`), then once:

```bash
just setup
```

`just` lists every task; `just check` runs the fast checks.

Some tests run as root of a user namespace (`unshare -Ur`). Where they fail with
`unshare: write failed /proc/self/uid_map: Operation not permitted` (AppArmor on some Ubuntu systems,
unprivileged containers), allow it with `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`.
