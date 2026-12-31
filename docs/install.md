# Installing and removing Custodio

This page is for administrators. It covers installing the package on each supported system, the
system bus requirement, upgrading, what removal leaves behind, and the journal setting that the
audit trail depends on. For the entries the service writes, see [audit.md](audit.md).

Custodio is one package per family, built from the same files: a `.deb`, an `.rpm` and an Arch
`.pkg.tar.zst`, for x86_64. Installing needs root. The examples use `sudo`; replace the file names
with the ones you downloaded.

## Supported systems

Debian 13, Ubuntu 26.04, Fedora 44, RHEL/Alma 10 and Arch are maintained and tested. Every package
requires systemd 257 or later, for the user-scoped credential calls that the service makes over Varlink.
Older systems, Ubuntu 24.04 among them (it has systemd 255), are not supported and are refused by the package
manager; nothing is installed. The package also needs a running polkit 124 or later
and a system bus that provides `ProcessFD`
(see [Why a bus without ProcessFD is refused](#why-a-bus-without-processfd-is-refused)).

On Debian 13 (systemd 257) with a TPM, the credential service binds a user-scoped credential to PCR 7, verified in
[`docs/findings/F166.md`](findings/F166.md), so the service refuses it and the kind `encrypted-tpm` is unavailable: an
import ends in `CredentialsUnavailable`. RHEL/Alma 10 (also systemd 257) is inferred from that reading, not run.

## Installing

Use the tool of your system, so that dependencies are resolved from your distribution.

### Debian 13

```bash
sudo dpkg -i custodio_0.1.0-1_amd64.deb
```

`dpkg -i` does not fetch dependencies. If it stops because some are missing, run
`sudo apt-get -f install` to install them and finish the configuration.

### Ubuntu 26.04

```bash
sudo apt-get install ./custodio_0.1.0-1_amd64.deb
```

`apt-get install` with a path resolves the dependencies. The leading `./` is required: without it
apt looks for a package of that name in its repositories.

### Fedora 44

```bash
sudo dnf install ./custodio-0.1.0-1.x86_64.rpm
```

### RHEL and Alma 10

```bash
sudo dnf install ./custodio-0.1.0-1.x86_64.rpm
```

It is the same `.rpm` as on Fedora.

### Arch

```bash
sudo pacman -U custodio-0.1.0-1-x86_64.pkg.tar.zst
```

On Arch, pacman installs a package even when its pre-install script fails, and a hook shipped
in the package does not run on its own first installation. So the first installation only warns
when the bus has no `ProcessFD`, and goes on. Every later upgrade or reinstall is refused by a
pacman hook. The service itself refuses to sign on such a bus, so the first installation is safe,
but fix the bus (see below).

### rpm-ostree

On rpm-ostree systems (Fedora Atomic, Bazzite) layer the `.rpm` and reboot into the new deployment:

```bash
sudo rpm-ostree install ./custodio-0.1.0-1.x86_64.rpm
sudo systemctl reboot
```

rpm-ostree runs the package scripts in a build environment where no system bus is running, so the
bus check prints a notice and does not refuse. The service checks again every time it runs.
`rpm-ostree uninstall custodio` runs no erase scriptlet of the removed package, so it prints no notice
that the keys stay on disk and does not stop the service; reboot after it. The keys stay, as described in
[Removing and purging](#removing-and-purging).

### Bazzite with the Flathub Firefox

Bazzite ships Firefox as the Flatpak `org.mozilla.firefox` from Flathub (branch `stable`). A Flatpak cannot read `/usr/lib`
and cannot talk to the system bus on its own, so Custodio has to do three things for it, and `custodio setup browsers enable` does
them. Layer the package and reboot into the new deployment:

```console for=flatpak
$ sudo rpm-ostree install ./custodio-0.1.0-1.x86_64.rpm
$ sudo systemctl reboot
```

After the reboot, as yourself (not as root and not with `sudo`), close Firefox and register Custodio in its profiles:

```console for=flatpak
$ custodio setup browsers enable
ok    Firefox (Flatpak)  override ~/.local/share/flatpak/overrides/org.mozilla.firefox: allowed Custodio (com.rfirma.Custodio1=talk)
ok    Firefox (Flatpak)  module copy: placed
ok    Firefox (Flatpak)  abcd1234.default-release: registered
ok    Firefox (Flatpak)  efgh5678.default: registered
      Restart the Flatpak Firefox to see the change.
```

The command allows the Flatpak to talk to the Custodio service on the system bus (a per-user Flatpak override, the
permission `com.rfirma.Custodio1=talk`), places a copy of the module in the app's own directory
(`~/.var/app/org.mozilla.firefox/custodio/`) and registers the copy in each profile. Start Firefox again to see the module in
Settings > Privacy & Security > Security Devices. The [Firefox](#firefox) section says more about the command.

To go back, undo the registration **before** you remove the package, with the browsers closed:

```console for=flatpak
$ custodio setup browsers disable
ok    Firefox (Flatpak)  abcd1234.default-release: removed
ok    Firefox (Flatpak)  efgh5678.default: removed
ok    Firefox (Flatpak)  module copy: removed
ok    Firefox (Flatpak)  override ~/.local/share/flatpak/overrides/org.mozilla.firefox: removed com.rfirma.Custodio1 for Custodio
      Restart the Flatpak Firefox to see the change.
```

A profile Firefox never opened keeps the empty NSS database that `enable` created in it. Then remove the package and reboot (if
`rpm-ostree` says `Transaction in progress`, Bazzite is updating itself: wait and repeat the command before you reboot):

```console for=flatpak
$ sudo rpm-ostree uninstall custodio
$ sudo systemctl reboot
```

The order matters because `rpm-ostree uninstall` runs no removal script, and the package cannot reach your home anyway. If you remove
it first, the override stays and names a service that is gone, and the profiles keep an entry for a module that no longer works. That
fails closed: Firefox cannot sign with it, and nothing is signed. If it happens, put the package back (`rpm-ostree install`),
run `custodio setup browsers disable`, and remove the package again. The keys stay on disk, as described in
[Removing and purging](#removing-and-purging).

## Shell completion

The package installs a completion for bash, zsh and fish. Each shell finds its file without
configuration, except zsh on most systems:

| Shell | File | Loaded |
|---|---|---|
| bash | `/usr/share/bash-completion/completions/custodio` | by the `bash-completion` package, on first use |
| fish | `/usr/share/fish/vendor_completions.d/custodio.fish` | by fish, on first use |
| zsh | `/usr/share/zsh/vendor-completions/_custodio` (Debian, Ubuntu) or `/usr/share/zsh/site-functions/_custodio` (Fedora, Alma, Arch) | by `compinit` |

zsh offers nothing until `compinit` runs. Ubuntu runs it for every user. On Debian, Alma, Arch and
for Fedora users not created from the skeleton, add this line to your own `~/.zshrc`:

```bash
autoload -U compinit; compinit
```

The completion also offers your key ids for `list` and `delete`. It asks the service for the list
only, so no authorization dialog opens and nothing is written; when the service is not running, or
does not answer within 2 seconds, it offers no key ids.

## Fingerprint for polkit dialogs

Optional: let a finger answer the polkit dialogs, Custodio's among them. Enrol a finger with your desktop's tools first, then, once
per system:

```console for=fingerprint
$ sudo custodio setup fingerprint enable
ok    polkit  finger on for every polkit dialog
      Three wrong fingers, or 30 s without a touch, fall back to the password.
      sudo and the login are unchanged.
      Undo: sudo custodio setup fingerprint disable
```

What it changes, what it does not guarantee, the refusals and the GNOME lock screen are in [fingerprint.md](fingerprint.md);
`sudo custodio setup fingerprint disable` undoes it. Remove it before you remove the package: removal leaves the file, which keeps
working.

## Checking the system

`custodio doctor` checks the six things that decide whether Custodio and its fingerprint work, and prints a fix under each one that
is not right. Run it as yourself, not with `sudo`. Every check and its fixes are in [doctor.md](doctor.md).

```console for=fingerprint fixture=ok
$ custodio doctor
Fingerprint (optional)
  ok    reader       1 reader
  ok    finger       1 finger enrolled
  ok    polkit       on
Browsers
  ok    profiles     none found, nothing to register
System
  ok    journal      persistent
  ok    key storage  on an encrypted disk
```

## TPM2 Software Stack

Custodio links the TPM2 Software Stack (`libtss2-esys`, `libtss2-tctildr`, `libtss2-mu`) and loads the
device TCTI (`libtss2-tcti-device`) at run time to reach `/dev/tpmrm0`. The package declares these
dependencies, so your package manager installs them; nothing else is needed. The `tss` group, which the
service unit names so that the service may open the TPM, comes from the TPM package of the family
(`tpm-udev` on Debian and Ubuntu, `tpm2-tss` on Fedora, RHEL/Alma and Arch). The `systemd` bound is what
`systemd-creds` needs: every package needs the user-scoped calls of systemd 257.

- deb: `libtss2-esys-3.0.2-0t64`, `libtss2-tctildr0t64`, `libtss2-mu-4.0.1-0t64`, `libtss2-tcti-device0t64`, `libtss2-rc0t64`, `tpm-udev`, `systemd (>= 257)`
- rpm: `tpm2-tss`, `systemd >= 257`
- arch: `tpm2-tss`, `systemd>=257`

On the `.deb`, `libtss2-rc0t64` is listed because systemd loads it by `dlopen` when it seals a credential
to the TPM, so no link names it. Ubuntu only recommends it, so an installation without recommends would
lack it and `systemd-creds` would fail.

## Firefox

Firefox keeps its own list of modules in each profile, so Custodio has to be registered in it. Close Firefox and run,
as yourself (not as root and not with `sudo`: the command writes into your home):

```console
$ custodio setup browsers enable
ok    Firefox         abcd1234.default-release: registered
ok    Firefox (snap)  module copy: placed
ok    Firefox (snap)  efgh5678.default: registered
      Restart the browsers to see the change.
```

It finds the profiles of Firefox, of its derivatives, of the Firefox snap and of the Flathub Firefox (see [Bazzite](#bazzite-with-the-flathub-firefox)), and prints what it did in each. The snap
cannot read `/usr/lib`, so the command places a copy of the module in the snap's own directory and registers the copy.
Run it again whenever you like: what is already registered stays as it is. A profile that a running browser holds is
skipped: its line is `FAIL`, with the fix under it, and the command exits with an error. Do this once for each user, and again for a new profile.
The [threat model](threat-model-browsers.md#the-registration-command) says what the command touches. Run `custodio setup browsers disable` before
you uninstall the package ([Removing and purging](#removing-and-purging)).

Do not load the module through Firefox's "Browse" button in the device manager: the button goes through the document
portal and the snap is then denied access to the file.

### The manual route

The command skips what the system already handles. On Fedora and RHEL/Alma, the packaged Firefox needs nothing: the
system NSS loads `p11-kit-proxy.so`, and the proxy loads every module in `/usr/share/p11-kit/modules/`, Custodio's among
them. The command asks NSS whether it loads the proxy and, if so, leaves native profiles alone. Elsewhere (Debian,
Ubuntu, Arch, even with `crypto-policies` installed) it registers the module. Checked on Arch (Omarchy 4) and, with
Firefox running, on Fedora 44, where the token appears through the proxy, and on Ubuntu 26.04 with and without
`crypto-policies`.

Register by hand, with `modutil`, in two cases: **Mozilla's own Firefox on Fedora and RHEL/Alma** (it uses its bundled NSS, which
does not load p11-kit, and the command skips it there), and a browser the command does not
know. With the browser closed:

```bash
modutil -dbdir sql:<profile directory> -add Custodio -libfile /usr/lib/custodio/libcustodio_pkcs11.so
```

`modutil` asks for a confirmation; the command passes `-force` to skip it. To undo it:

```bash
modutil -dbdir sql:<profile directory> -delete Custodio
```

The profile directory is the "Root Directory" shown in `about:profiles`. `modutil` is in Arch's `nss` package, in
Debian's `libnss3-tools` and in Fedora's and RHEL's `nss-tools`. The same can be done in Firefox under Settings >
Privacy & Security > Security Devices > Load, with the same path (not tried; not for the snap, see above). Firefox's
derivatives (LibreWolf, Thunderbird and others) take the same commands with their own profile directory (not tried).
The manual route does not help the snap or the Flatpak Firefox: each needs the copy that the command places, and the Flatpak
also needs its permission ([Bazzite with the Flathub Firefox](#bazzite-with-the-flathub-firefox)).

## Why a bus without ProcessFD is refused

polkit identifies the process that asks for a signature from what the bus tells it. Newer buses
(`dbus-broker`, and `dbus-daemon` 1.16 or later) return a `ProcessFD` in the connection credentials: a
pidfd that stays bound to that process. Without it polkit falls back to a plain PID, and a PID can be
reused. A process could then race the check and be authorized as another one. That would defeat the
polkit prompt that Custodio asks for before it signs.

So a bus without `ProcessFD` is refused twice:

- The package checks at install time, before it changes anything, and the installation fails with a message
  that points here. The check tests the capability, not the name or version of the daemon.
- The service checks at run time and refuses to sign, whatever the package check saw. This is what keeps
  the first installation on Arch, and an installation with no bus running, safe.

The install-time check can end in four ways, and each message points to this page:

- `no system bus is running, so ProcessFD support was not checked`: a chroot, an image build or rpm-ostree.
  The installation goes on with a notice. The service refuses to sign until a bus with `ProcessFD` runs.
- `neither busctl nor dbus-send is installed`: the check has no tool to ask the bus. Install `systemd` (for
  `busctl`) or `dbus` (for `dbus-send`) and retry.
- `the system bus could not be queried for ProcessFD`: the tool failed for a reason other than a missing
  bus. The message includes its output. Fix that, for example a bus that is stuck, and retry.
- `the system bus does not provide ProcessFD`: switch to a bus that does, such as `dbus-broker` or
  `dbus-daemon` 1.16 or later. None of the supported systems is in this case with its default bus.

To check by hand, on a booted system:

```bash
busctl call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus \
    GetConnectionCredentials s org.freedesktop.DBus
```

The reply must contain `"ProcessFD" h`.

## Upgrading

Install the new package with the same command as for a first installation. The state directory and the
`custodio` account stay as they are, and no manual step is needed. If the service was running it is restarted
once the new files are in place, so the service that answers afterwards is the new binary. If it was not
running, D-Bus activation starts the new one at the next call.

A signature that is waiting for polkit at that moment fails closed: the restart ends the request, the caller
gets an error, and nothing is signed. A signature never succeeds without its journal entry. Ask again after the
upgrade; the authorization of the earlier request is not kept, because every `Sign` and every `SignBatch` calls polkit, and
the remembered approval of a `15s` key lives only in the service's memory, so a restart ends it.

### Going back to 0.10.0

A key whose policy is `15s` (set with `custodio confirm KEY 15s`) is stored in a record that 0.10.0 does not read. If you install
0.10.0 while such a key exists (`docs/findings/F234.md` has the run):

- `ListKeys` fails for the whole owner with `Internal`, so `custodio list` and the keys Firefox shows fail, even for the keys on
  `always`. It works again once the `15s` key is deleted.
- `Sign` with the `15s` key asks polkit and then fails with `Internal`. It never signs.
- `DeleteKey` of the `15s` key works, and brings listing back. A key imported again under the same id is `always`.
- Keys on `always` sign as before. Installing this release again reads the `15s` key as `15s` again.

To avoid all of it, set every key to `always` before you install 0.10.0. It asks nothing:

```bash
custodio list
custodio confirm KEY always
```

## Removing and purging

Before you uninstall, undo the fingerprint and the registration. The package leaves `/etc/pam.d/polkit-1` in place,
still letting a finger answer polkit, so if you turned the fingerprint on, run `sudo custodio setup fingerprint disable`
first ([above](#fingerprint-for-polkit-dialogs)).

Then undo the registration, as each user who ran it, with the browsers closed (for the Flathub Firefox, see
[Bazzite](#bazzite-with-the-flathub-firefox)). It is in the user's home, which the package
cannot reach:

```console
$ custodio setup browsers disable
ok    Firefox         abcd1234.default-release: removed
ok    Firefox (snap)  efgh5678.default: removed
ok    Firefox (snap)  module copy: removed
      Restart the browsers to see the change.
```

Then remove the package, with the tool of your system:

```bash
sudo apt-get remove custodio
sudo dnf remove custodio
sudo pacman -R custodio
sudo rpm-ostree uninstall custodio
```

Removal (`apt-get remove`, `dnf remove`, `pacman -R`, `rpm-ostree uninstall`) stops the service and
removes every packaged file. On Debian and Ubuntu, `apt-get purge` is the same as removal. Both leave
three things behind, on purpose:

- the state directory `/var/lib/custodio`, whose real directory is `/var/lib/private/custodio`;
- the signing keys inside it. They cannot be exported or recreated, so no script deletes them;
- the `custodio` account, because the keys belong to its uid.

The package prints a notice that says so, except on rpm-ostree, where `uninstall` runs no scriptlet and
so prints no notice. Reinstalling finds the keys where they were.

To destroy the keys deliberately, after removal, on purpose and knowing the keys are gone for good:

```bash
sudo systemctl stop custodio.service
sudo rm -rf --one-file-system /var/lib/private/custodio
sudo rm -f /var/lib/custodio
sudo userdel custodio
```

This is irreversible: the keys cannot be recovered from Custodio, and you need the original `.p12` files
to import them again. Deleting a file is not secure erasure. The data may stay on the disk, in snapshots,
backups or the wear-levelling area of an SSD. If the keys must not be recoverable, use full-disk
encryption and destroy its key, or sanitize the device.

## Journal storage and the audit trail

Every signing request writes one entry to the systemd journal, whatever the result. That is the audit trail.
If the journal is volatile, it lives in `/run/log/journal` and is lost at reboot, and so is the trail.
Check how your system stores it:

```bash
journalctl --disk-usage
ls -d /var/log/journal
grep -rs '^Storage' /etc/systemd/journald.conf /etc/systemd/journald.conf.d/
```

If `/var/log/journal` exists, the journal is persistent. The default `Storage=auto` is persistent only when
that directory exists, and some distributions do not create it. To make it persistent, set
`Storage=persistent` in `/etc/systemd/journald.conf` (or a file in `/etc/systemd/journald.conf.d/`) and
restart `systemd-journald`.

The package does not change journald's configuration; that is the administrator's choice. For the queries, see
[audit.md](audit.md).
