# Custodio v0.10.0 — release notes

This release brings the Firefox that ships as a Flatpak, such as the one on Bazzite, to Custodio. Custodio still keeps your
signing keys in a service with its own uid and asks you through polkit before every signature. What it is, and what it protects
you from, is in the [README](../README.md) and the [threat model](threat-model.md). The previous release is described in
[the notes of the release before this one](release-notes-v0.9.0.md).

## Supported systems

- Debian 13
- Ubuntu 26.04
- Fedora 44
- RHEL/Alma 10
- Arch

x86_64, one package per family (`.deb`, `.rpm`, Arch `.pkg.tar.zst`). Each needs systemd 257 or later, polkit 124 or
later and a system bus that provides `ProcessFD`. [docs/install.md](install.md) has the install command for each.

Bazzite, with the Flathub Firefox, is what this release adds to the systems the documents describe: the `.rpm` is layered with
`rpm-ostree` ([docs/install.md](install.md#bazzite-with-the-flathub-firefox)). The container runs of the test suite cover the
Flatpak handling with a fixture installation; the runs on Fedora 44 and Bazzite with the real Flathub Firefox are a person's.

## What is new

- **The Flathub Firefox (`org.mozilla.firefox`).** `custodio setup browsers enable` now also allows the Flatpak to talk to the
  Custodio service on the system bus (a per-user Flatpak override that grants `com.rfirma.Custodio1=talk`, to that app only), places
  a copy of the module in the app's own directory and registers it in every profile under both of the app's profile roots.
  `setup browsers disable` puts the override back and removes the copy and every Custodio entry in the profiles, and `setup browsers refresh` renews the copy at each
  login. A key you set yourself for that permission is never changed. Every signature still asks polkit.
- **`custodio doctor`** reports each state of the Flatpak profile (registered, no copy, an override that is missing or says
  something else) with the fix, and changes nothing. See [docs/doctor.md](doctor.md).
- **The documents.** [docs/install.md](install.md) has a section for Bazzite, and the [threat model](threat-model.md) and
  [audit entries](audit.md#the-flathub-firefox) say who the caller is for a call from the Flatpak.

With a Flathub Firefox installed, `enable` prints:

```console for=flatpak
$ custodio setup browsers enable
ok    Firefox (Flatpak)  override ~/.local/share/flatpak/overrides/org.mozilla.firefox: allowed Custodio (com.rfirma.Custodio1=talk)
ok    Firefox (Flatpak)  module copy: placed
ok    Firefox (Flatpak)  abcd1234.default-release: registered
ok    Firefox (Flatpak)  efgh5678.default: registered
      Restart the Flatpak Firefox to see the change.
```

## Firefox needs a restart

Firefox reads the list of keys from Custodio's module when it starts. After `custodio import` or `custodio delete`, quit Firefox
completely and start it again, or the new key does not show (or the deleted one still shows) in its certificate dialog. The same
holds for the Flatpak Firefox, and after `enable` or `disable`.

## Known limits

The limits are in the [threat model](threat-model.md#not-guaranteed). In short for this release: the Flatpak Firefox reaches every
method of the service, not only listing and signing, each behind its own polkit dialog except listing, which asks nothing; the journal has the pid of
`xdg-dbus-proxy`, not Firefox's, GNOME's dialog names no program, and the app-id `org.mozilla.firefox` is a record; the copy
of the module in the app's directory can be rewritten by the sandboxed app; and the route rests on Flatpak behaviour that a later Flatpak or Flathub manifest may change, which
shows as the module listed in Firefox's security devices with no token. The limits of the previous releases stand.

## Upgrading

An upgrade changes no key and no file in the state directory. On a layered `.rpm` (Bazzite), layer the new build and reboot: the
copy of the module in the Flatpak is renewed at login. If it is not, run `custodio setup browsers refresh`, or `enable` again. Run
`custodio setup browsers disable` **before** you remove the package: `rpm-ostree uninstall` runs no removal script, and the package
cannot reach your home. After an upgrade, `custodio setup browsers enable` brings the copy of the module the snap runs up to date:

```console
$ custodio setup browsers enable
ok    Firefox         abcd1234.default-release: registered
ok    Firefox (snap)  module copy: placed
ok    Firefox (snap)  efgh5678.default: registered
      Restart the browsers to see the change.
```
