# Threat model: the browser routes

The three routes by which a browser reaches Custodio, and what the service checks on each. It belongs to the
[threat model](threat-model.md), which says what is protected, from whom and what is not guaranteed; to report a vulnerability,
see [SECURITY.md](../SECURITY.md).

## The Firefox snap socket

The Firefox snap is confined by AppArmor. It cannot call the service on the system bus, and it sees its own base's
`/usr`, not `/usr/lib/custodio`. For it the service listens on one more socket, `/run/snap.firefox/custodio.sock`, and
`custodio setup browsers enable` places a copy of the module in `~/snap/firefox/common/` that connects there. The report is
[docs/reports/firefox-snap.md](reports/firefox-snap.md).

**What the service checks.** On every connection it reads from the kernel the peer's credentials, its pidfd and its security
label, once per connection, and serves the connection only if all three exist and the label is exactly one plain AppArmor
profile of the `firefox` snap in enforce mode. An unconfined process, a process of another snap, a stacked label
(`snap.firefox.firefox//&unconfined`, which is what a user's process gets by entering the profile with `aa-exec`), a child
profile, an SELinux context, a peer with a uid that does not map to the real one: refused before any call, whatever the uid, root
included. The socket offers `ListKeys` and `Sign` only; every other method fails as unknown and asks nothing. Polkit is
asked about the peer itself, pinned by its pidfd, at every signature outside the remembered approval of a `15s` key, and nothing the peer sends (a pid, uid, label or
name) is trusted. Connections, message size and handshake time are bounded, so a peer cannot stop the service from serving the
bus or other peers.

**The socket cannot be replaced by the snap.** AppArmor lets the snap write in `/run/snap.firefox/`, so the directory is
owned by root, mode 0755, and the service refuses to serve a socket whose directory is not owned by root and writable by
root alone. DAC then stops the snap from replacing the socket.

**The undocumented snapd rule.** The snap reaches the socket because snapd's AppArmor template gives every strict snap the rule
`/run/snap.@{SNAP_INSTANCE_NAME}/** mrwklix` for its own scratch directory (since snapd 2.36.1, 2018). No snapd documentation promises
it, and it is not a supported interface. The supported ones cannot carry this: `dbus` needs a slot that is a snap and a plug from
Mozilla, and `pkcs11` is Ubuntu Core only.

**If snapd changes the rule,** the connection is denied and the module's copy finds no service. Nothing is exposed: the failure is closed.
It shows as **the registered copy sees no slot**: Firefox's security devices list the module and no token, and no key is offered. The
service shows no error; the end-to-end test on Ubuntu 26.04 detects the day it changes. Only the `firefox` snap gets a socket: Chromium,
Thunderbird and a parallel instance (`firefox_x`) see no slot. The Flatpak Firefox has its own route, below.

**What stays true even with the socket working.** A compromised Firefox snap can list your keys unasked and request
signatures; each shows a polkit dialog, except within the remembered approval of a `15s` key, as on the bus, and if you approve one without reading it you have authorized the snap.
The module copy in the snap is code in your home that the browser loads as you, so its integrity rests on your account: a hostile process
of your uid can replace it (out of scope above). The socket exposes no more than the bus does to a caller with your uid.

## The Flatpak Firefox

The Flathub Firefox (`org.mozilla.firefox`, as on Bazzite) can neither read `/usr/lib/custodio` nor reach the system bus. As you, never
as root, `custodio setup browsers enable` adds `com.rfirma.Custodio1=talk` under `[System Bus Policy]` in
`~/.local/share/flatpak/overrides/org.mozilla.firefox`, places a copy of the module in `~/.var/app/org.mozilla.firefox/custodio/` and
registers it in each profile of both profile roots.

**Who the caller is.** The bus pins the proxy, so polkit is asked about its process and the journal has its pid.
The app-id comes from a cgroup scope name, goes to the journal as `CUSTODIO_APP_ID` and decides nothing.

**What the command grants.** One permission, to one app, for you. It never touches a system-wide override, another app, another key,
or a value you set for this key (`none`, `see` or `own` stays, and the command says so). `disable` removes the key only if `enable`
added it and it is still `talk`, and deletes the override file only if `enable` created it and nothing else is in it. What `enable` added
is recorded under `$XDG_STATE_HOME/custodio/` (default `~/.local/state/custodio/`), out of the sandbox's reach, so it cannot make
`disable` leave the permission behind.

**Hostile input.** The app writes under `~/.var/app/org.mozilla.firefox/`, so what the command reads there is untrusted; the rules of the
registration command apply (bounded and fuzzed parsers, no symlink followed into a write, profile lock, atomic writes, only Custodio's
entries touched). System-wide overrides are out of scope.

## The registration command

`custodio setup browsers enable` writes into the home of the user who runs it, and touches only that user's browser profiles (Firefox, its
derivatives, the Firefox snap and the Flatpak Firefox), the snap directory `~/snap/firefox/common/`, and for the Flatpak its `custodio/`
directory, its user override and the record of what was added. It refuses to run as root or under `sudo`, does not edit a profile a
running browser holds (it tells you to close it), writes the module copy and each profile through a scratch copy and `rename(2)`, changes
only entries that point to a Custodio module, and uses NSS's `modutil` to write the NSS database.

A copy left in `~/snap/firefox/common/` after the package is removed is inert: the socket is gone, so the browser sees no slot. Run
`custodio setup browsers disable` before you uninstall. Do not load the module through the Firefox "Browse" button: it goes through the
document portal and the snap is then denied access to the file.
