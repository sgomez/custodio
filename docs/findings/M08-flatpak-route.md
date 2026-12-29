## M08-flatpak-route: the Flathub Firefox reaches Custodio through a module copy and the system bus (2026-12-19)

Investigation before M8's spec, by hand, in an interactive session. Machines: labvm `bazzite` (Bazzite 44.20261006.1, GNOME,
Flatpak 1.18.2, Firefox Flatpak 157.0.1, no TPM) and labvm `fedora44` (Fedora 44 Workstation, Flatpak 1.17.6, Firefox Flatpak
159.0, TPM 2.0, SELinux enforcing). Both: runtime `org.freedesktop.Platform/x86_64/25.08`, polkit 127, dbus-broker 37, systemd
259. Package `custodio-0.9.0-1.x86_64.rpm` (`rpm-ostree install` and reboot on Bazzite, `dnf install` on Fedora). Key: the
client certificate of client.badssl.com (RSA 2048, valid to 2028-12-14), stored `encrypted-host` on Bazzite and `tpm` on Fedora.
Sources read: flatpak main `7f83d9e`, mozilla-firefox/firefox `2161b67e`.

### Conclusions

1. **The route works on both systems (verified, run).** A copy of `/usr/lib/custodio/libcustodio_pkcs11.so` in
   `~/.var/app/org.mozilla.firefox/custodio/`, a `library=` entry for it in the profile's `pkcs11.txt`, and the per-user
   override `--system-talk-name=com.rfirma.Custodio1`: client.badssl.com loads with the key, on Bazzite and on Fedora 44.
2. **Every signature asks polkit, about the proxy (verified, run).** A logging lab rule saw one `com.rfirma.custodio.sign`
   check per signature (4 for 4 on Bazzite). The subject pid is `xdg-dbus-proxy`'s (`ps`: `/usr/bin/xdg-dbus-proxy --args=77`),
   `local=true active=true`. The journal entry has `CUSTODIO_PID` of the proxy, `CUSTODIO_APP_ID_STATE=read`,
   `CUSTODIO_APP_ID=org.mozilla.firefox`, `CUSTODIO_TRANSPORT=bus`. Without the lab rule GNOME Shell shows the real dialog
   ("Authentication is required to sign with a key held by Custodio").
3. **It fails closed (verified, run).** Rule answering NO: `signature denied` in the journal, Firefox shows a connection error.
   Without the override (module registered): badssl answers `400 No required SSL certificate`, and the service logs no call.
4. **Flatpak's own p11-kit forwarding cannot carry the module (verified, source and run).** The session helper starts
   `p11-kit server --provider p11-kit-trust.so "pkcs11:model=p11-kit-trust?write-protected=yes"`, hard-coded
   (`session-helper/flatpak-session-helper.c:723-733`). Inside the sandbox `/etc/pkcs11/pkcs11.conf` is
   `user-config: none` and the only module file is `p11-kit-trust.module` = `module: p11-kit-client.so` (seen on Bazzite).
   Firefox does not load `p11-kit-proxy.so` by itself on Linux (`LoadOSClientCertsModule()` is false there,
   `security/certverifier/NSSCertDBTrustDomain.cpp:1683-1696`). Rejected.
5. **The module loads in the runtime (verified, run).** Inside the sandbox `ldd` resolves only `libgcc_s.so.1` and `libc.so.6`
   (glibc 2.42); `~/.var/app/org.mozilla.firefox` is mounted `rw,nosuid,nodev`, not `noexec`, at the same path. On Bazzite
   `/home/user` is a symlink to `/var/home/user`; the `pkcs11.txt` path through `/home/user` worked. SELinux: no AVC from
   Firefox or the service (the only one of the day is `systemd-resolved`, as in F54).
6. **The profile root is the XDG one (verified).** Both machines: `~/.var/app/org.mozilla.firefox/config/mozilla/firefox/`
   (`profiles.ini`, `installs.ini`, a `*.default-release` profile); `.mozilla/firefox` absent. Firefox uses `~/.mozilla` when
   it exists, else `$XDG_CONFIG_HOME/mozilla` (`toolkit/xre/nsXREDirProvider.cpp:1490-1510`), so both roots must be looked at.
   A fresh profile has no `pkcs11.txt` until Firefox first runs.
7. **The sandbox reaches every method (verified, run).** `gdbus introspect` from `flatpak run --command=gdbus` lists
   `ImportP12`, `ListKeys`, `DeleteKey`, `ReplaceCertificate` and `Sign`, each behind its polkit action except `ListKeys`, which has none. A person decided to
   keep it so (M8 spec, Threat model).
8. **The CLI cannot undo the permission (verified, run).** `flatpak override --user --system-no-talk-name=X` writes
   `X=none` under `[System Bus Policy]` (an explicit deny, which also hides a system-wide grant); `--no-system-talk-name` does
   not exist; `--reset` deletes the whole per-user override file of the app. The file is
   `~/.local/share/flatpak/overrides/org.mozilla.firefox`, a GKeyFile; it did not exist on either clean machine. Bazzite ships
   a system override (`/var/lib/flatpak/overrides/org.mozilla.firefox`: `filesystems=!host-os`, environment entries) that
   the per-user file does not touch.
9. **The Flathub manifest grants no system bus name but `org.freedesktop.NetworkManager` (verified, source and run)**,
   so the override is needed. Its other grants (`sockets=pcsc`, `devices=all`) do not matter to this route.
10. **A restart is needed (verified, run).** The override and `pkcs11.txt` are read when the sandbox and NSS start.
11. **Refresh after an rpm-ostree upgrade (inferred).** The new `/usr` appears at boot, so `custodio-refresh.path` sees no
    change; `custodio-refresh.service` also runs at every login (`default.target.wants`), which renews the copy. Not run.

### Not run

- A Custodio-owned `p11-kit server` (route 4 of the draft spec): not needed once 1 holds.
- Whether the end-to-end suite can run a real Flatpak sandbox. The `appid-*` cases already cover a flatpak caller on the bus
  by its scope (F95), without a sandbox.
- A user installation of Firefox (`flatpak install --user`); both machines have it system-wide.

### Lab notes

- Bazzite's `uupd.timer` starts an `rpm-ostree upgrade` minutes after boot; it was masked for the run.
- polkitd runs with `--no-debug`, so `polkit.log()` prints nothing; the lab rule logged with `polkit.spawn(["logger", …])`.
- `custodio import` needs a terminal; over SSH a Python `pty` fed the password.
- client.badssl.com's `.p12` uses RC2-40; OpenSSL 3 needs `-legacy` to read it, Custodio imports it as is.
