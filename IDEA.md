Milestone: M8

M8 lets the Firefox Flatpak from Flathub (`org.mozilla.firefox`) use Custodio's keys, or proves it cannot and says
so. Today it sees no slot: seen on Fedora 44 in F54, where the dock started the Flatpak, and written as a limit in
the README and `docs/threat-model.md`. On atomic systems such as Bazzite every browser is a Flatpak, so there
Custodio is of no use in the browser. The route is not known yet: the milestone starts with an investigation whose
finding chooses it, and only then builds.

Investigation. Answer each question by running it in a VM (Bazzite and Fedora 44 through labvm) or by reading the
source of Flatpak, p11-kit or the Firefox manifest, never by guessing. Record the answers in `docs/findings/`.
- Which PKCS#11 modules the Flatpak Firefox loads, and from where: the runtime's p11-kit, the profile's
  `pkcs11.txt` under `~/.var/app/org.mozilla.firefox/`, or both.
- Whether Flatpak's p11-kit forwarding (a `p11-kit server` on the host whose socket enters the sandbox) can carry a
  host module, or only the trust module for CA certificates, and whether a person can configure that without root.
- Whether a copy of the module inside the sandbox's reach loads and works, as with the snap's copy in
  `~/snap/firefox/common/`: the runtime's glibc against the one the module was built with, and talking to the
  service with `--system-talk-name=com.rfirma.Custodio1` through `xdg-dbus-proxy`.
- With each route, which process polkit and the journal see as the caller (the proxy, a host `p11-kit server`, or
  Firefox), and what that changes in `docs/threat-model.md`. Every signature still asks polkit, and the app-id stays
  a record, never an authorization.

Building, if a route holds. `custodio register` covers the Flatpak Firefox as it covers the snap: it puts the
module where the sandbox reaches it, registers it in the Flatpak profile, and grants only the permission the route
needs, for that app and that user only (`flatpak override --user`). `register --remove` undoes all of it,
permission included. If the module must be copied, the copy is kept fresh after an upgrade, as with the snap. Other
Flatpak browsers and a system-wide override are out. An automated test signs from a Flatpak sandbox if the
end-to-end suite can run one; if it cannot, the finding says why and acceptance by hand covers it.

If no route holds. The README and `docs/threat-model.md` state the limit with the evidence, and `custodio doctor`
says, when the Flatpak Firefox is installed, that it cannot use Custodio and that a native Firefox can.

Done when, on Bazzite with the Flathub Firefox and no Custodio installed, a person following only the
documentation layers the `.rpm`, imports a certificate, runs `custodio register`, signs in to a real site with
polkit asking each time, then runs `custodio register --remove` and removes the package, leaving Firefox's
permissions and profile as they were. If no route holds, done when the limit is documented and `doctor` reports it.

Earlier milestones are archived in docs/milestones/; build on the code that already exists.
Number this milestone's features from F215.
