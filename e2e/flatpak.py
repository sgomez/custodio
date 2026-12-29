#!/usr/bin/env python3
"""Judge of the flatpak-* cases (F221). Usage: flatpak.py CASE OBSDIR.

The guest step (e2e/flatpak-run.sh) writes observation files in OBSDIR; this reads the ones a case needs and prints one problem per line (exit 1 if any).
It decides from states, bytes and exit codes; of the words only the restart advice and the key name, which a person acts on.

A snapshot S is the files `S.override` (the user override file; absent when the file is), `S.copy` (sha256 of the module copy), `S.copydir` (`1` when
`custodio/` is in the app's data directory), `S.record` (the record file), `S.mods.1` / `S.mods.2` (`modutil -list` of the profile under each root),
`S.home` and `S.state` (manifests of the account's home and of its state directory). A run R leaves `R.out` and `R.rc`. The runs and snapshots:
orig, enable1, enable2, stale, refresh, disable (one account, override with other groups and keys); crorig, crenable, crdisable (no override file before);
nrpre, nrdisable (the record deleted before `disable`); noneorig, noneenable (the key set to `none`); ro.before, ro.after, ro (second account, app
installed, no data directory, `refresh`); ab.before, abenable, abrefresh, abdisable, ab.after (app not installed). `stage.*` describes the staging.
"""
import os
import re
import sys

KEY = b"com.rfirma.Custodio1=talk"
KEYNAME = b"com.rfirma.Custodio1"
GROUP = b"[System Bus Policy]"
COPY_PATH = ".var/app/org.mozilla.firefox/custodio/libcustodio_pkcs11.so"
RESTART = b"Restart the Flatpak Firefox"


class Obs:
    def __init__(self, d):
        self.d = d
        self.problems = []

    def get(self, name):
        try:
            with open(os.path.join(self.d, name), "rb") as f:
                return f.read()
        except OSError:
            return None

    def need(self, name):
        v = self.get(name)
        if v is None:
            self.problems.append("missing observation %s" % name)
        return v

    def bad(self, text):
        self.problems.append(text)

    def rc(self, run, want=0):
        v = self.need(run + ".rc")
        if v is not None and v.strip() != str(want).encode():
            self.bad("%s: exit status %s, expected %d" % (run, v.strip().decode(errors="replace"), want))

    def same(self, a, b, what):
        """What is the same in snapshots A and B, absence included."""
        for part in what:
            if self.get(a + "." + part) != self.get(b + "." + part):
                self.bad("%s differs between %s and %s" % (part, a, b))

    def out_has(self, run, *words):
        out = self.need(run + ".out")
        if out is not None:
            for w in words:
                if w not in out:
                    self.bad("%s: the output does not say %r" % (run, w.decode()))


MODS = ["mods.1", "mods.2"]
ALL = ["override", "copy", "copydir", "record", "mods.1", "mods.2"]


def without_key(data):
    """The override without its one `KEY` line, or None when the line is not there exactly once."""
    lines = data.splitlines(keepends=True)
    hit = [i for i, ln in enumerate(lines) if ln.rstrip(b"\n") == KEY]
    if len(hit) != 1:
        return None
    return b"".join(ln for i, ln in enumerate(lines) if i != hit[0])


def group_of_key(data):
    group = None
    for ln in data.splitlines():
        if ln.startswith(b"["):
            group = ln.strip()
        elif ln == KEY:
            return group
    return None


def own_key(data):
    """True when the System Bus Policy group has a key that is not Custodio's."""
    group = None
    for ln in data.splitlines():
        if ln.startswith(b"["):
            group = ln.strip()
        elif group == GROUP and b"=" in ln and not ln.startswith(KEYNAME):
            return True
    return False


def stage(o):
    """The starting state: a profile under each root, an override with other groups, a key of its own in the System Bus Policy group and no trailing newline."""
    ov = o.need("orig.override")
    for i in (1, 2):
        ini = o.need("stage.ini.%d" % i)
        if ini is not None and not re.search(rb"^Path=\S", ini, re.M):
            o.bad("starting state: no profiles.ini profile under root %d" % i)
        if o.need("orig.mods.%d" % i) is not None and COPY_PATH.encode() in o.get("orig.mods.%d" % i):
            o.bad("starting state: root %d already lists the copy" % i)
    if ov is not None:
        groups = [ln for ln in ov.splitlines() if ln.startswith(b"[")]
        if GROUP not in groups or len(groups) < 3:
            o.bad("starting state: the override needs other groups and a [System Bus Policy] group")
        if ov.endswith(b"\n"):
            o.bad("starting state: the override must lack a trailing newline")
        if not own_key(ov):
            o.bad("starting state: the override has no key of its own under [System Bus Policy]")
        if KEYNAME in ov:
            o.bad("starting state: the override already names the Custodio key")
    if o.get("orig.copy") is not None:
        o.bad("starting state: a copy exists before enable")


def enabled(o, s, base="orig", fresh=True):
    """Snapshot S is what `enable` leaves of the starting state BASE."""
    ov, orig = o.need(s + ".override"), o.need(base + ".override")
    if ov is not None and orig is not None:
        if group_of_key(ov) != GROUP:
            o.bad("%s: %s is not under [System Bus Policy] exactly once" % (s, KEY.decode()))
        elif without_key(ov) != orig:
            o.bad("%s: the override differs from the original in more than the key line" % s)
    module = o.need("stage.module")
    if fresh and module is not None and o.get(s + ".copy") != module:
        o.bad("%s: the copy is not the installed module (or missing)" % s)
    if o.get(s + ".copydir") is None:
        o.bad("%s: no custodio/ directory" % s)
    for m in MODS:
        v = o.need(s + "." + m)
        if v is not None and COPY_PATH.encode() not in v:
            o.bad("%s: %s does not list the copy" % (s, m))
    rec = o.need(s + ".record")
    if rec is not None and not rec.startswith(b"added_key=true\n"):
        o.bad("%s: the record does not say the key was added" % s)


def case_enable(o):
    stage(o)
    o.rc("enable1")
    o.out_has("enable1", RESTART)
    enabled(o, "enable1")


def case_idempotent(o):
    stage(o)
    o.rc("enable1")
    o.rc("enable2")
    enabled(o, "enable1")
    o.same("enable1", "enable2", ALL)


def case_none(o):
    stage(o)
    pre = o.need("noneorig.override")
    if pre is not None and KEYNAME + b"=none" not in pre:
        o.bad("starting state: the override does not set the key to none")
    o.rc("noneenable")
    o.out_has("noneenable", KEYNAME, b"none")
    if o.get("noneenable.override") != pre:
        o.bad("the override changed")
    for part in ("copy", "copydir", "record"):
        if o.get("noneenable." + part) is not None:
            o.bad("noneenable has a %s" % part)
    o.same("noneorig", "noneenable", MODS)


def case_refresh(o):
    stage(o)
    module = o.need("stage.module")
    o.rc("refresh")
    if o.get("stale.copy") == module:
        o.bad("starting state: the copy was not stale")
    if module is not None and o.get("refresh.copy") != module:
        o.bad("refresh: the copy is not the installed module")
    o.same("stale", "refresh", ["override", "copydir", "record", "mods.1", "mods.2"])
    enabled(o, "stale", fresh=False)
    # a second account: the app installed, no data directory, no copy
    if o.need("stage.system.ro") is not None and o.get("stage.system.ro").strip() != b"1":
        o.bad("starting state: the app is not installed for the second account")
    home = o.need("ro.before.home")
    if home is not None and b"org.mozilla.firefox" in home:
        o.bad("starting state: the second account has a Flatpak data directory")
    o.rc("ro")
    o.same("ro.before", "ro.after", ["home", "state", "override", "copy", "copydir", "record"])


def case_disable(o):
    stage(o)
    o.rc("disable")
    o.out_has("disable", RESTART)
    enabled(o, "enable1")
    for part in ALL:
        if o.get("disable." + part) != o.get("orig." + part):
            o.bad("disable: %s is not what it was before enable" % part)
    # the override file did not exist before
    if o.get("crorig.override") is not None:
        o.bad("starting state: the override exists in the created-file run")
    o.rc("crenable")
    o.rc("crdisable")
    cr = o.need("crenable.override")
    if cr is not None and [ln for ln in cr.splitlines() if ln.strip()] != [GROUP, KEY]:
        o.bad("crenable: the created override is not just the group and the key")
    if o.get("crdisable.override") is not None:
        o.bad("crdisable: the override file it created is still there")
    for part in ("copy", "copydir", "record"):
        if o.get("crdisable." + part) is not None:
            o.bad("crdisable has a %s" % part)
    # without a record nothing is removed from the override
    o.rc("nrdisable")
    if o.get("nrpre.record") is not None:
        o.bad("starting state: the record is still there before the record-less disable")
    pre = o.need("nrpre.override")
    if pre is not None and group_of_key(pre) != GROUP:
        o.bad("starting state: the key is not in the override before the record-less disable")
    if o.get("nrdisable.override") != pre:
        o.bad("nrdisable: the override changed without a record")
    o.out_has("nrdisable", KEYNAME)
    for part in ("copy", "copydir"):
        if o.get("nrdisable." + part) is not None:
            o.bad("nrdisable has a %s" % part)


def case_absent(o):
    stage(o)
    if o.need("ab.system") is not None and o.get("ab.system").strip() != b"0":
        o.bad("starting state: the app is installed")
    home = o.need("ab.before.home")
    if home is not None and b"org.mozilla.firefox" not in home:
        o.bad("starting state: the account has no Flatpak data directory")
    for r in ("abenable", "abrefresh", "abdisable"):
        o.rc(r)
    o.same("ab.before", "ab.after", ["home", "state", "override", "copy", "copydir", "record"])
    if o.get("ab.after.copydir") is not None:
        o.bad("a custodio/ directory appeared")


CASES = {
    "flatpak-enable": case_enable,
    "flatpak-enable-idempotent": case_idempotent,
    "flatpak-key-none-refused": case_none,
    "flatpak-refresh": case_refresh,
    "flatpak-disable-restores": case_disable,
    "flatpak-absent-untouched": case_absent,
}


def main(case, d):
    if case not in CASES:
        print("unknown case %s" % case)
        return 2
    o = Obs(d)
    CASES[case](o)
    for p in o.problems:
        print(p)
    return 1 if o.problems else 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("usage: flatpak.py CASE OBSDIR", file=sys.stderr)
        sys.exit(2)
    sys.exit(main(sys.argv[1], sys.argv[2]))
