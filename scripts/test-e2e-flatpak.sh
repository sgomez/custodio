#!/usr/bin/env bash
# F221: container-free check of e2e/flatpak.py, the judge of the flatpak-* cases: one accepted set of observations for the six cases and, for each rule, a set that breaks only that rule and
# must be rejected with the rule's words; the starting-state rule has its control too. NOT checked here: the real runs (`just e2e-cases <target> 'flatpak-*'`).
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail=0
bad() { echo "test-e2e-flatpak: $*" >&2; fail=1; }
w() { printf '%s' "$2" > "$1"; }
KEY=com.rfirma.Custodio1
COPY=/home/fpuser/.var/app/org.mozilla.firefox/custodio/libcustodio_pkcs11.so
ORIG=$'[Context]\nshared=network;\n\n[System Bus Policy]\norg.foo.Bar=talk\n\n[Environment]\nFOO=bar'
ON=$'[Context]\nshared=network;\n\n[System Bus Policy]\norg.foo.Bar=talk\n'"$KEY=talk"$'\n\n[Environment]\nFOO=bar'
NONE=$'[Context]\nshared=network;\n\n[System Bus Policy]\norg.foo.Bar=talk\n'"$KEY=none"$'\n\n[Environment]\nFOO=bar'
REC=$'added_key=true\ncreated_group=false\ncreated_file=false\n'
MODS0=$'1. NSS Internal PKCS #11 Module\n'
MODS1="$MODS0"$'2. Custodio\n\tlibrary name: '"$COPY"$'\n'
RESTART='      Restart the Flatpak Firefox to see the change.'
# snap DIR NAME OVERRIDE COPY COPYDIR RECORD MODS1 MODS2 [HOME STATE]: one snapshot; the word - leaves a file out (absent)
snap() {
    local d=$1 n=$2 f v i=0
    shift 2
    for f in override copy copydir record mods.1 mods.2 home state; do
        v=${1:-}
        [ $# -eq 0 ] || shift
        if [ "$v" != - ]; then w "$d/$n.$f" "$v"; fi
        i=$((i + 1))
    done
}
run() { w "$1/$2.out" "$3"; w "$1/$2.rc" "$4"; }
good() {
    local d=$1
    mkdir -p "$d"
    w "$d/stage.ini.1" $'[Profile0]\nName=default\nIsRelative=1\nPath=a.default\n'
    w "$d/stage.ini.2" $'[Profile0]\nName=default\nIsRelative=1\nPath=b.default\n'
    w "$d/stage.module" H1; w "$d/stage.system.ro" 1; w "$d/ab.system" 0
    snap "$d" orig "$ORIG" - - - "$MODS0" "$MODS0" home1 state1
    snap "$d" enable1 "$ON" H1 1 "$REC" "$MODS1" "$MODS1"
    snap "$d" enable2 "$ON" H1 1 "$REC" "$MODS1" "$MODS1"
    snap "$d" stale "$ON" H0 1 "$REC" "$MODS1" "$MODS1"
    snap "$d" refresh "$ON" H1 1 "$REC" "$MODS1" "$MODS1"
    snap "$d" disable "$ORIG" - - - "$MODS0" "$MODS0"
    run "$d" enable1 "ok    Firefox (Flatpak)  p1.default: registered
$RESTART" 0
    run "$d" enable2 'ok    Firefox (Flatpak)  module copy: up to date' 0
    run "$d" refresh 'ok    flatpak copy  x: replaced' 0
    run "$d" disable "ok    Firefox (Flatpak)  module copy: removed
$RESTART" 0
    snap "$d" noneorig "$NONE" - - - "$MODS0" "$MODS0"
    snap "$d" noneenable "$NONE" - - - "$MODS0" "$MODS0"
    run "$d" noneenable "warn  Firefox (Flatpak)  override x: $KEY is set to \"none\"; the Flatpak cannot reach Custodio" 0
    snap "$d" ro.before - - - - - - h2 s2
    snap "$d" ro.after - - - - - - h2 s2
    run "$d" ro 'ok    snap copy  x: none, nothing to refresh' 0
    snap "$d" crorig - - - - "$MODS0" "$MODS0"
    snap "$d" crenable $'[System Bus Policy]\n'"$KEY=talk"$'\n' H1 1 "$REC" "$MODS1" "$MODS1"
    snap "$d" crdisable - - - - "$MODS0" "$MODS0"
    run "$d" crenable '' 0; run "$d" crdisable '' 0
    snap "$d" nrpre "$ON" H1 1 - "$MODS1" "$MODS1"
    snap "$d" nrdisable "$ON" - - - "$MODS0" "$MODS0"
    run "$d" nrdisable "warn  Firefox (Flatpak)  override x: $KEY stays: there is no record of Custodio having added it" 0
    snap "$d" ab.before "$ORIG" - - - - - h3 s3
    snap "$d" ab.after "$ORIG" - - - - - h3 s3
    w "$d/ab.before.home" 'h3 .var/app/org.mozilla.firefox/x'; w "$d/ab.after.home" 'h3 .var/app/org.mozilla.firefox/x'
    run "$d" abenable '' 0; run "$d" abrefresh '' 0; run "$d" abdisable '' 0
}
J() { python3 -I "$ROOT/e2e/flatpak.py" "$@"; }
CASES="flatpak-enable flatpak-enable-idempotent flatpak-key-none-refused flatpak-refresh flatpak-disable-restores flatpak-absent-untouched"
good "$tmp/ok"
for c in $CASES; do J "$c" "$tmp/ok" > "$tmp/out" 2>&1 || bad "accepted set rejected for $c: $(cat "$tmp/out")"; done
# ctl NAME CASE WORDS FILE CONTENT: a copy of the accepted set with one file changed (or removed, CONTENT -) must be rejected with WORDS
ctl() {
    local d=$tmp/c-$1
    cp -r "$tmp/ok" "$d"
    if [ "$5" = - ]; then rm -f "$d/$4"; else printf '%s' "$5" > "$d/$4"; fi
    if J "$2" "$d" > "$tmp/out" 2>&1; then bad "$1: accepted"; elif ! grep -qF -- "$3" "$tmp/out"; then bad "$1: rejected without '$3': $(cat "$tmp/out")"; fi
}
# the starting state
ctl stage-newline flatpak-enable 'trailing newline' orig.override "$ORIG"$'\n'
ctl stage-no-own-key flatpak-enable 'no key of its own' orig.override $'[Context]\nshared=network;\n\n[System Bus Policy]\n\n[Environment]\nFOO=bar'
ctl stage-no-profile flatpak-enable 'under root 2' stage.ini.2 $'[General]\n'
ctl stage-no-groups flatpak-enable 'other groups' orig.override $'[System Bus Policy]\nx=talk'
# flatpak-enable
ctl enable-no-key flatpak-enable 'not under [System Bus Policy]' enable1.override "$ORIG"
ctl enable-root2-unregistered flatpak-enable 'mods.2 does not list the copy' enable1.mods.2 "$MODS0"
ctl enable-group-changed flatpak-enable 'differs from the original' enable1.override "${ON/Context/Ctx}"
ctl enable-key-elsewhere flatpak-enable 'not under [System Bus Policy]' enable1.override $'[Context]\nshared=network;\n'"$KEY=talk"$'\n\n[System Bus Policy]\norg.foo.Bar=talk\n\n[Environment]\nFOO=bar'
ctl enable-newline-added flatpak-enable 'differs from the original' enable1.override "$ON"$'\n'
ctl enable-copy-differs flatpak-enable 'not the installed module' enable1.copy H0
ctl enable-no-record flatpak-enable 'the record' enable1.record 'added_key=false'
ctl enable-no-restart flatpak-enable 'Restart' enable1.out 'ok'
ctl enable-rc flatpak-enable 'exit status 1' enable1.rc 1
# flatpak-enable-idempotent
ctl idem-dup-key flatpak-enable-idempotent 'override differs between enable1 and enable2' enable2.override "$ON"$'\n'"$KEY=talk"
ctl idem-record flatpak-enable-idempotent 'record differs' enable2.record $'added_key=false\ncreated_group=false\ncreated_file=false\n'
ctl idem-mods flatpak-enable-idempotent 'mods.1 differs' enable2.mods.1 "$MODS1"$'3. dup\n'
ctl idem-copy flatpak-enable-idempotent 'copy differs' enable2.copy H0
# flatpak-key-none-refused
ctl none-overwritten flatpak-key-none-refused 'the override changed' noneenable.override "$ON"
ctl none-registered flatpak-key-none-refused 'mods.1 differs' noneenable.mods.1 "$MODS1"
ctl none-copy flatpak-key-none-refused 'has a copy' noneenable.copy H1
ctl none-record flatpak-key-none-refused 'has a record' noneenable.record "$REC"
ctl none-silent flatpak-key-none-refused 'does not say' noneenable.out 'ok'
ctl none-rc flatpak-key-none-refused 'exit status' noneenable.rc 2
# flatpak-refresh
ctl refresh-stays flatpak-refresh 'not the installed module' refresh.copy H0
ctl refresh-override flatpak-refresh 'override differs between stale and refresh' refresh.override "$ORIG"
ctl refresh-record flatpak-refresh 'record differs' refresh.record -
ctl refresh-not-stale flatpak-refresh 'was not stale' stale.copy H1
ctl refresh-second-changed flatpak-refresh 'home differs between ro.before and ro.after' ro.after.home 'x'
ctl refresh-second-copy flatpak-refresh 'copy differs between ro.before and ro.after' ro.after.copy H1
ctl refresh-second-has-data flatpak-refresh 'second account has a Flatpak data directory' ro.before.home 'org.mozilla.firefox/x'
# flatpak-disable-restores
ctl disable-key-left flatpak-disable-restores 'override is not what it was' disable.override "$ON"
ctl disable-mods flatpak-disable-restores 'mods.2 is not what it was' disable.mods.2 "$MODS1"
ctl disable-copy flatpak-disable-restores 'copy is not what it was' disable.copy H1
ctl disable-copydir flatpak-disable-restores 'copydir is not what it was' disable.copydir 1
ctl disable-record flatpak-disable-restores 'record is not what it was' disable.record "$REC"
ctl disable-byte flatpak-disable-restores 'override is not what it was' disable.override "$ORIG"$'\n'
ctl disable-created-left flatpak-disable-restores 'still there' crdisable.override $'[System Bus Policy]\n'
ctl disable-created-extra flatpak-disable-restores 'not just the group and the key' crenable.override $'[System Bus Policy]\n'"$KEY=talk"$'\nx=y\n'
ctl disable-no-record-removed flatpak-disable-restores 'changed without a record' nrdisable.override "$ORIG"
ctl disable-no-record-silent flatpak-disable-restores 'does not say' nrdisable.out 'ok'
ctl disable-no-record-copy flatpak-disable-restores 'nrdisable has a copy' nrdisable.copy H1
ctl disable-rc flatpak-disable-restores 'exit status 1' disable.rc 1
# flatpak-absent-untouched
ctl absent-copy flatpak-absent-untouched 'a custodio/ directory appeared' ab.after.copydir 1
ctl absent-override flatpak-absent-untouched 'override differs' ab.after.override "$ON"
ctl absent-home flatpak-absent-untouched 'home differs' ab.after.home 'x'
ctl absent-state flatpak-absent-untouched 'state differs' ab.after.state 'x'
ctl absent-installed flatpak-absent-untouched 'the app is installed' ab.system 1
ctl absent-rc flatpak-absent-untouched 'exit status 1' abrefresh.rc 1
# a missing observation is a rejection
rm "$tmp/ok/enable1.out"; J flatpak-enable "$tmp/ok" > "$tmp/out" 2>&1 && bad "a missing observation was accepted"
[ "$fail" = 0 ] || exit 1
echo "test-e2e-flatpak: passed"
