#!/usr/bin/env bash
# Root side of the flatpak-* cases (F221, SPEC "End-to-end", Flatpak part): runs the installed `custodio setup browsers enable|refresh|disable` as regular accounts (flatpak-user.sh, `su -l`) against a fixture
# Flatpak installation (/var/lib/flatpak/app/org.mozilla.firefox/current -> x86_64/stable, whose `active` is a directory; no flatpak binary, no sandbox), and judges what it leaves (e2e/flatpak.py reads the
# observations in $WORK/flatpak). Staged, and put back by the exit trap: /var/lib/flatpak (what did not exist is removed) and the two accounts. Each account has ~/.var/app/org.mozilla.firefox/ with a profile under both
# profile roots (real NSS databases) and a user override with other groups, a key of its own in [System Bus Policy] and no trailing newline.
set -euo pipefail
fail() { echo "e2e: FAIL: $*" >&2; exit 1; }
: "${WORK:?}"
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=e2e/report.sh
source "$here/report.sh"
OBS=$WORK/flatpak
rm -rf "$OBS"
mkdir -p "$OBS"
chmod 1777 "$OBS"
TPL=$WORK/flatpak-tpl
rm -rf "$TPL"
MODULE=/usr/lib/custodio/libcustodio_pkcs11.so
FP=/var/lib/flatpak
APP=$FP/app/org.mozilla.firefox
U1=fpuser
U2=fpuser2
KEY=com.rfirma.Custodio1
command -v custodio > /dev/null || fail "custodio is not installed"
for t in modutil certutil runuser; do command -v "$t" > /dev/null || fail "$t is missing"; done
[ -f "$MODULE" ] || fail "no installed module $MODULE"
obs() { cat > "$OBS/$1"; }
manifest() { # PATH...: path type mode owner hash, one line each (no times: staging an entry changes its parent's); an absent path says so
    local p f h
    for p in "$@"; do
        if [ ! -e "$p" ] && [ ! -L "$p" ]; then echo "$p absent"; continue; fi
        find "$p" -print0 | sort -z | while IFS= read -r -d '' f; do
            h=-
            if [ -f "$f" ] && [ ! -L "$f" ]; then h=$(sha256sum < "$f" | cut -c1-64); fi
            echo "$f $(stat -c '%F %a %U:%G' -- "$f" | tr ' ' '_') $h"
        done
    done
}
hash_of() { sha256sum < "$1" | cut -c1-64 | tr -d '\n'; }
[ ! -e "$APP" ] && [ ! -L "$APP" ] || fail "$APP exists before the staging"
made=''
for p in $FP $FP/app $APP; do if [ ! -e "$p" ] && [ -z "$made" ]; then made=$p; fi; done
manifest $FP | obs sys.before
drop_user() { # a login session leaves its user manager running: end it, then remove the account (retried while the processes go)
    local i
    getent passwd "$1" > /dev/null || return 0
    loginctl terminate-user "$1" > /dev/null 2>&1
    for i in $(seq 25); do
        pkill -KILL -u "$1" > /dev/null 2>&1
        userdel -r "$1" > /dev/null 2>&1 && return 0
        sleep 0.2
    done
    userdel -r "$1" >&2
}
cleaned=''
cleanup() {
    [ -z "$cleaned" ] || return 0
    cleaned=1
    set +e
    [ -z "$made" ] || rm -rf "$made"
    [ ! -e "$APP/current.aside" ] || { mkdir -p "$APP"; mv -f "$APP/current.aside" "$APP/current"; }
    drop_user "$U1"
    drop_user "$U2"
}
trap cleanup EXIT

# the fixture installation
mkdir -p "$APP/x86_64/stable/deadbeef"
ln -s deadbeef "$APP/x86_64/stable/active"
ln -s x86_64/stable "$APP/current"
useradd -m -s /bin/bash "$U1"
useradd -m -s /bin/bash "$U2"
! id -nG "$U1" | tr ' ' '\n' | grep -qxE 'sudo|wheel|admin|root' || fail "the account has sudo rights"

# the template of an account's Flatpak data and override
ROOT1=.var/app/org.mozilla.firefox/.mozilla/firefox
ROOT2=.var/app/org.mozilla.firefox/config/mozilla/firefox
for r in "$ROOT1:a.default" "$ROOT2:b.default"; do
    mkdir -p "$TPL/${r%%:*}/${r##*:}"
    printf '[Profile0]\nName=default\nIsRelative=1\nPath=%s\nDefault=1\n' "${r##*:}" > "$TPL/${r%%:*}/profiles.ini"
    certutil -N -d "sql:$TPL/${r%%:*}/${r##*:}" --empty-password
done
OV_REL=.local/share/flatpak/overrides/org.mozilla.firefox
ov_text() { # [VALUE]: the override; with VALUE the Custodio key is in [System Bus Policy] with it
    printf '[Context]\nshared=network;\n\n[System Bus Policy]\norg.foo.Bar=talk\n'
    if [ -n "${1:-}" ]; then printf '%s=%s\n' "$KEY" "$1"; fi
    printf '\n[Environment]\nFOO=bar'
}
reset() { # USER MODE: the account's Flatpak data and state as staged. MODE std, created (no override file, no .local), none (the key is "none"), noapp (no data directory, no override)
    local u=$1 mode=$2 h
    h=$(getent passwd "$u" | cut -d: -f6)
    rm -rf "${h:?}/.var" "${h:?}/.local"
    case $mode in
    noapp) ;;
    *) cp -a "$TPL/.var" "$h/.var" ;;
    esac
    case $mode in
    std) mkdir -p "$h/${OV_REL%/*}"; ov_text > "$h/$OV_REL" ;;
    none) mkdir -p "$h/${OV_REL%/*}"; ov_text none > "$h/$OV_REL" ;;
    esac
    chown -R "$u": "$h/.var" "$h/.local" 2> /dev/null || true
}
for i in 1 2; do obs "stage.ini.$i" < "$TPL/$([ "$i" = 1 ] && echo $ROOT1 || echo $ROOT2)/profiles.ini"; done
hash_of "$MODULE" | obs stage.module

snap() { # NAME USER: the account's Flatpak state, as the files flatpak.py reads
    local n=$1 u=$2 h app st
    h=$(getent passwd "$u" | cut -d: -f6)
    app=$h/.var/app/org.mozilla.firefox
    st=$h/.local/state/custodio
    if [ -f "$h/$OV_REL" ]; then cp "$h/$OV_REL" "$OBS/$n.override"; fi
    if [ -f "$app/custodio/libcustodio_pkcs11.so" ]; then hash_of "$app/custodio/libcustodio_pkcs11.so" | obs "$n.copy"; fi
    if [ -e "$app/custodio" ] || [ -L "$app/custodio" ]; then printf 1 | obs "$n.copydir"; fi
    if [ -f "$st/flatpak-firefox" ]; then cp "$st/flatpak-firefox" "$OBS/$n.record"; fi
    local i=0 r
    for r in $ROOT1/a.default $ROOT2/b.default; do
        i=$((i + 1))
        if [ -d "$h/$r" ]; then timeout 60 runuser -u "$u" -- modutil -dbdir "sql:$h/$r" -list > "$OBS/$n.mods.$i" 2>&1 < /dev/null || true; fi
    done
    manifest "$h" | obs "$n.home"
    manifest "$st" | obs "$n.state"
}
act() { # NAME USER ACTION: a run as the account
    timeout 90 su -l "$2" -c "OBS=$OBS bash $here/flatpak-user.sh $1 $3" < /dev/null > /dev/null 2>&1 || true
    [ -f "$OBS/$1.rc" ] || fail "flatpak-user.sh left no result for $1"
}

# one account: enable, enable again, a stale copy and refresh, disable
reset $U1 std
snap orig $U1
act enable1 $U1 enable; snap enable1 $U1
act enable2 $U1 enable; snap enable2 $U1
printf 'stale' >> "$(getent passwd $U1 | cut -d: -f6)/.var/app/org.mozilla.firefox/custodio/libcustodio_pkcs11.so"
snap stale $U1
act refresh $U1 refresh; snap refresh $U1
act disable $U1 disable; snap disable $U1
# the override file did not exist before enable
reset $U1 created
snap crorig $U1
act crenable $U1 enable; snap crenable $U1
act crdisable $U1 disable; snap crdisable $U1
# disable without a record
reset $U1 std
act nrenable $U1 enable
rm -f "$(getent passwd $U1 | cut -d: -f6)/.local/state/custodio/flatpak-firefox"
snap nrpre $U1
act nrdisable $U1 disable; snap nrdisable $U1
# the key set to none by the person
reset $U1 none
snap noneorig $U1
act noneenable $U1 enable; snap noneenable $U1
# a second account: the app installed, no data directory
reset $U2 noapp
if [ -d "$APP/current/active" ]; then printf 1; else printf 0; fi | obs stage.system.ro
snap ro.before $U2
act ro $U2 refresh
snap ro.after $U2
# the app not installed
reset $U2 std
mv "$APP/current" "$APP/current.aside"
if [ -e "$APP/current/active" ]; then printf 1; else printf 0; fi | obs ab.system
snap ab.before $U2
act abenable $U2 enable
act abrefresh $U2 refresh
act abdisable $U2 disable
snap ab.after $U2
mv "$APP/current.aside" "$APP/current"

cleanup
manifest $FP | obs sys.after
[ "$(cat "$OBS/sys.before")" = "$(cat "$OBS/sys.after")" ] || fail "$FP is not back as before the staging"
if getent passwd "$U1" > /dev/null || getent passwd "$U2" > /dev/null; then fail "the accounts are still there"; fi
problems=''
for c in enable enable-idempotent key-none-refused refresh disable-restores absent-untouched; do
    out=$(python3 -I "$here/flatpak.py" "flatpak-$c" "$OBS") || problems="$problems
flatpak-$c: $out"
    [ -n "$out" ] || case_run "flatpak-$c"
done
if [ -n "$problems" ]; then
    for r in enable1 enable2 refresh disable noneenable nrdisable ro abenable; do echo "== $r: rc $(cat "$OBS/$r.rc")" >&2; head -n 8 "$OBS/$r.out" >&2; done
    fail "flatpak cases:$problems"
fi
echo "flatpak-run: passed"
