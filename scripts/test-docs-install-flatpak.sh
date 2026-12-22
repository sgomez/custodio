#!/usr/bin/env bash
# Test of the Bazzite section of docs/install.md, "Bazzite with the Flathub Firefox" (F222). It runs every `console` block of that
# section as written, in order, against the real `custodio-cli` on a fixture HOME: a user Flatpak installation of
# org.mozilla.firefox (the command finds it by paths, without `flatpak`), profiles with real NSS databases under both profile roots
# of ~/.var/app/org.mozilla.firefox, the real built module at /usr/lib/custodio (the user and mount namespace overlay of F186), and
# stand-ins for `sudo`, `rpm-ostree` and `systemctl` first on PATH (they log their arguments; nothing reboots). The output of each
# command must equal what the page shows. After each block the effect is checked: layering and reboot, the override key, the copy and
# the profile entries after `enable`, their absence after `disable`, and `disable` before the package removal.
# The section holds only `console` blocks (they carry `for=flatpak`, so the other document tests skip them). Links resolve.
# Negative controls: broken copies of the page must fail. Prose is a person's (acceptance 20).
# Usage: scripts/test-docs-install-flatpak.sh   (DOC overrides the page; CHECK_ONLY=1 skips the controls)
# shellcheck disable=SC2016,SC2034,SC1091
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
DOC=${DOC:-docs/install.md}
LIB=scripts/lib/docs_check.py
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
CLI=$ROOT/target/debug/custodio-cli
NAME=test-docs-install-flatpak
HEADING='### Bazzite with the Flathub Firefox'
fail=0
bad() { echo "$NAME: $*" >&2; fail=1; }
for tool in python3 unshare modutil; do
    command -v "$tool" > /dev/null 2>&1 || { echo "$NAME: $tool is not installed" >&2; exit 127; }
done
timeout 900 cargo build --quiet --locked -p custodio-cli -p custodio-pkcs11 || { echo "$NAME: cannot build custodio-cli and the module" >&2; exit 1; }
MODULE=$ROOT/target/debug/libcustodio_pkcs11.so
[ -f "$MODULE" ] || { echo "$NAME: $MODULE is missing" >&2; exit 1; }
. scripts/lib/docs-register-fixture.sh
reg_probe "$TMP/probe" || exit 1

# section DOC: the lines of the Bazzite section, up to the next heading of its level or above.
section() {
    python3 -I -c '
import sys
out, on, fence = [], False, False
for line in open(sys.argv[1], encoding="utf-8").read().split("\n"):
    if line.startswith("```"):
        fence = not fence
    if not fence and line.startswith("#"):
        if on:
            break
        on = line.strip() == sys.argv[2]
    if on:
        out.append(line)
print("\n".join(out))' "$1" "$HEADING"
}

# fixture DIR: a HOME with the user Flatpak installation and two profiles with NSS databases; stand-ins; the staged module.
fixture() {
    local d=$1 a p
    a=$d/home/.var/app/org.mozilla.firefox
    mkdir -p "$d/ov" "$d/work" "$d/stage/custodio" "$d/bin" "$d/home/.local/share/flatpak/app/org.mozilla.firefox/x86_64/stable/abc123"
    ln -s x86_64/stable "$d/home/.local/share/flatpak/app/org.mozilla.firefox/current"
    ln -s abc123 "$d/home/.local/share/flatpak/app/org.mozilla.firefox/x86_64/stable/active"
    cp "$MODULE" "$d/stage/custodio/libcustodio_pkcs11.so"
    for p in ".mozilla/firefox:abcd1234.default-release" "config/mozilla/firefox:efgh5678.default"; do
        mkdir -p "$a/${p%%:*}/${p##*:}"
        printf '[General]\nVersion=2\n\n[Profile0]\nName=default\nIsRelative=1\nPath=%s\nDefault=1\n' "${p##*:}" > "$a/${p%%:*}/profiles.ini"
        modutil -create -dbdir "sql:$a/${p%%:*}/${p##*:}" -force < /dev/null > /dev/null 2>&1 || { echo "modutil -create failed" >&2; return 1; }
    done
    printf '#!/bin/sh\nexec "$@"\n' > "$d/bin/sudo"
    for p in rpm-ostree systemctl; do
        printf '#!/bin/sh\necho "%s $*" >> "$STUB_LOG"\n' "$p" > "$d/bin/$p"
    done
    chmod +x "$d"/bin/*
    ln -s "$CLI" "$d/bin/custodio"
}

# the effect of each command of a block (DOCS_COMMANDS lists them); the words it records are the ones the caller wants
write_check() {
    cat > "$1" << 'CHECK'
#!/bin/bash
set -u
log=$CHECK_DIR/checked
app=$HOME/.var/app/org.mozilla.firefox
copy=$app/custodio/libcustodio_pkcs11.so
override=$HOME/.local/share/flatpak/overrides/org.mozilla.firefox
profiles="$app/.mozilla/firefox/abcd1234.default-release $app/config/mozilla/firefox/efgh5678.default"
listed() { modutil -dbdir "sql:$1" -list < /dev/null 2> /dev/null | grep -q "library name: $copy"; }
anylisted() { modutil -dbdir "sql:$1" -list < /dev/null 2> /dev/null | grep -qi "custodio"; }
while IFS= read -r cmd; do
    case $cmd in
        "sudo rpm-ostree install ./custodio-"*.rpm) grep -qxF "rpm-ostree install ${cmd##* }" "$STUB_LOG" || { echo "no rpm-ostree install of the rpm" >&2; exit 1; } ;;
        "sudo systemctl reboot") grep -qxF "systemctl reboot" "$STUB_LOG" || { echo "no reboot" >&2; exit 1; }
            grep -q '^rpm-ostree install' "$STUB_LOG" || { echo "reboot before the layering" >&2; exit 1; }
            echo layered >> "$log" ;;
        "custodio setup browsers enable")
            grep -qxF "com.rfirma.Custodio1=talk" "$override" || { echo "the override lacks the key" >&2; exit 1; }
            cmp -s "$copy" /usr/lib/custodio/libcustodio_pkcs11.so || { echo "the copy is not the module" >&2; exit 1; }
            for p in $profiles; do listed "$p" || { echo "$p does not list the copy" >&2; exit 1; }; done
            echo enabled >> "$log" ;;
        "custodio setup browsers disable")
            [ ! -e "$override" ] || { echo "the override file is still there" >&2; exit 1; }
            [ ! -e "$app/custodio" ] || { echo "the copy or its directory is still there" >&2; exit 1; }
            for p in $profiles; do ! anylisted "$p" || { echo "$p still lists the module" >&2; exit 1; }; done
            echo removed >> "$log" ;;
        "sudo rpm-ostree uninstall custodio")
            grep -qxF "rpm-ostree uninstall custodio" "$STUB_LOG" || { echo "no rpm-ostree uninstall" >&2; exit 1; }
            grep -qx removed "$log" 2> /dev/null || { echo "the package is removed before disable" >&2; exit 1; }
            echo uninstalled >> "$log" ;;
        *) echo "a command of the section that this test does not know: $cmd" >&2; exit 1 ;;
    esac
done <<< "$DOCS_COMMANDS"
CHECK
    chmod +x "$1"
}

# run_section PAGE DIR: the console blocks of the section on a fresh fixture; every effect word must have been checked.
run_section() {
    local page=$1 d=$2 rc=0 want
    fixture "$d" || return 1
    write_check "$d/check.sh"
    HOME=$d/home PATH=$d/bin:$PATH STUB_LOG=$d/stub.log CHECK_DIR=$d XDG_STATE_HOME='' \
        DOCS_HOME_SHOWN=/home/ana DOCS_FOR=flatpak DOCS_CHECK=$d/check.sh \
        timeout 300 unshare -rm sh -c '
            mount -t tmpfs tmpfs "$1/ov" && mkdir "$1/ov/up" "$1/ov/wk" &&
            mount -t overlay overlay -o "lowerdir=$1/stage:/usr/lib,upperdir=$1/ov/up,workdir=$1/ov/wk" /usr/lib &&
            exec unshare --user --map-user="$3" --map-group="$3" python3 -I "$4" run "$2" "$1/work"' \
        sh "$d" "$page" "$(reg_uid)" "$ROOT/$LIB" 2> "$d/run.err" > "$d/run.out" || rc=$?
    for want in layered enabled removed uninstalled; do
        grep -qx "$want" "$d/checked" 2> /dev/null || { echo "the effect '$want' was never checked: the section lacks the command" >&2; rc=1; }
    done
    sed -n 's/^/    /p' "$d/run.out" "$d/run.err" | tail -n 30 >&2
    return "$rc"
}

# check_doc DOC DIR: everything about one copy of the page; the status is non-zero when anything fails.
check_doc() {
    local doc=$1 d=$2 rc=0
    mkdir -p "$d"
    [ -s "$doc" ] || { echo "$doc is missing or empty" >&2; return 1; }
    python3 -I "$LIB" links "$doc" || rc=1
    section "$doc" > "$d/section.md"
    [ -s "$d/section.md" ] || { echo "$doc has no section '$HEADING'" >&2; return 1; }
    python3 -I "$LIB" kinds --only-console "$d/section.md" || rc=1
    run_section "$d/section.md" "$d/run" || rc=1
    return "$rc"
}

check_doc "$DOC" "$TMP/real" || fail=1

if [ -z "${CHECK_ONLY:-}" ] && [ "$fail" = 0 ]; then
    pids=() names=()
    # control NAME COMMAND...: COMMAND reads the page on stdin and writes a broken copy; it must differ and must fail.
    control() {
        local name=$1 n=${#names[@]} copy
        shift 1
        copy=$TMP/copy$n.md
        "$@" < "$DOC" > "$copy"
        if cmp -s "$copy" "$DOC"; then bad "control '$name' did not change the page"; return; fi
        (check_doc "$copy" "$TMP/ctl$n" > /dev/null 2>&1 && exit 1 || exit 0) &
        pids+=($!)
        names+=("$name")
    }
    # in_section SED...: the sed commands apply to the lines of the Bazzite section only
    in_section() { sed "/^$HEADING\$/,/^##/ { $1 }"; }
    # blocks_of PYTHON: PYTHON edits `sec` (the section's text) and may use `blk(first_command)`, the console block that starts with it
    blocks_of() {
        python3 -I -c '
import re, sys
t, h = sys.stdin.read(), sys.argv[1]
a = t.index(h)
m = re.search(r"\n##", t[a + len(h):])
b = a + len(h) + m.start() if m else len(t)
sec = t[a:b]
def blk(first):
    return re.search(r"```console[^\n]*\n\$ " + re.escape(first) + r"\n.*?```\n", sec, re.S).group(0)
'"$1"'
sys.stdout.write(t[:a] + sec + t[b:])' "$HEADING"
    }
    control "enable command altered" in_section 's/^\$ custodio setup browsers enable$/$ custodio setup browsers enabel/'
    control "an output line of enable altered" in_section 's/module copy: placed$/module copy: kept/'
    control "disable replaced by refresh" in_section 's/^\$ custodio setup browsers disable$/$ custodio setup browsers refresh/'
    control "the rpm-ostree install command removed" in_section '/^\$ sudo rpm-ostree install /d'
    control "the enable block removed" blocks_of 'sec = sec.replace(blk("custodio setup browsers enable"), "")'
    control "disable after the package removal" blocks_of 'd, u = blk("custodio setup browsers disable"), blk("sudo rpm-ostree uninstall custodio"); sec = sec.replace(d, "@D@").replace(u, "@U@").replace("@D@", u).replace("@U@", d)'
    control "a broken link" sed '$a [x](no-such-file.md)'
    for i in "${!pids[@]}"; do
        if wait "${pids[$i]}"; then echo "control ok: ${names[$i]}"; else bad "control '${names[$i]}' passed on a broken page"; fi
    done
fi
if [ "$fail" != 0 ]; then echo "$NAME: FAILED" >&2; exit 1; fi
echo "$NAME: ok"
