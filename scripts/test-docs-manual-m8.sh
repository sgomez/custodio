#!/usr/bin/env bash
# Test of sections 30 to 33 of docs/manual-acceptance.md (F223, the manual steps of M8 acceptance 7 and 8). It cuts the page at section 30 and runs
# every `console` block of section 30 (Fedora 44) and of section 31 (Bazzite) as written, each on a fresh fixture HOME, against the real
# `custodio-cli`, real `modutil` and the real built module (the user and mount namespace overlay of scripts/lib/docs-register-fixture.sh, as
# test-docs-install-flatpak.sh): a user Flatpak installation of org.mozilla.firefox, profiles with NSS databases under both roots of
# ~/.var/app/org.mozilla.firefox, and stand-ins first on PATH for `sudo` (runs the command), `dnf`, `rpm-ostree`, `systemctl` (they log; a reboot
# after the upgrade swaps in a new build of the module and then runs the ExecStart of the real data/systemd-user/custodio-refresh.service,
# the login) and `flatpak override --user --show` (prints the override file). The output of each command must equal what the page shows, and
# after each block its effect is checked: the files written before the first change, the override key after `enable` and gone after `disable`,
# the copy stale after the upgrade and renewed by the login, the package removed only after `disable`.
# Then the page's own final-checks (its `bash` block) run on the fixture left by section 31: clean (exit 0, four `clean:` lines), clean with an
# override that was there before, with files of its own in the app's directory, with a new profile that has only the NSS module, and dirty, one fixture per check (override changed,
# security devices changed, a new profile with another module, a Custodio file under ~/.var/app/org.mozilla.firefox, an override file left where there was none, a record left):
# the check of that dirt (its position on the page) must say NOT CLEAN, the other three clean, and the exit status 1.
# A person's, not run here: the list that this script prints at its end.
# Negative controls: broken copies of the page and a broken login unit must fail (run in parallel).
# Usage: scripts/test-docs-manual-m8.sh   (DOC overrides the page, UNIT the refresh unit; CHECK_ONLY=1 skips the controls)
# shellcheck disable=SC2016,SC2034,SC1091
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
DOC=${DOC:-docs/manual-acceptance.md}
UNIT=${UNIT:-data/systemd-user/custodio-refresh.service}
LIB=scripts/lib/docs_check.py
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"; jobs -p | xargs -r kill 2> /dev/null || true' EXIT
CLI=$ROOT/target/debug/custodio-cli
NAME=test-docs-manual-m8
fail=0
bad() { echo "$NAME: $*" >&2; fail=1; }
[ -s "$DOC" ] || { echo "$NAME: $DOC is missing or empty" >&2; exit 1; }
for tool in python3 unshare modutil; do
    command -v "$tool" > /dev/null 2>&1 || { echo "$NAME: $tool is not installed" >&2; exit 127; }
done
timeout 900 cargo build --quiet --locked -p custodio-cli -p custodio-pkcs11 || { echo "$NAME: cannot build custodio-cli and the module" >&2; exit 1; }
MODULE=$ROOT/target/debug/libcustodio_pkcs11.so
[ -f "$MODULE" ] || { echo "$NAME: $MODULE is missing" >&2; exit 1; }
. scripts/lib/docs-register-fixture.sh
reg_probe "$TMP/probe" || exit 1
UNIT=$(realpath "$UNIT")

# prepare PAGE DIR: sections 30 on in DIR/tree/docs/m8.md without the final-checks `bash` block (links resolve as in the real tree), that block in
# DIR/checks.sh, section 30 in DIR/s30.md and section 31 in DIR/s31.md.
prepare() {
    local page=$1 dir=$2 e
    mkdir -p "$dir/tree"
    for e in "$ROOT"/*; do [ "$(basename "$e")" = docs ] || ln -sfn "$e" "$dir/tree/$(basename "$e")"; done
    [ -d "$dir/tree/docs" ] || cp -rs "$ROOT/docs" "$dir/tree/docs"
    awk '/^## 30\. /{f=1} f' "$page" > "$dir/cut.md"
    grep -q '^## 30\. ' "$dir/cut.md" || { echo "the page has no section 30" >&2; return 1; }
    python3 -I -c '
import re, sys
t = open(sys.argv[1]).read()
blocks = [m for m in re.finditer(r"```bash\n(.*?)```\n", t, re.S) if "check() {" in m.group(1)]
if blocks:
    open(sys.argv[2], "w").write(blocks[0].group(1))
    t = t.replace(blocks[0].group(0), "")
open(sys.argv[3], "w").write(t)
def sec(n):
    m = re.search(r"^## %d\. .*?(?=^## %d\. |\Z)" % (n, n + 1), t, re.S | re.M)
    return m.group(0) if m else ""
open(sys.argv[4], "w").write(sec(30))
open(sys.argv[5], "w").write(sec(31))' "$dir/cut.md" "$dir/checks.sh" "$dir/tree/docs/m8.md" "$dir/s30.md" "$dir/s31.md"
    touch "$dir/checks.sh"
    [ -s "$dir/checks.sh" ] || { echo "the page has no bash block with the final checks from section 30 on" >&2; return 1; }
    [ -s "$dir/s30.md" ] && [ -s "$dir/s31.md" ] || { echo "the page lacks section 30 or 31" >&2; return 1; }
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
    printf '#!/bin/sh\necho "dnf $*" >> "$STUB_LOG"\n' > "$d/bin/dnf"
    cat > "$d/bin/rpm-ostree" << 'STUB'
#!/bin/sh
echo "rpm-ostree $*" >> "$STUB_LOG"
# the replacement is staged for the next boot, as rpm-ostree does
case $* in "uninstall custodio --install "*) : > "$CHECK_DIR/pending" ;; esac
STUB
    cat > "$d/bin/systemctl" << 'STUB'
#!/bin/sh
echo "systemctl $*" >> "$STUB_LOG"
[ "$*" = reboot ] || exit 0
copy=$HOME/.var/app/org.mozilla.firefox/custodio/libcustodio_pkcs11.so
if [ -f "$CHECK_DIR/pending" ]; then
    rm "$CHECK_DIR/pending"
    printf 'a newer build\n' >> /usr/lib/custodio/libcustodio_pkcs11.so
    echo upgraded >> "$CHECK_DIR/events"
fi
# the login: the command of the shipped unit, with /usr/bin/custodio standing for the binary under test
cmd=$(sed -n 's/^ExecStart=//p' "$UNIT")
case $cmd in /usr/bin/custodio\ *) ;; *) echo "the unit's ExecStart is not a custodio command: $cmd" >&2; exit 1 ;; esac
if [ -f "$copy" ] && ! cmp -s "$copy" /usr/lib/custodio/libcustodio_pkcs11.so; then echo stale >> "$CHECK_DIR/events"; fi
# shellcheck disable=SC2086
custodio ${cmd#/usr/bin/custodio } >> "$CHECK_DIR/login.out" 2>&1 || { echo "the login command failed" >&2; exit 1; }
STUB
    cat > "$d/bin/flatpak" << 'STUB'
#!/bin/sh
[ "$*" = "override --user --show org.mozilla.firefox" ] || { echo "flatpak stand-in: no such command: $*" >&2; exit 2; }
f=$HOME/.local/share/flatpak/overrides/org.mozilla.firefox
[ ! -f "$f" ] || cat "$f"
STUB
    chmod +x "$d"/bin/*
    ln -s "$CLI" "$d/bin/custodio"
}

# write_check FILE: the effect of each command of a block (DOCS_COMMANDS lists them, one per line); the words it records are the ones the caller wants.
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
prev=
while IFS= read -r cmd; do
    case $cmd in
        "flatpak override --user --show org.mozilla.firefox > override.before")
            [ -f override.before ] || { echo "no override.before" >&2; exit 1; }
            if [ -f "$override" ]; then cmp -s override.before "$override" || { echo "override.before is not the override" >&2; exit 1; }
            else [ ! -s override.before ] || { echo "override.before has text, there is no override" >&2; exit 1; }; fi
            echo recorded >> "$log" ;;
        "for f in "*)
            grep -q abcd1234 devices.before && grep -q efgh5678 devices.before && grep -q 'NSS Internal' devices.before || { echo "devices.before does not list the profiles' devices" >&2; exit 1; }
            ! grep -q "^$HOME" devices.before || { echo "devices.before names a profile by its full path" >&2; exit 1; }
            echo recorded-devices >> "$log" ;;
        "sudo dnf install ./custodio-"*.rpm) grep -qxF "dnf install ${cmd##* }" "$STUB_LOG" || { echo "no dnf install of the rpm" >&2; exit 1; }
            echo installed >> "$log" ;;
        "sudo rpm-ostree install ./custodio-"*.rpm) grep -qxF "rpm-ostree install ${cmd##* }" "$STUB_LOG" || { echo "no rpm-ostree install of the rpm" >&2; exit 1; }
            echo layered >> "$log" ;;
        "sudo rpm-ostree uninstall custodio --install ./custodio-"*.rpm)
            grep -qxF "rpm-ostree ${cmd#sudo rpm-ostree }" "$STUB_LOG" || { echo "no rpm-ostree replacement" >&2; exit 1; } ;;
        "sudo systemctl reboot") grep -qxF "systemctl reboot" "$STUB_LOG" || { echo "no reboot" >&2; exit 1; }
            case $prev in
                "sudo rpm-ostree install "*) grep -q '^rpm-ostree install' "$STUB_LOG" || { echo "reboot before the layering" >&2; exit 1; } ;;
                "sudo rpm-ostree uninstall custodio --install "*)
                    # the new deployment has a different module, the copy was stale until the login, and the login renewed it
                    grep -qx upgraded "$CHECK_DIR/events" 2> /dev/null || { echo "the reboot did not boot a new build" >&2; exit 1; }
                    grep -qx stale "$CHECK_DIR/events" 2> /dev/null || { echo "the copy was not stale at the login: the upgrade proves nothing" >&2; exit 1; }
                    cmp -s "$copy" /usr/lib/custodio/libcustodio_pkcs11.so || { echo "the copy was not renewed by the login" >&2; exit 1; }
                    for p in $profiles; do listed "$p" || { echo "$p lost the copy" >&2; exit 1; }; done
                    echo renewed >> "$log" ;;
            esac ;;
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
        *) echo "a command of the page that this test does not know: $cmd" >&2; exit 1 ;;
    esac
    prev=$cmd
done <<< "$DOCS_COMMANDS"
CHECK
    chmod +x "$1"
}

# run_section SECTION DIR WANT...: the console blocks of SECTION on a fresh fixture in DIR; every effect word in WANT must have been checked.
run_section() {
    local page=$1 d=$2 rc=0 want
    shift 2
    fixture "$d" || return 1
    write_check "$d/check.sh"
    HOME=$d/home PATH=$d/bin:$PATH STUB_LOG=$d/stub.log CHECK_DIR=$d UNIT=$UNIT XDG_STATE_HOME='' \
        DOCS_HOME_SHOWN=/home/ana DOCS_CHECK=$d/check.sh \
        timeout 300 unshare -rm sh -c '
            mount -t tmpfs tmpfs "$1/ov" && mkdir "$1/ov/up" "$1/ov/wk" &&
            mount -t overlay overlay -o "lowerdir=$1/stage:/usr/lib,upperdir=$1/ov/up,workdir=$1/ov/wk" /usr/lib &&
            exec unshare --user --map-user="$3" --map-group="$3" python3 -I "$4" run "$2" "$1/work"' \
        sh "$d" "$page" "$(reg_uid)" "$ROOT/$LIB" 2> "$d/run.err" > "$d/run.out" || rc=$?
    for want in "$@"; do
        grep -qx "$want" "$d/checked" 2> /dev/null || { echo "the effect '$want' was never checked: the page lacks the command" >&2; rc=1; }
    done
    sed -n 's/^/    /p' "$d/run.out" "$d/run.err" | tail -n 30 >&2
    return "$rc"
}

# final_run CHECKS HOMEDIR WORKDIR BIN OUT: the page's final checks on a home (outside the namespace: the checks need no module); the exit status is the checks'.
final_run() {
    local rc=0
    (cd "$3" && env -u XDG_STATE_HOME HOME="$2" PATH="$4:$PATH" bash "$1") > "$5" 2>&1 || rc=$?
    return "$rc"
}

# variant D MODE: a copy of the clean home and work directory of D (the state after the way back) with one thing changed; prints its directory.
variant() {
    local d=$1 mode=$2 v=$1/v-$2 app ov new
    mkdir -p "$v"
    cp -a "$d/home" "$d/work" "$v/"
    app=$v/home/.var/app/org.mozilla.firefox
    ov=$v/home/.local/share/flatpak/overrides/org.mozilla.firefox
    case $mode in
        clean) ;;
        beforeoverride) mkdir -p "$(dirname "$ov")"; printf '[Context]\nsockets=x11;\n' | tee "$ov" > "$v/work/override.before" ;;
        ownfiles) mkdir -p "$app/data" "$v/home/src/custodio"; : > "$app/data/notes.txt"; : > "$v/home/src/custodio/x" ;;
        override) mkdir -p "$(dirname "$ov")"; printf '[Context]\nsockets=x11;\n' > "$v/work/override.before"; printf '[Context]\nsockets=wayland;\n' > "$ov" ;;
        devices) modutil -dbdir "sql:$app/.mozilla/firefox/abcd1234.default-release" -add Other -libfile "$MODULE" -force < /dev/null > /dev/null 2>&1 || echo "modutil -add failed" >&2 ;;
        newprofile | newmodule)
            new=$app/.mozilla/firefox/ijkl9012.new
            mkdir -p "$new"
            modutil -create -dbdir "sql:$new" -force < /dev/null > /dev/null 2>&1 || echo "modutil -create failed" >&2
            [ "$mode" = newprofile ] || modutil -dbdir "sql:$new" -add Other -libfile "$MODULE" -force < /dev/null > /dev/null 2>&1 || echo "modutil -add failed" >&2 ;;
        appfile) mkdir -p "$app/data"; : > "$app/data/custodio.txt" ;;
        overridefile) mkdir -p "$(dirname "$ov")"; : > "$ov" ;;
        record) mkdir -p "$v/home/.local/state/custodio"; echo x > "$v/home/.local/state/custodio/flatpak-firefox" ;;
    esac
    echo "$v"
}
# the position of the check that must say NOT CLEAN, in the order of the page; 0 is none
declare -A WHICH=([clean]=0 [beforeoverride]=0 [ownfiles]=0 [newprofile]=0 [override]=1 [devices]=2 [newmodule]=2 [appfile]=3 [overridefile]=4 [record]=4)
judge() { # judge MODE OUTFILE RC
    local mode=$1 out=$2 rc=$3 want=${WHICH[$1]} n
    if [ "$want" = 0 ]; then
        [ "$rc" = 0 ] && [ "$(grep -c '^clean: ' "$out")" = 4 ] || { echo "the final checks are not clean on '$mode':" >&2; cat "$out" >&2; return 1; }
        return 0
    fi
    n=$(grep -c . "$out")
    [ "$rc" = 1 ] && [ "$n" = 4 ] && [ "$(grep -c '^NOT CLEAN: ' "$out")" = 1 ] && [ "$(sed -n "${want}p" "$out" | grep -c '^NOT CLEAN: ')" = 1 ] \
        || { echo "the final checks did not catch '$mode' (only check $want must say NOT CLEAN, exit 1):" >&2; cat "$out" >&2; return 1; }
}

# check_page PAGE DIR [full]: everything about one copy of the page; the status is non-zero when anything fails. `full` also runs the dirty variants.
check_page() {
    local page=$1 d=$2 full=${3:-} rc=0 pids=() mode v i
    mkdir -p "$d"
    prepare "$page" "$d" || return 1
    python3 -I "$LIB" links "$d/tree/docs/m8.md" || rc=1
    python3 -I "$LIB" kinds --only-console "$d/tree/docs/m8.md" || rc=1
    run_section "$d/s30.md" "$d/r30" recorded recorded-devices installed enabled > "$d/o30" 2>&1 &
    pids+=($!)
    run_section "$d/s31.md" "$d/r31" recorded recorded-devices layered enabled renewed removed uninstalled > "$d/o31" 2>&1 &
    pids+=($!)
    for i in 0 1; do wait "${pids[$i]}" || { rc=1; cat "$d/o3$i" >&2; }; done
    [ "$rc" = 0 ] || return 1
    for mode in clean beforeoverride ownfiles newprofile; do
        v=$(variant "$d/r31" "$mode")
        final_run "$d/checks.sh" "$v/home" "$v/work" "$d/r31/bin" "$v/out" && r=0 || r=$?
        judge "$mode" "$v/out" "$r" || rc=1
    done
    if [ -n "$full" ]; then
        for mode in override devices newmodule appfile overridefile record; do
            v=$(variant "$d/r31" "$mode")
            final_run "$d/checks.sh" "$v/home" "$v/work" "$d/r31/bin" "$v/out" && r=0 || r=$?
            judge "$mode" "$v/out" "$r" || rc=1
        done
    fi
    return "$rc"
}

check_page "$DOC" "$TMP/real" full || fail=1

if [ -z "${CHECK_ONLY:-}" ] && [ "$fail" = 0 ]; then
    pids=() names=()
    # control NAME COMMAND...: COMMAND reads the page on stdin and writes a broken copy; it must differ and the check of it must fail.
    control() {
        local name=$1 n=${#names[@]} copy
        shift 1
        copy=$TMP/copy$n.md
        "$@" < "$DOC" > "$copy"
        if cmp -s "$copy" "$DOC"; then bad "control '$name' did not change the page"; return; fi
        (check_page "$copy" "$TMP/ctl$n" > /dev/null 2>&1 && exit 1 || exit 0) &
        pids+=($!)
        names+=("$name")
    }
    # blocks_of PYTHON: PYTHON edits `t` (the page's text from section 30 on) and may use `blk(first_command)`, the console block that starts with it
    blocks_of() {
        python3 -I -c '
import re, sys
full = sys.stdin.read()
a = full.index("\n## 30. ")
head, t = full[:a], full[a:]
def blk(first):
    return re.search(r"```console[^\n]*\n\$ " + re.escape(first) + r"\n.*?```\n", t, re.S).group(0)
'"$1"'
sys.stdout.write(head + t)'
    }
    control "enable command altered" sed 's/^\$ custodio setup browsers enable$/$ custodio setup browsers enabel/'
    control "an output line of enable altered" sed 's/module copy: placed$/module copy: kept/'
    control "disable missing from the way back" blocks_of 't = t.replace(blk("custodio setup browsers disable"), "")'
    control "disable after the package removal" blocks_of 'd, u = blk("custodio setup browsers disable"), blk("sudo rpm-ostree uninstall custodio"); t = t.replace(d, "@D@").replace(u, "@U@").replace("@D@", u).replace("@U@", d)'
    control "a bash block where a console block is required" blocks_of 't = t.replace("```console\n$ sudo dnf install", "```bash\n$ sudo dnf install", 1)'
    control "a check deleted from the final checks" sed '/^check "no Custodio file under ~\/.var\/app\/org.mozilla.firefox" no_file_in_app$/d'
    control "a broken link" sed '$a [x](no-such-file.md)'
    # the login renewal broken: the shipped unit's command does nothing; the copy stays stale and the page's effect check must fail
    sed 's#^ExecStart=.*#ExecStart=/usr/bin/custodio --version#' "$UNIT" > "$TMP/broken.service"
    (UNIT=$TMP/broken.service check_page "$DOC" "$TMP/ctl-unit" > /dev/null 2>&1 && exit 1 || exit 0) &
    pids+=($!)
    names+=("login renewal broken (the unit's command renews nothing)")
    for i in "${!pids[@]}"; do
        if wait "${pids[$i]}"; then echo "control ok: ${names[$i]}"; else bad "control '${names[$i]}' passed on a broken page"; fi
    done
fi
echo "a person's: the certificate import, the real site and its dialogs, the denial of one dialog, doctor, the reboots, the real journal entry and its pid, a really newer package, the review of section 32"
if [ "$fail" != 0 ]; then echo "$NAME: FAILED" >&2; exit 1; fi
echo "$NAME: ok"
