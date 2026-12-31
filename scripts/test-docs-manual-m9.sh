#!/usr/bin/env bash
# Test of sections 34 to 38 of docs/manual-acceptance.md (F244, the manual steps of M9 acceptance 14 to 17). It cuts the page at section 34 and
# runs every `console` block of sections 34 (GNOME on Fedora 44), 35 (KDE Plasma on Bazzite) and 36 (the `15s` policy) as written, each section on
# a fresh fixture: the real `custodio-cli` and the test server of test-docs-api.sh on a private bus with a polkit stand-in that approves, a HOME
# of its own, and stand-ins first on PATH for `sudo` (runs the command), `dnf`, `rpm-ostree`, `systemctl` (they log), `busctl` (the real one,
# with `--system` turned into the private bus), `id` and `journalctl` (the fixture journal of scripts/test-docs-m9.sh, built from the code).
# The output of each command must equal what the page shows, and after each block its effect is checked by this script, not by the page:
#  - the packages are installed and the reboot asked (the stand-in logs), the key is listed after the import, `confirm` changes the policy;
#  - the signatures. ECDSA signatures change on every run, so their bytes are never compared with the page (the page prints only the fixed
#    part of the reply, `cut -d' ' -f1,2`); the proof is `openssl`: the public key is derived here from the .p12, the messages are the
#    script's own ("one", "two", "three": a hash the page changes does not verify against them), and the signature of `Sign` and the
#    three of `SignBatch` must verify, and must not verify for another message;
#  - the counting commands of 36 are compared with the count this script makes from the fixture journal's own entries.
# Every section from 34 to 36 must have a console block (a section without one proves nothing); section 37 is a document review with none.
# The `gdbus` variant is a `text` block (gdbus is not installed in the dev container): checked with `bash -n` and by the page's links only.
# A person's, not run here: the list that this script prints at its end.
# Negative controls: broken copies of the page must differ from it and fail (run in parallel).
# Usage: scripts/test-docs-manual-m9.sh   (DOC overrides the page; CHECK_ONLY=1 skips the controls)
# shellcheck disable=SC2016,SC2034,SC1091
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
DOC=${DOC:-docs/manual-acceptance.md}
LIB=scripts/lib/docs_check.py
M9LIB=scripts/lib/docs_m9.py
TMP=$(mktemp -d)
trap '[ -n "${KEEP:-}" ] || rm -rf "$TMP"; jobs -p | xargs -r kill 2> /dev/null || true' EXIT
CLI=$ROOT/target/debug/custodio-cli
SERVER=${DOCS_API_SERVER:-$ROOT/target/debug/examples/docs_api_server}
NAME=test-docs-manual-m9
fail=0
bad() { echo "$NAME: $*" >&2; fail=1; }
[ -s "$DOC" ] || { echo "$NAME: $DOC is missing or empty" >&2; exit 1; }
for tool in python3 busctl openssl dbus-daemon; do
    command -v "$tool" > /dev/null 2>&1 || { echo "$NAME: $tool is not installed" >&2; exit 127; }
done
timeout 900 cargo build --quiet --locked -p custodio-cli || { echo "$NAME: cannot build custodio-cli" >&2; exit 1; }
timeout 900 cargo build --quiet --locked -p custodio-it --example docs_api_server || { echo "$NAME: cannot build the test server" >&2; exit 1; }
P12=$ROOT/crates/custodiod/tests/fixtures/p256.p12
PASSWORD=test-password

# prepare PAGE DIR: sections 34 on in DIR/tree/docs/m9.md (links resolve as in the real tree) and each section in DIR/sNN.md.
prepare() {
    local page=$1 dir=$2 e
    mkdir -p "$dir/tree"
    for e in "$ROOT"/*; do [ "$(basename "$e")" = docs ] || ln -sfn "$e" "$dir/tree/$(basename "$e")"; done
    [ -d "$dir/tree/docs" ] || cp -rs "$ROOT/docs" "$dir/tree/docs"
    awk '/^## 34\. /{f=1} f' "$page" > "$dir/cut.md"
    grep -q '^## 34\. ' "$dir/cut.md" || { echo "the page has no section 34" >&2; return 1; }
    cp "$dir/cut.md" "$dir/tree/docs/m9.md"
    python3 -I -c '
import re, sys
t = open(sys.argv[1]).read()
for n in (34, 35, 36, 37, 38):
    m = re.search(r"^## %d\. .*?(?=^## %d\. |\Z)" % (n, n + 1), t, re.S | re.M)
    open("%s/s%d.md" % (sys.argv[2], n), "w").write(m.group(0) if m else "")' "$dir/cut.md" "$dir"
    local n
    for n in 34 35 36 37 38; do [ -s "$dir/s$n.md" ] || { echo "the page lacks section $n" >&2; return 1; }; done
    for n in 34 35 36; do
        grep -q '^```console' "$dir/s$n.md" || { echo "section $n has no console block: nothing in it is run" >&2; return 1; }
    done
}

# stand_ins DIR: bin/ with the stand-ins and the fixture journal.
stand_ins() {
    local d=$1
    mkdir -p "$d/bin"
    python3 -I "$M9LIB" fixture "$d"
    printf '#!/bin/sh\nexec python3 -I %s/scripts/lib/docs_m9_journalctl.py "$@"\n' "$ROOT" > "$d/bin/journalctl"
    printf '#!/bin/sh\n[ "$*" = "-u custodio" ] && echo 990 && exit 0\nexec /usr/bin/id "$@"\n' > "$d/bin/id"
    printf '#!/bin/sh\nexec "$@"\n' > "$d/bin/sudo"
    printf '#!/bin/sh\necho "dnf $*" >> "$STUB_LOG"\n' > "$d/bin/dnf"
    printf '#!/bin/sh\necho "rpm-ostree $*" >> "$STUB_LOG"\n' > "$d/bin/rpm-ostree"
    printf '#!/bin/sh\necho "systemctl $*" >> "$STUB_LOG"\n' > "$d/bin/systemctl"
    # the page says `busctl --system`; the service of the test is on the private bus
    printf '#!/bin/sh\nif [ "${1:-}" = --system ]; then shift; exec %s --address="$ADDRESS" "$@"; fi\nexec %s "$@"\n' "$(command -v busctl)" "$(command -v busctl)" > "$d/bin/busctl"
    ln -sf "$CLI" "$d/bin/custodio"
    chmod +x "$d"/bin/*
}

# write_check FILE: the effect of each command of a block (DOCS_COMMANDS lists them, one per line).
write_check() {
    cat > "$1" << 'CHECK'
#!/bin/bash
set -u
log=$CHECK_DIR/checked
# the signature must verify for the script's own message and for no other
verifies() { openssl dgst -sha256 -verify pub.pem -signature "$1" "$2" > /dev/null 2>&1; }
good() { # good SIGNATURE-FILE MESSAGE-TEXT
    printf '%s' "$2" > "$CHECK_DIR/msg"
    [ -s "$1" ] || { echo "no signature file $1" >&2; return 1; }
    verifies "$1" "$CHECK_DIR/msg" || { echo "$1 does not verify for '$2'" >&2; return 1; }
    printf 'not %s' "$2" > "$CHECK_DIR/msg"
    ! verifies "$1" "$CHECK_DIR/msg" || { echo "$1 verifies for another message: the check proves nothing" >&2; return 1; }
}
ext=der # an ECDSA signature is read by openssl as DER; an RSA one is the raw signature (see the page)
[ "${DOCS_FOR:-}" = rsa ] && ext=sig
listed() { custodio list 2> /dev/null | grep -E "$1"; }
while IFS= read -r cmd; do
    case $cmd in
        "sudo dnf install ./custodio-"*.rpm) grep -qxF "dnf install ${cmd##* }" "$STUB_LOG" || { echo "no dnf install of the rpm" >&2; exit 1; }
            echo installed >> "$log" ;;
        "sudo rpm-ostree install ./custodio-"*.rpm) grep -qxF "rpm-ostree install ${cmd##* }" "$STUB_LOG" || { echo "no rpm-ostree install" >&2; exit 1; }
            echo layered >> "$log" ;;
        "sudo systemctl reboot") grep -qxF "systemctl reboot" "$STUB_LOG" || { echo "no reboot" >&2; exit 1; }
            echo rebooted >> "$log" ;;
        "custodio import --id ana ana.p12") listed '^ana ' > /dev/null || { echo "the key is not listed after the import" >&2; exit 1; }
            echo imported >> "$log" ;;
        "busctl --system call "*" ListKeys |"*)
            # the public key is the one of the .p12, derived here
            openssl pkcs12 -in "$P12" -passin "pass:$PASSWORD" -clcerts -nokeys 2> /dev/null | openssl x509 -pubkey -noout > "$CHECK_DIR/pub.expected" 2> /dev/null
            [ -s "$CHECK_DIR/pub.expected" ] && cmp -s pub.pem "$CHECK_DIR/pub.expected" || { echo "pub.pem is not the key of the .p12" >&2; exit 1; }
            echo pubkey >> "$log" ;;
        "sig=\$(busctl "*" Sign suuuay "*) good "sign.$ext" one || exit 1; echo signed >> "$log" ;;
        "reply=\$(busctl "*" SignBatch "*) good "sig1.$ext" one && good "sig2.$ext" two && good "sig3.$ext" three || exit 1; echo batch-signed >> "$log" ;;
        "custodio confirm ana 15s") listed '^ana .* 15s ' > /dev/null || { echo "the key is not on 15s" >&2; exit 1; }
            echo policy-15s >> "$log" ;;
        "custodio confirm ana always") listed '^ana .* always ' > /dev/null || { echo "the key is not on always" >&2; exit 1; }
            echo policy-always >> "$log" ;;
        "journalctl "*)
            # what the query must return is counted from the entries of the fixture, not by the stand-in's matching
            want=$(python3 -I -c '
import json, sys
j = json.load(open(sys.argv[1]))["journal"]
rem = "CUSTODIO_REMEMBERED=yes" in sys.argv[2]
print(sum(1 for e in j if e["_UID"] == "990" and e.get("CUSTODIO_OPERATION") == "sign" and (not rem or e.get("CUSTODIO_REMEMBERED") == "yes")))' "$FIXTURE" "$cmd")
            got=$(bash -c "$cmd" 2> /dev/null) || { echo "the query failed" >&2; exit 1; }
            [ "$got" = "$want" ] || { echo "the query prints $got, the fixture has $want entries" >&2; exit 1; }
            echo counted >> "$log" ;;
        *) ;; # plumbing (openssl, od, shell variables): what it makes is checked at the command that uses it
    esac
done <<< "$DOCS_COMMANDS"
CHECK
    chmod +x "$1"
}

# run_section SECTION DIR PREIMPORT KIND WANT...: the console blocks of SECTION (those `for=KIND` and those with no `for`) on a fresh fixture in DIR, whose key `ana` is of KIND (ec: p256.p12, rsa: rsa2048.p12); every effect word in WANT must have been checked.
run_section() {
    local page=$1 d=$2 pre=$3 kind=$4 rc=0 want bus_pid='' srv_pid=''
    shift 4
    mkdir -p "$d/home" "$d/state" "$d/ctl" "$d/work"
    chmod 700 "$d/state"
    stand_ins "$d"
    write_check "$d/check.sh"
    cat > "$d/bus.conf" << CONF
<busconfig>
  <type>session</type>
  <listen>unix:path=$d/bus.sock</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>
CONF
    dbus-daemon --config-file="$d/bus.conf" --nofork --print-address=3 3> "$d/address" > /dev/null 2>&1 &
    bus_pid=$!
    timeout 20 sh -c 'until [ -s "$1" ]; do sleep 0.1; done' _ "$d/address" || { echo "the private bus did not start" >&2; kill "$bus_pid"; return 1; }
    echo approve > "$d/ctl/mode"
    : > "$d/server.out"
    "$SERVER" "$(head -n 1 "$d/address")" "$d/state" "$d/ctl" > "$d/server.out" &
    srv_pid=$!
    timeout 20 sh -c 'until grep -q ready "$1"; do sleep 0.1; done' _ "$d/server.out" || { echo "the test server did not start" >&2; kill "$bus_pid" "$srv_pid"; return 1; }
    P12=$ROOT/crates/custodiod/tests/fixtures/p256.p12
    [ "$kind" = rsa ] && P12=$ROOT/crates/custodiod/tests/fixtures/rsa2048.p12
    cp "$P12" "$d/work/ana.p12"
    local env=(HOME="$d/home" PATH="$d/bin:$PATH" STUB_LOG="$d/stub.log" CHECK_DIR="$d" FIXTURE="$d/fixture.json" ADDRESS="$(head -n 1 "$d/address")"
        DBUS_SYSTEM_BUS_ADDRESS="$(head -n 1 "$d/address")" P12="$P12" PASSWORD="$PASSWORD" DOCS_PASSWORD="$PASSWORD" DOCS_ANSWER=yes DOCS_CHECK="$d/check.sh"
        DOCS_HOME_SHOWN=/home/ana DOCS_FOR="$kind")
    if [ "$pre" = import ]; then
        # the key a later section starts from (the page's own import is section 34's)
        (cd "$d/work" && env "${env[@]}" DOCS_CHECK='' DOCS_FOR=ec python3 -I "$ROOT/$LIB" run "$ROOT/scripts/lib/docs_m9_import.md" "$d/work") > "$d/pre.out" 2>&1 || { sed 's/^/    /' "$d/pre.out" >&2; rc=1; }
    fi
    env "${env[@]}" timeout 300 python3 -I "$ROOT/$LIB" run "$page" "$d/work" > "$d/run.out" 2> "$d/run.err" || rc=$?
    for want in "$@"; do
        grep -qx "$want" "$d/checked" 2> /dev/null || { echo "the effect '$want' was never checked: the page lacks the command" >&2; rc=1; }
    done
    sed -n 's/^/    /p' "$d/run.out" "$d/run.err" | tail -n 30 >&2
    kill "$srv_pid" "$bus_pid" 2> /dev/null || true
    wait "$srv_pid" "$bus_pid" 2> /dev/null || true
    return "$rc"
}

# check_page PAGE DIR: everything about one copy of the page; the status is non-zero when anything fails.
check_page() {
    local page=$1 d=$2 rc=0 pids=() i b
    mkdir -p "$d"
    prepare "$page" "$d" || return 1
    python3 -I "$LIB" links "$d/tree/docs/m9.md" || rc=1
    python3 -I "$LIB" kinds --only-console "$d/tree/docs/m9.md" || rc=1
    # the gdbus variant: a text block, never run, so its syntax is checked
    python3 -I -c '
import re, subprocess, sys
t = open(sys.argv[1]).read()
found = [m.group(1) for m in re.finditer(r"```text\n(gdbus .*?)```", t, re.S)]
if not found:
    sys.exit("section 34 has no `gdbus` text block")
for i, b in enumerate(found):
    if subprocess.run(["bash", "-n"], input=b, text=True, capture_output=True).returncode:
        sys.exit("a gdbus block of section 34 is not valid shell: " + b[:60])' "$d/s34.md" || rc=1
    # section 34 and 35 once for an ECDSA key and once for the RSA key of badssl.com (the blocks `for=ec` and `for=rsa`)
    local runs=(34_ec 34_rsa 35_ec 35_rsa 36_ec) r
    for r in "${runs[@]}"; do
        case $r in
            34_*) run_section "$d/s34.md" "$d/r$r" no "${r#*_}" installed imported pubkey signed batch-signed > "$d/o$r" 2>&1 & ;;
            35_*) run_section "$d/s35.md" "$d/r$r" no "${r#*_}" layered rebooted imported > "$d/o$r" 2>&1 & ;;
            36_*) run_section "$d/s36.md" "$d/r$r" import "${r#*_}" policy-15s counted policy-always > "$d/o$r" 2>&1 & ;;
        esac
        pids+=($!)
    done
    for i in "${!pids[@]}"; do wait "${pids[$i]}" || { rc=1; cat "$d/o${runs[$i]}" >&2; }; done
    return "$rc"
}

check_page "$DOC" "$TMP/real" || fail=1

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
    # blocks_of PYTHON: PYTHON edits `t` (the page's text from section 34 on) and may use `blk(first_command)`, the console block that starts with it
    blocks_of() {
        python3 -I -c '
import re, sys
full = sys.stdin.read()
a = full.index("\n## 34. ")
head, t = full[:a], full[a:]
def blk(first):
    return re.search(r"```console[^\n]*\n\$ " + re.escape(first) + r"\n.*?```\n", t, re.S).group(0)
'"$1"'
sys.stdout.write(head + t)'
    }
    control "a busctl command altered (wrong method)" sed '0,/ SignBatch suuuaays ana/s// SignBatsh suuuaays ana/'
    control "an output line altered" sed '0,/^aay 3$/s//aay 4/'
    control "the confirm always block removed from 36" blocks_of 't = t.replace(blk("custodio confirm ana always"), "")'
    control "the counting filter changed to a value the code cannot emit" sed 's/CUSTODIO_REMEMBERED=yes/CUSTODIO_REMEMBERED=no/'
    control "a count altered" sed '0,/^2$/s//3/'
    control "a hash changed in the batch (the signature does not verify for the input)" sed "s/^\\\$ printf 'two' > two.bin; /\$ printf 'twp' > two.bin; /"
    control "the RSA data without the DigestInfo prefix" sed 's/ana 1 0 0 51 \$prefix \$digest/ana 1 0 0 32 $digest/'
    control "a bash block where a console block is required" blocks_of 't = t.replace("```console\n$ sudo dnf install", "```bash\n$ sudo dnf install", 1)'
    control "a gdbus block that is not valid shell" sed "0,/^gdbus call --system/s//gdbus call --system '/"
    control "every console block of section 36 removed" blocks_of 'a = t.index("\n## 36. "); b = t.index("\n## 37. "); t = t[:a] + re.sub(r"```console.*?```\n", "", t[a:b], flags=re.S) + t[b:]'
    control "a broken link" sed '$a [x](no-such-file.md)'
    for i in "${!pids[@]}"; do
        if wait "${pids[$i]}"; then echo "control ok: ${names[$i]}"; else bad "control '${names[$i]}' passed on a broken page"; fi
    done
fi
echo "a person's: the certificate and the import dialog, Firefox and client.badssl.com (native on Fedora, the Flatpak on Bazzite), each polkit dialog and what it names (program, app-id, key, count 3, the title), one dialog on a load within 15 s and another on a reload after 15 s, every signature asking again after confirm always, the number of dialogs against the number of journal entries, the real journal, the versions, the gdbus variant, the document review of section 37, the filled form of section 38"
if [ "$fail" != 0 ]; then echo "$NAME: FAILED" >&2; exit 1; fi
echo "$NAME: ok"
