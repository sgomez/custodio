#!/usr/bin/env bash
# Test of the M9 sections of docs/threat-model.md and docs/audit.md (F243). It runs what those sections show and checks the
# names and numbers they state against the code. Prose is a person's check (SPEC acceptance 17); nothing here reads a page's
# wording, headings or citations except the headings that name the sections to run (scripts/lib/docs_m9.py).
#  - every `journalctl` query of the new sections runs against a stand-in journalctl serving a fixture journal built from the
#    constants of crates/custodiod/src/audit*: the stand-in rejects any NAME=value the code cannot emit, and each query must
#    return exactly the entries the script expects (the fixture holds entries each query must not return);
#  - every `custodio` command of the new sections runs with the real custodio-cli against the test server of test-docs-api.sh,
#    and the effect is checked: the key's policy in `custodio list` afterwards;
#  - the operations, fields, outcomes and MESSAGE_IDs of the audit page equal the code's, the id table equals the catalog;
#  - the numbers (15 seconds, 6 signatures, the batch maximum) next to their anchor term equal the constants.
# Negative controls: a broken copy of a page per rule must fail, and must differ from the real page. They run at once and each
# one's own exit status is checked.
# Usage: scripts/test-docs-m9.sh   (CHECK_ONLY=1 skips the controls)
# The single-quoted sed expressions hold literal backticks of the markdown, which must not expand.
# shellcheck disable=SC2016
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
LIB=scripts/lib/docs_m9.py
CHECK=scripts/lib/docs_check.py
THREAT=docs/threat-model.md
AUDIT=docs/audit.md
README=README.md
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
fail=0
bad() { echo "test-docs-m9: $*" >&2; fail=1; }

CLI=$ROOT/target/debug/custodio-cli
SERVER=${DOCS_API_SERVER:-$ROOT/target/debug/examples/docs_api_server}
timeout 900 cargo build --quiet --locked -p custodio-cli || { echo "test-docs-m9: cannot build custodio-cli" >&2; exit 1; }
timeout 900 cargo build --quiet --locked -p custodio-it --example docs_api_server || { echo "test-docs-m9: cannot build the test server" >&2; exit 1; }

# stand_ins DIR: the fixture journal, the expectations, the stand-in journalctl and id (the service's uid is 990 here).
stand_ins() {
    mkdir -p "$1/bin"
    python3 -I "$LIB" fixture "$1"
    printf '#!/bin/sh\nexec python3 -I %s/scripts/lib/docs_m9_journalctl.py "$@"\n' "$ROOT" > "$1/bin/journalctl"
    printf '#!/bin/sh\n[ "$*" = "-u custodio" ] && echo 990 && exit 0\nexec /usr/bin/id "$@"\n' > "$1/bin/id"
    chmod +x "$1/bin/journalctl" "$1/bin/id"
    ln -sf "$CLI" "$1/bin/custodio"
}

# run_all DIR THREAT AUDIT README: every check on those pages; prints what failed on stderr, returns non-zero if any did.
run_all() {
    local d=$1 threat=$2 audit=$3 readme=$4 rc=0 bus_pid='' srv_pid='' n=0 cmd
    mkdir -p "$d/state" "$d/ctl" "$d/work"
    chmod 700 "$d/state"
    stand_ins "$d"
    python3 -I "$LIB" static "$threat" "$audit" "$readme" || rc=1
    python3 -I "$LIB" journal "$d" "$threat" "$audit" || rc=1

    # The commands that need the service.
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
    cp crates/custodiod/tests/fixtures/p256.p12 "$d/work/ana.p12"
    cat > "$d/import.md" << 'MD'
```console
$ custodio import --id ana ana.p12
warn  ana  ecdsa-p256  encrypted-host
      Root, and anyone with a copy of /var/lib, can use this key.
      Delete the original: shred -u ana.p12
      Restart Firefox, and any program using Custodio, to see the key.
```
MD
    export DBUS_SYSTEM_BUS_ADDRESS
    DBUS_SYSTEM_BUS_ADDRESS=$(head -n 1 "$d/address")
    export PATH=$d/bin:$PATH
    DOCS_PASSWORD=test-password DOCS_ANSWER=yes python3 -I "$CHECK" run "$d/import.md" "$d/work" > "$d/import.out" 2>&1 || { sed 's/^/    /' "$d/import.out" >&2; rc=1; }
    # The key starts with a remembered approval, so that a command that returns it to `always` has an effect to show.
    (cd "$d/work" && custodio confirm ana 15s > /dev/null 2>&1) || { echo "cannot set the policy of the fixture key" >&2; rc=1; }
    (cd "$d/work" && custodio list 2> /dev/null | grep -q '^ana .* 15s ') || { echo "the fixture key is not on 15s" >&2; rc=1; }
    while IFS= read -r cmd; do
        case $cmd in custodio\ *) ;; *) continue ;; esac
        n=$((n + 1))
        (cd "$d/work" && timeout 60 bash -c "$cmd" > "$d/cmd.out" 2>&1) || { echo "\`$cmd\` failed: $(tail -n 3 "$d/cmd.out")" >&2; rc=1; }
    done < <(python3 -I "$LIB" commands threat "$threat"; python3 -I "$LIB" commands audit "$audit")
    [ "$n" -gt 0 ] || { echo "the new sections show no custodio command" >&2; rc=1; }
    (cd "$d/work" && custodio list 2> /dev/null | grep -q '^ana .* always ') || { echo "after the commands the key is not on always: the page shows no command that returns it" >&2; rc=1; }
    kill "$srv_pid" "$bus_pid" 2> /dev/null || true
    wait "$srv_pid" "$bus_pid" 2> /dev/null || true
    return "$rc"
}

for f in "$THREAT" "$AUDIT" "$README"; do [ -s "$f" ] || { echo "test-docs-m9: $f is missing or empty" >&2; exit 1; }; done
run_all "$TMP/real" "$THREAT" "$AUDIT" "$README" || fail=1

if [ -z "${CHECK_ONLY:-}" ] && [ "$fail" = 0 ]; then
    pids=() names=()
    # control NAME PAGE COMMAND...: COMMAND reads the page (threat, audit) on stdin and writes a broken copy; the copy must differ
    # and the run on it must fail. The runs go on at once; each exit status is read on its own below.
    control() {
        local name=$1 page=$2 n=${#names[@]} copy src threat=$THREAT audit=$AUDIT
        shift 2
        copy=$TMP/copy$n.md
        case $page in threat) src=$THREAT ;; *) src=$AUDIT ;; esac
        "$@" < "$src" > "$copy"
        if cmp -s "$copy" "$src"; then bad "control '$name' did not change the page"; return; fi
        case $page in threat) threat=$copy ;; *) audit=$copy ;; esac
        (run_all "$TMP/ctl$n" "$threat" "$audit" "$README" > "$TMP/ctl$n.log" 2>&1 && exit 1 || exit 0) &
        pids+=($!)
        names+=("$name")
    }
    control "threat model: a command that fails" threat sed 's/^\(\$ \)\?custodio confirm \([a-z]*\) always/\1custodio confirm \2 sometimes/'
    control "threat model: a NAME=value the code cannot emit" threat sed 's/CUSTODIO_REMEMBERED=yes/CUSTODIO_REMEMBERED=no/'
    control "threat model: the anchor term of the numbers removed" threat sed 's/`15s`/`xx`/g'
    control "audit: a MESSAGE_ID altered" audit sed 's/`b3a7d90c5e1f4286a0c9e47d12f85b36`/`b3a7d90c5e1f4286a0c9e47d12f85b37`/'
    control "audit: an M9 id removed from the table" audit sed '/^| `change_policy` | `5e2c9b7d/d'
    control "audit: an M9 operation removed from its list" audit sed 's/`sign`, `sign_batch`, `import`/`sign`, `import`/'
    control "audit: an M9 field removed from its table" audit sed '/^| `CUSTODIO_SIGNATURES` |/d'
    control "audit: an M9 outcome removed from its table" audit sed '/^| `changed` | 6 |/d'
    control "audit: a number changed" audit sed 's/or 6$/or 7/; s/6 signatures/7 signatures/'
    for i in "${!pids[@]}"; do
        if wait "${pids[$i]}"; then echo "control ok: ${names[$i]}  [$(head -c 150 "$TMP/ctl$i.log" | head -n 1)]"; else bad "control '${names[$i]}' passed on a broken page (log $TMP/ctl$i.log)"; sed 's/^/    /' "$TMP/ctl$i.log" | tail -n 8 >&2; fi
    done
fi
if [ "$fail" != 0 ]; then echo "test-docs-m9: FAILED" >&2; exit 1; fi
echo "test-docs-m9: ok"
