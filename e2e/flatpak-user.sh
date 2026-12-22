#!/usr/bin/env bash
# Runs as a regular account of the flatpak-* cases (F221) in a login session (`su -l`): `flatpak-user.sh NAME ACTION` runs the installed `custodio setup browsers ACTION` once with no terminal and a time limit,
# and leaves NAME.out (stdout and stderr together) and NAME.rc in $OBS (a directory the account can write). The state directory is the default one (~/.local/state/custodio), whatever the login session says.
set -u
: "${OBS:?}"
name=${1:?}
action=${2:?}
unset XDG_STATE_HOME
rc=0
timeout 60 custodio setup browsers "$action" < /dev/null > "$OBS/$name.out" 2>&1 || rc=$?
echo "$rc" > "$OBS/$name.rc"
