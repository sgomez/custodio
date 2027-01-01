# shellcheck shell=bash
# Sourced by report.sh and guest.sh: which cases of the suite a run was asked for (F63, `just e2e-cases`). The guest writes the selection, one
# case id per line, to E2E_SELECT_FILE (default /run/custodio-e2e-select), a file because `su -l` drops the environment; with no such file every case
# is selected (`just e2e`). `selected ID` says whether a case is selected; `phase_runs PHASE` whether a step of guest.sh runs at all.
E2E_SELECT_FILE=${E2E_SELECT_FILE:-/run/custodio-e2e-select}

selected() { [ ! -f "$E2E_SELECT_FILE" ] || grep -qxF -- "$1" "$E2E_SELECT_FILE"; }

# case_group ID: the step of guest.sh that reports a case
case_group() {
    case $1 in
    polkit-unavailable) echo unavailable ;;
    journal-entries | journal-catalog) echo journal ;;
    upgrade-oldpath-* | upgrade-m3-*) echo other-mode ;; # reported by their own guest runs (oldpath, m3)
    upgrade-*) echo upgrade ;;
    removal-* | reinstall-* | purge-*) echo lifecycle ;;
    owner-*) echo owner ;;
    ops-polkit-*) echo ops-polkit ;;
    replace-*) echo replace ;;
    delete-*) echo delete ;;
    journal-kind-*) echo journalkind ;; # before journal-ops-*/journal-entries do not match it
    journal-ops-*) echo journal-ops ;;
    appid-*) echo appid ;;
    cli-*) echo cli ;;
    tpm-kind-*) echo tpm-kind ;;
    vm-silent-*) echo vm-silent ;; # F161: the hidden library, lacking VM mode only; before vm-*
    vm-batch-*) echo vm-batch ;; # F242: a full batch with a tpm key within the documented bound, full VM mode only; before vm-*
    vm-memory-*) echo vm-memory ;; # F214: core dumps and swap under the two core handlers, full VM mode only; before vm-*
    vm-fingerprint-*) echo vm-fingerprint ;; # F200: the virtual sensor, polkit and sudo, full VM mode only; before vm-*
    snap-*) echo snap ;; # F179: the real Firefox snap, full VM mode only; after vm-silent
    vm-*) echo vm ;; # the VM-only cases (F160), judged by the guest itself
    sign-*) echo sign ;;
    noplain-*) echo noplain ;;
    tpm-dup-*) echo tpmdup ;;
    pcr-*) echo pcr ;;
    fallback-*) echo fallback ;;
    memory-*) echo memory ;; # F214: the unit's swap and core settings and the service's own limit and flag, debian13 containers only
    doctor-*) echo doctor ;; # F204: custodio doctor as a regular user, containers only
    dialog-*) echo dialog ;; # F233: what pkttyagent shows, containers only, after flatpak
    confirm-*) echo confirm ;; # F239: the confirmation policy under pkttyagent, containers only, after dialog
    batch-*) echo batch ;; # F242: a batch under pkttyagent, containers only, after confirm
    flatpak-*) echo flatpak ;; # F221: a fixture Flatpak installation, containers only, after doctor
    fingerprint-*) echo fingerprint ;; # F199: the fingerprint command on the real /etc, containers only
    tpmfail-*) echo tpmfail ;;
    tpm-clear-*) echo tpmclear ;; # before tpm-*, which the end of guest.sh reports
    tpm-slots-*) echo tpmslots ;; # the same
    tpm-*) echo tpm ;; # reported by the end of guest.sh, whose TPM setup always runs
    *) echo user ;;
    esac
}

# selected_in GROUP: some selected case is reported by GROUP
selected_in() {
    local id
    while IFS= read -r id; do
        [ -n "$id" ] || continue
        [ "$(case_group "$id")" = "$1" ] && return 0
    done < "$E2E_SELECT_FILE"
    return 1
}

# owed_group GROUP: the case list of this target (E2E_TARGET_DIR, default /e2e-target) names a case that GROUP reports
owed_group() {
    local f=${E2E_TARGET_DIR:-/e2e-target}/cases.list id
    [ -f "$f" ] || return 1
    while IFS= read -r id; do
        case $id in '' | '#'*) continue ;; esac
        [ "$(case_group "$id")" = "$1" ] && return 0
    done < "$f"
    return 1
}

# phase_runs PHASE: whether a step runs. A step that only unselected cases need does not; a step a selected case needs for its state does, and
# reports nothing of what is not selected. user: the signatures (the agent, the evidence, the ledger of the journal check); unavailable: needs
# the signatures' evidence; journal: counts every signature and the unavailable one; upgrade: lifecycle starts from the state it leaves;
# owner (F91): its own cases, with two accounts and keys of its own; it needs only the setup, and runs after journal so that the counts
# of the journal step do not see it; ops-polkit (F92): the same, it imports, deletes and replaces for real and stops polkit for a while, so it runs
# after owner and before upgrade; replace, delete (F93): the same, each with keys of its own, after ops-polkit; journal-ops (F94): the same, with the journal of every operation, after delete; appid (F95): the same, with callers in scopes of alice's user manager, after journal-ops; cli (F97): the same, with the CLI on a pseudo-terminal and a second account, after appid; tpm-kind (F133): the same, with an RSA and a P-256 key and the kind they get, after cli; vm-silent (F161): the same, with an RSA key and the libtss2-rc library hidden from systemd for a while, after tpm-kind (VM only); snap (F179): the same, with the real Firefox snap, an RSA and a P-256 key of alice and a key of bob, after vm-silent (VM full mode only); vm-fingerprint (F200): the same, root only, with a test user, the virtual sensor, fprintd and the real /etc/pam.d, after snap (VM full mode only); sign (F134): the same, with an RSA and a P-256 key and every mechanism, after snap; noplain (F135): the same, with an RSA and a P-256 key and the state directory scanned for their plaintext, after sign; tpmdup (F136): the same, with an RSA and a P-256 key and the stored records read with tpm2-tools, a second swtpm started, after noplain; pcr (F137): the same, with an RSA and a P-256 key, PCRs extended and the TPM and the service restarted, after tpmdup; fallback (F138): the same, with an RSA and a P-256 key and what `custodio import` and `custodio list` say about their kind, after pcr; tpmfail (F139): the same, with an RSA key and the TPM and the credential service made to fail, after fallback; tpmclear (F140): the same, with an RSA and a P-256 key on a second swtpm that is cleared, after tpmfail; tpmslots (F143): the same, with an RSA and a P-256 key and more signatures and imports than the TPM has object slots, after tpmclear; doctor (F204): the same, root only, with a regular account and the real /etc, after fingerprint; dialog (F233): the same, with a fresh account, an RSA key and pkttyagent as the only agent, after flatpak; fingerprint (F199): the same, root only, with a test user and the real /etc/pam.d, after journalkind; journalkind (F144): the same, with RSA keys, old-format key files for two owners, a damaged record and the TPM or the credential service made unavailable, and the documented journal queries run, after tpmslots; lifecycle: its own cases.
phase_runs() {
    # the M4 steps (F133-F144) report cases that only the target's own list owes (debian13); on another target they do not run, or the report would hold cases the accounting does not know
    case $1 in tpm-kind | vm-silent | snap | vm-fingerprint | vm-memory | vm-batch | memory | sign | noplain | tpmdup | pcr | fallback | tpmfail | tpmclear | tpmslots | journalkind) owed_group "$1" || return 1 ;; esac
    [ -f "$E2E_SELECT_FILE" ] || return 0
    case $1 in
    user) selected_in user || selected_in unavailable || selected_in journal ;;
    unavailable) selected_in unavailable || selected_in journal ;;
    journal) selected_in journal ;;
    owner) selected_in owner ;;
    ops-polkit) selected_in ops-polkit ;;
    replace) selected_in replace ;;
    delete) selected_in delete ;;
    journal-ops) selected_in journal-ops ;;
    appid) selected_in appid ;;
    cli) selected_in cli ;;
    tpm-kind) selected_in tpm-kind ;;
    vm-silent) selected_in vm-silent ;;
    snap) selected_in snap ;;
    vm-fingerprint) selected_in vm-fingerprint ;;
    vm-memory) selected_in vm-memory ;;
    vm-batch) selected_in vm-batch ;;
    memory) selected_in memory ;;
    sign) selected_in sign ;;
    noplain) selected_in noplain ;;
    tpmdup) selected_in tpmdup ;;
    pcr) selected_in pcr ;;
    fallback) selected_in fallback ;;
    tpmfail) selected_in tpmfail ;;
    tpmclear) selected_in tpmclear ;;
    tpmslots) selected_in tpmslots ;;
    journalkind) selected_in journalkind ;;
    fingerprint) selected_in fingerprint ;;
    doctor) selected_in doctor ;;
    flatpak) selected_in flatpak ;;
    dialog) selected_in dialog ;;
    confirm) selected_in confirm ;;
    batch) selected_in batch ;;
    upgrade) selected_in upgrade || selected_in lifecycle ;;
    lifecycle) selected_in lifecycle ;;
    *) echo "select.sh: unknown phase '$1'" >&2; return 2 ;;
    esac
}
