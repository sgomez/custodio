#!/usr/bin/env python3
"""Checks of the M9 sections of docs/threat-model.md and docs/audit.md, for scripts/test-docs-m9.sh (F243).

  docs_m9.py static THREAT AUDIT README   completeness of what the audit page lists against the catalog and the code, and the
                                          numbers the pages name against the constants
  docs_m9.py fixture DIR                  the fixture journal and the rules of the stand-in journalctl, built from the code
  docs_m9.py commands KIND PAGE           the commands of the new sections of PAGE (KIND threat or audit), one per line
  docs_m9.py journal DIR THREAT AUDIT     run the journalctl queries of the new sections against the stand-in, compare the results

Nothing here reads the wording of a page: it reads names, ids, numbers next to a term, and the commands a page shows.
Run from the repository root.
"""

import glob
import json
import os
import re
import subprocess
import sys

HEX = r"[0-9a-f]{32}"
# The new sections, by heading text, of each page (a missing heading shows no command; it is never a failure about wording).
SECTIONS = {
    "threat": ["The 15s policy"],
    "audit": ["sign_batch", "change_policy", "Key policy that could not be used", "Remembered approval"],
}
# Fields described outside the table of fields, by the entries of start-up.
OUTSIDE_TABLE = {"CUSTODIO_STATE_STORAGE", "CUSTODIO_POLICY_FAULT"}


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def audit_sources():
    out = ["crates/custodiod/src/audit.rs"] + glob.glob("crates/custodiod/src/audit/**/*.rs", recursive=True)
    return sorted(p for p in out if "test" not in p)


def code_text():
    return "\n".join(read(p) for p in audit_sources())


def fn_body(text, impl, fn):
    m = re.search(r"impl " + impl + r" \{.*?fn " + fn + r"\(self\)[^{]*\{(.*?)\n    \}", text, re.S)
    if not m:
        raise SystemExit(f"cannot find {impl}::{fn} in the code")
    return m.group(1)


def code_facts():
    text = code_text()
    ops = dict(re.findall(r"Self::(\w+) => \"(\w+)\",", fn_body(text, "Operation", "name")))
    ids = dict(re.findall(r"Self::(\w+) => (?:super::)?(\w*MESSAGE_ID),", fn_body(text, "Operation", "message_id")))
    consts = dict(re.findall(r'pub const (\w*MESSAGE_ID): &str = "(' + HEX + ')"', text))
    fields = set(re.findall(r'"(CUSTODIO_[A-Z_]+)"', text))
    for name in re.findall(r'pub const \w+_FIELD: &str =\s*"(CUSTODIO_\w+)"', text):
        fields.add(name)
    outcomes = {
        "Outcome": set(re.findall(r'=> "(\w+)",', fn_body(text, "Outcome", "name"))),
        "PolicyOutcome": set(re.findall(r'=> "(\w+)",', fn_body(text, "PolicyOutcome", "name"))),
    }
    remembered = re.search(r'REMEMBERED_VALUE: &str = "(\w+)"', text).group(1)
    window = int(re.search(r"WINDOW: Duration = Duration::from_secs\((\d+)\)", read("crates/custodiod/src/remembered.rs")).group(1))
    max_sigs = int(re.search(r"MAX_SIGNATURES: u32 = (\d+)", read("crates/custodiod/src/remembered.rs")).group(1))
    max_items = int(re.search(r"MAX_BATCH_ITEMS: usize = (\d+)", read("crates/custodio-client/src/lib.rs")).group(1))
    return {
        "ops": {k: ops[k] for k in ops}, "op_ids": {ops[k]: consts[v] for k, v in ids.items()}, "consts": consts,
        "fields": fields, "outcomes": outcomes, "remembered": remembered,
        "numbers": {"seconds": window, "signatures": max_sigs, "items": max_items},
    }


def section(text, heading):
    """The lines of the section whose heading text is HEADING, up to the next heading of the same or a higher level."""
    lines, out, level, inside, fence = text.split("\n"), [], 0, False, False
    for line in lines:
        if line.startswith("```"):
            fence = not fence
        m = None if fence else re.match(r"(#+) (.*)$", line)
        if m and inside and len(m.group(1)) <= level:
            break
        if m and not inside and m.group(2).strip() == heading:
            inside, level = True, len(m.group(1))
            continue
        if inside:
            out.append(line)
    return "\n".join(out)


def commands(page_text, kind):
    """The commands shown by the new sections: lines of fenced blocks that start with `journalctl `, `custodio ` or `$ custodio `."""
    out = []
    for heading in SECTIONS[kind]:
        fence = False
        for line in section(page_text, heading).split("\n"):
            if line.startswith("```"):
                fence = not fence
            elif fence:
                m = re.match(r"(?:\$ )?((?:journalctl|custodio) .*)$", line)
                if m:
                    out.append(m.group(1))
    return out


def table_first_column(text, pattern=r"`([\w-]+)`"):
    return set(re.findall(r"^\| " + pattern + r" \|", text, re.M))


def static(threat_path, audit_path, readme_path):
    facts, bad = code_facts(), []
    audit, threat, readme = read(audit_path), read(threat_path), read(readme_path)
    catalog = set(re.findall(r"^-- (" + HEX + r")", read("data/custodio.catalog"), re.M))
    ident = section(audit, "Identifier")
    page_ids = set(re.findall(r"^\| .*? \| `(" + HEX + r")` \|", ident, re.M))
    code_ids = set(facts["consts"].values())
    for what, a, b in (("the id table of the page", page_ids, catalog), ("the id table of the page", page_ids, code_ids),
                       ("the catalog", catalog, code_ids)):
        if a != b:
            bad.append(f"{what} and the other side differ: {sorted(a - b)} / {sorted(b - a)}")
    for op, mid in facts["op_ids"].items():
        row = re.search(r"^\| `" + op + r"` \| `(" + HEX + r")` \|", ident, re.M)
        if not row or row.group(1) != mid:
            bad.append(f"the id of the operation {op} on the page is not the code's {mid}")
    page_ops = set(re.findall(r"`(\w+)`", re.search(r"^\| `CUSTODIO_OPERATION` \|(.*?)\|", audit, re.M).group(1).split(" (not asked")[0]))
    if page_ops != set(facts["ops"].values()):
        bad.append(f"operations: the code has {sorted(set(facts['ops'].values()) - page_ops)} more, the page {sorted(page_ops - set(facts['ops'].values()))} more")
    table_fields = table_first_column(section(audit, "Fields"), r"`(CUSTODIO_\w+)`")
    want = facts["fields"] - OUTSIDE_TABLE
    if table_fields != want:
        bad.append(f"fields: the code has {sorted(want - table_fields)} more, the page {sorted(table_fields - want)} more")
    for name in sorted(OUTSIDE_TABLE):
        if name not in audit or name not in facts["fields"]:
            bad.append(f"{name} is not both in the code and on the page")
    for heading, kind in (("sign_batch", "Outcome"), ("change_policy", "PolicyOutcome")):
        page = table_first_column(section(audit, heading))
        if page != facts["outcomes"][kind]:
            bad.append(f"outcomes of {heading}: the code has {sorted(facts['outcomes'][kind] - page)} more, the page {sorted(page - facts['outcomes'][kind])} more")
    bad += numbers("the threat model", threat, facts) + numbers("the audit page", audit, facts) + numbers("the README", readme, facts)
    return bad


# Each number is anchored to a term next to it: a paragraph that names `15s` gives the seconds and the signatures of the
# remembered approval, a paragraph that names `SignBatch` or `sign_batch` the number of items. A page that has no such paragraph
# fails: a missing anchor is never a skip. The audit page names only the approval's numbers.
ANCHORS = (("`15s`", r"(\d+) ?(?:seconds|s)\b", "seconds"), ("`15s`", r"(\d+)\s+signatures", "signatures"),
           ("`SignBatch`", r"(\d+)\s+items", "items"))


def numbers(page, text, facts):
    bad = []
    paragraphs = re.split(r"\n\s*\n", text)
    for term, rx, key in ANCHORS:
        if key == "items" and page == "the audit page":
            continue
        found = [int(n) for p in paragraphs if term in p for n in re.findall(rx, p)]
        if not found:
            bad.append(f"{page} has no `{key}` number next to `{term}`")
        elif any(n != facts["numbers"][key] for n in found):
            bad.append(f"{page}: a number next to `{term}` ({key}) is {found}, the code's is {facts['numbers'][key]}")
    return bad


def fixture(d):
    f = code_facts()
    op = {name: name for name in f["ops"].values()}
    for need in ("sign", "sign_batch", "change_policy"):
        assert need in op, need
    mid = f["op_ids"]
    rem, yes = "CUSTODIO_REMEMBERED", f["remembered"]
    out_ok, out_denied = "signed", "denied"
    assert {out_ok, out_denied} <= f["outcomes"]["Outcome"] and "changed" in f["outcomes"]["PolicyOutcome"]
    fault_id = f["consts"]["POLICY_FALLBACK_MESSAGE_ID"]

    def entry(label, operation, outcome, uid="990", **extra):
        e = {"_LABEL": label, "_SYSTEMD_UNIT": "custodio.service", "_UID": uid, "MESSAGE_ID": mid[operation],
             "CUSTODIO_OPERATION": operation, "CUSTODIO_OUTCOME": outcome, "CUSTODIO_KEY_ID": "ana"}
        e.update(extra)
        return e
    journal = [
        entry("sign-asked", "sign", out_ok),
        entry("sign-denied", "sign", out_denied),
        entry("sign-remembered", "sign", out_ok, **{rem: yes}),
        entry("sign-remembered-failed", "sign", "signing_failed", **{rem: yes}),
        # Not the service's: a process that writes a line with the same fields (the page says to filter by _UID).
        entry("sign-remembered-impostor", "sign", out_ok, uid="1000", **{rem: yes}),
        entry("batch-signed", "sign_batch", out_ok, CUSTODIO_SIGNATURES="3"),
        entry("batch-denied", "sign_batch", out_denied, CUSTODIO_SIGNATURES="3"),
        entry("policy-changed", "change_policy", "changed", CUSTODIO_POLICY_OLD="always", CUSTODIO_POLICY_NEW="15s"),
        entry("policy-denied", "change_policy", out_denied, CUSTODIO_POLICY_OLD="always", CUSTODIO_POLICY_NEW="15s"),
        {"_LABEL": "policy-fault", "_SYSTEMD_UNIT": "custodio.service", "_UID": "990", "MESSAGE_ID": fault_id,
         "CUSTODIO_POLICY_FAULT": "unknown", "CUSTODIO_KEY_ID": "ana"},
        entry("import-denied", "import", out_denied),
    ]
    names = {"_SYSTEMD_UNIT", "_UID", "MESSAGE_ID"} | f["fields"]
    values = {"CUSTODIO_OPERATION": sorted(op), "CUSTODIO_OUTCOME": sorted(set().union(*f["outcomes"].values())),
              "CUSTODIO_REMEMBERED": [yes], "CUSTODIO_POLICY_OLD": ["always", "15s"], "CUSTODIO_POLICY_NEW": ["always", "15s"],
              "MESSAGE_ID": sorted(f["consts"].values())}
    with open(os.path.join(d, "fixture.json"), "w", encoding="utf-8") as fh:
        json.dump({"journal": journal, "names": sorted(names), "values": values}, fh)
    # What each query must return, by its fields: not derived from the stand-in's matching.
    expect = [
        ({"CUSTODIO_OPERATION=sign", "CUSTODIO_REMEMBERED=" + yes}, {"sign-remembered", "sign-remembered-failed"}),
        ({"MESSAGE_ID=" + fault_id}, {"policy-fault"}),
        ({"CUSTODIO_OPERATION=sign_batch"}, {"batch-signed", "batch-denied"}),
        ({"CUSTODIO_OPERATION=change_policy"}, {"policy-changed", "policy-denied"}),
    ]
    with open(os.path.join(d, "expect.json"), "w", encoding="utf-8") as fh:
        json.dump([[sorted(q), sorted(r)] for q, r in expect], fh)


def journal(d, threat_path, audit_path):
    """Run each journalctl command of the new sections through the stand-in and compare its labels with the expectation."""
    bad, ran = [], 0
    expect = {frozenset(q): set(r) for q, r in json.load(open(os.path.join(d, "expect.json"), encoding="utf-8"))}
    env = dict(os.environ, PATH=os.path.join(d, "bin") + ":" + os.environ["PATH"], FIXTURE=os.path.join(d, "fixture.json"))
    for path, kind in ((threat_path, "threat"), (audit_path, "audit")):
        for cmd in commands(read(path), kind):
            if not cmd.startswith("journalctl "):
                continue
            ran += 1
            p = subprocess.run(["bash", "-c", cmd], env=env, capture_output=True, text=True, check=False, timeout=60)
            if p.returncode != 0:
                bad.append(f"{path}: `{cmd}` failed: {p.stderr.strip()}")
                continue
            key = frozenset(a for a in cmd.split()[1:] if re.match(r"(?:CUSTODIO_\w+|MESSAGE_ID)=", a))
            if key not in expect:
                bad.append(f"{path}: `{cmd}` has no expected result in the script")
            elif set(p.stdout.split()) != expect[key]:
                bad.append(f"{path}: `{cmd}` returned {sorted(p.stdout.split())}, not {sorted(expect[key])}")
    if ran == 0:
        bad.append("the new sections of the pages show no journalctl query")
    return bad


def main(argv):
    if argv[1] == "static":
        bad = static(*argv[2:5])
    elif argv[1] == "fixture":
        fixture(argv[2])
        return 0
    elif argv[1] == "commands":
        print("\n".join(commands(read(argv[3]), argv[2])))
        return 0
    elif argv[1] == "journal":
        bad = journal(*argv[2:5])
    else:
        return 2
    for b in bad:
        print(f"docs_m9: {b}", file=sys.stderr)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
