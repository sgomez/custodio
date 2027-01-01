#!/usr/bin/env python3
"""Stand-in journalctl of scripts/test-docs-m9.sh: serves the fixture journal of docs_m9.py (env FIXTURE).

Every NAME=value match must be one the code can emit (names and values come from the fixture, which is built from the code);
anything else exits 2. Matches are ANDed, as journalctl does. It prints the label of each entry that matches, one per line.
"""
import json
import os
import re
import sys

data = json.load(open(os.environ["FIXTURE"], encoding="utf-8"))
matches = []
args = sys.argv[1:]
i = 0
while i < len(args):
    a = args[i]
    if a in ("-o", "-n", "-u"):
        i += 2
        continue
    if a.startswith("-"):
        i += 1
        continue
    m = re.fullmatch(r"([A-Za-z_]+)=(.*)", a)
    if not m:
        sys.exit(f"journalctl: not a match: {a}")
    name, value = m.groups()
    if name not in data["names"]:
        sys.exit(f"journalctl: the code emits no field {name}")
    if name in data["values"] and value not in data["values"][name]:
        sys.exit(f"journalctl: the code never emits {name}={value}")
    matches.append((name, value))
    i += 1
for e in data["journal"]:
    if all(e.get(n) == v for n, v in matches):
        print(e["_LABEL"])
