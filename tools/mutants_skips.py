#!/usr/bin/env python3
"""mutants_skips.py CRATE: every exclude_re entry of CRATE/.cargo/mutants.toml
matches a mutant of that crate.

An entry anchored to a line stops matching when the line moves, and the
mutants it left out are then reported as missed. Exits 1 and names each entry
that matches nothing. Entries are regexes as cargo-mutants reads them.
"""
import os
import re
import subprocess
import sys
import tomllib

crate = sys.argv[1]
with open(os.path.join(crate, ".cargo", "mutants.toml"), "rb") as f:
    entries = tomllib.load(f).get("exclude_re", [])
listed = subprocess.run(["cargo", "mutants", "--list", "--no-config"], cwd=crate,
                        check=True, capture_output=True, text=True).stdout.splitlines()
if not listed:
    sys.exit(f"{crate}: cargo mutants lists no mutant")
stale = [e for e in entries if not any(re.search(e, m) for m in listed)]
for e in stale:
    print(f"{crate}/.cargo/mutants.toml: matches no mutant, its line may have moved: {e}")
sys.exit(1 if stale else 0)
