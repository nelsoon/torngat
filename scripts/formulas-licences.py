#!/usr/bin/env python3
"""The licences of what formulas/ is built with, against the list of deny.toml.

usage: formulas-licences.py FORMULAS DENY-TOML

FORMULAS/licences.toml names each module of vendor/modules.txt, and Go's own library, with its
licences and the hash of its licence file. It fails for a module that is not there, one that is gone, a
licence file that is another one, and a licence that deny.toml does not allow. A licence more is the
owner's decision."""

import hashlib
import sys
import tomllib
from pathlib import Path


def problems(formulas: Path, deny: Path) -> list[str]:
    allowed = set(tomllib.loads(deny.read_text())["licenses"]["allow"])
    listed = tomllib.loads((formulas / "licences.toml").read_text())
    vendored = {
        line.split()[1]
        for line in (formulas / "vendor/modules.txt").read_text().splitlines()
        if line.startswith("# ")
    }
    if not vendored:
        return ["vendor/modules.txt names no module"]
    found = [f"{m}: vendored, and not in licences.toml" for m in sorted(vendored - listed.keys())]
    for name, entry in sorted(listed.items()):
        if not entry["licences"]:
            found.append(f"{name}: has no licence")
        for licence in sorted(set(entry["licences"]) - allowed):
            found.append(f"{name}: {licence} is not allowed in deny.toml")
        # Go's own library is no module, and its licence is with the toolchain.
        if name == "std":
            continue
        if name not in vendored:
            found.append(f"{name}: in licences.toml, and not vendored")
            continue
        file = formulas / "vendor" / name / "LICENSE"
        have = hashlib.sha256(file.read_bytes()).hexdigest() if file.is_file() else "none"
        if have != entry["sha256"]:
            found.append(f"{name}: its licence file is another one: {have}")
    if "std" not in listed:
        found.append("std: Go's own library is not in licences.toml")
    return found


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    found = problems(Path(sys.argv[1]), Path(sys.argv[2]))
    for problem in found:
        print(f"formulas-licences: {problem}", file=sys.stderr)
    sys.exit(1 if found else 0)
