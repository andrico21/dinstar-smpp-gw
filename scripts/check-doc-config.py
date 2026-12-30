#!/usr/bin/env python3
"""Compare docs/configuration.md with deploy/config.example.toml.

Every key of the example, also a commented one, has to be in the table of its
section, and the page must not describe a key that the example does not have.
Usage: scripts/check-doc-config.py [<page>]
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SECTION = re.compile(r"^(?:# )?(\[\[?[a-z_.]+\]\]?)\s*(?:#.*)?$")
KEY = re.compile(r"^(?:# ?)?([a-z][a-z0-9_]*)\s*=\s*")
HEADING = re.compile(r"^## `(\[\[?[a-z_.]+\]\]?)`$")
ROW = re.compile(r"^\| `([a-z][a-z0-9_]*)` \|")


def keys(text: str, section: re.Pattern[str], key: re.Pattern[str]) -> set[str]:
    """Return "<section> <key>" for every key line below a section line."""
    found: set[str] = set()
    current = ""
    for line in text.splitlines():
        if match := section.match(line):
            current = match.group(1)
        elif match := key.match(line):
            found.add(f"{current} {match.group(1)}")
    return found


def page_path(argument: str | None) -> Path:
    """Return the page to compare: the argument under ROOT, or the default."""
    if argument is None:
        return ROOT / "docs/configuration.md"
    return ROOT / argument


def main() -> int:
    """Print every difference; exit 1 when there is one."""
    page = page_path(sys.argv[1] if len(sys.argv) > 1 else None)
    example = ROOT / "deploy/config.example.toml"
    wanted = keys(example.read_text(encoding="utf-8"), SECTION, KEY)
    described = keys(page.read_text(encoding="utf-8"), HEADING, ROW)
    for name in sorted(wanted - described):
        print(f"not documented: {name}")
    for name in sorted(described - wanted):
        print(f"not in the example: {name}")
    if not wanted:
        print("the example has no keys")
    print(f"check-doc-config: {len(wanted)} keys")
    return int(wanted != described or not wanted)


if __name__ == "__main__":
    sys.exit(main())
