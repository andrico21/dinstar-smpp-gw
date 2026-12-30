#!/usr/bin/env python3
"""Check the relative links of the Markdown files that belong to this project.

A link has to lead to an existing file, and an anchor to a heading of it.
Links to the web are not checked. Usage: scripts/check-doc-links.py [<file>...]
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PAGES = ("README.md", "deploy/*.md", "deploy/quadlet/*.md", "docs/*.md", "docs/decisions/*.md", "docs/research/*.md")
LINK = re.compile(r"\[[^\]]*\]\(\s*<?((?:[^()\s]|\([^()\s]*\))*)>?(?:\s+(?:\"[^\"]*\"|'[^']*'|\([^)]*\)))?\s*\)")
REF_USE = re.compile(r"\[[^\]]*\]\[([^\]]*)\]")
REF_DEF = re.compile(r"^\s*\[([^\]]+)\]:\s*<?([^)\s>]+)>?\s*$", re.MULTILINE)
FENCE = re.compile(r"(`{3,}|~{3,})")


def strip_fences(text: str) -> str:
    """Return the text with every fenced code block removed, indented or not."""
    kept: list[str] = []
    fence = ""
    for line in text.splitlines():
        stripped = line.lstrip()
        if fence:
            closing = stripped.rstrip()
            if closing == fence[0] * len(closing) and len(closing) >= len(fence):
                fence = ""
            continue
        match = FENCE.match(stripped)
        if match:
            fence = match.group(1)
            continue
        kept.append(line)
    return "\n".join(kept)


def anchors(text: str) -> set[str]:
    """Return the anchors GitHub makes from the headings."""
    headings = re.findall(r"^#+ (.+)$", strip_fences(text), re.MULTILINE)
    return {re.sub(r"[^\w\- ]", "", heading.lower()).replace(" ", "-") for heading in headings}


def broken(page: Path) -> list[str]:
    """Return a message for every broken relative link of the page."""
    problems: list[str] = []
    text = strip_fences(page.read_text(encoding="utf-8"))
    definitions = {name.lower(): target for name, target in REF_DEF.findall(text)}
    links = LINK.findall(text)
    links += [definitions[label.lower()] for label in REF_USE.findall(text) if label.lower() in definitions]
    for link in links:
        if re.match(r"[a-z][a-z0-9+.-]*:", link):
            continue
        path, _, anchor = link.partition("#")
        target = (page.parent / path).resolve() if path else page
        if not target.exists():
            problems.append(f"{page}: {link}: no such file")
        elif target.is_dir():
            if anchor:
                problems.append(f"{page}: {link}: no such heading")
        elif anchor and anchor not in anchors(target.read_text(encoding="utf-8")):
            problems.append(f"{page}: {link}: no such heading")
    return problems


def main() -> int:
    """Print every broken link; exit 1 when there is one."""
    pages = [Path(name) for name in sys.argv[1:]] or sorted(page for glob in PAGES for page in ROOT.glob(glob))
    problems = [problem for page in pages for problem in broken(page)]
    print("\n".join([*problems, f"check-doc-links: {len(pages)} pages"]))
    return int(bool(problems) or not pages)


if __name__ == "__main__":
    sys.exit(main())
