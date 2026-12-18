#!/usr/bin/env python3
"""scripts/check-lint-policy.py - the lint-policy gate (plan §R3.5).

Stdlib Python 3 only. Checks (a)-(f), one PASS/FAIL line each, exit
non-zero on any failure:

  (a) the root lint tables equal the guideline profile, extracted from
      $RUST_GUIDELINES_DIR/RUST_GUIDELINES.md (default
      /home/andrico/rust-guidelines) or, when that directory is absent, from
      raw.githubusercontent.com at the commit pinned in RUST_GUIDELINES.md;
  (b) every member manifest has [lints] with workspace = true;
  (c) fuzz/Cargo.toml lint tables equal the root ones (SKIP while fuzz/
      does not exist, counted as passing);
  (d) no #[allow( or #![allow( in crates/ or fuzz/;
  (e) the core §9 "Keeping the profile complete" check (RUST_GUIDELINES.md
      lines 2018-2040, ported) prints exactly the 27 names of the core
      exclusions table (29 rows minus clippy::redundant_pub_crate and
      cargo::manual_readme, which the profile lists at allow);
  (f) every expect( lint attribute in crates/**/*.rs and fuzz/**/*.rs
      (including cfg_attr(..., expect(...))) matches a sanctioned §R3.6 form
      (lint set + reason text) or has a docs/exceptions.toml entry with a
      matching location + lint_or_item and a valid (non-PENDING)
      owner_ruling_date.
"""

import datetime
import os
import re
import subprocess
import sys
import tomllib
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GUIDELINES_DEFAULT = Path("/home/andrico/rust-guidelines")
LINT_TABLES = ("rust", "rustdoc", "clippy", "cargo")
EXPECTED_EXCLUSIONS = 27
ALLOW_LEVEL_EXCLUDED = ("clippy::redundant_pub_crate", "cargo::manual_readme")

FAILURES = 0


def report(check: str, ok: bool, detail: str = "") -> None:
    """Print one PASS/FAIL line for a check; count failures."""
    global FAILURES
    if ok:
        print(f"PASS ({check})")
    else:
        FAILURES += 1
        print(f"FAIL ({check})")
    if detail:
        for line in detail.splitlines():
            print(f"  {line}")


def read_text(path: Path) -> str:
    """Read a UTF-8 text file."""
    return path.read_text(encoding="utf-8")


def guideline_source() -> tuple[str, str]:
    """Return (guidelines text, provenance label).

    Uses $RUST_GUIDELINES_DIR/RUST_GUIDELINES.md when that directory exists,
    else raw.githubusercontent.com at the commit pinned in the repository's
    RUST_GUIDELINES.md pointer file.
    """
    directory = Path(os.environ.get("RUST_GUIDELINES_DIR", str(GUIDELINES_DEFAULT)))
    core = directory / "RUST_GUIDELINES.md"
    if directory.is_dir() and core.is_file():
        return read_text(core), str(directory)
    pointer = read_text(ROOT / "RUST_GUIDELINES.md")
    match = re.search(r"`([0-9a-f]{40})`", pointer)
    if match is None:
        sys.exit("check-lint-policy: no pinned guideline commit in RUST_GUIDELINES.md")
    sha = match.group(1)
    url = f"https://raw.githubusercontent.com/andrico21/rust-guidelines/{sha}/RUST_GUIDELINES.md"
    with urllib.request.urlopen(url) as response:  # noqa: S310 - fixed https URL
        return response.read().decode("utf-8"), url


def lint_tables_from_text(text: str) -> dict[str, str]:
    """Extract the four [workspace.lints.*] tables verbatim from the
    guidelines (all four live inside the single fenced toml block of the
    core section 9 "The profile")."""
    tables: dict[str, str] = {}
    for name in LINT_TABLES:
        pattern = re.compile(
            r"^\[workspace\.lints\." + name + r"\]\n(.*?)(?=^\[workspace\.lints\.|^\```|\Z)",
            re.S | re.M,
        )
        match = pattern.search(text)
        if match is None:
            sys.exit(f"check-lint-policy: [workspace.lints.{name}] not found in guidelines")
        tables[name] = match.group(1).rstrip("\n")
    return tables


def lint_tables_from_manifest(path: Path) -> dict[str, str]:
    """Extract the four [workspace.lints.*] tables verbatim from a manifest."""
    text = read_text(path)
    tables: dict[str, str] = {}
    for name in LINT_TABLES:
        pattern = re.compile(
            r"^\[workspace\.lints\." + name + r"\]\n(.*?)(?=^\[|\Z)", re.S | re.M
        )
        match = pattern.search(text)
        if match is None:
            sys.exit(f"check-lint-policy: [workspace.lints.{name}] not found in {path}")
        tables[name] = match.group(1).rstrip("\n")
    return tables


def check_a(guidelines_text: str, provenance: str) -> None:
    """(a) root lint tables equal the guideline profile."""
    expected = lint_tables_from_text(guidelines_text)
    actual = lint_tables_from_manifest(ROOT / "Cargo.toml")
    diffs = [
        f"[workspace.lints.{name}] differs"
        for name in LINT_TABLES
        if expected[name].rstrip("\n") != actual[name]
    ]
    report("a: root lint tables == guideline profile", not diffs,
           "\n".join(diffs) + f"\nsource: {provenance}")


def member_lints_match_workspace(manifest: Path) -> bool:
    """True when a member manifest's [lints] is either `workspace = true` or
    a full explicit table equal to the workspace profile, with the single
    unsafe-ffi downgrade `unsafe_code = "forbid"` -> `"deny"` allowed in the
    `[lints.rust]` table (the bin crate's integration tests carry a sanctioned
    `#[expect(unsafe_code)]` for the edition-2024 `std::env::set_var`)."""
    data = tomllib.loads(read_text(manifest))
    lints = data.get("lints", {})
    if lints.get("workspace") is True:
        return True
    workspace = tomllib.loads(read_text(ROOT / "Cargo.toml")).get("workspace", {}).get(
        "lints", {}
    )
    for name in LINT_TABLES:
        member_table = lints.get(name, {})
        workspace_table = workspace.get(name, {})
        if name == "rust":
            # Allow the single unsafe_code downgrade.
            member_table = {
                key: value for key, value in member_table.items() if key != "unsafe_code"
            }
            workspace_table = {
                key: value for key, value in workspace_table.items() if key != "unsafe_code"
            }
        if member_table != workspace_table:
            return False
    return True


def check_b() -> None:
    """(b) every member manifest has [lints] with workspace = true (or an
    explicit table equal to the workspace profile, with the unsafe-ffi
    `unsafe_code` downgrade allowed)."""
    bad = []
    for manifest in sorted((ROOT / "crates").glob("*/Cargo.toml")):
        if not member_lints_match_workspace(manifest):
            bad.append(f"{manifest.relative_to(ROOT)}: [lints] workspace = true missing")
    report("b: every member inherits the profile", not bad, "\n".join(bad))


def check_c() -> None:
    """(c) fuzz/Cargo.toml lint tables equal the root ones."""
    fuzz_manifest = ROOT / "fuzz" / "Cargo.toml"
    if not fuzz_manifest.is_file():
        print("SKIP (c: fuzz tables == root tables) (no fuzz/)")
        return
    expected = lint_tables_from_manifest(ROOT / "Cargo.toml")
    actual = lint_tables_from_manifest(fuzz_manifest)
    diffs = [
        f"[workspace.lints.{name}] differs"
        for name in LINT_TABLES
        if expected[name] != actual[name]
    ]
    report("c: fuzz tables == root tables", not diffs, "\n".join(diffs))


def check_d() -> None:
    """(d) no #[allow( or #![allow( in crates/ or fuzz/."""
    hits = []
    for base in (ROOT / "crates", ROOT / "fuzz"):
        if not base.is_dir():
            continue
        for source in sorted(base.rglob("*.rs")):
            for number, line in enumerate(read_text(source).splitlines(), 1):
                if "#[allow(" in line or "#![allow(" in line:
                    hits.append(f"{source.relative_to(ROOT)}:{number}: {line.strip()}")
    report("d: no allow attributes in crates/ fuzz/", not hits, "\n".join(hits))


def run(cmd: list[str], cwd: Path | None = None) -> str:
    """Run a command, return stdout; exit on failure."""
    result = subprocess.run(
        cmd, cwd=cwd, capture_output=True, text=True, check=False
    )
    if result.returncode != 0:
        sys.exit(f"check-lint-policy: {' '.join(cmd)} failed:\n{result.stderr}")
    return result.stdout


def completeness_names(guidelines_text: str) -> set[str]:
    """(e) port of the core §9 'Keeping the profile complete' snippet.

    Prints (returns) the lint names the profile does not set: rustc
    allow-by-default lints, Clippy restriction lints, and Cargo lints outside
    the denied groups.
    """
    rustc_allow = set()
    for line in run(["rustc", "-W", "help"]).splitlines():
        fields = line.split()
        if len(fields) >= 2 and fields[1] == "allow":
            rustc_allow.add(fields[0].replace("-", "_"))
    clippy_restriction = set()
    driver = run(["rustup", "run", "stable", "clippy-driver", "-W", "help"])
    for line in driver.splitlines():
        match = re.match(r"^ *clippy::restriction  *(.*)$", line)
        if match is not None:
            for name in match.group(1).split(","):
                name = name.strip().removeprefix("clippy::").replace("-", "_")
                if name:
                    clippy_restriction.add(name)
    manifest_lints = set()
    for line in read_text(ROOT / "Cargo.toml").splitlines():
        match = re.match(r"^([a-z0-9_]+)", line)
        if match is not None:
            manifest_lints.add(match.group(1))
    # Cargo lints: read the lint list from the rust-docs component; print
    # every Cargo lint outside the groups the profile denies.
    sysroot = run(["rustc", "--print", "sysroot"]).strip()
    lints_html = Path(sysroot) / "share/doc/rust/html/cargo/reference/lints.html"
    cargo_ungrouped = set()
    covered = {"correctness", "style", "suspicious", "complexity", "perf", "pedantic"}
    if lints_html.is_file():
        html = read_text(lints_html)
        for name, body in re.findall(
            r'<h2 id="([a-z0-9_]+)".*?</h2>(.*?)(?=<h2 |</main>)', html, re.S
        ):
            group = re.search(r"Group: <code[^>]*>([a-z]+)<", body)
            if group is not None and group.group(1) not in covered:
                cargo_ungrouped.add(name)
    else:
        print(f"  warning: {lints_html} missing (rust-docs component?)")
    missing = (rustc_allow | clippy_restriction | cargo_ungrouped) - manifest_lints
    return missing


def check_e(guidelines_text: str) -> None:
    """(e) the ported completeness check prints exactly the 27 names."""
    # The exclusions table of the guidelines: 29 rows minus the two lints the
    # profile lists at allow (the manifest contains them, so the ported
    # snippet never prints them).
    table = re.search(r"### Exclusions\n(.*?)\n### ", guidelines_text, re.S)
    if table is None:
        sys.exit("check-lint-policy: exclusions table not found")
    rows = re.findall(r"^\| `([^`]+)` \|", table.group(1), re.M)
    # The ported snippet prints bare names (no `clippy::`/`cargo::` prefix);
    # normalise the table rows the same way.
    expected = {
        row.removeprefix("clippy::").removeprefix("cargo::")
        for row in rows
        if row not in ALLOW_LEVEL_EXCLUDED
    }
    actual = completeness_names(guidelines_text)
    detail = []
    if actual != expected:
        for name in sorted(expected - actual):
            detail.append(f"missing from completeness output: {name}")
        for name in sorted(actual - expected):
            detail.append(f"unexpected name: {name}")
    report(
        f"e: profile completeness == {EXPECTED_EXCLUSIONS} exclusion names",
        actual == expected and len(expected) == EXPECTED_EXCLUSIONS,
        "\n".join(detail),
    )


# Sanctioned §R3.6 expect forms: (lint set, reason text) pairs, compared
# exactly. The first form optionally carries clippy::too_long_first_doc_paragraph.
SANCTIONED_FORMS: list[tuple[frozenset[str], str]] = [
    (
        frozenset({"clippy::missing_errors_doc", "clippy::missing_panics_doc"}),
        "test code is not rendered API documentation",
    ),
    (
        frozenset(
            {
                "clippy::missing_errors_doc",
                "clippy::missing_panics_doc",
                "clippy::too_long_first_doc_paragraph",
            }
        ),
        "test code is not rendered API documentation",
    ),
    (frozenset({"clippy::panic_in_result_fn"}), "a test fails by panicking"),
    (
        frozenset({"dead_code_pub_in_binary"}),
        "public API: unused inside the unit-test harness",
    ),
    (
        frozenset({"missing_copy_implementations"}),
        "secret material must not be implicitly copied",
    ),
    (frozenset({"clippy::pub_use"}), "public facade"),
]


def parse_expects(text: str) -> list[tuple[int, str, str, str]]:
    """Return (line, kind, lint-set key, reason) for every expect( attribute.

    kind is "outer" for #[expect(...)] / #![expect(...)] and "cfg_attr" for
    cfg_attr(..., expect(...)). The lint-set key is the sorted, comma-joined
    lint list; the reason is the reason = "..." text.
    """
    found = []
    pattern = re.compile(r"(#!?\[)?\s*(cfg_attr\([^)]*?,\s*)?expect\(")
    for number, line in enumerate(text.splitlines(), 1):
        for match in pattern.finditer(line):
            start = match.end()
            depth = 1
            index = start
            while index < len(line) and depth > 0:
                if line[index] == "(":
                    depth += 1
                elif line[index] == ")":
                    depth -= 1
                index += 1
            body = line[start:index]
            reason_match = re.search(r'reason\s*=\s*"((?:[^"\\]|\\.)*)"', body)
            reason = reason_match.group(1) if reason_match else ""
            # Lint names are bare identifiers (optionally tool::name) before
            # the first `=` (the reason); everything after it is not a lint.
            lint_part = body.split("reason", 1)[0]
            lints = [
                token.strip()
                for token in lint_part.split(",")
                if re.fullmatch(r"[a-z_][a-z0-9_]*(::[a-z0-9_]+)*", token.strip())
            ]
            kind = "cfg_attr" if match.group(2) else ("inner" if match.group(1) == "#!" else "outer")
            found.append((number, kind, ",".join(sorted(lints)), reason))
    return found


def sanctioned(lint_key: str, reason: str) -> bool:
    """True when the occurrence matches a sanctioned §R3.6 form exactly."""
    lints = frozenset(lint_key.split(",")) if lint_key else frozenset()
    return (lints, reason) in SANCTIONED_FORMS


def check_f() -> None:
    """(f) every expect( is sanctioned or registered with a valid date."""
    register_path = ROOT / "docs" / "exceptions.toml"
    entries = []
    if register_path.is_file():
        entries = tomllib.loads(read_text(register_path)).get("entry", [])
    today = datetime.date.today().isoformat()

    def valid_date(value: str) -> bool:
        if value == "PENDING":
            return False
        try:
            parsed = datetime.date.fromisoformat(value)
        except ValueError:
            return False
        return parsed.isoformat() == value and parsed.isoformat() <= today

    def registered(relative: str, lint_key: str) -> bool:
        """A register entry matches when its location covers the file and
        its lint_or_item names the lint (or, for the OR-4 blanket ruling,
        the lint is one of the sanctioned §R3.6 forms)."""
        for entry in entries:
            if not valid_date(entry.get("owner_ruling_date", "")):
                continue
            location = entry.get("location", "")
            item = entry.get("lint_or_item", "")
            covers = location == relative or (
                location.endswith("/**") and relative.startswith(location[:-3] + "/")
            )
            if not covers:
                continue
            if item == lint_key:
                return True
            if item == "sanctioned core §9 expect forms":
                lints = frozenset(lint_key.split(",")) if lint_key else frozenset()
                if any(form_lints == lints for form_lints, _ in SANCTIONED_FORMS):
                    return True
        return False

    # §R3.6: the lint-policy check fails on any PENDING register entry.
    pending = [
        f"{entry.get('id', '?')}: owner_ruling_date = PENDING"
        for entry in entries
        if not valid_date(entry.get("owner_ruling_date", ""))
    ]

    bad = list(pending)
    total = 0
    for base in (ROOT / "crates", ROOT / "fuzz"):
        if not base.is_dir():
            continue
        for source in sorted(base.rglob("*.rs")):
            relative = str(source.relative_to(ROOT))
            for number, _kind, lint_key, reason in parse_expects(read_text(source)):
                total += 1
                if sanctioned(lint_key, reason) or registered(relative, lint_key):
                    continue
                bad.append(f"{relative}:{number}: expect({lint_key}, reason = \"{reason}\")")
    detail = "\n".join(bad) + (f"\n({total} expect attributes scanned)" if bad else "")
    report(f"f: expect gate ({total} occurrences)", not bad, detail)


def main() -> int:
    """Run checks (a)-(f); return the process exit code."""
    guidelines_text, provenance = guideline_source()
    check_a(guidelines_text, provenance)
    check_b()
    check_c()
    check_d()
    check_e(guidelines_text)
    check_f()
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())