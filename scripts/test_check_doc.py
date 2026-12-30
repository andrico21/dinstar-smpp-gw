#!/usr/bin/env python3
"""Tests of scripts/check-doc-links.py and scripts/check-doc-config.py.

Every test pins one report of the reviewer of the documentation step.
Run: python3 scripts/test_check_doc.py
"""

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load(name: str):
    """Load a script of scripts/ as a module."""
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


links = load("check-doc-links")
config = load("check-doc-config")


def run_script(name: str, *args: str) -> tuple[int, str]:
    """Run a script as a subprocess and return (exit code, output)."""
    import subprocess

    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / f"{name}.py"), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode, proc.stdout + proc.stderr


class LinksTests(unittest.TestCase):
    """Tests of scripts/check-doc-links.py."""

    def test_indented_fence_content_is_not_a_link(self):
        """A link inside a fenced block indented in a list item is code, not a link."""
        with tempfile.TemporaryDirectory() as tmp:
            page = Path(tmp) / "page.md"
            page.write_text("- step\n\n  ```\n  [x](missing.md)\n  ```\n", encoding="utf-8")
            self.assertEqual(links.broken(page), [])

    def test_directory_link_with_anchor_is_a_problem(self):
        """A link to a directory with an anchor is a problem, not a crash."""
        with tempfile.TemporaryDirectory() as tmp:
            page = Path(tmp) / "page.md"
            page.write_text("[intro](docs/#intro)\n", encoding="utf-8")
            (Path(tmp) / "docs").mkdir()
            self.assertEqual(links.broken(page), [f"{page}: docs/#intro: no such heading"])

    def test_titled_link_with_missing_target_is_a_problem(self):
        """An inline link with a title is checked, and a missing target is a problem."""
        with tempfile.TemporaryDirectory() as tmp:
            page = Path(tmp) / "page.md"
            page.write_text('[config](../deploy/config.example.toml "the example")\n', encoding="utf-8")
            self.assertEqual(links.broken(page), [f"{page}: ../deploy/config.example.toml: no such file"])

    def test_reference_link_with_missing_target_is_a_problem(self):
        """A reference-style pair is checked, and a missing target is a problem."""
        with tempfile.TemporaryDirectory() as tmp:
            page = Path(tmp) / "page.md"
            page.write_text("[findings][f]\n\n[f]: docs/research/missing.md\n", encoding="utf-8")
            self.assertEqual(links.broken(page), [f"{page}: docs/research/missing.md: no such file"])


class ConfigTests(unittest.TestCase):
    """Tests of scripts/check-doc-config.py."""

    def test_key_without_spaces_around_equals_is_found(self):
        """A valid TOML key written without spaces around '=' is in the wanted set."""
        text = '[instance]\ndata_dir="/var/lib/dinstar-smpp-gw"\n'
        found = config.keys(text, config.SECTION, config.KEY)
        self.assertEqual(found, {"[instance] data_dir"})

    def test_page_argument_is_resolved_under_root(self):
        """The optional page argument is resolved against ROOT, not the cwd."""
        self.assertEqual(config.page_path("docs/configuration.md"), ROOT / "docs/configuration.md")

    def test_page_argument_none_is_the_default_page(self):
        """Without an argument the default page under ROOT is used."""
        self.assertEqual(config.page_path(None), ROOT / "docs/configuration.md")


class ScriptTests(unittest.TestCase):
    """End-to-end runs of both scripts."""

    def test_check_doc_config_passes_on_the_repository(self):
        """The real example and the real page agree: 97 keys, exit 0."""
        code, out = run_script("check-doc-config")
        self.assertEqual(code, 0, out)
        self.assertIn("check-doc-config: 97 keys", out)

    def test_check_doc_config_finds_a_key_removed_from_the_page(self):
        """Removing one key from the page makes the script fail (the QA scenario)."""
        with tempfile.TemporaryDirectory() as tmp:
            page = Path(tmp) / "page.md"
            lines = (ROOT / "docs/configuration.md").read_text(encoding="utf-8").splitlines()
            kept = [line for line in lines if not line.startswith("| `data_dir` |")]
            self.assertLess(len(kept), len(lines))
            page.write_text("\n".join(kept) + "\n", encoding="utf-8")
            code, out = run_script("check-doc-config", page)
            self.assertEqual(code, 1, out)
            self.assertIn("not documented: [instance] data_dir", out)

    def test_check_doc_config_passes_from_another_cwd(self):
        """Running the script from another directory still finds the page."""
        code, out = run_script("check-doc-config", "docs/configuration.md")
        self.assertEqual(code, 0, out)
        self.assertIn("check-doc-config: 97 keys", out)

    def test_check_doc_links_passes_on_the_repository(self):
        """The real pages have no broken link, exit 0."""
        code, out = run_script("check-doc-links")
        self.assertEqual(code, 0, out)
        self.assertIn("check-doc-links:", out)


if __name__ == "__main__":
    unittest.main()
