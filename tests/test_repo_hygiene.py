from __future__ import annotations

import json
import os
import sys
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

import git_ledger_rotate
from git_ledger_rotate import cli as ledger_cli
from git_ledger_rotate.config import parse_toml

REPO_ROOT = Path(__file__).resolve().parents[1]

EXPECTED_FILES: frozenset[str] = frozenset(
    {
        ".github/workflows/ci.yml",
        ".gitignore",
        "LICENSE",
        "README.md",
        "plugin.json",
        "hooks.json",
        "pyproject.toml",
        "assets/favicon.svg",
        "assets/logo.svg",
        "assets/opengraph.svg",
        "benchmarks/bench_ledger.py",
        "docs/ARCHITECTURE.md",
        "examples/ledger-rotate.example.json",
        "hooks/ledger_guard.py",
        "rules/AGENTS.md",
        "skills/append-only-ledger/SKILL.md",
        "src/git_ledger_rotate/__init__.py",
        "src/git_ledger_rotate/__main__.py",
        "src/git_ledger_rotate/adapters.py",
        "src/git_ledger_rotate/archiver.py",
        "src/git_ledger_rotate/cli.py",
        "src/git_ledger_rotate/config.py",
        "src/git_ledger_rotate/git_safety.py",
        "src/git_ledger_rotate/parser.py",
        "src/git_ledger_rotate/py.typed",
        "src/git_ledger_rotate/search.py",
        "src/git_ledger_rotate/verify.py",
        "tests/__init__.py",
        "tests/test_hook_and_precommit_guard.py",
        "tests/test_integrity_and_search.py",
        "tests/test_parser_and_archiver.py",
        "tests/test_repo_hygiene.py",
        "tests/test_union_merge_git_safety.py",
    }
)

FORBIDDEN_HEX_TOKENS: tuple[str, ...] = (
    "61706578",
    "702d61706578",
    "705f61706578",
    "6d6c62",
    "6d696c62",
    "7374617463617374",
    "70697463686572",
    "686974746572",
    "686f6d6572",
    "62756c6c70656e",
    "72656c6965766572",
    "70726f7370656374",
    "6c616e65735f726567697374726174696f6e",
    "736b656e6573",
    "736f746f",
    "6c6f7476",
)

FORBIDDEN_PATH_HEX: tuple[str, ...] = (
    "2f55736572732f",
    "2f686f6d652f",
    "3a5c55736572735c",
)

IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "__pycache__",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
        "build",
        "dist",
        ".venv",
    }
)


def _iter_repo_files() -> list[Path]:
    found: list[Path] = []
    for path in sorted(REPO_ROOT.rglob("*")):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(REPO_ROOT).parts
        if any(part in IGNORED_DIRS or part.endswith(".egg-info") for part in rel_parts):
            continue
        if path.name == ".DS_Store" or path.suffix in (".pyc", ".pyo"):
            continue
        found.append(path)
    return found


class RepoHygieneTests(unittest.TestCase):
    def test_exact_33_files_present_and_zero_extra_files(self) -> None:
        actual = {p.relative_to(REPO_ROOT).as_posix() for p in _iter_repo_files()}
        self.assertEqual(len(EXPECTED_FILES), 33)
        self.assertEqual(actual, EXPECTED_FILES)

    def test_zero_forbidden_domain_tokens_machine_paths_or_em_dashes(self) -> None:
        forbidden_tokens = [bytes.fromhex(h).decode("ascii") for h in FORBIDDEN_HEX_TOKENS]
        forbidden_paths = [bytes.fromhex(h).decode("ascii") for h in FORBIDDEN_PATH_HEX]
        em_dash = chr(8212)
        em_dash_escape = "\\u" + "2014"

        for rel in sorted(EXPECTED_FILES):
            text = (REPO_ROOT / rel).read_text(encoding="utf-8")
            lower = text.lower()
            for token in forbidden_tokens:
                self.assertNotIn(token, lower, f"Forbidden token found in {rel}")
            for path_needle in forbidden_paths:
                self.assertNotIn(path_needle, text, f"Machine path literal found in {rel}")
            self.assertNotIn(em_dash, text, f"Em-dash character found in {rel}")
            self.assertNotIn(em_dash_escape, lower, f"Em-dash escape found in {rel}")

    def test_svg_assets_valid_xml_and_zero_text_tags(self) -> None:
        text_tag_needle = "<" + "text"
        for svg_rel in ("assets/favicon.svg", "assets/logo.svg", "assets/opengraph.svg"):
            svg_text = (REPO_ROOT / svg_rel).read_text(encoding="utf-8")
            self.assertNotIn(text_tag_needle, svg_text.lower(), f"SVG text tag forbidden in {svg_rel}")
            root_el = ET.fromstring(svg_text)
            self.assertTrue(root_el.tag.endswith("svg"), f"Root element must be <svg> in {svg_rel}")

    def test_manifests_pyproject_and_frontmatter(self) -> None:
        allowed_plugin_keys = {
            "name",
            "displayName",
            "version",
            "description",
            "author",
            "repository",
            "homepage",
            "logo",
            "suggestedPrompts",
            "disabled",
        }
        plugin_data = json.loads((REPO_ROOT / "plugin.json").read_text(encoding="utf-8"))
        self.assertTrue(set(plugin_data.keys()).issubset(allowed_plugin_keys))
        self.assertEqual(plugin_data["name"], "git-ledger-rotate")
        self.assertEqual(plugin_data["displayName"], "Git Ledger Rotate")
        self.assertEqual(plugin_data["version"], "0.2.0")
        self.assertEqual(plugin_data["author"]["name"], "Zac de Lusignan")
        self.assertEqual(len(plugin_data["suggestedPrompts"]), 3)
        self.assertTrue((REPO_ROOT / plugin_data["logo"]).is_file())

        hooks_data = json.loads((REPO_ROOT / "hooks.json").read_text(encoding="utf-8"))
        self.assertEqual(list(hooks_data.keys()), ["git-ledger-rotate"])
        self.assertIn("PreToolUse", hooks_data["git-ledger-rotate"])
        self.assertEqual(
            hooks_data["git-ledger-rotate"]["PreToolUse"][0]["hooks"][0]["command"],
            "python3 ./hooks/ledger_guard.py",
        )

        example_data = json.loads(
            (REPO_ROOT / "examples/ledger-rotate.example.json").read_text(encoding="utf-8")
        )
        self.assertEqual(
            set(example_data.keys()),
            {
                "live_ledger",
                "archive_dir",
                "archive_prefix",
                "frozen_manifest",
                "max_live_lines",
                "records_start_marker",
                "preserved_sentinels",
                "record_date_patterns",
                "enforce_shard_pointers",
                "enforce_pre_merge_anchor_check",
            },
        )

        py_data = parse_toml((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(py_data["project"]["name"], "git-ledger-rotate")
        self.assertEqual(py_data["project"]["version"], "0.2.0")
        self.assertEqual(git_ledger_rotate.__version__, "0.2.0")
        self.assertEqual(ledger_cli.__version__, "0.2.0")
        self.assertEqual(py_data["project"]["requires-python"], ">=3.9")
        self.assertEqual(py_data["project"]["dependencies"], [])

        rules_text = (REPO_ROOT / "rules/AGENTS.md").read_text(encoding="utf-8")
        self.assertTrue(rules_text.startswith("---\ntrigger: always_on\n---"))

        skill_text = (REPO_ROOT / "skills/append-only-ledger/SKILL.md").read_text(encoding="utf-8")
        self.assertTrue(skill_text.startswith("---\n"))
        self.assertIn("name: append-only-ledger\n", skill_text)
        self.assertIn("description:", skill_text)

    def test_python_39_stdlib_compatibility_invariants(self) -> None:
        dt_utc = "datetime." + "UTC"
        zip_strict = "strict" + "=True"
        tomllib_tok = "toml" + "lib"
        for rel in sorted(EXPECTED_FILES):
            if not rel.endswith(".py"):
                continue
            text = (REPO_ROOT / rel).read_text(encoding="utf-8")
            if rel == "hooks/ledger_guard.py":
                self.assertTrue(
                    text.startswith("#!/usr/bin/env python3\nfrom __future__ import annotations\n"),
                    f"{rel} must begin with shebang and 'from __future__ import annotations'",
                )
                if sys.platform != "win32":
                    self.assertTrue(os.access(REPO_ROOT / rel, os.X_OK), f"{rel} must be executable")
            else:
                self.assertTrue(
                    text.startswith("from __future__ import annotations\n"),
                    f"{rel} must begin with 'from __future__ import annotations'",
                )
            self.assertNotIn(dt_utc, text, f"Python 3.11+ {dt_utc} forbidden in {rel}")
            self.assertNotIn(zip_strict, text, f"Python 3.10+ zip {zip_strict} forbidden in {rel}")
            if not rel.startswith("tests/"):
                self.assertNotIn(tomllib_tok, text, f"Unconditional {tomllib_tok} forbidden in {rel}")


if __name__ == "__main__":
    unittest.main()
