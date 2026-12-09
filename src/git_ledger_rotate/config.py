from __future__ import annotations

import datetime
import functools
import json
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_LIVE_LEDGER = "docs/decisions/DECISIONS.md"
DEFAULT_ARCHIVE_DIR = "docs/decisions"
DEFAULT_ARCHIVE_PREFIX = "decisions"
DEFAULT_FROZEN_MANIFEST = "docs/decisions/ledger_frozen.toml"
DEFAULT_MAX_LIVE_LINES = 5000
DEFAULT_RECORDS_START_MARKER = "<!-- ledger:records -->"
DEFAULT_PRESERVED_SENTINELS: tuple[str, ...] = ("<!-- ledger:sentinel -->",)
DEFAULT_RECORD_DATE_PATTERNS: tuple[str, ...] = (
    r"^###\s+.*?\b(20\d{2}-\d{2}-\d{2})\b",
    r"^(20\d{2}-\d{2}-\d{2})\s+\d{2}:\d{2}\b",
    r"^[A-Z][A-Za-z0-9 ,'-]{0,90}\(.*?\b(20\d{2}-\d{2}-\d{2})\b",
)
DEFAULT_ENFORCE_SHARD_POINTERS = False
DEFAULT_ENFORCE_PRE_MERGE_ANCHOR_CHECK = True
DEFAULT_ADVISORY_WARN_FRACTION = 0.90

ENV_CONFIG_VAR = "GIT_LEDGER_ROTATE_CONFIG"

_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_DAYS_IN_MONTH: tuple[int, ...] = (0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)
_BARE_KEY_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")


@functools.lru_cache(maxsize=4096)
def is_valid_iso_date(value: str) -> bool:
    """Return True iff value is a valid Gregorian YYYY-MM-DD calendar date."""
    if len(value) != 10 or value[4] != "-" or value[7] != "-":
        return False
    y_s = value[0:4]
    m_s = value[5:7]
    d_s = value[8:10]
    if not (
        y_s.isascii()
        and y_s.isdigit()
        and m_s.isascii()
        and m_s.isdigit()
        and d_s.isascii()
        and d_s.isdigit()
    ):
        return False
    month = int(m_s)
    if month < 1 or month > 12:
        return False
    day = int(d_s)
    if day < 1:
        return False
    year = int(y_s)
    if year < 1:
        return False
    if day <= 28:
        return True
    max_day = _DAYS_IN_MONTH[month]
    if month == 2 and (year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)):
        max_day = 29
    return day <= max_day
_KNOWN_CONFIG_KEYS = frozenset(
    {
        "live_ledger",
        "archive_dir",
        "archive_prefix",
        "frozen_manifest",
        "max_live_lines",
        "advisory_warn_fraction",
        "records_start_marker",
        "preserved_sentinels",
        "record_date_patterns",
        "enforce_shard_pointers",
        "enforce_pre_merge_anchor_check",
        "$schema",
    }
)


class LedgerError(Exception):
    """Structured domain exception carrying CLI exit code and stable rule ID."""

    def __init__(self, message: str, *, exit_code: int = 2, rule_id: str = "ledger.error") -> None:
        super().__init__(message)
        self.message = message
        self.exit_code = exit_code
        self.rule_id = rule_id


def normalize_rel_path(raw: str, *, field_name: str, allow_dot: bool = False) -> str:
    """Normalize a repository-relative path to POSIX forward slashes and reject traversal."""
    if not isinstance(raw, str):
        raise LedgerError(
            f"Config field '{field_name}' must be a string.",
            exit_code=2,
            rule_id="ledger.invalid_config",
        )
    text = raw.strip().replace("\\", "/")
    if not text:
        if allow_dot:
            return "."
        raise LedgerError(
            f"Config field '{field_name}' must not be empty.",
            exit_code=2,
            rule_id="ledger.invalid_config",
        )
    if text.startswith("/") or (len(text) >= 2 and text[1] == ":"):
        raise LedgerError(
            f"Config field '{field_name}' must be a repository-relative path, got: {raw!r}",
            exit_code=2,
            rule_id="ledger.invalid_config",
        )
    parts: list[str] = []
    for part in text.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            raise LedgerError(
                f"Config field '{field_name}' must not traverse outside repository root: {raw!r}",
                exit_code=2,
                rule_id="ledger.invalid_config",
            )
        parts.append(part)
    if not parts:
        if allow_dot:
            return "."
        raise LedgerError(
            f"Config field '{field_name}' must not resolve to repository root.",
            exit_code=2,
            rule_id="ledger.invalid_config",
        )
    return "/".join(parts)


@dataclass(frozen=True)
class LedgerConfig:
    """Validated repository configuration for append-only ledger rotation and verification."""

    live_ledger: str = DEFAULT_LIVE_LEDGER
    archive_dir: str = DEFAULT_ARCHIVE_DIR
    archive_prefix: str = DEFAULT_ARCHIVE_PREFIX
    frozen_manifest: str = DEFAULT_FROZEN_MANIFEST
    max_live_lines: int = DEFAULT_MAX_LIVE_LINES
    advisory_warn_fraction: float = DEFAULT_ADVISORY_WARN_FRACTION
    records_start_marker: str = DEFAULT_RECORDS_START_MARKER
    preserved_sentinels: tuple[str, ...] = DEFAULT_PRESERVED_SENTINELS
    record_date_patterns: tuple[str, ...] = DEFAULT_RECORD_DATE_PATTERNS
    enforce_shard_pointers: bool = DEFAULT_ENFORCE_SHARD_POINTERS
    enforce_pre_merge_anchor_check: bool = DEFAULT_ENFORCE_PRE_MERGE_ANCHOR_CHECK
    config_source: str = "defaults"
    compiled_patterns: tuple[re.Pattern[str], ...] = field(init=False, repr=False, compare=False)
    combined_pattern: re.Pattern[str] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        norm_live = normalize_rel_path(self.live_ledger, field_name="live_ledger")
        norm_archive_dir = normalize_rel_path(
            self.archive_dir,
            field_name="archive_dir",
            allow_dot=True,
        )
        norm_manifest = normalize_rel_path(self.frozen_manifest, field_name="frozen_manifest")

        if not isinstance(self.archive_prefix, str) or not self.archive_prefix.strip():
            raise LedgerError(
                "Config field 'archive_prefix' must be a non-empty string.",
                exit_code=2,
                rule_id="ledger.invalid_config",
            )
        prefix = self.archive_prefix.strip()
        if "/" in prefix or "\\" in prefix or ".." in prefix:
            raise LedgerError(
                "Config field 'archive_prefix' must be a plain filename prefix, "
                f"got: {self.archive_prefix!r}",
                exit_code=2,
                rule_id="ledger.invalid_config",
            )

        if type(self.max_live_lines) is not int or self.max_live_lines <= 0:
            raise LedgerError(
                f"Config field 'max_live_lines' must be a positive integer, got: {self.max_live_lines!r}",
                exit_code=2,
                rule_id="ledger.invalid_config",
            )

        if (
            isinstance(self.advisory_warn_fraction, bool)
            or not isinstance(self.advisory_warn_fraction, (int, float))
            or not (0.0 <= float(self.advisory_warn_fraction) <= 1.0)
        ):
            raise LedgerError(
                "Config field 'advisory_warn_fraction' must be a number in [0.0, 1.0], "
                f"got: {self.advisory_warn_fraction!r}",
                exit_code=2,
                rule_id="ledger.invalid_config",
            )

        if not isinstance(self.records_start_marker, str):
            raise LedgerError(
                "Config field 'records_start_marker' must be a string.",
                exit_code=2,
                rule_id="ledger.invalid_config",
            )

        if type(self.enforce_shard_pointers) is not bool:
            raise LedgerError(
                "Config field 'enforce_shard_pointers' must be a boolean, "
                f"got: {self.enforce_shard_pointers!r}",
                exit_code=2,
                rule_id="ledger.invalid_config",
            )

        if type(self.enforce_pre_merge_anchor_check) is not bool:
            raise LedgerError(
                "Config field 'enforce_pre_merge_anchor_check' must be a boolean, "
                f"got: {self.enforce_pre_merge_anchor_check!r}",
                exit_code=2,
                rule_id="ledger.invalid_config",
            )

        norm_sentinels: list[str] = []
        for item in self.preserved_sentinels:
            if not isinstance(item, str) or not item.strip():
                raise LedgerError(
                    "Each entry in 'preserved_sentinels' must be a non-empty string.",
                    exit_code=2,
                    rule_id="ledger.invalid_config",
                )
            norm_sentinels.append(item.strip())

        if not self.record_date_patterns:
            raise LedgerError(
                "Config field 'record_date_patterns' must contain at least one regex pattern.",
                exit_code=2,
                rule_id="ledger.invalid_config",
            )
        compiled: list[re.Pattern[str]] = []
        norm_patterns: list[str] = []
        for pat in self.record_date_patterns:
            if not isinstance(pat, str) or not pat:
                raise LedgerError(
                    "Each entry in 'record_date_patterns' must be a non-empty regex string.",
                    exit_code=2,
                    rule_id="ledger.invalid_config",
                )
            try:
                compiled.append(re.compile(pat))
            except re.error as exc:
                raise LedgerError(
                    f"Invalid regex in 'record_date_patterns' ({pat!r}): {exc}",
                    exit_code=2,
                    rule_id="ledger.invalid_config",
                ) from exc
            norm_patterns.append(pat)

        object.__setattr__(self, "live_ledger", norm_live)
        object.__setattr__(self, "archive_dir", norm_archive_dir)
        object.__setattr__(self, "archive_prefix", prefix)
        object.__setattr__(self, "frozen_manifest", norm_manifest)
        object.__setattr__(self, "records_start_marker", self.records_start_marker.strip())
        object.__setattr__(self, "preserved_sentinels", tuple(norm_sentinels))
        object.__setattr__(self, "record_date_patterns", tuple(norm_patterns))
        object.__setattr__(self, "compiled_patterns", tuple(compiled))
        combined_src = "|".join(f"(?:{pat})" for pat in norm_patterns)
        object.__setattr__(self, "combined_pattern", re.compile(combined_src))


@dataclass(frozen=True)
class FrozenShardEntry:
    """One sealed immutable shard record stored in ledger_frozen.toml."""

    path: str
    first_date: str
    last_date: str
    records: int
    lines: int
    sha256: str
    frozen_at: str


class _TomlParser:
    """Pure-stdlib Python 3.9+ TOML subset parser."""

    def __init__(self, text: str) -> None:
        self._text = text
        self._len = len(text)
        self._pos = 0

    def parse(self) -> dict[str, Any]:
        root: dict[str, Any] = {}
        current: dict[str, Any] = root
        while True:
            self._skip_ws_and_comments()
            if self._pos >= self._len:
                break
            ch = self._text[self._pos]
            if ch == "[":
                if self._peek(1) == "[":
                    self._pos += 2
                    keys = self._parse_key_path()
                    self._skip_inline_ws()
                    if self._text[self._pos : self._pos + 2] != "]]":
                        raise self._error("Expected ']]' to close array-of-tables header")
                    self._pos += 2
                    self._expect_eol()
                    current = self._enter_array_table(root, keys)
                else:
                    self._pos += 1
                    keys = self._parse_key_path()
                    self._skip_inline_ws()
                    if self._pos >= self._len or self._text[self._pos] != "]":
                        raise self._error("Expected ']' to close table header")
                    self._pos += 1
                    self._expect_eol()
                    current = self._enter_table(root, keys)
            else:
                keys = self._parse_key_path()
                self._skip_inline_ws()
                if self._pos >= self._len or self._text[self._pos] != "=":
                    raise self._error("Expected '=' after key")
                self._pos += 1
                self._skip_inline_ws()
                value = self._parse_value()
                self._expect_eol()
                self._assign_dotted(current, keys, value)
        return root

    def _error(self, msg: str) -> LedgerError:
        line_no = self._text.count("\n", 0, self._pos) + 1
        return LedgerError(
            f"TOML syntax error on line {line_no}: {msg}",
            exit_code=2,
            rule_id="ledger.invalid_toml",
        )

    def _peek(self, offset: int = 0) -> str:
        idx = self._pos + offset
        if 0 <= idx < self._len:
            return self._text[idx]
        return ""

    def _skip_inline_ws(self) -> None:
        while self._pos < self._len and self._text[self._pos] in (" ", "\t"):
            self._pos += 1

    def _skip_ws_and_comments(self) -> None:
        while self._pos < self._len:
            ch = self._text[self._pos]
            if ch in (" ", "\t", "\r", "\n"):
                self._pos += 1
            elif ch == "#":
                while self._pos < self._len and self._text[self._pos] != "\n":
                    self._pos += 1
            else:
                break

    def _expect_eol(self) -> None:
        self._skip_inline_ws()
        if self._pos >= self._len:
            return
        ch = self._text[self._pos]
        if ch == "#":
            while self._pos < self._len and self._text[self._pos] != "\n":
                self._pos += 1
            if self._pos < self._len:
                self._pos += 1
            return
        if ch == "\r":
            self._pos += 1
            if self._pos < self._len and self._text[self._pos] == "\n":
                self._pos += 1
            return
        if ch == "\n":
            self._pos += 1
            return
        raise self._error(f"Unexpected trailing character {ch!r}")

    def _parse_key_path(self) -> list[str]:
        parts: list[str] = []
        while True:
            self._skip_inline_ws()
            if self._pos >= self._len:
                raise self._error("Unexpected end of input while parsing key")
            ch = self._text[self._pos]
            if ch == '"':
                parts.append(self._parse_basic_string())
            elif ch == "'":
                parts.append(self._parse_literal_string())
            else:
                start = self._pos
                while self._pos < self._len and self._text[self._pos] in _BARE_KEY_CHARS:
                    self._pos += 1
                if self._pos == start:
                    raise self._error(f"Invalid key character {ch!r}")
                parts.append(self._text[start : self._pos])
            self._skip_inline_ws()
            if self._pos < self._len and self._text[self._pos] == ".":
                self._pos += 1
                continue
            break
        return parts

    def _parse_value(self) -> Any:
        if self._pos >= self._len:
            raise self._error("Expected value before end of input")
        ch = self._text[self._pos]
        if ch == '"':
            if self._text[self._pos : self._pos + 3] == '"""':
                return self._parse_multiline_basic_string()
            return self._parse_basic_string()
        if ch == "'":
            if self._text[self._pos : self._pos + 3] == "'''":
                return self._parse_multiline_literal_string()
            return self._parse_literal_string()
        if ch == "[":
            return self._parse_array()
        if ch == "{":
            return self._parse_inline_table()
        if self._text.startswith("true", self._pos) and self._is_token_boundary(self._pos + 4):
            self._pos += 4
            return True
        if self._text.startswith("false", self._pos) and self._is_token_boundary(self._pos + 5):
            self._pos += 5
            return False
        return self._parse_number()

    def _is_token_boundary(self, idx: int) -> bool:
        if idx >= self._len:
            return True
        return self._text[idx] in (" ", "\t", "\r", "\n", "#", ",", "]", "}")

    def _parse_basic_string(self) -> str:
        assert self._text[self._pos] == '"'
        self._pos += 1
        quote_idx = self._text.find('"', self._pos)
        if quote_idx != -1:
            segment = self._text[self._pos : quote_idx]
            if "\\" not in segment and "\n" not in segment and "\r" not in segment:
                self._pos = quote_idx + 1
                return segment
        out: list[str] = []
        while self._pos < self._len:
            ch = self._text[self._pos]
            if ch == '"':
                self._pos += 1
                return "".join(out)
            if ch in ("\n", "\r"):
                raise self._error("Unterminated basic string")
            if ch == "\\":
                self._pos += 1
                out.append(self._parse_escape())
            else:
                out.append(ch)
                self._pos += 1
        raise self._error("Unterminated basic string")

    def _parse_multiline_basic_string(self) -> str:
        self._pos += 3
        if self._text[self._pos : self._pos + 2] == "\r\n":
            self._pos += 2
        elif self._peek() == "\n":
            self._pos += 1
        out: list[str] = []
        while self._pos < self._len:
            if self._text[self._pos : self._pos + 3] == '"""':
                self._pos += 3
                return "".join(out)
            ch = self._text[self._pos]
            if ch == "\\":
                self._pos += 1
                if self._peek() in (" ", "\t", "\r", "\n"):
                    while self._pos < self._len and self._text[self._pos] in (" ", "\t", "\r", "\n"):
                        self._pos += 1
                    continue
                out.append(self._parse_escape())
            else:
                out.append(ch)
                self._pos += 1
        raise self._error("Unterminated multiline basic string")

    def _parse_escape(self) -> str:
        if self._pos >= self._len:
            raise self._error("Unterminated escape sequence")
        esc = self._text[self._pos]
        self._pos += 1
        simple: dict[str, str] = {
            "\\": "\\",
            '"': '"',
            "n": "\n",
            "t": "\t",
            "r": "\r",
            "b": "\b",
            "f": "\f",
        }
        if esc in simple:
            return simple[esc]
        if esc == "u":
            return self._parse_unicode_hex(4)
        if esc == "U":
            return self._parse_unicode_hex(8)
        raise self._error(f"Unsupported escape sequence '\\{esc}'")

    def _parse_unicode_hex(self, width: int) -> str:
        digits = self._text[self._pos : self._pos + width]
        if len(digits) != width or any(c not in "0123456789abcdefABCDEF" for c in digits):
            raise self._error(f"Invalid unicode escape sequence of width {width}")
        self._pos += width
        codepoint = int(digits, 16)
        if 0xD800 <= codepoint <= 0xDFFF or codepoint > 0x10FFFF:
            raise self._error(f"Invalid unicode scalar value: {digits}")
        return chr(codepoint)

    def _parse_literal_string(self) -> str:
        assert self._text[self._pos] == "'"
        self._pos += 1
        start = self._pos
        while self._pos < self._len:
            ch = self._text[self._pos]
            if ch == "'":
                result = self._text[start : self._pos]
                self._pos += 1
                return result
            if ch in ("\n", "\r"):
                raise self._error("Unterminated literal string")
            self._pos += 1
        raise self._error("Unterminated literal string")

    def _parse_multiline_literal_string(self) -> str:
        self._pos += 3
        if self._text[self._pos : self._pos + 2] == "\r\n":
            self._pos += 2
        elif self._peek() == "\n":
            self._pos += 1
        start = self._pos
        end = self._text.find("'''", start)
        if end == -1:
            raise self._error("Unterminated multiline literal string")
        result = self._text[start:end]
        self._pos = end + 3
        return result

    def _parse_array(self) -> list[Any]:
        assert self._text[self._pos] == "["
        self._pos += 1
        items: list[Any] = []
        while True:
            self._skip_ws_and_comments()
            if self._pos >= self._len:
                raise self._error("Unterminated array")
            if self._text[self._pos] == "]":
                self._pos += 1
                return items
            items.append(self._parse_value())
            self._skip_ws_and_comments()
            if self._pos >= self._len:
                raise self._error("Unterminated array")
            ch = self._text[self._pos]
            if ch == ",":
                self._pos += 1
                continue
            if ch == "]":
                self._pos += 1
                return items
            raise self._error(f"Expected ',' or ']' in array, got {ch!r}")

    def _parse_inline_table(self) -> dict[str, Any]:
        assert self._text[self._pos] == "{"
        self._pos += 1
        table: dict[str, Any] = {}
        while True:
            self._skip_inline_ws()
            if self._pos >= self._len:
                raise self._error("Unterminated inline table")
            if self._text[self._pos] == "}":
                self._pos += 1
                return table
            keys = self._parse_key_path()
            self._skip_inline_ws()
            if self._pos >= self._len or self._text[self._pos] != "=":
                raise self._error("Expected '=' inside inline table")
            self._pos += 1
            self._skip_inline_ws()
            val = self._parse_value()
            self._assign_dotted(table, keys, val)
            self._skip_inline_ws()
            if self._pos >= self._len:
                raise self._error("Unterminated inline table")
            ch = self._text[self._pos]
            if ch == ",":
                self._pos += 1
                continue
            if ch == "}":
                self._pos += 1
                return table
            raise self._error(f"Expected ',' or '}}' in inline table, got {ch!r}")

    def _parse_number(self) -> int | float:
        start = self._pos
        while self._pos < self._len and not self._is_token_boundary(self._pos):
            self._pos += 1
        token = self._text[start : self._pos]
        if not token:
            raise self._error("Expected number or literal value")
        if "__" in token or token.startswith("_") or token.endswith("_"):
            raise self._error(f"Malformed numeric literal: {token!r}")
        cleaned = token.replace("_", "")
        if any(c in cleaned for c in (".", "e", "E")):
            try:
                return float(cleaned)
            except ValueError as exc:
                raise self._error(f"Invalid float literal: {token!r}") from exc
        if re.fullmatch(r"[+-]?(?:0|[1-9][0-9]*)", cleaned):
            return int(cleaned)
        raise self._error(f"Invalid literal value: {token!r}")

    def _enter_table(self, root: dict[str, Any], keys: list[str]) -> dict[str, Any]:
        node: dict[str, Any] = root
        for key in keys:
            existing = node.get(key)
            if existing is None:
                child: dict[str, Any] = {}
                node[key] = child
                node = child
            elif isinstance(existing, dict):
                node = existing
            elif isinstance(existing, list) and existing and isinstance(existing[-1], dict):
                node = existing[-1]
            else:
                raise self._error(f"Key '{key}' conflicts with non-table value")
        return node

    def _enter_array_table(self, root: dict[str, Any], keys: list[str]) -> dict[str, Any]:
        parent = self._enter_table(root, keys[:-1]) if len(keys) > 1 else root
        leaf = keys[-1]
        existing = parent.get(leaf)
        new_item: dict[str, Any] = {}
        if existing is None:
            parent[leaf] = [new_item]
        elif isinstance(existing, list):
            existing.append(new_item)
        else:
            raise self._error(f"Array table key '{leaf}' conflicts with existing non-array value")
        return new_item

    def _assign_dotted(self, table: dict[str, Any], keys: list[str], value: Any) -> None:
        node = table
        for key in keys[:-1]:
            existing = node.get(key)
            if existing is None:
                child: dict[str, Any] = {}
                node[key] = child
                node = child
            elif isinstance(existing, dict):
                node = existing
            else:
                raise self._error(f"Dotted key '{key}' conflicts with non-table value")
        leaf = keys[-1]
        if leaf in node:
            raise self._error(f"Duplicate key '{leaf}' in TOML table")
        node[leaf] = value


def parse_toml(text: str) -> dict[str, Any]:
    """Parse a TOML document using the pure-stdlib subset parser."""
    return _TomlParser(text).parse()


def format_toml_string(value: str) -> str:
    """Serialize a Python string as a TOML basic string."""
    parts: list[str] = ['"']
    for ch in value:
        if ch == "\\":
            parts.append("\\\\")
        elif ch == '"':
            parts.append('\\"')
        elif ch == "\n":
            parts.append("\\n")
        elif ch == "\t":
            parts.append("\\t")
        elif ch == "\r":
            parts.append("\\r")
        elif ch == "\b":
            parts.append("\\b")
        elif ch == "\f":
            parts.append("\\f")
        elif ord(ch) < 0x20 or ord(ch) == 0x7F:
            parts.append(f"\\u{ord(ch):04x}")
        else:
            parts.append(ch)
    parts.append('"')
    return "".join(parts)


def _validate_manifest_date(raw_val: object, *, idx: int, field_name: str) -> str:
    if not isinstance(raw_val, str) or not _ISO_DATE_RE.match(raw_val):
        raise LedgerError(
            f"Frozen manifest shard #{idx} has invalid '{field_name}': {raw_val!r}",
            exit_code=2,
            rule_id="ledger.invalid_manifest",
        )
    try:
        datetime.date.fromisoformat(raw_val)
    except ValueError as exc:
        raise LedgerError(
            f"Frozen manifest shard #{idx} has invalid calendar '{field_name}': {raw_val!r}",
            exit_code=2,
            rule_id="ledger.invalid_manifest",
        ) from exc
    return raw_val


def _is_canonical_rel_path(raw: str) -> bool:
    """Return True iff raw is already a normalized POSIX relative path without traversal."""
    if not raw or raw != raw.strip() or not raw.isprintable():
        return False
    if (
        raw.startswith("/")
        or raw.endswith("/")
        or raw == "."
        or raw.startswith("./")
        or raw.endswith("/.")
        or "\\" in raw
        or "//" in raw
        or ".." in raw
        or "/./" in raw
        or (len(raw) >= 2 and raw[1] == ":")
    ):
        return False
    return True


def _try_parse_canonical_manifest(text: str) -> tuple[FrozenShardEntry, ...] | None:
    """Fast-path parser for canonical serialized ledger_frozen.toml manifests.

    Returns None on any non-canonical syntax or validation issue so the caller falls
    back to the general TOML parser with full diagnostics.
    """
    entries: list[FrozenShardEntry] = []
    seen_schema = False
    in_shard = False
    path_v: str | None = None
    first_v: str | None = None
    last_v: str | None = None
    records_v: int | None = None
    lines_v: int | None = None
    sha_v: str | None = None
    frozen_v: str | None = None

    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped[0] == "#":
            continue
        if stripped == "[[shards]]":
            if not seen_schema:
                return None
            if in_shard:
                if (
                    path_v is None
                    or first_v is None
                    or last_v is None
                    or records_v is None
                    or lines_v is None
                    or sha_v is None
                    or frozen_v is None
                ):
                    return None
                entries.append(
                    FrozenShardEntry(
                        path=path_v,
                        first_date=first_v,
                        last_date=last_v,
                        records=records_v,
                        lines=lines_v,
                        sha256=sha_v,
                        frozen_at=frozen_v,
                    )
                )
            in_shard = True
            path_v = first_v = last_v = sha_v = frozen_v = None
            records_v = lines_v = None
            continue

        eq_idx = stripped.find("=")
        if eq_idx == -1:
            return None
        key = stripped[:eq_idx].strip()
        val_raw = stripped[eq_idx + 1 :].strip()

        if not in_shard:
            if key == "schema_version" and val_raw == "1" and not seen_schema:
                seen_schema = True
                continue
            return None

        if key in ("records", "lines"):
            if not (val_raw and val_raw.isascii() and val_raw.isdigit()):
                return None
            if len(val_raw) > 1 and val_raw[0] == "0":
                return None
            int_val = int(val_raw)
            if key == "records":
                if records_v is not None:
                    return None
                records_v = int_val
            else:
                if lines_v is not None:
                    return None
                lines_v = int_val
            continue

        if (
            len(val_raw) < 2
            or val_raw[0] != '"'
            or val_raw[-1] != '"'
            or "\\" in val_raw
            or val_raw.find('"', 1) != len(val_raw) - 1
        ):
            return None
        sval = val_raw[1:-1]

        if key == "path":
            if path_v is not None or not _is_canonical_rel_path(sval):
                return None
            path_v = sval
        elif key == "first_date":
            if first_v is not None or not is_valid_iso_date(sval):
                return None
            first_v = sval
        elif key == "last_date":
            if last_v is not None or not is_valid_iso_date(sval):
                return None
            last_v = sval
        elif key == "sha256":
            if sha_v is not None or len(sval) != 64 or _SHA256_RE.match(sval) is None:
                return None
            sha_v = sval
        elif key == "frozen_at":
            if frozen_v is not None or not sval.isprintable():
                return None
            f_stripped = sval.strip()
            if not f_stripped:
                return None
            frozen_v = f_stripped
        else:
            return None

    if not seen_schema:
        return None
    if in_shard:
        if (
            path_v is None
            or first_v is None
            or last_v is None
            or records_v is None
            or lines_v is None
            or sha_v is None
            or frozen_v is None
        ):
            return None
        entries.append(
            FrozenShardEntry(
                path=path_v,
                first_date=first_v,
                last_date=last_v,
                records=records_v,
                lines=lines_v,
                sha256=sha_v,
                frozen_at=frozen_v,
            )
        )
    return tuple(entries)


def parse_frozen_manifest(text: str) -> tuple[FrozenShardEntry, ...]:
    """Parse and validate a ledger_frozen.toml manifest."""
    fast_entries = _try_parse_canonical_manifest(text)
    if fast_entries is not None:
        return fast_entries
    data = parse_toml(text)
    schema_version = data.get("schema_version")
    if type(schema_version) is not int or schema_version != 1:
        raise LedgerError(
            f"Unsupported or missing frozen manifest schema_version: {schema_version!r} (expected 1)",
            exit_code=2,
            rule_id="ledger.invalid_manifest",
        )
    raw_shards = data.get("shards", [])
    if not isinstance(raw_shards, list):
        raise LedgerError(
            "Frozen manifest field 'shards' must be an array of tables.",
            exit_code=2,
            rule_id="ledger.invalid_manifest",
        )

    entries: list[FrozenShardEntry] = []
    for idx, item in enumerate(raw_shards):
        if not isinstance(item, dict):
            raise LedgerError(
                f"Frozen manifest shard entry #{idx} must be a table.",
                exit_code=2,
                rule_id="ledger.invalid_manifest",
            )
        raw_path = item.get("path")
        records = item.get("records")
        lines = item.get("lines")
        sha256 = item.get("sha256")
        frozen_at = item.get("frozen_at")

        if not isinstance(raw_path, str):
            raise LedgerError(
                f"Frozen manifest shard #{idx} missing string 'path'.",
                exit_code=2,
                rule_id="ledger.invalid_manifest",
            )
        norm_path = normalize_rel_path(raw_path, field_name=f"shards[{idx}].path")
        first_date = _validate_manifest_date(item.get("first_date"), idx=idx, field_name="first_date")
        last_date = _validate_manifest_date(item.get("last_date"), idx=idx, field_name="last_date")

        if type(records) is not int or records < 0:
            raise LedgerError(
                f"Frozen manifest shard #{idx} has invalid 'records': {records!r}",
                exit_code=2,
                rule_id="ledger.invalid_manifest",
            )
        if type(lines) is not int or lines < 0:
            raise LedgerError(
                f"Frozen manifest shard #{idx} has invalid 'lines': {lines!r}",
                exit_code=2,
                rule_id="ledger.invalid_manifest",
            )
        if not isinstance(sha256, str) or not _SHA256_RE.match(sha256):
            raise LedgerError(
                f"Frozen manifest shard #{idx} has invalid 'sha256': {sha256!r}",
                exit_code=2,
                rule_id="ledger.invalid_manifest",
            )
        if not isinstance(frozen_at, str) or not frozen_at.strip():
            raise LedgerError(
                f"Frozen manifest shard #{idx} has invalid 'frozen_at': {frozen_at!r}",
                exit_code=2,
                rule_id="ledger.invalid_manifest",
            )

        entries.append(
            FrozenShardEntry(
                path=norm_path,
                first_date=first_date,
                last_date=last_date,
                records=records,
                lines=lines,
                sha256=sha256,
                frozen_at=frozen_at.strip(),
            )
        )
    return tuple(entries)


def serialize_frozen_manifest(entries: Sequence[FrozenShardEntry]) -> str:
    """Serialize frozen shard entries to deterministic TOML."""
    out: list[str] = ["schema_version = 1\n"]
    for entry in entries:
        out.append("\n[[shards]]\n")
        out.append(f"path = {format_toml_string(entry.path.replace(chr(92), '/'))}\n")
        out.append(f"first_date = {format_toml_string(entry.first_date)}\n")
        out.append(f"last_date = {format_toml_string(entry.last_date)}\n")
        out.append(f"records = {entry.records}\n")
        out.append(f"lines = {entry.lines}\n")
        out.append(f"sha256 = {format_toml_string(entry.sha256)}\n")
        out.append(f"frozen_at = {format_toml_string(entry.frozen_at)}\n")
    return "".join(out)


def resolve_repo_root(start: Path) -> Path:
    """Find nearest enclosing Git repository root or .agents config root."""
    candidate = start.resolve()
    if candidate.is_file():
        candidate = candidate.parent
    while not candidate.exists() and candidate != candidate.parent:
        candidate = candidate.parent

    for current in (candidate, *candidate.parents):
        if (current / ".git").exists():
            return current
    for current in (candidate, *candidate.parents):
        if (current / ".agents" / "ledger-rotate.json").is_file():
            return current
    return candidate


def _resolve_main_repo_root(root: Path) -> Path | None:
    """If root is a linked Git worktree, resolve the primary repository root."""
    dot_git = root / ".git"
    if not dot_git.is_file():
        return None
    try:
        content = dot_git.read_text(encoding="utf-8")
    except OSError:
        return None
    gitdir_str = ""
    for line in content.splitlines():
        stripped = line.strip()
        if stripped.lower().startswith("gitdir:"):
            gitdir_str = stripped.split(":", 1)[1].strip()
            break
    if not gitdir_str:
        return None
    gitdir = Path(gitdir_str)
    if not gitdir.is_absolute():
        gitdir = (root / gitdir).resolve()
    else:
        gitdir = gitdir.resolve()

    commondir_file = gitdir / "commondir"
    if commondir_file.is_file():
        try:
            common_raw = commondir_file.read_text(encoding="utf-8").strip()
        except OSError:
            return None
        common_path = Path(common_raw)
        if not common_path.is_absolute():
            common_path = (gitdir / common_path).resolve()
        else:
            common_path = common_path.resolve()
        return common_path.parent

    if gitdir.parent.name == "worktrees" and gitdir.parent.parent.name == ".git":
        return gitdir.parent.parent.parent
    return None


def _build_config_from_mapping(raw: Mapping[str, Any], *, source: str) -> LedgerConfig:
    unknown = sorted(k for k in raw if k not in _KNOWN_CONFIG_KEYS)
    if unknown:
        raise LedgerError(
            f"Unknown configuration key(s) in {source}: {', '.join(unknown)}",
            exit_code=2,
            rule_id="ledger.invalid_config",
        )

    def _tuple_of_str(key: str, default: tuple[str, ...]) -> tuple[str, ...]:
        if key not in raw:
            return default
        val = raw[key]
        if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
            raise LedgerError(
                f"Config field '{key}' in {source} must be a list of strings.",
                exit_code=2,
                rule_id="ledger.invalid_config",
            )
        return tuple(val)

    def _bool_val(key: str, default: bool) -> bool:
        if key not in raw:
            return default
        val = raw[key]
        if type(val) is not bool:
            raise LedgerError(
                f"Config field '{key}' in {source} must be a boolean.",
                exit_code=2,
                rule_id="ledger.invalid_config",
            )
        return val

    return LedgerConfig(
        live_ledger=raw.get("live_ledger", DEFAULT_LIVE_LEDGER),
        archive_dir=raw.get("archive_dir", DEFAULT_ARCHIVE_DIR),
        archive_prefix=raw.get("archive_prefix", DEFAULT_ARCHIVE_PREFIX),
        frozen_manifest=raw.get("frozen_manifest", DEFAULT_FROZEN_MANIFEST),
        max_live_lines=raw.get("max_live_lines", DEFAULT_MAX_LIVE_LINES),
        advisory_warn_fraction=raw.get("advisory_warn_fraction", DEFAULT_ADVISORY_WARN_FRACTION),
        records_start_marker=raw.get("records_start_marker", DEFAULT_RECORDS_START_MARKER),
        preserved_sentinels=_tuple_of_str("preserved_sentinels", DEFAULT_PRESERVED_SENTINELS),
        record_date_patterns=_tuple_of_str("record_date_patterns", DEFAULT_RECORD_DATE_PATTERNS),
        enforce_shard_pointers=_bool_val("enforce_shard_pointers", DEFAULT_ENFORCE_SHARD_POINTERS),
        enforce_pre_merge_anchor_check=_bool_val(
            "enforce_pre_merge_anchor_check",
            DEFAULT_ENFORCE_PRE_MERGE_ANCHOR_CHECK,
        ),
        config_source=source,
    )


def _load_json_config(path: Path, *, source: str) -> LedgerConfig:
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise LedgerError(
            f"Unable to read config file {path}: {exc}",
            exit_code=2,
            rule_id="ledger.invalid_config",
        ) from exc
    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise LedgerError(
            f"Invalid JSON in config file {path}: {exc}",
            exit_code=2,
            rule_id="ledger.invalid_config",
        ) from exc
    if not isinstance(parsed, dict):
        raise LedgerError(
            f"Config file {path} must contain a JSON object at top level.",
            exit_code=2,
            rule_id="ledger.invalid_config",
        )
    return _build_config_from_mapping(parsed, source=source)


def _load_toml_config(path: Path, *, source: str, require_tool_table: bool) -> LedgerConfig | None:
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise LedgerError(
            f"Unable to read config file {path}: {exc}",
            exit_code=2,
            rule_id="ledger.invalid_config",
        ) from exc
    data = parse_toml(raw_text)
    tool_section = data.get("tool")
    if isinstance(tool_section, dict) and "git-ledger-rotate" in tool_section:
        sub = tool_section["git-ledger-rotate"]
        if not isinstance(sub, dict):
            raise LedgerError(
                f"[tool.git-ledger-rotate] in {path} must be a TOML table.",
                exit_code=2,
                rule_id="ledger.invalid_config",
            )
        return _build_config_from_mapping(sub, source=source)
    if require_tool_table:
        return None
    return _build_config_from_mapping(data, source=source)


def load_config(root: Path | None = None, config_path: Path | None = None) -> LedgerConfig:
    """Discover and validate LedgerConfig following deterministic precedence."""
    base_root = resolve_repo_root(root if root is not None else Path.cwd())

    env_cfg = os.environ.get(ENV_CONFIG_VAR, "").strip()
    explicit_path: Path | None = config_path
    if explicit_path is None and env_cfg:
        explicit_path = Path(env_cfg)

    if explicit_path is not None:
        resolved = explicit_path
        if not resolved.is_absolute():
            if resolved.exists():
                resolved = resolved.resolve()
            elif (base_root / resolved).exists():
                resolved = (base_root / resolved).resolve()
            else:
                resolved = resolved.resolve()
        if not resolved.is_file():
            raise LedgerError(
                f"Specified config file does not exist: {explicit_path}",
                exit_code=2,
                rule_id="ledger.invalid_config",
            )
        source_label = str(resolved)
        suffix = resolved.suffix.lower()
        if suffix == ".json":
            return _load_json_config(resolved, source=source_label)
        if suffix == ".toml":
            loaded = _load_toml_config(resolved, source=source_label, require_tool_table=False)
            assert loaded is not None
            return loaded
        raise LedgerError(
            f"Unsupported config file extension for {explicit_path} (expected .json or .toml).",
            exit_code=2,
            rule_id="ledger.invalid_config",
        )

    agents_json = base_root / ".agents" / "ledger-rotate.json"
    if agents_json.is_file():
        return _load_json_config(agents_json, source=".agents/ledger-rotate.json")

    pyproject = base_root / "pyproject.toml"
    if pyproject.is_file():
        loaded_py = _load_toml_config(
            pyproject,
            source="pyproject.toml",
            require_tool_table=True,
        )
        if loaded_py is not None:
            return loaded_py

    main_root = _resolve_main_repo_root(base_root)
    if main_root is not None and main_root != base_root:
        main_agents_json = main_root / ".agents" / "ledger-rotate.json"
        if main_agents_json.is_file():
            return _load_json_config(
                main_agents_json,
                source="main-repo:.agents/ledger-rotate.json",
            )
        main_pyproject = main_root / "pyproject.toml"
        if main_pyproject.is_file():
            loaded_main_py = _load_toml_config(
                main_pyproject,
                source="main-repo:pyproject.toml",
                require_tool_table=True,
            )
            if loaded_main_py is not None:
                return loaded_main_py

    return LedgerConfig(config_source="defaults")
