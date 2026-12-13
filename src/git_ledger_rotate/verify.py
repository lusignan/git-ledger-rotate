from __future__ import annotations

import functools
import hashlib
import os
import re
import subprocess
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from git_ledger_rotate.config import (
    DEFAULT_PRESERVED_SENTINELS,
    FrozenShardEntry,
    LedgerConfig,
    LedgerError,
    load_config,
    parse_frozen_manifest,
)
from git_ledger_rotate.parser import (
    _compute_fenced_ranges_with_status,
    _is_lf_or_crlf_only,
    _offset_in_fences,
    _ShardScanMeta,
    _sparse_candidate_lines,
    check_markdown_contiguity,
    check_structured_format,
    ledger_extension,
    ledger_format,
    parse_ledger,
    scan_shard_headers,
)

_POINTER_BULLET_RE = re.compile(r"^\s*-\s+Frozen shard:\s+`?([^\s`(]+)`?(?:\s+\(|$)")
_FROZEN_SHARD_RE = re.compile(r"Frozen shard:")
_GRANDFATHERABLE_SEALED_SHARD_CODES: frozenset[str] = frozenset({"interleaved_record"})


@functools.lru_cache(maxsize=32)
def _compile_shard_name_patterns(
    archive_prefix: str,
    expected_ext: str,
) -> tuple[re.Pattern[str], re.Pattern[str], re.Pattern[str]]:
    esc_prefix = re.escape(archive_prefix)
    esc_ext = re.escape(expected_ext)
    range_re = re.compile(
        rf"^{esc_prefix}_(\d{{4}}-\d{{2}}-\d{{2}})_to_(\d{{4}}-\d{{2}}-\d{{2}}){esc_ext}$"
    )
    month_re = re.compile(rf"^{esc_prefix}_(\d{{4}}-\d{{2}}){esc_ext}$")
    shard_re = re.compile(
        rf"^{esc_prefix}_"
        rf"(?:20\d{{2}}-\d{{2}}-\d{{2}}_to_20\d{{2}}-\d{{2}}-\d{{2}}|20\d{{2}}-\d{{2}}){esc_ext}$"
    )
    return range_re, month_re, shard_re


@dataclass(frozen=True)
class VerifyIssue:
    """One integrity, immutability, sentinel, or line-cap verification failure."""

    code: str
    path: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {
            "code": self.code,
            "path": self.path,
            "message": self.message,
        }


@dataclass(frozen=True)
class VerifyReport:
    """Result of verifying frozen shards, manifest integrity, sentinels, and live line cap."""

    ok: bool
    checked_shards: int
    live_lines: int
    max_live_lines: int
    issues: tuple[VerifyIssue, ...]
    grandfathered_issues: tuple[VerifyIssue, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "checked_shards": self.checked_shards,
            "live_lines": self.live_lines,
            "max_live_lines": self.max_live_lines,
            "issues": [issue.to_dict() for issue in self.issues],
            "grandfathered_issues": [issue.to_dict() for issue in self.grandfathered_issues],
        }

    def format_text(self) -> str:
        if self.ok:
            return (
                f"OK: verified {self.checked_shards} frozen shard(s); "
                f"live ledger has {self.live_lines}/{self.max_live_lines} lines."
            )
        lines: list[str] = [
            f"FAILED: {len(self.issues)} ledger verification issue(s) found "
            f"(checked {self.checked_shards} shard(s), live lines {self.live_lines}/{self.max_live_lines}):"
        ]
        for issue in self.issues:
            lines.append(f"  - [{issue.code}] {issue.path}: {issue.message}")
        return "\n".join(lines)


def _read_git_head_file(root: Path, rel_posix: str) -> str | None:
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "show", f"HEAD:{rel_posix}"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except (FileNotFoundError, OSError):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout


def _scan_live_ledger(
    live_text: str,
    sentinel_set: frozenset[str],
    sealed_headers: Mapping[str, tuple[str, int]],
    *,
    cfg: LedgerConfig | None = None,
    is_structured: bool = False,
    sealed_first_chars: frozenset[str] | None = None,
    has_subheading_out: list[bool] | None = None,
) -> tuple[
    int,
    list[str] | None,
    set[str],
    list[str],
    bool,
    tuple[list[tuple[int, int]], int | None] | None,
    bool,
]:
    """Single-pass non-fenced scanner for line count, sentinels, pointers, and resurrection prefilter."""
    found_sentinels: set[str] = set()
    referenced_shards: list[str] = []
    if _is_lf_or_crlf_only(live_text):
        text_len = len(live_text)
        find, rfind = live_text.find, live_text.rfind
        raw_opt: list[str] | None = None
        has_resurrection = False
        if sealed_headers:
            if sealed_first_chars is not None and len(sealed_first_chars) == 1:
                nl_count = live_text.count("\n")
                live_lines = (
                    (nl_count if live_text.endswith("\n") else nl_count + 1) if live_text else 0
                )
                first_ch = next(iter(sealed_first_chars))
                has_cr = "\r" in live_text
                track_sub = first_ch == "#" and has_subheading_out is not None
                saw_quad_hash = False
                completed_full_scan = True
                pos = find(first_ch, 0)
                hits = 0
                while pos != -1:
                    hits += 1
                    if hits > 2048:
                        raw_opt = live_text.splitlines()
                        live_lines = len(raw_opt)
                        has_resurrection = not sealed_headers.keys().isdisjoint(raw_opt)
                        completed_full_scan = False
                        break
                    if pos == 0 or live_text[pos - 1] == "\n":
                        if track_sub and not saw_quad_hash and live_text.startswith("####", pos):
                            saw_quad_hash = True
                        le = find("\n", pos)
                        if le == -1:
                            le = text_len
                        cand = (
                            live_text[pos : le - 1]
                            if (has_cr and le > pos and live_text[le - 1] == "\r")
                            else live_text[pos:le]
                        )
                        if cand in sealed_headers:
                            has_resurrection = True
                            completed_full_scan = False
                            break
                        pos = find(first_ch, le + 1) if le < text_len else -1
                    else:
                        pos = find(first_ch, pos + 1)
                if track_sub and completed_full_scan and has_subheading_out is not None:
                    has_subheading_out.append(saw_quad_hash)
            else:
                raw_opt = live_text.splitlines()
                live_lines = len(raw_opt)
                has_resurrection = not sealed_headers.keys().isdisjoint(raw_opt)
        else:
            nl_count = live_text.count("\n")
            live_lines = (nl_count if live_text.endswith("\n") else nl_count + 1) if live_text else 0
        fenced_status: tuple[list[tuple[int, int]], int | None] = (
            _compute_fenced_ranges_with_status(live_text)
            if ("`" in live_text and "```" in live_text)
            else ([], None)
        )
        fenced_ranges = fenced_status[0]
        for sentinel in sentinel_set:
            if not sentinel:
                continue
            pos, f_idx = find(sentinel, 0), 0
            while pos != -1:
                ls, le = rfind("\n", 0, pos) + 1, find("\n", pos)
                le = text_len if le == -1 else le
                in_f, f_idx = _offset_in_fences(ls, fenced_ranges, f_idx)
                if not in_f and live_text[ls:le].strip() == sentinel:
                    found_sentinels.add(sentinel)
                    break
                pos = find(sentinel, le + 1) if le < text_len else -1
        f_idx = 0
        last_le = -1
        fs_pos = find("F", 0)
        fs_hits = 0
        while fs_pos != -1:
            fs_hits += 1
            if fs_hits > 512:
                for fs_match in _FROZEN_SHARD_RE.finditer(live_text, fs_pos):
                    pos = fs_match.start()
                    if pos <= last_le:
                        continue
                    ls, le = rfind("\n", 0, pos) + 1, find("\n", pos)
                    le = text_len if le == -1 else le
                    last_le = le
                    in_f, f_idx = _offset_in_fences(ls, fenced_ranges, f_idx)
                    if not in_f:
                        m = _POINTER_BULLET_RE.match(live_text[ls:le].rstrip())
                        if m is not None:
                            referenced_shards.append(m.group(1).replace("\\", "/"))
                break
            if live_text.startswith("Frozen shard:", fs_pos):
                if fs_pos > last_le:
                    ls, le = rfind("\n", 0, fs_pos) + 1, find("\n", fs_pos)
                    le = text_len if le == -1 else le
                    last_le = le
                    in_f, f_idx = _offset_in_fences(ls, fenced_ranges, f_idx)
                    if not in_f:
                        m = _POINTER_BULLET_RE.match(live_text[ls:le].rstrip())
                        if m is not None:
                            referenced_shards.append(m.group(1).replace("\\", "/"))
                    fs_pos = find("F", le + 1) if le < text_len else -1
                    continue
            fs_pos = find("F", fs_pos + 1)
        return (
            live_lines,
            raw_opt,
            found_sentinels,
            referenced_shards,
            has_resurrection,
            fenced_status,
            True,
        )
    raw_lines = live_text.splitlines()
    has_fences = "```" in live_text
    has_pointer = "Frozen shard:" in live_text
    sentinel_firsts = frozenset(tok[0] for tok in sentinel_set if tok)

    nl_count = live_text.count("\n")
    expected_lf_lines = (nl_count if live_text.endswith("\n") else nl_count + 1) if live_text else 0
    use_sparse = (
        len(raw_lines) == expected_lf_lines
        and ("\r" not in live_text or live_text.count("\r") == live_text.count("\r\n"))
    )
    has_resurrection_candidate = bool(sealed_headers) and (
        not use_sparse or not sealed_headers.keys().isdisjoint(raw_lines)
    )
    if use_sparse:
        needles: list[str] = []
        if has_fences:
            needles.append("```")
        if has_pointer:
            needles.append("Frozen shard:")
        needles.extend(sentinel_set)
        scan_indices = _sparse_candidate_lines(
            live_text,
            tuple(needles),
            include_iso_20_dates=False,
        )
    else:
        scan_indices = list(range(len(raw_lines)))

    fence_len = 0
    for idx in scan_indices:
        line = raw_lines[idx]
        if has_fences and "```" in line:
            stripped_leading = line.lstrip(" ")
            if len(line) - len(stripped_leading) <= 3 and stripped_leading.startswith("```"):
                tick_count = len(stripped_leading) - len(stripped_leading.lstrip("`"))
                if fence_len == 0:
                    fence_len = tick_count
                    continue
                if tick_count >= fence_len and not stripped_leading[tick_count:].strip():
                    fence_len = 0
                    continue
        if fence_len > 0:
            continue
        if sentinel_firsts and line:
            first_ch = line[0]
            if first_ch in sentinel_firsts or first_ch in (" ", "\t"):
                stripped = line.strip()
                if stripped in sentinel_set:
                    found_sentinels.add(stripped)
        if has_pointer and "Frozen shard:" in line:
            match = _POINTER_BULLET_RE.match(line.rstrip())
            if match is not None:
                referenced_shards.append(match.group(1).replace("\\", "/"))

    return (
        len(raw_lines),
        raw_lines,
        found_sentinels,
        referenced_shards,
        has_resurrection_candidate,
        None,
        False,
    )


def _check_span_overlap(
    span_start: str,
    span_end: str,
    prior_spans: list[tuple[str, str, str]],
) -> str | None:
    for prev_path, prev_start, prev_end in prior_spans:
        if span_start < prev_start:
            return (
                f"Shard date range [{span_start}..{span_end}] precedes prior sealed shard "
                f"'{prev_path}' [{prev_start}..{prev_end}] (reversed chronology)."
            )
        if span_start < prev_end and prev_start < span_end:
            return (
                f"Shard date range [{span_start}..{span_end}] overlaps prior sealed shard "
                f"'{prev_path}' [{prev_start}..{prev_end}]."
            )
        if span_start < prev_end:
            return (
                f"Shard start date {span_start} precedes prior sealed shard "
                f"'{prev_path}' end date {prev_end}."
            )
    return None


def verify_repository(
    root: Path,
    cfg: LedgerConfig | None = None,
    *,
    check_git_head_immutability: bool = False,
) -> VerifyReport:
    """Verify frozen manifest SHA-256 hashes, unlisted shards, sentinels, and live line cap."""
    effective_cfg = cfg if cfg is not None else load_config(root)
    issues: list[VerifyIssue] = []
    grandfathered_issues: list[VerifyIssue] = []

    head_manifest_loaded = False
    head_manifest_text: str | None = None
    head_entries: tuple[FrozenShardEntry, ...] = ()
    head_sha_by_path: dict[str, str] = {}

    def _load_head_manifest() -> None:
        nonlocal head_manifest_loaded, head_manifest_text, head_entries
        if head_manifest_loaded:
            return
        head_manifest_loaded = True
        head_manifest_text = _read_git_head_file(root, effective_cfg.frozen_manifest)
        if head_manifest_text is not None:
            try:
                head_entries = parse_frozen_manifest(head_manifest_text)
            except LedgerError:
                head_entries = ()
            else:
                for head_entry in head_entries:
                    head_sha_by_path.setdefault(head_entry.path, head_entry.sha256)

    root_str = os.fspath(root)
    manifest_file_str = os.path.join(root_str, effective_cfg.frozen_manifest)
    manifest_present = False
    manifest_entries: tuple[FrozenShardEntry, ...] = ()
    listed_paths: set[str] = set()
    listed_sha_by_path: dict[str, str] = {}

    # 1. Parse frozen manifest if present.
    manifest_text: str | None = None
    try:
        with open(manifest_file_str, encoding="utf-8") as mf:
            manifest_text = mf.read()
        manifest_present = True
    except (FileNotFoundError, IsADirectoryError):
        pass
    except (UnicodeDecodeError, OSError) as exc:
        if not (isinstance(exc, PermissionError) and os.path.isdir(manifest_file_str)):
            manifest_present = True
            issues.append(
                VerifyIssue(
                    "invalid_manifest",
                    effective_cfg.frozen_manifest,
                    f"Malformed frozen manifest: {exc}",
                )
            )
    if manifest_text is not None:
        try:
            manifest_entries = parse_frozen_manifest(manifest_text)
        except LedgerError as exc:
            issues.append(
                VerifyIssue(
                    code="invalid_manifest",
                    path=effective_cfg.frozen_manifest,
                    message=f"Malformed frozen manifest: {exc}",
                )
            )
        else:
            for entry in manifest_entries:
                if entry.path in listed_paths:
                    issues.append(
                        VerifyIssue(
                            code="duplicate_shard",
                            path=entry.path,
                            message=f"Duplicate shard entry in {effective_cfg.frozen_manifest}: {entry.path}",
                        )
                    )
                else:
                    listed_paths.add(entry.path)
                    listed_sha_by_path[entry.path] = entry.sha256

    # 2. Recompute SHA-256, validate date ranges/chronology, format, contiguity, and sealed headers.
    sealed_headers: dict[str, tuple[str, int]] = {}
    sealed_first_chars: set[str] = set()
    sealed_uids: dict[str, tuple[str, int]] = {}
    prior_spans: list[tuple[str, str, str]] = []
    seen_step2: set[str] = set()
    expected_ext = ledger_extension(effective_cfg.live_ledger)
    fmt = ledger_format(effective_cfg.live_ledger)
    is_structured = fmt in ("jsonl", "csv", "tsv")
    range_name_re, month_name_re, shard_name_re = _compile_shard_name_patterns(
        effective_cfg.archive_prefix,
        expected_ext,
    )

    for entry in manifest_entries:
        is_duplicate = entry.path in seen_step2
        if not is_duplicate:
            seen_step2.add(entry.path)

        shard_path_str = os.path.join(root_str, entry.path)
        shard_bytes: bytes | None = None
        try:
            with open(shard_path_str, "rb") as sf:
                shard_bytes = sf.read()
        except (FileNotFoundError, IsADirectoryError):
            pass
        except PermissionError:
            if os.path.isfile(shard_path_str):
                raise
        if shard_bytes is None:
            issues.append(
                VerifyIssue(
                    code="missing_shard",
                    path=entry.path,
                    message=f"Sealed shard listed in {effective_cfg.frozen_manifest} is missing on disk.",
                )
            )
            if entry.first_date > entry.last_date:
                issues.append(
                    VerifyIssue(
                        code="shard_date_mismatch",
                        path=entry.path,
                        message=(
                            f"Manifest first_date {entry.first_date} exceeds "
                            f"last_date {entry.last_date}."
                        ),
                    )
                )
            if not is_duplicate:
                span_start = min(entry.first_date, entry.last_date)
                span_end = max(entry.first_date, entry.last_date)
                overlap_msg = _check_span_overlap(span_start, span_end, prior_spans)
                if overlap_msg is not None:
                    issues.append(
                        VerifyIssue(
                            code="overlapping_shard_dates",
                            path=entry.path,
                            message=overlap_msg,
                        )
                    )
                prior_spans.append((entry.path, span_start, span_end))
            continue

        actual_sha = hashlib.sha256(shard_bytes).hexdigest()
        sha_matches_manifest = actual_sha == entry.sha256
        if not sha_matches_manifest:
            issues.append(
                VerifyIssue(
                    code="sha256_mismatch",
                    path=entry.path,
                    message=(
                        f"Frozen shard SHA-256 mismatch (expected {entry.sha256}, actual {actual_sha}). "
                        f"Restore the immutable shard and append corrections to {effective_cfg.live_ledger}."
                    ),
                )
            )

        shard_text = shard_bytes.decode("utf-8", errors="replace")
        s_meta_box: list[_ShardScanMeta] = []
        shard_headers = scan_shard_headers(
            shard_text, effective_cfg, fmt=fmt, meta_out=s_meta_box
        )
        if is_structured:
            for code, msg in check_structured_format(shard_text, fmt):
                issues.append(VerifyIssue(code=code, path=entry.path, message=msg))
        else:
            s_meta = s_meta_box[0] if s_meta_box else None
            contiguity_issues, shard_uids = check_markdown_contiguity(
                shard_text,
                effective_cfg,
                is_shard=True,
                precomputed_headers=shard_headers,
                precomputed_fences=s_meta.fenced_status if s_meta is not None else None,
                precomputed_is_lf_crlf=s_meta.is_lf_crlf if s_meta is not None else None,
                precomputed_header_offsets=s_meta.header_offsets if s_meta is not None else None,
                precomputed_marker_after=s_meta.marker_after if s_meta is not None else None,
            )
            shard_grandfathered = False
            if (
                not is_duplicate
                and sha_matches_manifest
                and contiguity_issues
                and any(
                    code in _GRANDFATHERABLE_SEALED_SHARD_CODES
                    for code, _msg in contiguity_issues
                )
            ):
                _load_head_manifest()
                shard_grandfathered = head_sha_by_path.get(entry.path) == actual_sha
            for code, msg in contiguity_issues:
                issue = VerifyIssue(code=code, path=entry.path, message=msg)
                if shard_grandfathered and code in _GRANDFATHERABLE_SEALED_SHARD_CODES:
                    grandfathered_issues.append(issue)
                else:
                    issues.append(issue)
            if not is_duplicate:
                for uid, uid_line in shard_uids.items():
                    prior_uid_origin = sealed_uids.get(uid)
                    if prior_uid_origin is not None:
                        origin_shard, origin_line = prior_uid_origin
                        issues.append(
                            VerifyIssue(
                                code="overlapping_shard_dates",
                                path=entry.path,
                                message=(
                                    f"Line {uid_line} duplicates sealed ledger UID '{uid}' "
                                    f"already archived in '{origin_shard}':{origin_line}."
                                ),
                            )
                        )
                    else:
                        sealed_uids[uid] = (entry.path, uid_line)
        if not is_duplicate:
            if sealed_headers:
                for start_line, _iso_date, hdr in shard_headers:
                    prior_origin = sealed_headers.get(hdr)
                    if prior_origin is not None:
                        origin_shard, origin_line = prior_origin
                        hdr_sha = hashlib.sha256(hdr.encode("utf-8")).hexdigest()[:12]
                        issues.append(
                            VerifyIssue(
                                code="overlapping_shard_dates",
                                path=entry.path,
                                message=(
                                    f"Line {start_line} duplicates sealed record header {hdr!r} "
                                    f"(sha256={hdr_sha}) already archived in "
                                    f"'{origin_shard}':{origin_line}."
                                ),
                            )
                        )
            entry_path = entry.path
            for start_line, _iso_date, hdr in shard_headers:
                if hdr not in sealed_headers:
                    sealed_headers[hdr] = (entry_path, start_line)
                    if hdr:
                        sealed_first_chars.add(hdr[0])

        shard_name = entry.path.rsplit("/", 1)[-1]
        m_range = range_name_re.match(shard_name)
        m_month = month_name_re.match(shard_name)

        if not shard_headers:
            issues.append(
                VerifyIssue(
                    code="shard_date_mismatch",
                    path=entry.path,
                    message=(
                        f"Sealed shard contains zero parseable dated records "
                        f"(manifest declares [{entry.first_date}..{entry.last_date}])."
                    ),
                )
            )
            eff_start = min(entry.first_date, entry.last_date)
            eff_end = max(entry.first_date, entry.last_date)
        else:
            shard_dates = [iso_date for _ln, iso_date, _hdr in shard_headers]
            actual_min = min(shard_dates)
            actual_max = max(shard_dates)
            eff_start, eff_end = actual_min, actual_max
            mismatch_reasons: list[str] = []
            if entry.first_date != actual_min or entry.last_date != actual_max:
                mismatch_reasons.append(
                    f"manifest [{entry.first_date}..{entry.last_date}] != "
                    f"actual [{actual_min}..{actual_max}]"
                )
            if m_range is not None:
                if m_range.group(1) != actual_min or m_range.group(2) != actual_max:
                    mismatch_reasons.append(
                        f"filename range [{m_range.group(1)}..{m_range.group(2)}] != "
                        f"actual [{actual_min}..{actual_max}]"
                    )
            elif m_month is not None:
                if actual_min[:7] != m_month.group(1) or actual_max[:7] != m_month.group(1):
                    mismatch_reasons.append(
                        f"filename month {m_month.group(1)} does not match "
                        f"actual [{actual_min}..{actual_max}]"
                    )
            else:
                mismatch_reasons.append(
                    f"filename '{shard_name}' does not match expected archive_prefix "
                    f"'{effective_cfg.archive_prefix}' naming convention"
                )
            if mismatch_reasons:
                issues.append(
                    VerifyIssue(
                        code="shard_date_mismatch",
                        path=entry.path,
                        message="; ".join(mismatch_reasons) + ".",
                    )
                )

        if not is_duplicate:
            overlap_msg = _check_span_overlap(eff_start, eff_end, prior_spans)
            if (
                overlap_msg is None
                and entry.first_date <= entry.last_date
                and (entry.first_date, entry.last_date) != (eff_start, eff_end)
            ):
                overlap_msg = _check_span_overlap(entry.first_date, entry.last_date, prior_spans)
            if overlap_msg is not None:
                issues.append(
                    VerifyIssue(
                        code="overlapping_shard_dates",
                        path=entry.path,
                        message=overlap_msg,
                    )
                )
            prior_spans.append((entry.path, eff_start, eff_end))

    # 3. Detect unlisted shards on disk under archive_dir.
    archive_dir_path = (
        root if effective_cfg.archive_dir in ("", ".") else root / effective_cfg.archive_dir
    )
    unlisted_reported: set[str] = set()
    if archive_dir_path.is_dir():
        try:
            dir_entries = sorted(os.scandir(archive_dir_path), key=lambda e: e.name)
        except OSError:
            dir_entries = []
        for dir_entry in dir_entries:
            if not dir_entry.is_file():
                continue
            if shard_name_re.match(dir_entry.name):
                rel_shard = (
                    dir_entry.name
                    if effective_cfg.archive_dir in ("", ".")
                    else f"{effective_cfg.archive_dir}/{dir_entry.name}"
                )
                if rel_shard not in listed_paths and rel_shard not in unlisted_reported:
                    unlisted_reported.add(rel_shard)
                    issues.append(
                        VerifyIssue(
                            code="unlisted_shard",
                            path=rel_shard,
                            message=(
                                f"Shard file on disk is not registered in "
                                f"{effective_cfg.frozen_manifest}."
                            ),
                        )
                    )

    # 4. Enforce append-only manifest immutability against Git HEAD when requested.
    if check_git_head_immutability:
        _load_head_manifest()
        if head_manifest_text is not None:
            if head_entries and not manifest_present:
                issues.append(
                    VerifyIssue(
                        code="manifest_tampered",
                        path=effective_cfg.frozen_manifest,
                        message=(
                            f"Frozen manifest {effective_cfg.frozen_manifest} was deleted after "
                            "sealing shards in HEAD."
                        ),
                    )
                )
            else:
                for head_entry in head_entries:
                    wt_sha = listed_sha_by_path.get(head_entry.path)
                    if wt_sha is None:
                        issues.append(
                            VerifyIssue(
                                code="manifest_tampered",
                                path=head_entry.path,
                                message=(
                                    f"Previously sealed shard {head_entry.path} from HEAD was "
                                    f"removed from {effective_cfg.frozen_manifest}."
                                ),
                            )
                        )
                    elif wt_sha != head_entry.sha256:
                        issues.append(
                            VerifyIssue(
                                code="manifest_tampered",
                                path=head_entry.path,
                                message=(
                                    f"Sealed shard {head_entry.path} sha256 in "
                                    f"{effective_cfg.frozen_manifest} was altered relative to HEAD "
                                    f"(HEAD={head_entry.sha256}, working_tree={wt_sha})."
                                ),
                            )
                        )

    # 5. Verify live ledger presence, referenced shards, preserved sentinels, and line cap.
    live_path_str = os.path.join(root_str, effective_cfg.live_ledger)
    live_lines = 0
    live_text: str | None = None
    try:
        with open(live_path_str, encoding="utf-8") as lf:
            live_text = lf.read()
    except (FileNotFoundError, IsADirectoryError):
        pass
    except PermissionError:
        if os.path.isfile(live_path_str):
            raise
    if live_text is None:
        issues.append(
            VerifyIssue(
                code="missing_live_ledger",
                path=effective_cfg.live_ledger,
                message=f"Live ledger file is missing on disk: {effective_cfg.live_ledger}",
            )
        )
    else:
        sentinel_set = frozenset(effective_cfg.preserved_sentinels)
        live_sub_box: list[bool] = []
        (
            live_lines, live_raw_lines, found_sentinels, referenced_shards,
            has_resurrection_candidate, live_fences, live_lf_crlf,
        ) = _scan_live_ledger(
            live_text,
            sentinel_set,
            sealed_headers,
            cfg=effective_cfg,
            is_structured=is_structured,
            sealed_first_chars=frozenset(sealed_first_chars) if sealed_first_chars else None,
            has_subheading_out=live_sub_box if not is_structured else None,
        )

        if effective_cfg.enforce_shard_pointers:
            referenced_set = set(referenced_shards)
            missing_ptr_reported: set[str] = set()
            for entry in manifest_entries:
                if entry.path not in referenced_set and entry.path not in missing_ptr_reported:
                    missing_ptr_reported.add(entry.path)
                    issues.append(
                        VerifyIssue(
                            code="missing_shard_pointer",
                            path=entry.path,
                            message=(
                                f"Sealed shard {entry.path} is missing a '- Frozen shard:' pointer "
                                f"bullet in {effective_cfg.live_ledger}."
                            ),
                        )
                    )
            orphan_ptr_reported: set[str] = set()
            for ref_path in referenced_shards:
                if ref_path not in listed_paths and ref_path not in orphan_ptr_reported:
                    orphan_ptr_reported.add(ref_path)
                    issues.append(
                        VerifyIssue(
                            code="orphan_shard_pointer",
                            path=ref_path,
                            message=(
                                f"Pointer bullet in {effective_cfg.live_ledger} references shard "
                                f"{ref_path} which is not sealed in {effective_cfg.frozen_manifest}."
                            ),
                        )
                    )
        else:
            for ref_path in referenced_shards:
                if ref_path not in listed_paths and ref_path not in unlisted_reported:
                    unlisted_reported.add(ref_path)
                    issues.append(
                        VerifyIssue(
                            code="unlisted_shard",
                            path=ref_path,
                            message=(
                                f"Shard referenced in {effective_cfg.live_ledger} is not sealed in "
                                f"{effective_cfg.frozen_manifest}."
                            ),
                        )
                    )

        if has_resurrection_candidate:
            live_parsed = parse_ledger(live_text, effective_cfg)
            for live_rec in live_parsed.records:
                hdr = live_rec.raw_lines[0].rstrip("\r\n")
                origin = sealed_headers.get(hdr)
                if origin is not None:
                    origin_shard, origin_line = origin
                    hdr_sha = hashlib.sha256(hdr.encode("utf-8")).hexdigest()[:12]
                    issues.append(
                        VerifyIssue(
                            code="resurrected_sealed_record",
                            path=effective_cfg.live_ledger,
                            message=(
                                f"Line {live_rec.start_line} resurrects sealed record header {hdr!r} "
                                f"(sha256={hdr_sha}) already archived in {origin_shard}:{origin_line}."
                            ),
                        )
                    )

        if is_structured:
            for code, msg in check_structured_format(live_text, fmt):
                issues.append(VerifyIssue(code=code, path=effective_cfg.live_ledger, message=msg))
        else:
            live_contiguity_issues, live_uids = check_markdown_contiguity(
                live_text,
                effective_cfg,
                precomputed_lines=live_raw_lines,
                precomputed_fences=live_fences,
                precomputed_is_lf_crlf=live_lf_crlf if live_fences is not None else None,
                precomputed_has_subheading=live_sub_box[0] if live_sub_box else None,
            )
            for code, msg in live_contiguity_issues:
                issues.append(VerifyIssue(code=code, path=effective_cfg.live_ledger, message=msg))
            for uid, uid_line in live_uids.items():
                prior_uid_origin = sealed_uids.get(uid)
                if prior_uid_origin is not None:
                    origin_shard, origin_line = prior_uid_origin
                    issues.append(
                        VerifyIssue(
                            code="resurrected_sealed_record",
                            path=effective_cfg.live_ledger,
                            message=(
                                f"Line {uid_line} resurrects sealed ledger UID '{uid}' "
                                f"already archived in {origin_shard}:{origin_line}."
                            ),
                        )
                    )

        default_md_sentinels = frozenset(DEFAULT_PRESERVED_SENTINELS)
        for sentinel in effective_cfg.preserved_sentinels:
            if not sentinel:
                continue
            if is_structured and sentinel in default_md_sentinels:
                continue
            if sentinel not in found_sentinels:
                issues.append(
                    VerifyIssue(
                        code="missing_sentinel",
                        path=effective_cfg.live_ledger,
                        message=(
                            f"Required preserved sentinel missing outside code fences in "
                            f"{effective_cfg.live_ledger}: {sentinel}"
                        ),
                    )
                )

        if live_lines > effective_cfg.max_live_lines:
            issues.append(
                VerifyIssue(
                    code="line_cap_exceeded",
                    path=effective_cfg.live_ledger,
                    message=(
                        f"Live ledger has {live_lines} lines, exceeding max_live_lines="
                        f"{effective_cfg.max_live_lines}. Run: git-ledger-rotate --plan"
                    ),
                )
            )

    return VerifyReport(
        ok=len(issues) == 0,
        checked_shards=len(manifest_entries),
        live_lines=live_lines,
        max_live_lines=effective_cfg.max_live_lines,
        issues=tuple(issues),
        grandfathered_issues=tuple(grandfathered_issues),
    )
