from __future__ import annotations

import hashlib
import os
import re
import subprocess
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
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
    _sparse_candidate_lines,
    check_markdown_contiguity,
    check_structured_format,
    ledger_extension,
    ledger_format,
    parse_ledger,
    scan_shard_headers,
)

_POINTER_BULLET_RE = re.compile(r"^\s*-\s+Frozen shard:\s+`?([^\s`(]+)`?(?:\s+\(|$)")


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

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "checked_shards": self.checked_shards,
            "live_lines": self.live_lines,
            "max_live_lines": self.max_live_lines,
            "issues": [issue.to_dict() for issue in self.issues],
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
) -> tuple[list[str], set[str], list[str], bool]:
    """Single-pass non-fenced scanner for line count, sentinels, pointers, and resurrection prefilter."""
    raw_lines = live_text.splitlines()
    found_sentinels: set[str] = set()
    referenced_shards: list[str] = []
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

    return raw_lines, found_sentinels, referenced_shards, has_resurrection_candidate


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

    manifest_path = root / effective_cfg.frozen_manifest
    manifest_entries: tuple[FrozenShardEntry, ...] = ()
    listed_paths: set[str] = set()
    listed_sha_by_path: dict[str, str] = {}

    # 1. Parse frozen manifest if present.
    if manifest_path.is_file():
        try:
            manifest_text = manifest_path.read_text(encoding="utf-8")
            manifest_entries = parse_frozen_manifest(manifest_text)
        except (LedgerError, UnicodeDecodeError, OSError) as exc:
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
    sealed_uids: dict[str, tuple[str, int]] = {}
    valid_date_cache: dict[str, bool] = {}
    prior_spans: list[tuple[str, str, str]] = []
    seen_step2: set[str] = set()
    expected_ext = ledger_extension(effective_cfg.live_ledger)
    fmt = ledger_format(effective_cfg.live_ledger)
    is_structured = fmt in ("jsonl", "csv", "tsv")
    esc_prefix = re.escape(effective_cfg.archive_prefix)
    esc_ext = re.escape(expected_ext)
    range_name_re = re.compile(
        rf"^{esc_prefix}_(\d{{4}}-\d{{2}}-\d{{2}})_to_(\d{{4}}-\d{{2}}-\d{{2}}){esc_ext}$"
    )
    month_name_re = re.compile(rf"^{esc_prefix}_(\d{{4}}-\d{{2}}){esc_ext}$")

    for entry in manifest_entries:
        is_duplicate = entry.path in seen_step2
        if not is_duplicate:
            seen_step2.add(entry.path)

        shard_file = root / entry.path
        if not shard_file.is_file():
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

        shard_bytes = shard_file.read_bytes()
        actual_sha = hashlib.sha256(shard_bytes).hexdigest()
        if actual_sha != entry.sha256:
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
        shard_headers = scan_shard_headers(shard_text, effective_cfg, valid_date_cache)
        if is_structured:
            for code, msg in check_structured_format(shard_text, fmt):
                issues.append(VerifyIssue(code=code, path=entry.path, message=msg))
        else:
            contiguity_issues, shard_uids = check_markdown_contiguity(
                shard_text,
                effective_cfg,
                is_shard=True,
                precomputed_headers=shard_headers,
            )
            for code, msg in contiguity_issues:
                issues.append(VerifyIssue(code=code, path=entry.path, message=msg))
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
            for start_line, _iso_date, hdr in shard_headers:
                if hdr not in sealed_headers:
                    sealed_headers[hdr] = (entry.path, start_line)

        shard_name = PurePosixPath(entry.path).name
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
    shard_name_re = re.compile(
        rf"^{esc_prefix}_"
        rf"(?:20\d{{2}}-\d{{2}}-\d{{2}}_to_20\d{{2}}-\d{{2}}-\d{{2}}|20\d{{2}}-\d{{2}}){esc_ext}$"
    )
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
        head_manifest_text = _read_git_head_file(root, effective_cfg.frozen_manifest)
        if head_manifest_text is not None:
            try:
                head_entries = parse_frozen_manifest(head_manifest_text)
            except LedgerError:
                head_entries = ()
            if head_entries and not manifest_path.is_file():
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
    live_path = root / effective_cfg.live_ledger
    live_lines = 0
    if not live_path.is_file():
        issues.append(
            VerifyIssue(
                code="missing_live_ledger",
                path=effective_cfg.live_ledger,
                message=f"Live ledger file is missing on disk: {effective_cfg.live_ledger}",
            )
        )
    else:
        live_text = live_path.read_text(encoding="utf-8")
        sentinel_set = frozenset(effective_cfg.preserved_sentinels)
        (
            live_raw_lines,
            found_sentinels,
            referenced_shards,
            has_resurrection_candidate,
        ) = _scan_live_ledger(live_text, sentinel_set, sealed_headers)
        live_lines = len(live_raw_lines)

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
    )
