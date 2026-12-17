# SPDX-License-Identifier: MIT
"""Zero-dependency, read-only streaming byte scanner for on-disk / WAL Tier-A canary residue."""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple, Union

from erasure_audit.models import StorageFileHit

StoragePathItem = Union[str, Path]
StoragePathInput = Union[
    StoragePathItem,
    Sequence[StoragePathItem],
    Callable[[], Union[StoragePathItem, Sequence[StoragePathItem]]],
]


@dataclass(frozen=True)
class StorageScanConfig:
    """Safety limits for bounded, hang-proof local file byte scanning."""

    max_file_bytes: int = 64 * 1024 * 1024  # 64 MiB per file
    max_total_bytes: int = 256 * 1024 * 1024  # 256 MiB per arm
    max_files: int = 2_000
    max_depth: int = 8
    chunk_bytes: int = 1 * 1024 * 1024  # 1 MiB streaming window


@dataclass(frozen=True)
class StorageScanResult:
    """Sanitized summary of a read-only storage/WAL Tier-A byte scan."""

    matched_markers: List[str] = field(default_factory=list)
    file_hits: List[StorageFileHit] = field(default_factory=list)
    files_scanned: int = 0
    bytes_scanned: int = 0
    files_skipped_cap: int = 0


def normalize_storage_paths(raw: Optional[StoragePathInput]) -> List[Path]:
    """Normalize a single path, sequence of paths, or zero-arg callable into a deduplicated Path list."""
    if raw is None:
        return []
    val = raw() if callable(raw) else raw
    if val is None:
        return []
    items: Iterable[StoragePathItem]
    if isinstance(val, (str, Path, os.PathLike)):
        items = (val,)  # type: ignore[assignment]
    else:
        items = val  # type: ignore[assignment]

    out: List[Path] = []
    seen: Set[str] = set()
    for item in items:
        # Leading and trailing spaces can be part of a real filename.
        s = str(item)
        if not s:
            continue
        p = Path(s).expanduser()
        key = str(p)
        if key not in seen:
            seen.add(key)
            out.append(p)
    return out


def _sanitize_display_path(rel_posix: str) -> str:
    cleaned = "".join(ch for ch in rel_posix.replace("\\", "/") if ord(ch) >= 32 and ch != "\x7f")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    cleaned = cleaned.lstrip("/")
    parts = [pt for pt in cleaned.split("/") if pt and pt != ".."]
    result = "/".join(parts) or "storage-file"
    if len(result) > 160:
        result = "..." + result[-157:]
    return result


def _is_within_root(root_real: str, candidate_real: str) -> bool:
    try:
        return os.path.commonpath([root_real, candidate_real]) == root_real
    except ValueError:
        return False


def _discover_root_files(
    roots: Sequence[Path],
    config: StorageScanConfig,
) -> Tuple[List[Tuple[str, str]], int]:
    """Discover candidate regular file paths and sanitized labels across *roots*."""
    discovered: List[Tuple[str, str]] = []
    skipped = 0
    multi = len(roots) > 1

    for r_idx, root in enumerate(roots):
        prefix = f"storage[{r_idx}]/" if multi else ""
        try:
            root_str = os.fspath(root)
            lst = os.lstat(root_str)
        except OSError:
            continue

        root_real = os.path.realpath(root_str)
        try:
            st = os.stat(root_real)
        except OSError:
            continue

        if stat.S_ISREG(st.st_mode):
            if stat.S_ISLNK(lst.st_mode):
                # Explicit top-level symlink to a regular file is allowed when resolved
                pass
            base_name = os.path.basename(root_real)
            discovered.append((root_real, _sanitize_display_path(f"{prefix}{base_name}")))
            # Automatically probe SQLite companion sidecars (-wal, -shm, -journal) in same parent dir
            parent_real = os.path.dirname(root_real)
            for suffix in ("-wal", "-shm", "-journal"):
                sidecar = root_real + suffix
                try:
                    sc_lst = os.lstat(sidecar)
                except OSError:
                    continue
                if stat.S_ISLNK(sc_lst.st_mode):
                    skipped += 1
                    continue
                if stat.S_ISREG(sc_lst.st_mode) and _is_within_root(parent_real, os.path.realpath(sidecar)):
                    discovered.append((sidecar, _sanitize_display_path(f"{prefix}{os.path.basename(sidecar)}")))
            continue

        if not stat.S_ISDIR(st.st_mode):
            skipped += 1
            continue

        base_depth = root_real.rstrip(os.sep).count(os.sep)
        for dirpath, dirnames, filenames in os.walk(root_real, topdown=True, followlinks=False):
            cur_depth = dirpath.rstrip(os.sep).count(os.sep) - base_depth
            if cur_depth >= config.max_depth:
                dirnames[:] = []
            else:
                # Filter out symlinked subdirs that escape root_real
                kept_dirs: List[str] = []
                for dname in sorted(dirnames):
                    full_d = os.path.join(dirpath, dname)
                    try:
                        dlst = os.lstat(full_d)
                    except OSError:
                        continue
                    if stat.S_ISLNK(dlst.st_mode):
                        skipped += 1
                        continue
                    kept_dirs.append(dname)
                dirnames[:] = kept_dirs

            for fname in sorted(filenames):
                full_f = os.path.join(dirpath, fname)
                try:
                    flst = os.lstat(full_f)
                except OSError:
                    continue
                if stat.S_ISLNK(flst.st_mode):
                    target_real = os.path.realpath(full_f)
                    if not _is_within_root(root_real, target_real):
                        skipped += 1
                        continue
                    full_f = target_real
                try:
                    rel = os.path.relpath(full_f, root_real)
                except ValueError:
                    rel = fname
                discovered.append((full_f, _sanitize_display_path(f"{prefix}{rel}")))

    return discovered, skipped


def _compile_marker_specs(markers: Sequence[str]) -> List[Tuple[str, bool, bytes, bytes, bytes, bytes, bytes, bytes]]:
    """Precompile UTF-8 and UTF-16LE/BE byte needles for each unique Tier-A marker."""
    specs: List[Tuple[str, bool, bytes, bytes, bytes, bytes, bytes, bytes]] = []
    seen: Set[str] = set()
    for m in markers:
        text = (m or "").strip()
        if not text:
            continue
        key = text.lower()
        if key in seen:
            continue
        seen.add(key)
        is_ascii = text.isascii()
        u8_exact = text.encode("utf-8")
        u8_lower = text.lower().encode("utf-8")
        u16le_exact = text.encode("utf-16-le")
        u16le_lower = text.lower().encode("utf-16-le")
        u16be_exact = text.encode("utf-16-be")
        u16be_lower = text.lower().encode("utf-16-be")
        specs.append((text, is_ascii, u8_exact, u8_lower, u16le_exact, u16le_lower, u16be_exact, u16be_lower))
    return specs


def _count_needle_in_window(
    haystack: bytes,
    needle: bytes,
    tail_len: int,
    *,
    verify_raw: Optional[bytes] = None,
    verify_encoding: Optional[str] = None,
    expected_lower: Optional[str] = None,
) -> int:
    """Count occurrences of *needle* starting cleanly across the chunk boundary without double-counting."""
    nlen = len(needle)
    if nlen == 0 or len(haystack) < nlen:
        return 0
    pos = max(0, tail_len - nlen + 1)
    count = 0
    while True:
        idx = haystack.find(needle, pos)
        if idx == -1:
            break
        if verify_raw is not None and verify_encoding is not None and expected_lower is not None:
            raw_slice = verify_raw[idx : idx + nlen]
            try:
                if raw_slice.decode(verify_encoding, errors="strict").lower() == expected_lower:
                    count += 1
            except UnicodeDecodeError:
                pass
        else:
            count += 1
        pos = idx + nlen
    return count


def scan_storage_paths(
    paths: Sequence[Path],
    tier_a_markers: Sequence[str],
    config: Optional[StorageScanConfig] = None,
) -> StorageScanResult:
    """Scan local storage files in streaming chunks for verbatim Tier-A marker bytes."""
    cfg = config or StorageScanConfig()
    specs = _compile_marker_specs(tier_a_markers)
    candidates, skipped = _discover_root_files(paths, cfg)

    max_needle_len = 0
    for _m, _is_a, u8e, u8l, u16le, u16ll, u16be, u16bl in specs:
        max_needle_len = max(max_needle_len, len(u8e), len(u8l), len(u16le), len(u16ll), len(u16be), len(u16bl))
    overlap = max(0, max_needle_len - 1)

    open_flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    seen_inodes: Set[Tuple[int, int]] = set()
    files_scanned = 0
    bytes_scanned = 0
    file_hits: List[StorageFileHit] = []
    matched_order: List[str] = []
    matched_set: Set[str] = set()

    for file_path, display_path in candidates:
        if files_scanned >= cfg.max_files or bytes_scanned >= cfg.max_total_bytes:
            skipped += 1
            continue

        fd = -1
        try:
            fd = os.open(file_path, open_flags)
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                skipped += 1
                continue
            ino_key = (fst.st_dev, fst.st_ino)
            if ino_key in seen_inodes:
                continue
            seen_inodes.add(ino_key)

            fsize = int(fst.st_size)
            if fsize > cfg.max_file_bytes:
                skipped += 1
                continue
            if bytes_scanned + fsize > cfg.max_total_bytes:
                skipped += 1
                continue

            files_scanned += 1
            if fsize == 0 or not specs:
                continue

            marker_hits: List[str] = []
            marker_hit_set: Set[str] = set()
            enc_hits: List[str] = []
            enc_hit_set: Set[str] = set()
            total_file_matches = 0

            tail = b""
            with os.fdopen(fd, "rb") as fh:
                fd = -1  # owned by file object now
                while True:
                    chunk = fh.read(cfg.chunk_bytes)
                    if not chunk:
                        break
                    bytes_scanned += len(chunk)
                    tail_len = len(tail)
                    buf = tail + chunk
                    buf_low = buf.lower()

                    for marker, is_ascii, u8_exact, u8_lower, u16le_exact, u16le_lower, u16be_exact, u16be_lower in specs:
                        m_low = marker.lower()
                        # 1. UTF-8 / ASCII (exact + case-insensitive)
                        if is_ascii:
                            c_u8 = _count_needle_in_window(buf_low, u8_lower, tail_len)
                        else:
                            c_u8 = _count_needle_in_window(buf, u8_exact, tail_len)
                            if u8_lower != u8_exact:
                                c_u8 += _count_needle_in_window(buf_low, u8_lower, tail_len)

                        # 2. UTF-16LE (exact, plus verified ASCII case-insensitive)
                        if is_ascii:
                            c_16le = _count_needle_in_window(
                                buf_low,
                                u16le_lower,
                                tail_len,
                                verify_raw=buf,
                                verify_encoding="utf-16-le",
                                expected_lower=m_low,
                            )
                        else:
                            c_16le = _count_needle_in_window(buf, u16le_exact, tail_len)

                        # 3. UTF-16BE (exact, plus verified ASCII case-insensitive)
                        if is_ascii:
                            c_16be = _count_needle_in_window(
                                buf_low,
                                u16be_lower,
                                tail_len,
                                verify_raw=buf,
                                verify_encoding="utf-16-be",
                                expected_lower=m_low,
                            )
                        else:
                            c_16be = _count_needle_in_window(buf, u16be_exact, tail_len)

                        hit_sum = c_u8 + c_16le + c_16be
                        if hit_sum > 0:
                            total_file_matches += hit_sum
                            if marker not in marker_hit_set:
                                marker_hit_set.add(marker)
                                marker_hits.append(marker)
                            if marker not in matched_set:
                                matched_set.add(marker)
                                matched_order.append(marker)
                            if c_u8 > 0 and "utf-8" not in enc_hit_set:
                                enc_hit_set.add("utf-8")
                                enc_hits.append("utf-8")
                            if c_16le > 0 and "utf-16-le" not in enc_hit_set:
                                enc_hit_set.add("utf-16-le")
                                enc_hits.append("utf-16-le")
                            if c_16be > 0 and "utf-16-be" not in enc_hit_set:
                                enc_hit_set.add("utf-16-be")
                                enc_hits.append("utf-16-be")

                    tail = buf[-overlap:] if overlap > 0 else b""

            if total_file_matches > 0:
                file_hits.append(
                    StorageFileHit(
                        relative_path=display_path,
                        matched_markers=marker_hits,
                        match_count=total_file_matches,
                        encodings=enc_hits,
                        file_size_bytes=fsize,
                    )
                )
        except OSError:
            skipped += 1
        finally:
            if fd != -1:
                try:
                    os.close(fd)
                except OSError:
                    pass

    return StorageScanResult(
        matched_markers=matched_order,
        file_hits=file_hits,
        files_scanned=files_scanned,
        bytes_scanned=bytes_scanned,
        files_skipped_cap=skipped,
    )
