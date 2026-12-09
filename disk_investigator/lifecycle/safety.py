"""
Shared lifecycle safety, path validation, lease locking, ownership verification,
transaction recovery, and canonical skill deployment helpers for Disk Investigator.

Used uniformly across installer.py, uninstall_core.py, update_engine.py,
and update_from_github.py to guarantee consistent fail-closed invariants.
"""

from __future__ import annotations

from contextlib import contextmanager
import copy
import datetime
import errno
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import threading
import time
import uuid
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Set, Tuple

if sys.platform != "win32":
    import fcntl
else:
    fcntl = None  # type: ignore[assignment]

from .common import (
    APP_NAME,
    LEGACY_EXE_NAME,
    LEGACY_SKILL_MANAGED_REL_FILES,
    PRIMARY_EXE_NAME,
    RUNTIME_INTERNAL_DIR_NAME,
    SKILL_BUNDLE_REL_FILES,
    SKILL_FOLDER_NAME,
    compute_sha256,
    get_target_directories,
)

CANONICAL_SKILL_MANAGED_REL_FILES: Set[str] = {
    "SKILL.md",
    "references/README.md",
} | set(SKILL_BUNDLE_REL_FILES)

LEGACY_SKILL_ALLOWLIST: Set[str] = set(LEGACY_SKILL_MANAGED_REL_FILES)

SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
SEMVER_LIKE_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:[.\-+][A-Za-z0-9.\-+]+)?$")
DEFAULT_LOCK_TIMEOUT_SECONDS = 600.0
DEFAULT_GUARD_TIMEOUT_SECONDS = 5.0
TRANSACTION_JOURNAL_FILENAME = "journal.json"
LEGACY_OWNERSHIP_FILENAME = "legacy_ownership.json"
_TX_STAGE_FILENAME_RE = re.compile(r"^\.journal\.json\.txstage\.[0-9]+\.[0-9a-f]{10}\.tmp$")
_TX_RETIRE_MARKER_PREFIX = ".tx_retire."
_TX_RETIRE_MARKER_SUFFIX = ".json"
_TX_RETIRE_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_TX_RETIRE_MARKER_ALLOWED_KEYS: Set[str] = {
    "schema_version",
    "tx_id",
    "terminal_phase",
    "journal_sha256",
}
_WINDOWS_RESERVED_DEVICE_NAMES: Set[str] = (
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)
_STAGING_BACKUP_LEAF_RE = re.compile(r"^staging_[0-9a-f]{12}_.+\.rollback$")
TERMINAL_TX_PHASES: Set[str] = {"committed", "rolled_back"}
TX_PRE_MUTATION_PHASES: Set[str] = {"initializing", "snapshotting", "snapshot_abort"}
TX_RECOVERABLE_ROLLBACK_PHASES: Set[str] = {
    "applying",
    "manifest_committed",
    "rolling_back",
    "rollback_partial_failed",
}
TX_RECOVERABLE_FORWARD_PHASES: Set[str] = {
    "verified_committed",
    "post_commit_cleanup",
}
VALID_TX_PHASES: Set[str] = (
    TX_PRE_MUTATION_PHASES
    | TX_RECOVERABLE_ROLLBACK_PHASES
    | TX_RECOVERABLE_FORWARD_PHASES
    | TERMINAL_TX_PHASES
)
ALLOWED_TX_PHASE_TRANSITIONS: Dict[str, Set[str]] = {
    "initializing": {"snapshotting", "snapshot_abort"},
    "snapshotting": {"snapshotting", "applying", "snapshot_abort", "rolling_back", "rollback_partial_failed"},
    "snapshot_abort": {"snapshot_abort", "rolled_back"},
    "applying": {"manifest_committed", "verified_committed", "rolling_back", "rollback_partial_failed"},
    "manifest_committed": {"verified_committed", "rolling_back", "rollback_partial_failed"},
    "rolling_back": {"rolling_back", "rollback_partial_failed", "rolled_back"},
    "rollback_partial_failed": {"rolling_back", "rollback_partial_failed", "rolled_back"},
    "verified_committed": {"post_commit_cleanup", "committed"},
    "post_commit_cleanup": {"post_commit_cleanup", "committed"},
    "committed": set(),
    "rolled_back": set(),
}
VALID_SNAPSHOT_STATES: Set[str] = {"none_needed", "pending_copy", "verified", "collision_aborted"}
VALID_ROLLBACK_MODES: Set[str] = {"restore", "snapshot_abort"}
VALID_TX_ITEM_TYPES: Set[str] = {"file", "dir_archive"}
_ITEM_ALLOWED_KEYS: Set[str] = {
    "dst",
    "bak_rel",
    "had_item",
    "orig_sha256",
    "restored",
    "target_sha256",
    "staging_rel",
    "snapshot_state",
    "item_type",
}
_JOURNAL_ALLOWED_KEYS: Set[str] = {
    "schema_version",
    "tx_id",
    "owner_pid",
    "phase",
    "created_at",
    "updated_at",
    "items",
    "recovery_preserved",
    "rollback_mode",
}


def is_valid_sha256_hex(value: Any) -> bool:
    """Returns True only when value is a canonical 64-character hex SHA-256 digest."""
    return isinstance(value, str) and bool(SHA256_HEX_RE.fullmatch(value.strip()))


def is_user_backup_file(path: Path) -> bool:
    """Identifies protected user backup artifacts regardless of extension or manifest."""
    return ".user-backup-" in path.name


def compute_sha256_bytes(data: bytes) -> str:
    """Computes lowercase hex SHA-256 digest of an in-memory bytes buffer."""
    return hashlib.sha256(data).hexdigest().lower()


def _validate_safe_zip_member_name(name: str, *, strip_prefix: Optional[str] = None) -> PurePosixPath:
    """Validates a ZIP archive member path against ZipSlip, drive letters, traversal, and NUL bytes."""
    if not isinstance(name, str) or not name or "\\" in name or ":" in name or "\x00" in name:
        raise ValueError(f"Unsafe archive entry path: {name!r}")
    pure = PurePosixPath(name)
    if pure.is_absolute():
        raise ValueError(f"Absolute archive entry path rejected: {name!r}")
    for part in pure.parts:
        if _is_unsafe_component(part):
            raise ValueError(f"Unsafe archive path segment '{part}' in {name!r}")
    if strip_prefix is not None:
        if not pure.parts or pure.parts[0] != strip_prefix or len(pure.parts) < 2:
            raise ValueError(f"Archive entry '{name}' does not live under '{strip_prefix}/'")
        pure = PurePosixPath(*pure.parts[1:])
    return pure


def collect_safe_tree_hashes(
    root_dir: Path,
    *,
    trusted_root: Optional[Path] = None,
    rel_prefix: str = "",
) -> Dict[str, str]:
    """
    Walks a directory tree without following symlinks/junctions and returns sorted
    `rel_posix -> sha256_lower` mapping for every regular file inside.
    """
    anchor = trusted_root if trusted_root is not None else root_dir.parent
    reparse_hit = find_reparse_in_chain(root_dir, anchor=anchor, check_anchor_parent=True)
    if reparse_hit is not None:
        raise RuntimeError(f"Directory ancestor fails reparse safety check: {reparse_hit}")
    if not os.path.lexists(os.fspath(root_dir)) or is_reparse_or_symlink(root_dir) or not root_dir.is_dir():
        raise RuntimeError(f"Target directory is missing or unsafe: {root_dir}")

    collected: List[Tuple[str, str]] = []
    stack: List[Path] = [root_dir]
    prefix_clean = rel_prefix.strip("/")
    while stack:
        cur = stack.pop()
        for child in sorted(cur.iterdir(), key=lambda p: p.name):
            if is_reparse_or_symlink(child):
                raise RuntimeError(f"Reparse/symlink detected inside runtime tree: {child}")
            rel = child.relative_to(root_dir).as_posix()
            if child.is_dir():
                stack.append(child)
            elif child.is_file():
                full_rel = f"{prefix_clean}/{rel}" if prefix_clean else rel
                collected.append((full_rel, compute_sha256(child).lower()))
            else:
                raise RuntimeError(f"Unsupported non-file/non-dir entry inside runtime tree: {child}")

    collected.sort(key=lambda item: (item[0].lower(), item[0]))
    return dict(collected)


def _write_deterministic_zip_entry(
    zf: zipfile.ZipFile,
    rel_posix: str,
    raw_bytes: bytes,
) -> None:
    """Writes a deterministic ZIP entry with normalized timestamp and POSIX mode."""
    zinfo = zipfile.ZipInfo(filename=rel_posix, date_time=(2026, 1, 1, 0, 0, 0))
    ext = Path(rel_posix).suffix.lower()
    perm = 0o755 if ext in (".exe", ".dll", ".pyd") else 0o644
    zinfo.external_attr = (stat.S_IFREG | perm) << 16
    zinfo.compress_type = zipfile.ZIP_DEFLATED
    zf.writestr(zinfo, raw_bytes)


def _write_deterministic_dir_zip_stream(
    src_dir: Path,
    stream: Any,
    file_hashes: Dict[str, str],
) -> None:
    """Writes a deterministic ZIP archive of `src_dir` entries into binary `stream`."""
    sorted_rels = sorted(file_hashes.keys(), key=lambda r: (r.lower(), r))
    with zipfile.ZipFile(stream, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel_posix in sorted_rels:
            file_path = src_dir / Path(rel_posix)
            if is_reparse_or_symlink(file_path) or not file_path.is_file():
                raise RuntimeError(f"Unsafe or missing file while archiving runtime dir: {file_path}")
            with open(file_path, "rb") as handle:
                _write_deterministic_zip_entry(zf, rel_posix, handle.read())


def stage_runtime_zip_exe_and_digest(
    src_zip: Path,
    exe_out_path: Path,
    *,
    exe_name: str = PRIMARY_EXE_NAME,
    internal_prefix: str = RUNTIME_INTERNAL_DIR_NAME,
    trusted_root: Optional[Path] = None,
) -> Tuple[str, Dict[str, str]]:
    """
    Validates a `--onedir` runtime ZIP archive, extracts `exe_name` atomically to `exe_out_path`,
    and computes `(internal_archive_sha256, {"_internal/<rel>": file_sha256})` in memory
    without writing intermediate `_internal` files to TEMP.
    """
    import tempfile

    safe_z, reason_z = inspect_path_safety(src_zip)
    if not safe_z or reason_z == "missing" or is_reparse_or_symlink(src_zip) or not src_zip.is_file():
        raise RuntimeError(f"Runtime archive missing or unsafe ({reason_z}): {src_zip}")

    root_for_exe = trusted_root if trusted_root is not None else exe_out_path.parent
    validate_safe_mutation_path(exe_out_path, trusted_root=root_for_exe)
    exe_out_path.parent.mkdir(parents=True, exist_ok=True)

    found_exe = False
    internal_entries: List[Tuple[str, bytes, str]] = []
    with zipfile.ZipFile(src_zip, mode="r") as zf:
        for info in zf.infolist():
            unix_mode = (info.external_attr >> 16) & 0o170000
            if stat.S_ISLNK(unix_mode):
                raise RuntimeError(f"Archive contains forbidden symlink entry: '{info.filename}'")
            if info.is_dir():
                continue
            clean_all = _validate_safe_zip_member_name(info.filename, strip_prefix=None)
            raw = zf.read(info.filename)
            if clean_all.as_posix() == exe_name:
                expected_exe_sha = compute_sha256_bytes(raw)
                with open(exe_out_path, "wb") as handle:
                    handle.write(raw)
                    handle.flush()
                if compute_sha256(exe_out_path).lower() != expected_exe_sha:
                    raise RuntimeError(f"Extracted launcher SHA-256 mismatch: {exe_name}")
                found_exe = True
            elif clean_all.parts and clean_all.parts[0] == internal_prefix and len(clean_all.parts) >= 2:
                rel_internal = PurePosixPath(*clean_all.parts[1:]).as_posix()
                internal_entries.append((rel_internal, raw, compute_sha256_bytes(raw)))
            else:
                raise RuntimeError(f"Unexpected entry inside runtime archive: '{info.filename}'")

    if not found_exe:
        raise RuntimeError(f"Runtime archive missing '{exe_name}'")
    if not internal_entries:
        raise RuntimeError(f"Runtime archive missing '{internal_prefix}/' payload files")

    internal_entries.sort(key=lambda item: (item[0].lower(), item[0]))
    runtime_hashes: Dict[str, str] = {}
    with tempfile.SpooledTemporaryFile(max_size=64 * 1024 * 1024) as buf:
        with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf_out:
            for rel_internal, raw_bytes, file_sha in internal_entries:
                _write_deterministic_zip_entry(zf_out, rel_internal, raw_bytes)
                runtime_hashes[f"{internal_prefix}/{rel_internal}"] = file_sha
        buf.seek(0)
        h = hashlib.sha256()
        while chunk := buf.read(65536):
            h.update(chunk)
        internal_archive_sha = h.hexdigest().lower()

    return internal_archive_sha, runtime_hashes


def compute_dir_archive_sha256(
    src_dir: Path,
    *,
    trusted_root: Optional[Path] = None,
) -> str:
    """Computes canonical deterministic ZIP archive SHA-256 for `src_dir`."""
    import tempfile

    file_hashes = collect_safe_tree_hashes(src_dir, trusted_root=trusted_root)
    with tempfile.SpooledTemporaryFile(max_size=64 * 1024 * 1024) as buf:
        _write_deterministic_dir_zip_stream(src_dir, buf, file_hashes)
        buf.seek(0)
        h = hashlib.sha256()
        while chunk := buf.read(65536):
            h.update(chunk)
        return h.hexdigest().lower()


def build_deterministic_dir_zip(
    src_dir: Path,
    dst_zip: Path,
    *,
    trusted_root: Optional[Path] = None,
) -> Tuple[str, Dict[str, str]]:
    """
    Atomically builds a deterministic ZIP of `src_dir` at `dst_zip`.
    Returns `(zip_sha256, {rel_posix: file_sha256})`.
    """
    file_hashes = collect_safe_tree_hashes(src_dir, trusted_root=trusted_root)
    dst_root = dst_zip.parent
    validate_safe_mutation_path(dst_zip, trusted_root=dst_root)
    dst_root.mkdir(parents=True, exist_ok=True)
    tmp_zip = dst_zip.with_name(f".{dst_zip.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
    fd = os.open(os.fspath(tmp_zip), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        try:
            handle = os.fdopen(fd, "wb")
        except Exception:
            os.close(fd)
            raise
        with handle:
            _write_deterministic_dir_zip_stream(src_dir, handle, file_hashes)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(os.fspath(tmp_zip), os.fspath(dst_zip))
    except Exception:
        try:
            if os.path.lexists(os.fspath(tmp_zip)):
                tmp_zip.unlink(missing_ok=True)
        except Exception:
            pass
        raise
    return compute_sha256(dst_zip).lower(), file_hashes


def _safe_remove_dir_tree_unchecked_children(
    target_dir: Path,
    *,
    trusted_root: Path,
) -> None:
    """Removes a verified non-reparse directory tree without following any junctions/symlinks."""
    if not os.path.lexists(os.fspath(target_dir)):
        return
    validate_safe_mutation_path(target_dir, trusted_root=trusted_root)
    if is_reparse_or_symlink(target_dir) or not target_dir.is_dir():
        raise RuntimeError(f"Refusing to delete unsafe or non-directory path: {target_dir}")
    dirs_bottom_up: List[Path] = []
    stack: List[Path] = [target_dir]
    while stack:
        cur = stack.pop()
        if is_reparse_or_symlink(cur):
            raise RuntimeError(f"Reparse/symlink encountered during safe directory removal: {cur}")
        dirs_bottom_up.append(cur)
        for child in list(cur.iterdir()):
            if is_reparse_or_symlink(child):
                raise RuntimeError(f"Reparse/symlink child preserved during removal: {child}")
            if child.is_dir():
                stack.append(child)
            elif child.is_file():
                child.unlink()
                if os.path.lexists(os.fspath(child)):
                    raise RuntimeError(f"Failed to delete file during directory cleanup: {child}")
            else:
                raise RuntimeError(f"Unsupported entry during directory cleanup: {child}")
    for d in reversed(dirs_bottom_up):
        d.rmdir()
        if os.path.lexists(os.fspath(d)):
            raise RuntimeError(f"Failed to remove empty directory: {d}")


def swap_staged_directory(
    staged_dir: Path,
    dst_dir: Path,
    *,
    trusted_root: Path,
) -> None:
    """
    Atomically promotes `staged_dir` (sibling of `dst_dir`) to `dst_dir`.
    Moves pre-existing `dst_dir` aside first and restores it if promotion fails.
    """
    validate_safe_mutation_path(staged_dir, trusted_root=trusted_root)
    validate_safe_mutation_path(dst_dir, trusted_root=trusted_root)
    if is_reparse_or_symlink(staged_dir) or not staged_dir.is_dir():
        raise RuntimeError(f"Staged directory is invalid: {staged_dir}")

    backup_old_dir: Optional[Path] = None
    if os.path.lexists(os.fspath(dst_dir)):
        if is_reparse_or_symlink(dst_dir) or not dst_dir.is_dir():
            raise RuntimeError(f"Existing destination is unsafe or not a directory: {dst_dir}")
        backup_old_dir = dst_dir.with_name(f".old_{dst_dir.name}_{uuid.uuid4().hex[:8]}")
        os.replace(os.fspath(dst_dir), os.fspath(backup_old_dir))

    try:
        os.replace(os.fspath(staged_dir), os.fspath(dst_dir))
    except Exception:
        if backup_old_dir is not None and os.path.lexists(os.fspath(backup_old_dir)) and not os.path.lexists(os.fspath(dst_dir)):
            try:
                os.replace(os.fspath(backup_old_dir), os.fspath(dst_dir))
            except Exception:
                pass
        raise

    if backup_old_dir is not None and os.path.lexists(os.fspath(backup_old_dir)):
        _safe_remove_dir_tree_unchecked_children(backup_old_dir, trusted_root=trusted_root)


def extract_verified_dir_zip(
    src_zip: Path,
    dst_dir: Path,
    *,
    trusted_root: Path,
    expected_zip_sha256: Optional[str] = None,
    strip_prefix: Optional[str] = None,
) -> Dict[str, str]:
    """
    Safely extracts a ZIP directory tree into a staged sibling folder, verifies per-file
    SHA-256 integrity, and promotes it atomically to `dst_dir`.
    """
    safe_z, reason_z = inspect_path_safety(src_zip)
    if not safe_z or reason_z == "missing" or is_reparse_or_symlink(src_zip) or not src_zip.is_file():
        raise RuntimeError(f"Archive payload missing or unsafe ({reason_z}): {src_zip}")
    if expected_zip_sha256 is not None:
        actual_zip_sha = compute_sha256(src_zip).lower()
        if actual_zip_sha != expected_zip_sha256.lower():
            raise RuntimeError(
                f"Archive payload SHA-256 mismatch for '{src_zip.name}': "
                f"expected={expected_zip_sha256.lower()[:12]}..., got={actual_zip_sha[:12]}..."
            )

    validate_safe_mutation_path(dst_dir, trusted_root=trusted_root)
    dst_dir.parent.mkdir(parents=True, exist_ok=True)
    staged_dir = dst_dir.parent / f".stage_{dst_dir.name}_{os.getpid()}_{uuid.uuid4().hex[:8]}"
    staged_dir.mkdir(parents=True, exist_ok=False)

    extracted_hashes: Dict[str, str] = {}
    try:
        staged_resolved = staged_dir.resolve(strict=False)
        with zipfile.ZipFile(src_zip, mode="r") as zf:
            for info in zf.infolist():
                unix_mode = (info.external_attr >> 16) & 0o170000
                if stat.S_ISLNK(unix_mode):
                    raise RuntimeError(f"Archive contains forbidden symlink entry: '{info.filename}'")
                if info.is_dir():
                    continue
                if strip_prefix is not None and not info.filename.startswith(f"{strip_prefix}/"):
                    continue
                clean_rel = _validate_safe_zip_member_name(info.filename, strip_prefix=strip_prefix)
                out_path = staged_dir / Path(*clean_rel.parts)
                try:
                    out_path.resolve(strict=False).relative_to(staged_resolved)
                except ValueError as esc_exc:
                    raise RuntimeError(f"Archive entry escapes staging root: '{info.filename}'") from esc_exc
                out_path.parent.mkdir(parents=True, exist_ok=True)
                data = zf.read(info.filename)
                expected_entry_sha = compute_sha256_bytes(data)
                with open(out_path, "wb") as handle:
                    handle.write(data)
                    handle.flush()
                actual_entry_sha = compute_sha256(out_path).lower()
                if actual_entry_sha != expected_entry_sha:
                    raise RuntimeError(f"Extracted file hash mismatch for '{clean_rel.as_posix()}'")
                extracted_hashes[clean_rel.as_posix()] = actual_entry_sha

        if not extracted_hashes:
            raise RuntimeError(f"Archive yielded zero files for '{dst_dir.name}'")
        swap_staged_directory(staged_dir, dst_dir, trusted_root=trusted_root)
        return extracted_hashes
    except Exception:
        if os.path.lexists(os.fspath(staged_dir)):
            try:
                _safe_remove_dir_tree_unchecked_children(staged_dir, trusted_root=trusted_root)
            except Exception:
                pass
        raise


def inspect_path_safety(path: Path) -> Tuple[bool, str]:
    """
    Inspects a single lexical path segment with os.lstat (no symlink/junction traversal).
    Distinguishes legitimately missing paths (ENOENT) from metadata access failures.
    Never returns True when metadata inspection fails.
    """
    try:
        st = os.lstat(os.fspath(path))
    except FileNotFoundError:
        return True, "missing"
    except NotADirectoryError:
        return False, "not_a_directory"
    except OSError as exc:
        return False, f"metadata_access_error:{exc}"
    except Exception as exc:
        return False, f"metadata_access_error:{exc}"

    if stat.S_ISLNK(st.st_mode):
        return False, "symlink"
    if sys.platform == "win32":
        attrs = getattr(st, "st_file_attributes", 0)
        if attrs & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            return False, "reparse_point"
    return True, "ok"


def is_reparse_or_symlink(path: Path) -> bool:
    """
    Fail-closed reparse/symlink check: returns True if path is a symlink/junction/reparse point
    OR if metadata inspection fails with a non-ENOENT error.
    """
    safe, _reason = inspect_path_safety(path)
    return not safe


def _is_unsafe_component(part: str) -> bool:
    if not part or part in (".", ".."):
        return True
    if any(ord(ch) < 32 for ch in part):
        return True
    if ":" in part:
        return True
    if part.endswith(" ") or part.endswith("."):
        return True
    stem = part.split(".", 1)[0].upper()
    if stem in _WINDOWS_RESERVED_DEVICE_NAMES:
        return True
    return False


def _is_valid_tx_id(tx_id: Any) -> bool:
    if not isinstance(tx_id, str) or not tx_id or len(tx_id) > 128:
        return False
    if "/" in tx_id or "\\" in tx_id or "\x00" in tx_id:
        return False
    if tx_id.lower().startswith(_TX_RETIRE_MARKER_PREFIX):
        return False
    return not _is_unsafe_component(tx_id)


def _tx_retire_marker_path(tx_root: Path, tx_id: str) -> Path:
    return tx_root / f"{_TX_RETIRE_MARKER_PREFIX}{tx_id}{_TX_RETIRE_MARKER_SUFFIX}"


def _classify_marker_filename(name: str) -> Tuple[Optional[str], bool, bool]:
    """
    Inspects an enumerated transaction-root filename as a potential retirement marker.
    Returns (raw_tx_id, is_marker_candidate, is_canonical_case).
    """
    low = name.lower()
    if not low.startswith(_TX_RETIRE_MARKER_PREFIX):
        return None, False, False
    if not low.endswith(_TX_RETIRE_MARKER_SUFFIX):
        return None, True, False
    raw_id = name[len(_TX_RETIRE_MARKER_PREFIX) : -len(_TX_RETIRE_MARKER_SUFFIX)]
    if not _is_valid_tx_id(raw_id):
        return None, True, False
    canonical_case = (
        name == f"{_TX_RETIRE_MARKER_PREFIX}{raw_id}{_TX_RETIRE_MARKER_SUFFIX}"
    )
    return raw_id, True, canonical_case


def _parse_retire_marker_name(name: str) -> Tuple[Optional[str], bool]:
    """
    Returns (tx_id, is_marker_candidate).
    Rejects noncanonical casing or malformed names fail-closed with tx_id=None.
    """
    raw_id, is_cand, canon_case = _classify_marker_filename(name)
    if not is_cand:
        return None, False
    if raw_id is None or not canon_case:
        return None, True
    return raw_id, True


def _lexical_segments(path: Path) -> List[Path]:
    abs_p = Path(os.path.abspath(os.fspath(path)))
    return [p for p in reversed(abs_p.parents) if p.parent != p] + [abs_p]


def find_reparse_in_chain(
    target: Path,
    anchor: Optional[Path] = None,
    check_anchor_parent: bool = True,
) -> Optional[Path]:
    """
    Validates every lexical ancestor and target component without dereferencing junctions/symlinks.
    Checks all ancestors above optional anchor up to filesystem root (not only below anchor),
    plus rejects '..', ADS/colon components, trailing spaces/dots on Windows, and metadata errors.
    """
    raw_target = Path(os.fspath(target))
    if ".." in raw_target.parts:
        return target
    if anchor is not None:
        raw_anchor = Path(os.fspath(anchor))
        if ".." in raw_anchor.parts:
            return anchor

    chain: List[Path] = []
    seen: Set[str] = set()

    def _add_path_chain(p: Path) -> Optional[Path]:
        abs_p = Path(os.path.abspath(os.fspath(p)))
        # Keep drive/root component check separated from child names
        root_anchor = Path(abs_p.anchor) if abs_p.anchor else Path("/")
        for seg in _lexical_segments(abs_p):
            if seg == root_anchor:
                continue
            key = os.path.normcase(os.fspath(seg))
            if key not in seen:
                seen.add(key)
                chain.append(seg)
        return None

    if anchor is not None:
        _add_path_chain(anchor)
        if not check_anchor_parent and anchor.parent != anchor:
            # Even when check_anchor_parent is explicitly False, never skip higher ancestors
            pass
    _add_path_chain(target)

    # POSIX macOS /tmp and /var compatibility guard if ever run outside Windows
    skip_posix_prefixes: Set[str] = set()
    if sys.platform == "darwin":
        skip_posix_prefixes = {"/var", "/tmp"}

    anchor_depth = len(Path(os.path.abspath(os.fspath(anchor))).parts) if anchor is not None else 0

    for seg in chain:
        if os.fspath(seg) in skip_posix_prefixes:
            continue
        if len(seg.parts) > anchor_depth and _is_unsafe_component(seg.name):
            return seg
        if ":" in seg.name:
            return seg
        safe, _reason = inspect_path_safety(seg)
        if not safe:
            return seg
    return None


def validate_safe_mutation_path(
    target: Path,
    trusted_root: Optional[Path] = None,
) -> None:
    """
    Raises RuntimeError if target or any lexical ancestor fails reparse/metadata/boundary checks.
    Must be invoked prior to creating backups, temp staging files, writes, or deletes.
    """
    hit = find_reparse_in_chain(target, anchor=trusted_root, check_anchor_parent=True)
    if hit is not None:
        safe, reason = inspect_path_safety(hit)
        raise RuntimeError(
            f"Đường dẫn đích hoặc thư mục cha không an toàn ({reason if not safe else 'traversal'}): {hit} (Fail-Closed)."
        )

    if trusted_root is not None:
        root_hit = find_reparse_in_chain(trusted_root, anchor=trusted_root, check_anchor_parent=True)
        if root_hit is not None:
            safe_r, reason_r = inspect_path_safety(root_hit)
            raise RuntimeError(
                f"Thư mục gốc không an toàn ({reason_r if not safe_r else 'traversal'}): {root_hit} (Fail-Closed)."
            )
        try:
            resolved_root = trusted_root.resolve(strict=False)
            resolved_target = target.resolve(strict=False)
            resolved_target.relative_to(resolved_root)
        except Exception as exc:
            raise RuntimeError(
                f"Đường dẫn thoát khỏi phạm vi an toàn '{trusted_root}': {target} ({exc})."
            ) from exc


def allocate_unique_backup_path(
    dest_dir: Path,
    filename: str,
    ts_str: Optional[str] = None,
    trusted_root: Optional[Path] = None,
) -> Path:
    """
    Allocates a collision-safe .user-backup-* destination path and validates safety
    of both dest_dir and the chosen candidate path before returning.
    """
    anchor = trusted_root or dest_dir
    validate_safe_mutation_path(dest_dir, trusted_root=anchor)
    stamp = ts_str or datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    candidate = dest_dir / f"{filename}.user-backup-{stamp}"
    counter = 1
    while os.path.lexists(os.fspath(candidate)):
        candidate = dest_dir / f"{filename}.user-backup-{stamp}_{counter}"
        counter += 1
    validate_safe_mutation_path(candidate, trusted_root=anchor)
    return candidate


def _load_json_strict_unique_keys(raw_text: str) -> Any:
    """Parses JSON rejecting duplicate object keys at any nesting level."""
    def _reject_duplicates(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        obj: Dict[str, Any] = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"Duplicate JSON key '{k}'")
            obj[k] = v
        return obj

    return json.loads(raw_text, object_pairs_hook=_reject_duplicates)


def _is_strict_int(value: Any) -> bool:
    """Returns True only for genuine integers (rejects bool)."""
    return isinstance(value, int) and not isinstance(value, bool)


def _copy_file_durable_exclusive(src: Path, dst: Path) -> None:
    """Creates dst exclusively (O_CREAT | O_EXCL), copies src bytes, and fsyncs."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(os.fspath(dst), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        with os.fdopen(fd, "wb") as out_f:
            with open(src, "rb") as in_f:
                shutil.copyfileobj(in_f, out_f, 65536)
            out_f.flush()
            os.fsync(out_f.fileno())
    except Exception:
        try:
            dst.unlink(missing_ok=True)
        except Exception:
            pass
        raise
    try:
        shutil.copystat(src, dst)
    except Exception:
        pass


def _open_exclusive_temp_file(
    dest_path: Path,
    anchor: Path,
    tmp_path: Optional[Path] = None,
    nonce_prefix: Optional[str] = None,
) -> Tuple[int, Path]:
    """
    Validates dest_path and allocates an exclusive staging file (O_CREAT | O_EXCL).
    Never overwrites or truncates pre-existing regular files or reparses.
    """
    validate_safe_mutation_path(dest_path, trusted_root=anchor)
    if tmp_path is not None:
        validate_safe_mutation_path(tmp_path, trusted_root=anchor)
        if os.path.lexists(os.fspath(tmp_path)):
            raise FileExistsError(f"Refusing to overwrite pre-existing temp path: {tmp_path}")
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(os.fspath(tmp_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        return fd, tmp_path

    dest_path.parent.mkdir(parents=True, exist_ok=True)
    stem_prefix = nonce_prefix if nonce_prefix else f".{dest_path.name}"
    for _ in range(32):
        cand = dest_path.with_name(f"{stem_prefix}.{os.getpid()}.{uuid.uuid4().hex[:10]}.tmp")
        validate_safe_mutation_path(cand, trusted_root=anchor)
        if os.path.lexists(os.fspath(cand)):
            continue
        try:
            fd = os.open(os.fspath(cand), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            return fd, cand
        except FileExistsError:
            continue
    raise RuntimeError(f"Không thể cấp phát tệp tạm độc quyền cho '{dest_path.name}'.")


def atomic_write_text(
    dest_path: Path,
    text: str,
    trusted_root: Optional[Path] = None,
    tmp_path: Optional[Path] = None,
    nonce_prefix: Optional[str] = None,
) -> None:
    """Writes UTF-8 text atomically to an exclusive staging file with flush + fsync."""
    anchor = trusted_root or dest_path.parent
    fd, tmp_file = _open_exclusive_temp_file(
        dest_path,
        anchor,
        tmp_path=tmp_path,
        nonce_prefix=nonce_prefix,
    )
    try:
        try:
            handle = os.fdopen(fd, "w", encoding="utf-8", newline="")
        except Exception:
            os.close(fd)
            raise
        with handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(os.fspath(tmp_file), os.fspath(dest_path))
    except Exception:
        try:
            if os.path.lexists(os.fspath(tmp_file)) and not is_reparse_or_symlink(tmp_file):
                tmp_file.unlink(missing_ok=True)
        except Exception:
            pass
        raise


def atomic_copy_replace(
    src: Path,
    dst: Path,
    trusted_root: Optional[Path] = None,
    tmp_path: Optional[Path] = None,
) -> None:
    """Copies src to an exclusive validated staging temp path, fsyncs, and atomically replaces dst."""
    anchor = trusted_root or dst.parent
    fd, tmp_file = _open_exclusive_temp_file(dst, anchor, tmp_path=tmp_path)
    try:
        try:
            out_f = os.fdopen(fd, "wb")
        except Exception:
            os.close(fd)
            raise
        with open(src, "rb") as in_f, out_f:
            shutil.copyfileobj(in_f, out_f, 65536)
            out_f.flush()
            os.fsync(out_f.fileno())
        try:
            shutil.copystat(src, tmp_file)
        except Exception:
            pass
        os.replace(os.fspath(tmp_file), os.fspath(dst))
    except Exception:
        try:
            if os.path.lexists(os.fspath(tmp_file)) and not is_reparse_or_symlink(tmp_file):
                tmp_file.unlink(missing_ok=True)
        except Exception:
            pass
        raise


def atomic_replace_or_cross_volume(
    src: Path,
    dst: Path,
    trusted_root: Optional[Path] = None,
    replace_fn: Callable[[str, str], None] = os.replace,
    remove_src: bool = True,
) -> None:
    """
    Restores or installs src -> dst via os.replace, safely handling cross-volume EXDEV
    via a validated sibling temporary file when needed.
    """
    anchor = trusted_root or dst.parent
    validate_safe_mutation_path(src, trusted_root=src.parent)
    validate_safe_mutation_path(dst, trusted_root=anchor)
    dst.parent.mkdir(parents=True, exist_ok=True)
    try:
        replace_fn(os.fspath(src), os.fspath(dst))
    except OSError as exc:
        if exc.errno != errno.EXDEV:
            raise
        staging_tmp = dst.with_name(f".{dst.name}.recover_{os.getpid()}_{uuid.uuid4().hex[:6]}.tmp")
        validate_safe_mutation_path(staging_tmp, trusted_root=anchor)
        _copy_file_durable_exclusive(src, staging_tmp)
        try:
            replace_fn(os.fspath(staging_tmp), os.fspath(dst))
        except Exception:
            if os.path.lexists(os.fspath(staging_tmp)) and not is_reparse_or_symlink(staging_tmp):
                staging_tmp.unlink(missing_ok=True)
            raise
        if remove_src and os.path.lexists(os.fspath(src)) and not is_reparse_or_symlink(src):
            src.unlink(missing_ok=True)


def parse_semver_tuple(ver_str: Any) -> Optional[Tuple[int, int, int]]:
    """Parses major.minor.patch from version string, returning None if malformed."""
    if not isinstance(ver_str, str):
        return None
    m = SEMVER_LIKE_RE.fullmatch(ver_str.strip())
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def validate_skill_manifest_record(
    manifest: Any,
    expected_skill_dir: Path,
    allowlisted_rel_files: Set[str],
    require_legacy_2x: bool = False,
) -> Tuple[bool, Dict[str, str], Optional[str]]:
    """
    Strictly validates an installation manifest's skill ownership claims.
    - Enforces app_name == APP_NAME, optional schema_version == 1, valid semver (and 2.x for legacy).
    - Requires canonical SKILL.md path match when skill_file is recorded.
    - Requires 64-hex SHA-256 format and strict relative allowlist membership.
    - Always excludes *.user-backup-* paths from verified deletions.
    Returns (is_owner_valid, verified_rel_hashes, warning_reason).
    """
    if not isinstance(manifest, dict):
        return False, {}, "Manifest không phải đối tượng JSON hợp lệ (Fail-Closed)."

    if manifest.get("app_name") != APP_NAME:
        return False, {}, f"Manifest app_name không khớp '{APP_NAME}' (Fail-Closed)."

    schema_ver = manifest.get("schema_version")
    if schema_ver is not None and (not _is_strict_int(schema_ver) or schema_ver != 1):
        return False, {}, f"Manifest schema_version không được hỗ trợ: {schema_ver}."

    ver_tuple = parse_semver_tuple(manifest.get("version"))
    if ver_tuple is None:
        return False, {}, "Manifest thiếu hoặc sai định dạng version."
    if require_legacy_2x and ver_tuple[0] != 2:
        return False, {}, f"Manifest phiên bản '{manifest.get('version')}' không phải bản cũ 2.x."

    expected_skill_file = expected_skill_dir / "SKILL.md"
    skill_file_val = manifest.get("skill_file")
    if skill_file_val is not None:
        if not isinstance(skill_file_val, str) or not skill_file_val.strip():
            return False, {}, "Manifest skill_file không hợp lệ."
        if ".." in Path(skill_file_val).parts:
            return False, {}, "Manifest skill_file chứa path traversal."
        try:
            if (
                Path(skill_file_val).resolve(strict=False)
                != expected_skill_file.resolve(strict=False)
            ):
                return False, {}, f"Manifest skill_file không trỏ tới '{expected_skill_file}'."
        except Exception as exc:
            return False, {}, f"Không thể phân giải skill_file trong manifest: {exc}."
    elif not require_legacy_2x:
        return False, {}, "Manifest thiếu trường skill_file."

    verified_hashes: Dict[str, str] = {}

    if "SKILL.md" in allowlisted_rel_files and is_valid_sha256_hex(manifest.get("skill_sha256")):
        verified_hashes["SKILL.md"] = str(manifest["skill_sha256"]).strip().lower()

    # Track references/README.md strictly via explicit hash
    refs_readme_hash = None
    assets_raw = manifest.get("installed_skill_assets")
    if isinstance(assets_raw, dict) and is_valid_sha256_hex(assets_raw.get("references/README.md")):
        refs_readme_hash = str(assets_raw["references/README.md"]).strip().lower()
    elif is_valid_sha256_hex(manifest.get("refs_readme_sha256")):
        refs_readme_hash = str(manifest["refs_readme_sha256"]).strip().lower()
    elif require_legacy_2x and is_valid_sha256_hex(manifest.get("docs_sha256")):
        # v2.5.1/v2.6.0 installers wrote a verbatim copy of README.md into references/README.md
        refs_readme_hash = str(manifest["docs_sha256"]).strip().lower()

    if refs_readme_hash and "references/README.md" in allowlisted_rel_files:
        verified_hashes["references/README.md"] = refs_readme_hash

    if assets_raw is not None:
        if not isinstance(assets_raw, dict):
            return False, {}, "Manifest installed_skill_assets sai định dạng (Fail-Closed)."
        for raw_rel, raw_hash in assets_raw.items():
            if not isinstance(raw_rel, str) or "\\" in raw_rel:
                continue
            rel_norm = raw_rel.strip()
            rel_path = Path(rel_norm)
            if (
                not rel_norm
                or rel_path.is_absolute()
                or ".." in rel_path.parts
                or ".user-backup-" in rel_norm
                or rel_norm not in allowlisted_rel_files
            ):
                continue
            if is_valid_sha256_hex(raw_hash):
                verified_hashes[rel_norm] = str(raw_hash).strip().lower()

    if not verified_hashes:
        return False, {}, f"Manifest không chứa mã băm SHA-256 hợp lệ nào cho '{expected_skill_dir.name}'."

    return True, verified_hashes, None


def verify_legacy_binary_ownership(
    legacy_exe: Path,
    prev_manifest: Optional[Dict[str, Any]],
    bin_dir: Path,
) -> Tuple[bool, Optional[str]]:
    """
    Strictly verifies whether an on-disk legacy executable (disk_investigator.exe)
    belongs to an unmodified v2.x Disk Investigator installation before allowing cleanup.
    """
    if not os.path.lexists(os.fspath(legacy_exe)):
        return False, None

    if legacy_exe.name.lower() != LEGACY_EXE_NAME.lower():
        return False, f"Tên tệp không khớp binary cũ '{LEGACY_EXE_NAME}'."

    reparse_hit = find_reparse_in_chain(legacy_exe, anchor=bin_dir.parent, check_anchor_parent=True)
    if reparse_hit is not None or not legacy_exe.is_file():
        return False, (
            f"Bỏ qua binary cũ '{legacy_exe.name}' vì phát hiện junction/symlink/lỗi truy cập tại '{reparse_hit or legacy_exe}' (Fail-Closed)."
        )

    if not isinstance(prev_manifest, dict):
        return False, (
            f"Thiếu hoặc hỏng 'install_manifest.json'; bảo toàn tệp chưa xác minh '{legacy_exe.name}' (Fail-Closed)."
        )

    if prev_manifest.get("app_name") != APP_NAME:
        return False, f"Manifest không thuộc '{APP_NAME}'; bảo toàn '{legacy_exe.name}' (Fail-Closed)."

    ver_tuple = parse_semver_tuple(prev_manifest.get("version"))
    if ver_tuple is None or ver_tuple[0] >= 3:
        return False, (
            f"Manifest phiên bản '{prev_manifest.get('version')}' không xác nhận quyền sở hữu binary cũ '{legacy_exe.name}'."
        )

    bin_file_val = prev_manifest.get("bin_file")
    if not isinstance(bin_file_val, str) or not bin_file_val.strip() or ".." in Path(bin_file_val).parts:
        return False, f"Manifest thiếu/sai trường 'bin_file'; bảo toàn '{legacy_exe.name}' (Fail-Closed)."

    try:
        if Path(bin_file_val).resolve(strict=False) != legacy_exe.resolve(strict=False):
            return False, (
                f"Đường dẫn 'bin_file' trong manifest ({bin_file_val}) không khớp '{legacy_exe}'; bảo toàn an toàn."
            )
    except Exception as exc:
        return False, f"Không thể phân giải đường dẫn 'bin_file': {exc}. Bảo toàn '{legacy_exe.name}'."

    recorded_bin_sha = prev_manifest.get("bin_sha256")
    if not is_valid_sha256_hex(recorded_bin_sha):
        return False, f"Manifest thiếu mã băm SHA-256 hợp lệ cho '{legacy_exe.name}'; bảo toàn an toàn (Fail-Closed)."

    try:
        actual_sha = compute_sha256(legacy_exe).lower()
    except Exception as exc:
        return False, f"Không thể tính SHA-256 cho '{legacy_exe.name}': {exc}. Bảo toàn an toàn."

    if actual_sha != str(recorded_bin_sha).strip().lower():
        return False, (
            f"Phát hiện '{legacy_exe.name}' đã bị sửa đổi hoặc không khớp SHA-256 trong manifest (Fail-Closed)."
        )

    return True, None


def save_legacy_ownership_snapshot(install_dir: Path, prev_manifest: Dict[str, Any]) -> Optional[Path]:
    """
    Persists pre-upgrade v2.x ownership evidence before v3 manifest overwrites install_manifest.json,
    enabling safe uninstallation or cleanup retry without guessing ownership from v3 metadata.
    """
    ver_tuple = parse_semver_tuple(prev_manifest.get("version")) if isinstance(prev_manifest, dict) else None
    if not isinstance(prev_manifest, dict) or prev_manifest.get("app_name") != APP_NAME or ver_tuple is None or ver_tuple[0] >= 3:
        return None
    lifecycle_dir = install_dir / "lifecycle"
    snap_path = lifecycle_dir / LEGACY_OWNERSHIP_FILENAME
    validate_safe_mutation_path(snap_path, trusted_root=install_dir)
    atomic_write_text(
        snap_path,
        json.dumps(prev_manifest, indent=2, ensure_ascii=False),
        trusted_root=install_dir,
    )
    return snap_path


def load_legacy_ownership_snapshot(install_dir: Path) -> Optional[Dict[str, Any]]:
    """Loads persisted legacy v2.x ownership evidence if valid and path-safe."""
    snap_path = install_dir / "lifecycle" / LEGACY_OWNERSHIP_FILENAME
    if not os.path.lexists(os.fspath(snap_path)):
        return None
    if find_reparse_in_chain(snap_path, anchor=install_dir, check_anchor_parent=True) is not None:
        return None
    try:
        data = json.loads(snap_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def clear_legacy_ownership_snapshot(install_dir: Path) -> None:
    """Removes legacy_ownership.json safely once no legacy items remain."""
    snap_path = install_dir / "lifecycle" / LEGACY_OWNERSHIP_FILENAME
    if os.path.lexists(os.fspath(snap_path)) and not is_reparse_or_symlink(snap_path):
        try:
            snap_path.unlink(missing_ok=True)
        except Exception:
            pass


# ==============================================================================
# Shared Lifecycle / Update Lock Lease Abstraction (update.lock protocol)
# ==============================================================================


@dataclass
class LifecycleLease:
    lock_file: Path
    update_id: str
    owner_pid: int
    phase: str
    owned: bool = True
    adopted: bool = False
    released: bool = False


def default_pid_liveness(pid: int) -> str:
    """Returns 'RUNNING', 'EXITED', or 'UNKNOWN' (fail-closed) without killing processes."""
    if not isinstance(pid, int) or pid <= 0:
        return "EXITED"
    if sys.platform != "win32":
        try:
            os.kill(pid, 0)
            return "RUNNING"
        except ProcessLookupError:
            return "EXITED"
        except PermissionError:
            return "UNKNOWN"
        except Exception:
            return "UNKNOWN"

    import ctypes

    SYNCHRONIZE = 0x00100000
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    handle = ctypes.windll.kernel32.OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        err = ctypes.GetLastError()
        if err == 87:  # ERROR_INVALID_PARAMETER -> dead PID
            return "EXITED"
        return "UNKNOWN"
    try:
        STILL_ACTIVE = 259
        exit_code = ctypes.c_ulong()
        ok = ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code))
        if not ok:
            return "UNKNOWN"
        return "RUNNING" if exit_code.value == STILL_ACTIVE else "EXITED"
    finally:
        ctypes.windll.kernel32.CloseHandle(handle)


def _normalize_pid_state_str(raw_state: Any) -> str:
    val = getattr(raw_state, "value", raw_state)
    s = str(val).upper()
    if "RUNNING" in s:
        return "RUNNING"
    if "EXITED" in s:
        return "EXITED"
    return "UNKNOWN"


_IN_PROCESS_GUARD_DICT_LOCK = threading.Lock()
_IN_PROCESS_GUARD_LOCKS: Dict[str, threading.Lock] = {}


def _get_in_process_guard_lock(guard_key: str) -> threading.Lock:
    with _IN_PROCESS_GUARD_DICT_LOCK:
        lk = _IN_PROCESS_GUARD_LOCKS.get(guard_key)
        if lk is None:
            lk = threading.Lock()
            _IN_PROCESS_GUARD_LOCKS[guard_key] = lk
        return lk


@contextmanager
def acquire_os_lease_guard(
    lock_file: Path,
    timeout_seconds: float = DEFAULT_GUARD_TIMEOUT_SECONDS,
) -> Iterator[None]:
    """
    Acquires an OS-backed exclusive guard coordinating all update.lock inspection,
    creation, EXITED stale reclamation, handoff adoption/transfer, and release operations.
    - On Windows: combines an in-process thread lock with non-blocking LockFileEx() polling
      (LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY on ERROR_LOCK_VIOLATION) on persistent
      per-installation updates/lifecycle.guard (session-independent; auto-released by OS on handle
      close or process crash, and safely removable on purge via try_cleanup_lifecycle_guard()).
    - On POSIX: combines an in-process thread lock with non-blocking fcntl.flock() polling
      on persistent updates/lifecycle.guard (never unlinked/truncated in normal operations).
    """
    norm_key = os.path.normcase(os.path.abspath(os.fspath(lock_file.resolve(strict=False))))
    thread_lock = _get_in_process_guard_lock(norm_key)
    deadline = time.monotonic() + max(0.05, float(timeout_seconds))

    if not thread_lock.acquire(timeout=max(0.05, float(timeout_seconds))):
        raise TimeoutError(f"Hết thời gian chờ khóa điều phối vòng đời nội bộ cho '{lock_file.name}'.")

    try:
        if sys.platform == "win32":
            import ctypes
            from ctypes import wintypes

            class _OVERLAPPED(ctypes.Structure):
                _fields_ = [
                    ("Internal", ctypes.c_void_p),
                    ("InternalHigh", ctypes.c_void_p),
                    ("Offset", wintypes.DWORD),
                    ("OffsetHigh", wintypes.DWORD),
                    ("hEvent", wintypes.HANDLE),
                ]

            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.CreateFileW.argtypes = [
                wintypes.LPCWSTR,
                wintypes.DWORD,
                wintypes.DWORD,
                wintypes.LPVOID,
                wintypes.DWORD,
                wintypes.DWORD,
                wintypes.HANDLE,
            ]
            kernel32.CreateFileW.restype = wintypes.HANDLE
            kernel32.LockFileEx.argtypes = [
                wintypes.HANDLE,
                wintypes.DWORD,
                wintypes.DWORD,
                wintypes.DWORD,
                wintypes.DWORD,
                ctypes.POINTER(_OVERLAPPED),
            ]
            kernel32.LockFileEx.restype = wintypes.BOOL
            kernel32.UnlockFileEx.argtypes = [
                wintypes.HANDLE,
                wintypes.DWORD,
                wintypes.DWORD,
                wintypes.DWORD,
                ctypes.POINTER(_OVERLAPPED),
            ]
            kernel32.UnlockFileEx.restype = wintypes.BOOL
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel32.CloseHandle.restype = wintypes.BOOL

            updates_dir = lock_file.parent
            trusted_anchor = updates_dir.parent if updates_dir.parent != updates_dir else updates_dir
            guard_file = updates_dir / "lifecycle.guard"
            validate_safe_mutation_path(guard_file, trusted_root=trusted_anchor)
            updates_dir.mkdir(parents=True, exist_ok=True)
            validate_safe_mutation_path(guard_file, trusted_root=updates_dir)

            GENERIC_READ = 0x80000000
            GENERIC_WRITE = 0x40000000
            FILE_SHARE_ALL = 0x00000007
            OPEN_ALWAYS = 4
            FILE_ATTRIBUTE_NORMAL = 0x80
            INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
            LOCKFILE_FAIL_IMMEDIATELY = 0x00000001
            LOCKFILE_EXCLUSIVE_LOCK = 0x00000002
            ERROR_LOCK_VIOLATION = 33

            handle = kernel32.CreateFileW(
                os.fspath(guard_file),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_ALL,
                None,
                OPEN_ALWAYS,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
            if not handle or handle == INVALID_HANDLE_VALUE:
                err_code = ctypes.get_last_error()
                raise RuntimeError(f"Không thể mở Win32 lifecycle guard file (err={err_code}).")

            ov = _OVERLAPPED()
            locked_win32 = False
            try:
                if is_reparse_or_symlink(guard_file):
                    raise RuntimeError(f"Unsafe reparse/symlink detected on lifecycle guard: {guard_file}")
                while True:
                    ok_lock = kernel32.LockFileEx(
                        handle,
                        LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                        0,
                        1,
                        0,
                        ctypes.byref(ov),
                    )
                    if ok_lock:
                        locked_win32 = True
                        break
                    err_code = ctypes.get_last_error()
                    if err_code == ERROR_LOCK_VIOLATION:
                        if time.monotonic() >= deadline:
                            raise TimeoutError(f"Hết thời gian chờ khóa điều phối OS cho '{lock_file.name}'.")
                        time.sleep(0.01)
                    else:
                        raise RuntimeError(f"LockFileEx thất bại (err={err_code}).")
                yield
            finally:
                if locked_win32:
                    try:
                        kernel32.UnlockFileEx(handle, 0, 1, 0, ctypes.byref(ov))
                    except Exception:
                        pass
                kernel32.CloseHandle(handle)
        else:
            assert fcntl is not None
            updates_dir = lock_file.parent
            trusted_anchor = updates_dir.parent if updates_dir.parent != updates_dir else updates_dir
            guard_file = updates_dir / "lifecycle.guard"
            validate_safe_mutation_path(guard_file, trusted_root=trusted_anchor)
            updates_dir.mkdir(parents=True, exist_ok=True)
            validate_safe_mutation_path(guard_file, trusted_root=updates_dir)
            fd = os.open(os.fspath(guard_file), os.O_CREAT | os.O_RDWR, 0o600)
            locked_flock = False
            try:
                while True:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        locked_flock = True
                        break
                    except BlockingIOError:
                        if time.monotonic() >= deadline:
                            raise TimeoutError(f"Hết thời gian chờ flock điều phối cho '{lock_file.name}'.")
                        time.sleep(0.01)
                yield
            finally:
                if locked_flock:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_UN)
                    except Exception:
                        pass
                os.close(fd)
    finally:
        thread_lock.release()


def try_cleanup_lifecycle_guard(updates_dir: Path, trusted_root: Optional[Path] = None) -> bool:
    """
    Safely deletes updates/lifecycle.guard ONLY when uncontended (zero open handles on Windows)
    and free of reparse/symlink segments. Returns True if removed or already absent.
    """
    guard_file = updates_dir / "lifecycle.guard"
    if not os.path.lexists(os.fspath(guard_file)):
        return True
    anchor = trusted_root or updates_dir
    if find_reparse_in_chain(guard_file, anchor=anchor, check_anchor_parent=True) is not None:
        return False
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateFileW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.LPVOID,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.HANDLE,
        ]
        kernel32.CreateFileW.restype = wintypes.HANDLE
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        DELETE = 0x00010000
        OPEN_EXISTING = 3
        FILE_FLAG_DELETE_ON_CLOSE = 0x04000000
        INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
        handle = kernel32.CreateFileW(
            os.fspath(guard_file),
            DELETE,
            0,
            None,
            OPEN_EXISTING,
            FILE_FLAG_DELETE_ON_CLOSE,
            None,
        )
        if not handle or handle == INVALID_HANDLE_VALUE:
            return False
        kernel32.CloseHandle(handle)
        return not os.path.lexists(os.fspath(guard_file))
    try:
        guard_file.unlink(missing_ok=True)
        return not os.path.lexists(os.fspath(guard_file))
    except Exception:
        return False


def _inspect_lock_file_unlocked(lock_file: Path) -> Tuple[str, Optional[Dict[str, Any]], Optional[str]]:
    """
    Safely inspects an existing update.lock without traversing symlinks/reparse points.
    Rejects duplicate JSON keys as malformed.
    Returns (status, data, error_detail) where status is one of:
      'missing', 'valid', 'malformed', 'unsafe'.
    """
    updates_parent = lock_file.parent.parent if lock_file.parent != lock_file else lock_file.parent
    reparse_hit = find_reparse_in_chain(lock_file, anchor=updates_parent, check_anchor_parent=True)
    if reparse_hit is not None:
        return "unsafe", None, f"Đường dẫn lock không an toàn: {reparse_hit}"
    if not os.path.lexists(os.fspath(lock_file)):
        return "missing", None, None
    try:
        raw = lock_file.read_text(encoding="utf-8")
        data = _load_json_strict_unique_keys(raw)
        if not isinstance(data, dict):
            return "malformed", None, "Nội dung update.lock không phải JSON object."
        return "valid", data, None
    except Exception as exc:
        return "malformed", None, f"Không thể đọc update.lock ({exc})."


def inspect_lock_file(lock_file: Path) -> Tuple[str, Optional[Dict[str, Any]], Optional[str]]:
    """Safely inspects update.lock under the OS-backed guard when parent directory exists."""
    return _inspect_lock_file_unlocked(lock_file)


def strict_release_update_lock(
    lock_file: Optional[Path],
    expected_update_id: Optional[str],
    expected_owner_pid: Optional[int],
    allow_parent_pid: bool = False,
) -> bool:
    """
    Releases update.lock strictly ONLY when caller proves ownership via expected_update_id
    and/or expected_owner_pid inside the OS-backed lifecycle guard.
    Never performs unconditional deletion when both identifiers are None.
    """
    if lock_file is None:
        return False
    if (expected_update_id is None or not str(expected_update_id).strip()) and expected_owner_pid is None:
        return False

    updates_parent = lock_file.parent.parent if lock_file.parent != lock_file else lock_file.parent
    if find_reparse_in_chain(lock_file, anchor=updates_parent, check_anchor_parent=True) is not None:
        return False

    try:
        with acquire_os_lease_guard(lock_file):
            status, data, _ = _inspect_lock_file_unlocked(lock_file)
            if status != "valid" or data is None:
                return False

            if expected_update_id is not None and data.get("update_id") != expected_update_id:
                return False

            if expected_owner_pid is not None:
                valid_pids: Set[int] = {expected_owner_pid}
                if allow_parent_pid:
                    valid_pids.add(os.getpid())
                    if hasattr(os, "getppid"):
                        try:
                            valid_pids.add(os.getppid())
                        except Exception:
                            pass
                if data.get("owner_pid") not in valid_pids:
                    return False

            lock_file.unlink(missing_ok=True)
            return not os.path.lexists(os.fspath(lock_file))
    except Exception:
        return False


def release_lifecycle_lease(lease: Optional[LifecycleLease]) -> bool:
    """Releases only the specific lock transaction owned/adopted by the caller."""
    if lease is None or not lease.owned or lease.released:
        return False
    released = strict_release_update_lock(
        lease.lock_file,
        expected_update_id=lease.update_id,
        expected_owner_pid=lease.owner_pid,
        allow_parent_pid=lease.adopted,
    )
    if released:
        lease.released = True
    return released


def acquire_lifecycle_lease(
    lock_file: Path,
    phase: str,
    target_version: Optional[str] = None,
    update_id: Optional[str] = None,
    pid_checker: Optional[Callable[[int], Any]] = None,
    allow_stale_timeout_recovery: bool = False,
    allow_malformed_stale_recovery: bool = False,
    timeout_seconds: float = DEFAULT_LOCK_TIMEOUT_SECONDS,
    guard_timeout_seconds: float = DEFAULT_GUARD_TIMEOUT_SECONDS,
    _race_hook: Optional[Callable[[str], None]] = None,
) -> Tuple[Optional[LifecycleLease], Optional[str]]:
    """
    Atomically acquires the shared lifecycle/update lock (O_CREAT | O_EXCL) under OS guard.
    - Strictly fail-closed on RUNNING or UNKNOWN owner PIDs, invalid/missing owner_pid,
      unsafe lock paths, and malformed foreign locks regardless of elapsed lock age.
    - Safely reclaims ONLY locks whose verified owner_pid is confirmed EXITED after
      re-validating exact lock file identity (st_dev, st_ino, owner_pid, update_id)
      inside acquire_os_lease_guard().
    """
    del allow_stale_timeout_recovery, allow_malformed_stale_recovery, timeout_seconds
    probe = pid_checker or default_pid_liveness
    updates_dir = lock_file.parent
    trusted_anchor = updates_dir.parent if updates_dir.parent != updates_dir else updates_dir
    try:
        validate_safe_mutation_path(lock_file, trusted_root=trusted_anchor)
    except Exception as exc:
        return None, str(exc)

    try:
        with acquire_os_lease_guard(lock_file, timeout_seconds=guard_timeout_seconds):
            now = time.time()
            status, data, err_detail = _inspect_lock_file_unlocked(lock_file)
            if status == "unsafe":
                return None, err_detail or f"Unsafe lock path: {lock_file}"

            if status == "malformed":
                return None, (
                    f"Phát hiện tệp khóa giao dịch bị hỏng/không hợp lệ '{lock_file.name}'; "
                    "hủy thao tác để bảo vệ tiến trình khác (Fail-Closed)."
                )

            if status == "valid" and data is not None:
                owner_pid = data.get("owner_pid")
                if not _is_strict_int(owner_pid) or owner_pid <= 0:
                    return None, "Phát hiện khóa vòng đời thiếu hoặc sai owner_pid hợp lệ (Fail-Closed)."

                if "update_id" in data:
                    rec_uid = data.get("update_id")
                    if not isinstance(rec_uid, str) or not rec_uid.strip():
                        return None, "Phát hiện khóa vòng đời có update_id không hợp lệ (Fail-Closed)."
                else:
                    rec_uid = None
                    rec_phase = data.get("phase")
                    if rec_phase is not None and (not isinstance(rec_phase, str) or not rec_phase.strip()):
                        return None, "Phát hiện khóa vòng đời có phase không hợp lệ (Fail-Closed)."

                pid_state = _normalize_pid_state_str(probe(owner_pid))
                if pid_state == "RUNNING":
                    return None, (
                        f"Một giao dịch khác ({data.get('phase', 'active')}, PID {owner_pid}) đang giữ khóa vòng đời."
                    )
                if pid_state != "EXITED":
                    return None, (
                        f"Không thể xác minh trạng thái chủ sở hữu khóa vòng đời PID {owner_pid} (UNKNOWN, Fail-Closed)."
                    )

                try:
                    st_before = os.lstat(os.fspath(lock_file))
                except Exception as exc:
                    return None, f"Không thể xác minh danh tính tệp khóa đã thoát: {exc}"

                if _race_hook is not None:
                    _race_hook("before_reclaim_recheck")

                status_recheck, data_recheck, err_recheck = _inspect_lock_file_unlocked(lock_file)
                if status_recheck != "valid" or data_recheck is None:
                    return None, err_recheck or "Trạng thái tệp khóa thay đổi trong lúc thu hồi (Fail-Closed)."
                try:
                    st_now = os.lstat(os.fspath(lock_file))
                except Exception as exc:
                    return None, f"Tệp khóa biến mất trước khi thu hồi: {exc}"

                if (
                    (st_now.st_dev, st_now.st_ino) != (st_before.st_dev, st_before.st_ino)
                    or data_recheck.get("owner_pid") != owner_pid
                    or data_recheck.get("update_id") != data.get("update_id")
                ):
                    return None, "Quyền sở hữu update.lock đã thay đổi trong lúc xác minh (Fail-Closed)."

                try:
                    lock_file.unlink(missing_ok=True)
                except Exception as exc:
                    return None, f"Không thể thu hồi khóa đã kết thúc: {exc}"

            updates_dir.mkdir(parents=True, exist_ok=True)
            validate_safe_mutation_path(lock_file, trusted_root=updates_dir)

            eff_id = update_id or uuid.uuid4().hex
            if _race_hook is not None:
                _race_hook("before_exclusive_create")
            cur_pid = os.getpid()
            payload: Dict[str, Any] = {
                "update_id": eff_id,
                "owner_pid": cur_pid,
                "phase": phase,
                "time": now,
            }
            if target_version:
                payload["target_version"] = target_version

            fd = os.open(os.fspath(lock_file), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    json.dump(payload, handle, indent=2)
                    handle.flush()
                    os.fsync(handle.fileno())
            except Exception as exc:
                return None, f"Lỗi ghi update.lock: {exc}"

            return (
                LifecycleLease(
                    lock_file=lock_file,
                    update_id=eff_id,
                    owner_pid=cur_pid,
                    phase=phase,
                    adopted=False,
                ),
                None,
            )
    except FileExistsError:
        return None, "Xung đột khóa đồng thời khi tạo update.lock (Fail-Closed)."
    except Exception as exc:
        return None, f"Không thể giành khóa vòng đời: {exc}"


def transfer_lifecycle_lease(
    lock_file: Path,
    expected_update_id: str,
    installer_pid: int,
    target_version: str,
    guard_timeout_seconds: float = DEFAULT_GUARD_TIMEOUT_SECONDS,
) -> Tuple[bool, Optional[str]]:
    """
    Atomically transfers an active staging update.lock to the spawned installer PID
    inside acquire_os_lease_guard() after verifying caller currently owns the lease.
    """
    if not _is_strict_int(installer_pid) or installer_pid <= 0:
        return False, "Invalid installer PID for lock transfer."
    if not isinstance(expected_update_id, str) or not expected_update_id.strip():
        return False, "Missing expected update_id for lock transfer."

    updates_dir = lock_file.parent
    trusted_anchor = updates_dir.parent if updates_dir.parent != updates_dir else updates_dir
    try:
        validate_safe_mutation_path(lock_file, trusted_root=trusted_anchor)
        with acquire_os_lease_guard(lock_file, timeout_seconds=guard_timeout_seconds):
            validate_safe_mutation_path(lock_file, trusted_root=updates_dir)
            status, data, err_detail = _inspect_lock_file_unlocked(lock_file)
            if status != "valid" or data is None:
                return False, err_detail or "Active update lock missing or invalid during transfer (Fail-Closed)."
            if data.get("update_id") != expected_update_id:
                return False, "Update transaction ID mismatch during lock transfer (Fail-Closed)."
            if data.get("owner_pid") != os.getpid():
                return False, "Lock ownership mismatch during transfer (Fail-Closed)."

            lock_data: Dict[str, Any] = {
                "update_id": expected_update_id,
                "owner_pid": installer_pid,
                "phase": "installer",
                "target_version": target_version,
                "time": time.time(),
            }
            atomic_write_text(
                lock_file,
                json.dumps(lock_data, indent=2),
                trusted_root=updates_dir,
            )
            return True, None
    except Exception as exc:
        return False, f"Lock transfer error: {exc}"


def adopt_handoff_lease(
    lock_file: Optional[Path],
    expected_version: Optional[str],
    expected_update_id: Optional[str] = None,
    guard_timeout_seconds: float = DEFAULT_GUARD_TIMEOUT_SECONDS,
) -> Tuple[Optional[LifecycleLease], Optional[str]]:
    """
    Validates and adopts an installer handoff lock created by UpdateEngine under OS guard.
    Requires both non-empty expected_update_id and non-empty expected_version matching lock metadata,
    never accepts PID-only or parent-PID-only association, and never deletes foreign locks.
    """
    if lock_file is None:
        return None, "Update lock path unavailable prior to installer mutation (Fail-Closed)"
    if not isinstance(expected_update_id, str) or not expected_update_id.strip():
        return None, "Update handoff missing required expected_update_id (Fail-Closed)"
    if not isinstance(expected_version, str) or not expected_version.strip():
        return None, "Update handoff missing required expected_version (Fail-Closed)"

    updates_parent = lock_file.parent.parent if lock_file.parent != lock_file else lock_file.parent
    if find_reparse_in_chain(lock_file, anchor=updates_parent, check_anchor_parent=True) is not None:
        return None, f"Unsafe handoff lock path: {lock_file} (Fail-Closed)"

    try:
        with acquire_os_lease_guard(lock_file, timeout_seconds=guard_timeout_seconds):
            status, lock_data, err_detail = _inspect_lock_file_unlocked(lock_file)
            if status == "missing":
                return None, "Update lock does not exist prior to installer mutation (Fail-Closed)"
            if status != "valid" or lock_data is None:
                return None, f"Corrupt or unsafe update lock metadata: {err_detail} (Fail-Closed)"

            if lock_data.get("phase") != "installer":
                return None, f"Update lock phase mismatch (expected 'installer', got '{lock_data.get('phase')}')"

            valid_owner_pids: Set[int] = {os.getpid()}
            if hasattr(os, "getppid"):
                try:
                    valid_owner_pids.add(os.getppid())
                except Exception:
                    pass

            owner_pid = lock_data.get("owner_pid")
            if not _is_strict_int(owner_pid) or owner_pid not in valid_owner_pids:
                return None, f"Update lock owner PID mismatch (expected {os.getpid()}, got {owner_pid})"

            actual_uid = lock_data.get("update_id")
            if not isinstance(actual_uid, str) or not actual_uid.strip():
                return None, "Update lock missing valid update_id (Fail-Closed)"

            if actual_uid != expected_update_id:
                return None, f"Update transaction ID mismatch (expected '{expected_update_id}', got '{actual_uid}')"

            target_ver = lock_data.get("target_version")
            if not isinstance(target_ver, str) or not target_ver.strip():
                return None, "Update lock missing valid target_version (Fail-Closed)"
            if target_ver != expected_version:
                return None, f"Update target version mismatch (expected '{expected_version}', got '{target_ver}')"

            return (
                LifecycleLease(
                    lock_file=lock_file,
                    update_id=actual_uid,
                    owner_pid=int(owner_pid),
                    phase="installer",
                    adopted=True,
                ),
                None,
            )
    except Exception as exc:
        return None, f"Handoff lease coordination error: {exc} (Fail-Closed)"


# ==============================================================================
# Persistent Transaction-Scoped Rollback Journal & Interrupted Recovery
# ==============================================================================


def get_transactions_dir(install_dir: Path) -> Path:
    return install_dir / "lifecycle" / "transactions"


def get_tx_allowed_destinations(
    install_dir: Path,
    trusted_roots: Optional[List[Path]] = None,
) -> Dict[str, Tuple[Path, Path]]:
    """
    Deterministically builds the exact destination allowlist derived from application
    lifecycle constants and approved Python caller roots (never from untrusted journal data).
    Maps normcase(resolved_dst) -> (canonical_dst_path, exact_trusted_root).
    """
    roots = list(trusted_roots) if trusted_roots is not None else [install_dir]
    install_resolved = os.path.normcase(os.fspath(install_dir.resolve(strict=False)))
    allowlist: Dict[str, Tuple[Path, Path]] = {}

    def _register(dst_p: Path, root_p: Path) -> None:
        key = os.path.normcase(os.fspath(dst_p.resolve(strict=False)))
        allowlist[key] = (dst_p, root_p)

    for root in roots:
        root_norm = os.path.normcase(os.fspath(root.resolve(strict=False)))
        if root_norm == install_resolved:
            _register(root / "bin" / PRIMARY_EXE_NAME, root)
            _register(root / "bin" / RUNTIME_INTERNAL_DIR_NAME, root)
            _register(root / "README.md", root)
            _register(root / "install_manifest.json", root)
            _register(root / "uninstall.cmd", root)
            _register(root / "lifecycle" / "disk-investigator-setup.exe", root)
            _register(root / "lifecycle" / "disk-investigator-uninstall.exe", root)
        else:
            _register(root / "SKILL.md", root)
            _register(root / "references" / "README.md", root)
            for rel_posix in SKILL_BUNDLE_REL_FILES:
                _register(root / Path(rel_posix), root)

    return allowlist


def resolve_tx_backup_path(
    tx_dir: Path,
    backups_dir: Path,
    bak_rel: Any,
    allow_staging_prefix: bool = False,
) -> Path:
    """
    Strictly validates and resolves a transaction-owned relative backup path against tx_dir
    and guarantees containment strictly inside tx.backups_dir (`backups/<rel>.rollback`).
    Rejects absolute paths, backslashes, drive/colon components, traversal segments,
    reparses, and unexpected filenames.
    """
    if not isinstance(bak_rel, str) or not bak_rel or bak_rel.strip() != bak_rel:
        raise ValueError("Invalid bak_rel: empty or non-string backup path.")
    if "\\" in bak_rel or ":" in bak_rel or "\x00" in bak_rel:
        raise ValueError(f"Unsafe characters in bak_rel: '{bak_rel}'")
    pure = PurePosixPath(bak_rel)
    if pure.is_absolute():
        raise ValueError(f"Absolute bak_rel rejected: '{bak_rel}'")
    parts = pure.parts
    if len(parts) < 2 or parts[0] != "backups":
        raise ValueError(f"bak_rel must be scoped strictly under 'backups/': '{bak_rel}'")
    for seg in parts:
        if _is_unsafe_component(seg):
            raise ValueError(f"Unsafe path segment '{seg}' in bak_rel: '{bak_rel}'")
    leaf = parts[-1]
    if not leaf.endswith(".rollback"):
        raise ValueError(f"Backup filename must end with '.rollback': '{bak_rel}'")
    if allow_staging_prefix:
        if not _STAGING_BACKUP_LEAF_RE.fullmatch(leaf):
            raise ValueError(f"Staging backup path must carry strict staging_<12hex>_ prefix: '{bak_rel}'")
    elif leaf.startswith("staging_"):
        raise ValueError(f"Primary backup path must not collide with staging prefix: '{bak_rel}'")

    candidate = tx_dir / Path(*parts)
    try:
        resolved_bak = candidate.resolve(strict=False)
        resolved_root = backups_dir.resolve(strict=False)
        rel_inside = resolved_bak.relative_to(resolved_root)
        if not rel_inside.parts:
            raise ValueError("Backup path equals backups_dir root.")
    except Exception as exc:
        raise ValueError(f"Backup path escapes transaction backups_dir: '{bak_rel}' ({exc})") from exc

    validate_safe_mutation_path(candidate, trusted_root=backups_dir)
    return candidate


def _collect_tx_dir_state(tx_dir: Path) -> Tuple[List[Path], List[Path], Optional[str]]:
    """
    Inspects files inside tx_dir and tx_dir/backups without following symlinks/junctions.
    Returns (backup_files, journal_stage_files, error_message).
    """
    if find_reparse_in_chain(tx_dir, anchor=tx_dir.parent, check_anchor_parent=True) is not None:
        return [], [], f"Transaction directory fails reparse/safety check: {tx_dir}"
    try:
        top_entries = sorted(tx_dir.iterdir(), key=lambda p: p.name)
    except Exception as exc:
        return [], [], f"Cannot list transaction directory '{tx_dir.name}': {exc}"

    discovered_files: List[Path] = []
    stage_files: List[Path] = []
    for entry in top_entries:
        if is_reparse_or_symlink(entry):
            return [], [], f"Reparse/symlink detected in transaction directory: {entry.name}"
        if entry.name == TRANSACTION_JOURNAL_FILENAME:
            if not entry.is_file():
                return [], [], f"Unexpected non-file '{TRANSACTION_JOURNAL_FILENAME}' in {tx_dir.name}"
            continue
        if _TX_STAGE_FILENAME_RE.fullmatch(entry.name):
            if not entry.is_file():
                return [], [], f"Unexpected non-file journal stage '{entry.name}' in {tx_dir.name}"
            stage_files.append(entry)
            continue
        if entry.name == "backups":
            if not entry.is_dir():
                return [], [], f"Unexpected non-directory 'backups' in {tx_dir.name}"
            stack: List[Path] = [entry]
            while stack:
                cur_dir = stack.pop()
                try:
                    sub_entries = sorted(cur_dir.iterdir(), key=lambda p: p.name)
                except Exception as exc:
                    return [], [], f"Cannot list backups directory '{cur_dir}': {exc}"
                for child in sub_entries:
                    if is_reparse_or_symlink(child):
                        return [], [], f"Reparse/symlink detected inside transaction backups: {child}"
                    if child.is_dir():
                        stack.append(child)
                    elif child.is_file():
                        discovered_files.append(child)
                    else:
                        return [], [], f"Unsupported filesystem entry inside backups: {child}"
            continue
        return [], [], f"Unexpected unknown artifact '{entry.name}' in transaction directory '{tx_dir.name}'"

    return discovered_files, stage_files, None


def _collect_tx_dir_files(tx_dir: Path) -> Tuple[List[Path], Optional[str]]:
    """Backwards-compatible wrapper returning (backup_files, error_message)."""
    backup_files, _stage_files, fs_err = _collect_tx_dir_state(tx_dir)
    return backup_files, fs_err


def validate_transaction_journal_data(
    data: Any,
    tx_dir: Path,
    install_dir: Path,
    trusted_roots: Optional[List[Path]] = None,
    require_destination_allowlist: bool = True,
    enforce_trusted_roots: bool = True,
    check_unknown_files: bool = True,
) -> List[str]:
    """
    Strictly validates a parsed TransactionJournal structure BEFORE any recovery, commit,
    or pruning filesystem mutation executes.
    Returns an empty list iff valid; otherwise returns descriptive error strings.
    """
    errors: List[str] = []
    if not isinstance(data, dict):
        return ["Journal root must be a JSON object."]

    unknown_top_keys = set(data.keys()) - _JOURNAL_ALLOWED_KEYS
    if unknown_top_keys:
        errors.append(f"Unsupported journal root keys: {sorted(unknown_top_keys)}")

    schema_ver = data.get("schema_version")
    if not _is_strict_int(schema_ver) or schema_ver != 1:
        errors.append(f"Unsupported or non-integer schema_version: {schema_ver!r}")

    tx_id = data.get("tx_id")
    if not _is_valid_tx_id(tx_id) or tx_id != tx_dir.name:
        errors.append(f"Invalid or mismatched tx_id '{tx_id!r}' for dir '{tx_dir.name}'.")

    owner_pid = data.get("owner_pid")
    if not _is_strict_int(owner_pid) or owner_pid <= 0:
        errors.append(f"Invalid owner_pid: {owner_pid!r}")

    phase = data.get("phase")
    if not isinstance(phase, str) or phase not in VALID_TX_PHASES:
        errors.append(f"Unsupported transaction phase: {phase!r}")

    rollback_mode = data.get("rollback_mode")
    if rollback_mode is not None:
        if not isinstance(rollback_mode, str) or rollback_mode not in VALID_ROLLBACK_MODES:
            errors.append(f"Unsupported journal rollback_mode: {rollback_mode!r}")
        elif rollback_mode == "snapshot_abort" and phase not in ("snapshot_abort", "rolled_back"):
            errors.append(f"rollback_mode='snapshot_abort' is invalid in phase '{phase}'.")
    if phase == "snapshot_abort" and rollback_mode != "snapshot_abort":
        errors.append("Phase 'snapshot_abort' requires explicit rollback_mode='snapshot_abort'.")

    rec_preserved = data.get("recovery_preserved")
    if rec_preserved is not None and not isinstance(rec_preserved, list):
        errors.append("Journal 'recovery_preserved' field must be a list.")

    items = data.get("items")
    if not isinstance(items, list):
        errors.append("Journal 'items' field must be a list.")
        return errors

    backups_dir = tx_dir / "backups"
    if find_reparse_in_chain(tx_dir, anchor=install_dir, check_anchor_parent=True) is not None:
        errors.append(f"Transaction directory '{tx_dir.name}' fails ancestor safety check.")
        return errors

    roots = list(trusted_roots) if trusted_roots is not None else [install_dir]
    allowed_map = get_tx_allowed_destinations(install_dir, roots) if require_destination_allowlist else {}
    install_allowlist = get_tx_allowed_destinations(install_dir, [install_dir])
    install_resolved = install_dir.resolve(strict=False)
    resolved_roots = [r.resolve(strict=False) for r in roots]

    seen_dsts: Set[str] = set()
    seen_resolved_dsts: List[Path] = []
    seen_baks: Set[str] = set()
    seen_stages: Set[str] = set()
    declared_backup_files: Set[str] = set()

    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            errors.append(f"Item #{idx} is not a dict.")
            continue
        extra_item_keys = set(item.keys()) - _ITEM_ALLOWED_KEYS
        if extra_item_keys:
            errors.append(f"Item #{idx} has unsupported keys: {sorted(extra_item_keys)}")

        item_type = item.get("item_type", "file")
        if not isinstance(item_type, str) or item_type not in VALID_TX_ITEM_TYPES:
            errors.append(f"Item #{idx} has invalid item_type: {item_type!r}.")
            continue

        raw_dst = item.get("dst")
        if not isinstance(raw_dst, str) or not raw_dst.strip() or "\x00" in raw_dst:
            errors.append(f"Item #{idx} missing valid 'dst' path.")
            continue
        dst_item = Path(raw_dst)
        if ".." in dst_item.parts or any(":" in part for part in dst_item.parts[1:]):
            errors.append(f"Item #{idx} contains unsafe traversal or colon segment in dst: '{raw_dst}'.")
            continue

        # Strictly require an explicit trusted root match; NEVER fall back to dst_item.parent
        matched_root: Optional[Path] = None
        dst_resolved = dst_item.resolve(strict=False)
        for root, r_res in zip(roots, resolved_roots):
            try:
                rel = dst_resolved.relative_to(r_res)
                if rel.parts:
                    matched_root = root
                    break
            except Exception:
                continue

        if matched_root is None:
            if enforce_trusted_roots:
                errors.append(f"Item #{idx} destination outside trusted roots: '{raw_dst}'.")
                continue
            # Discovery/prune mode without custom skill_dir override: enforce install_dir allowlist
            # if destination lies inside install_dir, and validate lexical path chain.
            in_install_dir = False
            try:
                dst_resolved.relative_to(install_resolved)
                in_install_dir = True
            except Exception:
                pass
            dst_norm_cand = os.path.normcase(os.fspath(dst_resolved))
            if in_install_dir and dst_norm_cand not in install_allowlist:
                errors.append(f"Item #{idx} destination not in install_dir allowlist: '{raw_dst}'.")
                continue
            try:
                validate_safe_mutation_path(dst_item, trusted_root=(install_dir if in_install_dir else None))
            except Exception as exc:
                errors.append(f"Item #{idx} destination fails safety validation: {exc}")
                continue
        else:
            try:
                validate_safe_mutation_path(dst_item, trusted_root=matched_root)
            except Exception as exc:
                errors.append(f"Item #{idx} destination fails safety validation: {exc}")
                continue
            dst_norm_cand = os.path.normcase(os.fspath(dst_resolved))
            if require_destination_allowlist and dst_norm_cand not in allowed_map:
                errors.append(f"Item #{idx} destination not in lifecycle destination allowlist: '{raw_dst}'.")
                continue

        dst_norm = os.path.normcase(os.fspath(dst_resolved))
        if dst_norm in seen_dsts:
            errors.append(f"Item #{idx} duplicates destination '{raw_dst}'.")
            continue
        overlapping = False
        for prior_res in seen_resolved_dsts:
            try:
                dst_resolved.relative_to(prior_res)
                overlapping = True
                break
            except ValueError:
                pass
            try:
                prior_res.relative_to(dst_resolved)
                overlapping = True
                break
            except ValueError:
                pass
        if overlapping:
            errors.append(f"Item #{idx} overlaps another destination path: '{raw_dst}'.")
            continue
        seen_dsts.add(dst_norm)
        seen_resolved_dsts.append(dst_resolved)

        if item_type == "dir_archive":
            expected_internal_norm = os.path.normcase(
                os.fspath((install_dir / "bin" / RUNTIME_INTERNAL_DIR_NAME).resolve(strict=False))
            )
            if dst_norm != expected_internal_norm:
                errors.append(
                    f"Item #{idx} uses item_type='dir_archive' for non-runtime target '{raw_dst}'."
                )
                continue

        had_item = item.get("had_item")
        restored = item.get("restored")
        if not isinstance(had_item, bool):
            errors.append(f"Item #{idx} 'had_item' must be strict boolean.")
            continue
        if not isinstance(restored, bool):
            errors.append(f"Item #{idx} 'restored' must be strict boolean.")
            continue
        if phase in (TX_PRE_MUTATION_PHASES | {"applying", "manifest_committed", "committed"} | TX_RECOVERABLE_FORWARD_PHASES) and restored:
            errors.append(f"Item #{idx} marks restored=True while in non-rollback phase '{phase}'.")
        elif phase == "rolled_back":
            if rollback_mode == "snapshot_abort":
                if restored:
                    errors.append(f"Item #{idx} marks restored=True under snapshot_abort rolled_back.")
            elif not restored:
                errors.append(f"Item #{idx} marks restored=False inside completed rolled_back journal.")

        snap_state = item.get("snapshot_state")
        if snap_state is not None:
            if not isinstance(snap_state, str) or snap_state not in VALID_SNAPSHOT_STATES:
                errors.append(f"Item #{idx} has invalid snapshot_state: {snap_state!r}.")
            elif snap_state == "none_needed" and had_item:
                errors.append(f"Item #{idx} sets snapshot_state='none_needed' with had_item=True.")
            elif snap_state != "none_needed" and not had_item:
                errors.append(f"Item #{idx} sets snapshot_state='{snap_state}' with had_item=False.")
            elif snap_state == "collision_aborted":
                errors.append(f"Item #{idx} hit snapshot collision ('collision_aborted'); failing closed to preserve pre-existing artifact.")
            elif snap_state == "pending_copy" and phase in ({"applying", "manifest_committed", "committed"} | TX_RECOVERABLE_FORWARD_PHASES):
                errors.append(f"Item #{idx} cannot proceed to phase '{phase}' with incomplete snapshot_state='pending_copy'.")

        orig_sha = item.get("orig_sha256")
        if had_item:
            if not is_valid_sha256_hex(orig_sha):
                errors.append(f"Item #{idx} missing valid 64-hex orig_sha256 with had_item=True.")
        else:
            if orig_sha is not None:
                errors.append(f"Item #{idx} has unexpected orig_sha256 when had_item=False.")

        target_sha = item.get("target_sha256")
        if target_sha is not None and not is_valid_sha256_hex(target_sha):
            errors.append(f"Item #{idx} has invalid target_sha256 format.")

        bak_rel = item.get("bak_rel")
        try:
            bak_path = resolve_tx_backup_path(tx_dir, backups_dir, bak_rel, allow_staging_prefix=False)
        except Exception as exc:
            errors.append(f"Item #{idx} invalid bak_rel: {exc}")
            continue
        bak_norm = os.path.normcase(os.fspath(bak_path.resolve(strict=False)))
        if bak_norm in seen_baks or bak_norm in seen_stages:
            errors.append(f"Item #{idx} duplicates or aliases backup/staging path '{bak_rel}'.")
            continue
        seen_baks.add(bak_norm)
        declared_backup_files.add(bak_norm)

        staging_rel = item.get("staging_rel")
        if staging_rel is not None:
            if phase in (TX_PRE_MUTATION_PHASES | {"applying", "manifest_committed"} | TX_RECOVERABLE_FORWARD_PHASES | TERMINAL_TX_PHASES):
                errors.append(f"Item #{idx} carries unexpected staging_rel while phase=='{phase}'.")
                continue
            try:
                stage_path = resolve_tx_backup_path(tx_dir, backups_dir, staging_rel, allow_staging_prefix=True)
                expected_stage_re = re.compile(rf"^staging_[0-9a-f]{{12}}_{re.escape(bak_path.name)}$")
                if (
                    stage_path.parent.resolve(strict=False) != bak_path.parent.resolve(strict=False)
                    or not expected_stage_re.fullmatch(stage_path.name)
                ):
                    raise ValueError(
                        f"Staging path '{staging_rel}' does not belong to primary backup '{bak_rel}'."
                    )
                stage_norm = os.path.normcase(os.fspath(stage_path.resolve(strict=False)))
                if stage_norm in seen_baks or stage_norm in seen_stages:
                    raise ValueError(f"Staging path collides with existing backup or staging artifact: '{staging_rel}'.")
                seen_stages.add(stage_norm)
                declared_backup_files.add(stage_norm)
            except Exception as exc:
                errors.append(f"Item #{idx} invalid staging_rel: {exc}")

    if check_unknown_files and not errors:
        existing_files, fs_err = _collect_tx_dir_files(tx_dir)
        if fs_err is not None:
            errors.append(fs_err)
        else:
            for fp in existing_files:
                fp_norm = os.path.normcase(os.fspath(fp.resolve(strict=False)))
                if fp_norm not in declared_backup_files:
                    errors.append(
                        f"Unexpected unreferenced artifact inside transaction backups: '{fp.name}'."
                    )

    return errors


def _validate_retire_marker_file(
    marker_path: Path,
    expected_tx_id: str,
    tx_root: Path,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """
    Validates a persisted `.tx_retire.<tx_id>.json` marker without dereferencing symlinks/reparse points.
    Returns (marker_data, error_message). If legitimately missing, returns (None, None).
    """
    safe_m, reason_m = inspect_path_safety(marker_path)
    if not safe_m:
        return None, f"Retirement marker fails path/metadata safety ({reason_m}): '{marker_path.name}'"
    if reason_m == "missing":
        return None, None
    if find_reparse_in_chain(marker_path, anchor=tx_root, check_anchor_parent=True) is not None:
        return None, f"Retirement marker ancestor fails safety check: '{marker_path.name}'"
    if not marker_path.is_file():
        return None, f"Retirement marker is not a regular file: '{marker_path.name}'"
    try:
        raw = marker_path.read_text(encoding="utf-8")
        data = _load_json_strict_unique_keys(raw)
    except Exception as exc:
        return None, f"Corrupt retirement marker '{marker_path.name}': {exc}"
    if not isinstance(data, dict):
        return None, f"Retirement marker '{marker_path.name}' root must be a JSON object."
    if set(data.keys()) != _TX_RETIRE_MARKER_ALLOWED_KEYS:
        return None, (
            f"Retirement marker '{marker_path.name}' has invalid field set: {sorted(data.keys())}"
        )
    schema_ver = data.get("schema_version")
    if not _is_strict_int(schema_ver) or schema_ver != 1:
        return None, f"Invalid retirement marker schema_version: {schema_ver!r}"
    m_tx = data.get("tx_id")
    if not _is_valid_tx_id(m_tx) or m_tx != expected_tx_id:
        return None, f"Mismatched retirement marker tx_id {m_tx!r} vs '{expected_tx_id}'."
    m_phase = data.get("terminal_phase")
    if not isinstance(m_phase, str) or m_phase not in TERMINAL_TX_PHASES:
        return None, f"Invalid retirement marker terminal_phase: {m_phase!r}"
    m_sha = data.get("journal_sha256")
    if not isinstance(m_sha, str) or not _TX_RETIRE_SHA256_RE.fullmatch(m_sha):
        return None, f"Invalid retirement marker journal_sha256: {m_sha!r}"
    return data, None


def _publish_retire_marker_exclusive(
    marker_path: Path,
    tx_root: Path,
    *,
    tx_id: str,
    terminal_phase: str,
    journal_sha256: str,
) -> Tuple[bool, Optional[str]]:
    """
    Exclusively publishes a validated `.tx_retire.<tx_id>.json` marker with fsync and read-back verification.
    Never overwrites an existing marker; safely resumes if an identical valid marker already exists.
    """
    if find_reparse_in_chain(tx_root, anchor=tx_root, check_anchor_parent=True) is not None:
        return False, f"Unsafe transaction root '{tx_root}' for marker publication."

    existing_data, existing_err = _validate_retire_marker_file(marker_path, tx_id, tx_root)
    if existing_err is not None:
        return False, existing_err
    if existing_data is not None:
        if (
            existing_data["terminal_phase"] == terminal_phase
            and existing_data["journal_sha256"] == journal_sha256
        ):
            return True, None
        return False, (
            f"Existing retirement marker '{marker_path.name}' conflicts with journal state "
            f"(marker phase={existing_data['terminal_phase']} vs {terminal_phase})."
        )

    # Reject case-insensitive marker or sibling (dir or non-dir) collisions inside tx_root
    try:
        for sib in tx_root.iterdir():
            sib_tx, is_cand, _sib_canon = _classify_marker_filename(sib.name)
            if is_cand:
                if sib_tx is not None and sib_tx.lower() == tx_id.lower():
                    return False, f"Case-colliding or noncanonical retirement marker exists for '{tx_id}': '{sib.name}'."
            elif sib.name.lower() == tx_id.lower():
                if sib.name != tx_id:
                    return False, f"Case-colliding transaction entry exists for '{tx_id}': '{sib.name}'."
                if is_reparse_or_symlink(sib) or not sib.is_dir():
                    return False, f"Incompatible or unsafe transaction entry exists for '{tx_id}': '{sib.name}'."
    except Exception as exc:
        return False, f"Cannot enumerate transaction root before publishing marker: {exc}"

    payload_obj = {
        "schema_version": 1,
        "tx_id": tx_id,
        "terminal_phase": terminal_phase,
        "journal_sha256": journal_sha256,
    }
    payload_bytes = (
        json.dumps(payload_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
    ).encode("utf-8")

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd: Optional[int] = None
    try:
        fd = os.open(os.fspath(marker_path), flags, 0o600)
        written = 0
        while written < len(payload_bytes):
            n = os.write(fd, payload_bytes[written:])
            if n <= 0:
                raise OSError("Short write publishing retirement marker")
            written += n
        os.fsync(fd)
    except Exception as exc:
        return False, f"Cannot exclusively publish retirement marker '{marker_path.name}': {exc}"
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except Exception:
                pass

    if sys.platform != "win32" and hasattr(os, "O_RDONLY"):
        try:
            dir_fd = os.open(os.fspath(tx_root), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except Exception:
            pass

    rb_data, rb_err = _validate_retire_marker_file(marker_path, tx_id, tx_root)
    if rb_err is not None or rb_data is None:
        return False, rb_err or f"Read-back validation failed for '{marker_path.name}'."
    if rb_data["terminal_phase"] != terminal_phase or rb_data["journal_sha256"] != journal_sha256:
        return False, f"Read-back content mismatch in retirement marker '{marker_path.name}'."
    return True, None


def _dedup_path_strs(paths: List[Any]) -> List[str]:
    out: List[str] = []
    seen: Set[str] = set()
    for p in paths:
        if p is None:
            continue
        sp = os.fspath(p)
        if sp not in seen:
            seen.add(sp)
            out.append(sp)
    return out


def _dedup_nonempty_strs(items: List[str]) -> List[str]:
    out: List[str] = []
    seen: Set[str] = set()
    for item in items:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _collect_safe_tx_dir_artifacts(actual_tx_dir: Path) -> List[Path]:
    """
    Safely inspects validated tx_dir artifacts without dereferencing symlinks/junctions
    or recursively walking unknown directories: inspects direct entries of actual_tx_dir
    and safely traverses backups/ subdirectories level-by-level, stopping at any unsafe
    or unreadable boundary while recording that boundary path.
    """
    collected: List[Path] = []
    try:
        top_entries = sorted(actual_tx_dir.iterdir(), key=lambda p: p.name)
    except Exception:
        return collected

    for entry in top_entries:
        safe_e, reason_e = inspect_path_safety(entry)
        if not safe_e:
            collected.append(entry)
            continue
        if reason_e == "missing":
            continue
        collected.append(entry)
        if entry.name == "backups":
            try:
                is_bdir = entry.is_dir()
            except Exception:
                is_bdir = False
            if not is_bdir:
                continue
            stack: List[Path] = [entry]
            while stack:
                cur_dir = stack.pop()
                try:
                    sub_entries = sorted(cur_dir.iterdir(), key=lambda p: p.name)
                except Exception:
                    continue
                for child in sub_entries:
                    safe_c, reason_c = inspect_path_safety(child)
                    if not safe_c:
                        collected.append(child)
                        continue
                    if reason_c == "missing":
                        continue
                    collected.append(child)
                    try:
                        if child.is_dir():
                            stack.append(child)
                    except Exception:
                        pass
    return collected


def _collect_tx_outstanding_files(
    tx_root: Path,
    tx_id: str,
    *,
    tx_dir: Optional[Path] = None,
    marker_path: Optional[Path] = None,
    resolved_paths: Optional[List[Path]] = None,
    extra_paths: Optional[List[Any]] = None,
    info: Optional[Dict[str, Any]] = None,
) -> List[str]:
    """
    Fail-closed required outstanding-artifact accounting for a single transaction.
    Uses inspect_path_safety() so verified-missing paths are excluded while present,
    reparse/symlink, and inaccessible paths are retained without following symlinks or
    recursively enumerating unknown directories.
    """
    actual_tx_dir = tx_dir if tx_dir is not None else (tx_root / tx_id)
    actual_marker = marker_path if marker_path is not None else _tx_retire_marker_path(tx_root, tx_id)
    backups_d = actual_tx_dir / "backups"
    j_path = actual_tx_dir / TRANSACTION_JOURNAL_FILENAME
    tx_root_str = os.fspath(tx_root)
    tx_root_norm = os.path.normcase(os.path.abspath(tx_root_str))
    candidates: List[str] = []

    def _add_if_outstanding(raw_p: Any, *, check_ancestor_inside: Optional[Path] = None) -> None:
        if not raw_p:
            return
        p_obj = raw_p if isinstance(raw_p, Path) else Path(os.fspath(raw_p))
        sp = os.fspath(p_obj)
        if sp == tx_root_str or os.path.normcase(os.path.abspath(sp)) == tx_root_norm:
            return
        if check_ancestor_inside is not None and p_obj != check_ancestor_inside:
            anc_hit = find_reparse_in_chain(p_obj.parent, anchor=check_ancestor_inside, check_anchor_parent=False)
            if anc_hit is not None:
                candidates.append(os.fspath(anc_hit))
                return
        safe_p, reason_p = inspect_path_safety(p_obj)
        if not safe_p or reason_p != "missing":
            candidates.append(sp)

    can_inspect_tx_children = False
    safe_d, reason_d = inspect_path_safety(actual_tx_dir)
    if safe_d and reason_d == "ok":
        if find_reparse_in_chain(actual_tx_dir, anchor=tx_root, check_anchor_parent=True) is None:
            try:
                can_inspect_tx_children = actual_tx_dir.is_dir()
            except Exception:
                can_inspect_tx_children = False

    if can_inspect_tx_children:
        for rp in (resolved_paths or ()):
            _add_if_outstanding(rp, check_ancestor_inside=actual_tx_dir)
        for item in _collect_safe_tx_dir_artifacts(actual_tx_dir):
            _add_if_outstanding(item, check_ancestor_inside=actual_tx_dir)
        _add_if_outstanding(backups_d, check_ancestor_inside=actual_tx_dir)
        _add_if_outstanding(j_path, check_ancestor_inside=actual_tx_dir)

    for ep in (extra_paths or ()):
        _add_if_outstanding(ep)
    if info is not None:
        for ip in (info.get("remaining_files") or ()):
            _add_if_outstanding(ip)

    _add_if_outstanding(actual_marker)
    _add_if_outstanding(actual_tx_dir)
    return _dedup_path_strs(candidates)


def _inspect_tx_entry(
    tx_id: str,
    tx_root: Path,
    install_dir: Path,
    trusted_roots: List[Path],
    *,
    explicit_roots: bool = True,
    tx_dir_override: Optional[Path] = None,
    marker_path_override: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Shared authoritative state classifier implementing the (Journal, Marker, TxDir) matrix
    for discovery, pruning, completion accounting, and recovery.
    """
    tx_dir = tx_dir_override if tx_dir_override is not None else (tx_root / tx_id)
    marker_path = marker_path_override if marker_path_override is not None else _tx_retire_marker_path(tx_root, tx_id)

    def _outstanding(extra: Optional[List[Any]] = None) -> List[str]:
        return _collect_tx_outstanding_files(
            tx_root, tx_id, tx_dir=tx_dir, marker_path=marker_path, extra_paths=extra
        )

    dir_safe, dir_reason = inspect_path_safety(tx_dir)
    if not dir_safe:
        return {
            "tx_id": tx_id,
            "path": tx_dir,
            "tx_dir": tx_dir,
            "marker_path": marker_path,
            "remaining_files": _outstanding(),
            "kind": "blocked",
            "phase": "unsafe_reparse",
            "error": f"Transaction directory fails safety check ({dir_reason}): '{tx_dir.name}'",
        }
    dir_exists = dir_reason == "ok"
    if dir_exists:
        if not tx_dir.is_dir():
            return {
                "tx_id": tx_id,
                "path": tx_dir,
                "tx_dir": tx_dir,
                "marker_path": marker_path,
                "remaining_files": _outstanding(),
                "kind": "blocked",
                "phase": "unexpected_file",
                "error": f"Transaction entry is not a directory: '{tx_dir.name}'",
            }
        if find_reparse_in_chain(tx_dir, anchor=install_dir, check_anchor_parent=True) is not None:
            return {
                "tx_id": tx_id,
                "path": tx_dir,
                "tx_dir": tx_dir,
                "marker_path": marker_path,
                "remaining_files": _outstanding(),
                "kind": "blocked",
                "phase": "unsafe_reparse",
                "error": f"Transaction directory ancestor fails reparse safety: '{tx_dir.name}'",
            }

    marker_data, marker_err = _validate_retire_marker_file(marker_path, tx_id, tx_root)
    if marker_err is not None:
        return {
            "tx_id": tx_id,
            "path": tx_dir if dir_exists else marker_path,
            "tx_dir": tx_dir,
            "marker_path": marker_path,
            "remaining_files": _outstanding(),
            "kind": "blocked",
            "phase": f"corrupt_retire_marker:{marker_err}",
            "error": marker_err,
        }

    if not dir_exists:
        if marker_data is not None:
            return {
                "tx_id": tx_id,
                "path": marker_path,
                "tx_dir": tx_dir,
                "marker_path": marker_path,
                "kind": "retirable",
                "retire_state": "marker_only",
                "phase": "terminal_cleanup_pending",
                "terminal_phase": marker_data["terminal_phase"],
                "marker_data": marker_data,
                "data": {
                    "tx_id": tx_id,
                    "phase": "terminal_cleanup_pending",
                    "terminal_phase": marker_data["terminal_phase"],
                    "marker_only": True,
                    "retired_marker": os.fspath(marker_path),
                    "remaining_cleanup": [os.fspath(marker_path)],
                },
            }
        return {
            "tx_id": tx_id,
            "path": tx_dir,
            "tx_dir": tx_dir,
            "marker_path": marker_path,
            "kind": "absent",
            "phase": "absent",
        }

    j_path = tx_dir / TRANSACTION_JOURNAL_FILENAME
    j_safe, j_reason = inspect_path_safety(j_path)
    if not j_safe:
        return {
            "tx_id": tx_id,
            "path": tx_dir,
            "tx_dir": tx_dir,
            "marker_path": marker_path,
            "remaining_files": _outstanding(),
            "kind": "blocked",
            "phase": "missing_or_unsafe_journal",
            "error": f"Transaction journal fails safety check ({j_reason}): '{tx_dir.name}'",
        }

    if j_reason == "missing":
        if marker_data is not None:
            # S2-ALIGN-A03: marker-backed journal-less directory MUST be literally empty!
            try:
                direct_children = sorted(tx_dir.iterdir(), key=lambda p: p.name)
            except Exception as exc:
                return {
                    "tx_id": tx_id,
                    "path": tx_dir,
                    "tx_dir": tx_dir,
                    "marker_path": marker_path,
                    "remaining_files": _outstanding(),
                    "kind": "blocked",
                    "phase": "missing_or_unsafe_journal",
                    "error": f"Cannot inspect marker-backed transaction directory '{tx_dir.name}': {exc}",
                }
            if direct_children:
                child_names = ", ".join(c.name for c in direct_children[:5])
                return {
                    "tx_id": tx_id,
                    "path": tx_dir,
                    "tx_dir": tx_dir,
                    "marker_path": marker_path,
                    "remaining_files": _outstanding(list(direct_children)),
                    "kind": "blocked",
                    "phase": "missing_or_unsafe_journal",
                    "error": (
                        f"Marker-backed directory '{tx_dir.name}' is not literally empty "
                        f"(unexpected contents: {child_names}); refusing removal."
                    ),
                }
            return {
                "tx_id": tx_id,
                "path": tx_dir,
                "tx_dir": tx_dir,
                "marker_path": marker_path,
                "kind": "retirable",
                "retire_state": "marker_backed_empty_dir",
                "phase": "terminal_cleanup_pending",
                "terminal_phase": marker_data["terminal_phase"],
                "marker_data": marker_data,
                "data": {
                    "tx_id": tx_id,
                    "phase": "terminal_cleanup_pending",
                    "terminal_phase": marker_data["terminal_phase"],
                    "retired_marker": os.fspath(marker_path),
                    "remaining_cleanup": [os.fspath(tx_dir), os.fspath(marker_path)],
                },
            }

        # No journal and no retirement marker: permit ONLY inherited initializing_stage_interrupted exception
        baks, stages, fs_err = _collect_tx_dir_state(tx_dir)
        if fs_err is None and not baks and stages:
            return {
                "tx_id": tx_id,
                "path": tx_dir,
                "tx_dir": tx_dir,
                "marker_path": marker_path,
                "kind": "unresolved_init_stage",
                "phase": "initializing_stage_interrupted",
                "data": {"phase": "initializing_stage_interrupted", "tx_id": tx_id},
            }
        return {
            "tx_id": tx_id,
            "path": tx_dir,
            "tx_dir": tx_dir,
            "marker_path": marker_path,
            "remaining_files": _outstanding(),
            "kind": "blocked",
            "phase": "missing_or_unsafe_journal",
            "error": f"Missing journal and retirement marker for '{tx_dir.name}'.",
        }

    # Journal exists on disk
    if not j_path.is_file():
        return {
            "tx_id": tx_id,
            "path": tx_dir,
            "tx_dir": tx_dir,
            "marker_path": marker_path,
            "remaining_files": _outstanding(),
            "kind": "blocked",
            "phase": "missing_or_unsafe_journal",
            "error": f"Transaction journal is not a regular file in '{tx_dir.name}'.",
        }

    try:
        j_raw_bytes = j_path.read_bytes()
        j_raw_sha = hashlib.sha256(j_raw_bytes).hexdigest().lower()
        data = _load_json_strict_unique_keys(j_raw_bytes.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("journal root not object")
        phase = data.get("phase")
        if not isinstance(phase, str) or phase not in VALID_TX_PHASES:
            return {
                "tx_id": tx_id,
                "path": tx_dir,
                "tx_dir": tx_dir,
                "marker_path": marker_path,
                "remaining_files": _outstanding(),
                "kind": "blocked",
                "phase": f"corrupt_schema:invalid_phase:{phase}",
                "error": f"Invalid transaction phase '{phase!r}' in '{tx_dir.name}'.",
            }
        val_errs = validate_transaction_journal_data(
            data,
            tx_dir=tx_dir,
            install_dir=install_dir,
            trusted_roots=trusted_roots,
            require_destination_allowlist=True,
            enforce_trusted_roots=explicit_roots,
            check_unknown_files=True,
        )
        if val_errs:
            return {
                "tx_id": tx_id,
                "path": tx_dir,
                "tx_dir": tx_dir,
                "marker_path": marker_path,
                "remaining_files": _outstanding(),
                "kind": "blocked",
                "phase": f"corrupt_schema:{val_errs[0]}",
                "error": val_errs[0],
            }
        baks, stage_files, fs_err = _collect_tx_dir_state(tx_dir)
        if fs_err is not None:
            return {
                "tx_id": tx_id,
                "path": tx_dir,
                "tx_dir": tx_dir,
                "marker_path": marker_path,
                "remaining_files": _outstanding(),
                "kind": "blocked",
                "phase": f"corrupt_schema:{fs_err}",
                "error": fs_err,
            }
    except Exception as exc:
        return {
            "tx_id": tx_id,
            "path": tx_dir,
            "tx_dir": tx_dir,
            "marker_path": marker_path,
            "remaining_files": _outstanding(),
            "kind": "blocked",
            "phase": f"corrupt:{exc}",
            "error": str(exc),
        }

    if phase not in TERMINAL_TX_PHASES:
        if marker_data is not None:
            err_conflict = (
                f"Conflicting retirement marker '{marker_path.name}' alongside non-terminal phase '{phase}'."
            )
            return {
                "tx_id": tx_id,
                "path": tx_dir,
                "tx_dir": tx_dir,
                "marker_path": marker_path,
                "remaining_files": _collect_tx_outstanding_files(
                    tx_root, tx_id, tx_dir=tx_dir, marker_path=marker_path
                ),
                "kind": "blocked",
                "phase": f"corrupt_retire_marker:{err_conflict}",
                "error": err_conflict,
            }
        return {
            "tx_id": tx_id,
            "path": tx_dir,
            "tx_dir": tx_dir,
            "marker_path": marker_path,
            "kind": "unresolved_active",
            "phase": phase,
            "data": data,
        }

    # Terminal journal ('committed' or 'rolled_back')
    if marker_data is not None:
        if marker_data["terminal_phase"] != phase or marker_data["journal_sha256"] != j_raw_sha:
            err_mismatch = (
                f"Retirement marker '{marker_path.name}' mismatch with persisted journal "
                f"(marker phase={marker_data['terminal_phase']} vs {phase})."
            )
            return {
                "tx_id": tx_id,
                "path": tx_dir,
                "tx_dir": tx_dir,
                "marker_path": marker_path,
                "remaining_files": _collect_tx_outstanding_files(
                    tx_root, tx_id, tx_dir=tx_dir, marker_path=marker_path
                ),
                "kind": "blocked",
                "phase": f"corrupt_retire_marker:{err_mismatch}",
                "error": err_mismatch,
            }

        # V300-S2-R2-A02: Marker publication requires journal.json to be the sole entry in tx_dir.
        # Any backup file, staging file, journal-stage file, empty backups/ hierarchy, extra entry,
        # or unreadable directory contradicts that invariant and must block without mutation.
        try:
            tx_entries = sorted(tx_dir.iterdir(), key=lambda p: p.name)
        except Exception as exc:
            err_list = f"Cannot inspect marker-backed terminal directory '{tx_dir.name}': {exc}"
            return {
                "tx_id": tx_id,
                "path": tx_dir,
                "tx_dir": tx_dir,
                "marker_path": marker_path,
                "remaining_files": _collect_tx_outstanding_files(
                    tx_root, tx_id, tx_dir=tx_dir, marker_path=marker_path
                ),
                "kind": "blocked",
                "phase": f"corrupt_retire_marker:{err_list}",
                "error": err_list,
            }

        extra_entries = [p for p in tx_entries if p.name != TRANSACTION_JOURNAL_FILENAME]
        if baks or stage_files or extra_entries:
            extra_names = ", ".join(p.name for p in (extra_entries or (list(baks) + list(stage_files)))[:5])
            err_invariant = (
                f"Retirement marker '{marker_path.name}' violates sole-journal invariant in "
                f"'{tx_dir.name}' (unexpected: {extra_names}); preserving all artifacts."
            )
            return {
                "tx_id": tx_id,
                "path": tx_dir,
                "tx_dir": tx_dir,
                "marker_path": marker_path,
                "remaining_files": _collect_tx_outstanding_files(
                    tx_root,
                    tx_id,
                    tx_dir=tx_dir,
                    marker_path=marker_path,
                    extra_paths=list(extra_entries) + list(baks) + list(stage_files),
                ),
                "kind": "blocked",
                "phase": f"corrupt_retire_marker:invariant_violation:{err_invariant}",
                "error": err_invariant,
            }

    if baks:
        pending_copy = dict(data)
        pending_copy["terminal_phase"] = phase
        pending_copy["phase"] = "terminal_cleanup_pending"
        pending_copy["remaining_backups"] = [os.fspath(b) for b in baks]
        rem_baks = _collect_tx_outstanding_files(
            tx_root, tx_id, tx_dir=tx_dir, marker_path=marker_path, extra_paths=list(baks) + list(stage_files)
        )
        return {
            "tx_id": tx_id,
            "path": tx_dir,
            "tx_dir": tx_dir,
            "marker_path": marker_path,
            "remaining_files": rem_baks,
            "kind": "unresolved_terminal_artifacts",
            "phase": "terminal_cleanup_pending",
            "terminal_phase": phase,
            "data": pending_copy,
        }

    if stage_files:
        pending_copy = dict(data)
        pending_copy["terminal_phase"] = phase
        pending_copy["phase"] = "terminal_stage_interrupted"
        rem_stg = _collect_tx_outstanding_files(
            tx_root, tx_id, tx_dir=tx_dir, marker_path=marker_path, extra_paths=list(stage_files)
        )
        return {
            "tx_id": tx_id,
            "path": tx_dir,
            "tx_dir": tx_dir,
            "marker_path": marker_path,
            "remaining_files": rem_stg,
            "kind": "unresolved_terminal_artifacts",
            "phase": "terminal_stage_interrupted",
            "terminal_phase": phase,
            "data": pending_copy,
        }

    pending_ready = dict(data)
    pending_ready["terminal_phase"] = phase
    pending_ready["phase"] = "terminal_cleanup_pending"
    pending_ready["remaining_cleanup"] = [os.fspath(j_path)]
    if marker_data is not None:
        pending_ready["retired_marker"] = os.fspath(marker_path)
    return {
        "tx_id": tx_id,
        "path": tx_dir,
        "tx_dir": tx_dir,
        "marker_path": marker_path,
        "kind": "retirable",
        "retire_state": "journal_ready",
        "phase": "terminal_cleanup_pending",
        "terminal_phase": phase,
        "journal_path": j_path,
        "journal_sha256": j_raw_sha,
        "marker_data": marker_data,
        "data": pending_ready,
    }


def _scan_tx_root_classifications(
    install_dir: Path,
    trusted_roots: Optional[List[Path]] = None,
) -> Tuple[Optional[Path], List[Dict[str, Any]], Optional[Dict[str, Any]]]:
    """
    Enumerates lifecycle/transactions entries using actual filesystem paths, resolves
    canonical-ID groups BEFORE assigning retirement eligibility, and returns:
    (tx_root, ordered_classifications, root_error_entry).
    """
    tx_root = get_transactions_dir(install_dir)
    anc_hit = find_reparse_in_chain(tx_root, anchor=install_dir, check_anchor_parent=True)
    if anc_hit is not None:
        return tx_root, [], {
            "tx_id": "unknown",
            "path": anc_hit,
            "remaining_files": [os.fspath(anc_hit)],
            "kind": "blocked",
            "phase": "unsafe_reparse",
            "error": f"Transaction root ancestor fails safety check: '{anc_hit}' (for '{tx_root}')",
        }
    safe_r, reason_r = inspect_path_safety(tx_root)
    if not safe_r:
        return tx_root, [], {
            "tx_id": "unknown",
            "path": tx_root,
            "remaining_files": [os.fspath(tx_root)],
            "kind": "blocked",
            "phase": "unsafe_reparse",
            "error": f"Transaction root fails safety check ({reason_r}): '{tx_root}'",
        }
    if reason_r == "missing":
        return tx_root, [], None
    try:
        root_is_dir = tx_root.is_dir()
    except Exception as exc:
        return tx_root, [], {
            "tx_id": "unknown",
            "path": tx_root,
            "remaining_files": [os.fspath(tx_root)],
            "kind": "blocked",
            "phase": f"unreadable:{exc}",
            "error": f"Cannot inspect transaction root: {exc}",
        }
    if not root_is_dir:
        return tx_root, [], {
            "tx_id": "unknown",
            "path": tx_root,
            "remaining_files": [os.fspath(tx_root)],
            "kind": "blocked",
            "phase": "unexpected_file",
            "error": f"Transaction root is not a directory: '{tx_root}'",
        }

    try:
        entries = sorted(tx_root.iterdir(), key=lambda p: (p.name.lower(), p.name))
    except Exception as exc:
        return tx_root, [], {
            "tx_id": "unknown",
            "path": tx_root,
            "remaining_files": [os.fspath(tx_root)],
            "kind": "blocked",
            "phase": f"unreadable:{exc}",
            "error": f"Cannot list transaction root: {exc}",
        }

    explicit_roots = trusted_roots is not None
    roots = list(trusted_roots) if explicit_roots else [install_dir, get_target_directories()[2]]

    groups: Dict[str, Dict[str, Any]] = {}
    group_order: List[str] = []
    standalone_blocked: List[Dict[str, Any]] = []

    def _ensure_group(low_id: str) -> Dict[str, Any]:
        if low_id not in groups:
            groups[low_id] = {"dirs": [], "non_dirs": [], "markers": [], "unsafe_entries": []}
            group_order.append(low_id)
        return groups[low_id]

    for child in entries:
        child_safe, child_reason = inspect_path_safety(child)
        parsed_tx, is_marker_cand, is_canon_mk = _classify_marker_filename(child.name)
        if not child_safe:
            err_msg = f"Transaction root entry fails safety check ({child_reason}): '{child.name}'"
            grp_key: Optional[str] = None
            if is_marker_cand and parsed_tx is not None:
                grp_key = parsed_tx.lower()
            elif not is_marker_cand and _is_valid_tx_id(child.name):
                grp_key = child.name.lower()
            if grp_key is not None:
                _ensure_group(grp_key)["unsafe_entries"].append((child, parsed_tx or child.name, "unsafe_reparse", err_msg))
            else:
                standalone_blocked.append({
                    "tx_id": parsed_tx or child.name,
                    "path": child,
                    "remaining_files": [os.fspath(child)],
                    "kind": "blocked",
                    "phase": "unsafe_reparse",
                    "error": err_msg,
                })
            continue

        if is_marker_cand:
            if parsed_tx is None:
                standalone_blocked.append({
                    "tx_id": child.name,
                    "path": child,
                    "remaining_files": [os.fspath(child)],
                    "kind": "blocked",
                    "phase": f"corrupt_retire_marker:invalid_marker_name:{child.name}",
                    "error": f"Malformed retirement marker filename: '{child.name}'",
                })
                continue
            _ensure_group(parsed_tx.lower())["markers"].append((child, parsed_tx, is_canon_mk))
            continue

        if not _is_valid_tx_id(child.name):
            phase_bad = "corrupt_schema:unsafe_tx_id" if child.is_dir() else "unexpected_file"
            err_bad = (
                f"Unsafe transaction directory name: '{child.name}'"
                if child.is_dir()
                else f"Unexpected non-directory in transaction root: '{child.name}'"
            )
            standalone_blocked.append({
                "tx_id": child.name,
                "path": child,
                "remaining_files": [os.fspath(child)],
                "kind": "blocked",
                "phase": phase_bad,
                "error": err_bad,
            })
            continue
        if not child.is_dir():
            _ensure_group(child.name.lower())["non_dirs"].append(child)
            continue
        _ensure_group(child.name.lower())["dirs"].append(child)

    results: List[Dict[str, Any]] = []
    for low_id in group_order:
        grp = groups[low_id]
        dirs: List[Path] = grp["dirs"]
        non_dirs: List[Path] = grp["non_dirs"]
        markers: List[Tuple[Path, str, bool]] = grp["markers"]
        unsafe: List[Tuple[Path, str, str, str]] = grp["unsafe_entries"]
        all_paths: List[Path] = list(dirs) + list(non_dirs) + [m[0] for m in markers] + [u[0] for u in unsafe]

        def _blocked_group_rem() -> List[str]:
            rem_acc: List[Any] = list(all_paths)
            for d_safe in dirs:
                rem_acc.extend(
                    _collect_tx_outstanding_files(tx_root, d_safe.name, tx_dir=d_safe, extra_paths=all_paths)
                )
            return _dedup_path_strs(rem_acc)

        raw_ids = sorted(
            {d.name for d in dirs}
            | {nd.name for nd in non_dirs}
            | {m[1] for m in markers}
            | {u[1] for u in unsafe}
        )
        primary_tx = raw_ids[0] if raw_ids else low_id
        primary_path = (
            dirs[0]
            if dirs
            else (non_dirs[0] if non_dirs else (markers[0][0] if markers else unsafe[0][0]))
        )

        if unsafe:
            results.append({
                "tx_id": primary_tx,
                "canonical_key": low_id,
                "colliding_tx_ids": raw_ids,
                "path": unsafe[0][0],
                "all_paths": all_paths,
                "remaining_files": _blocked_group_rem(),
                "kind": "blocked",
                "phase": unsafe[0][2],
                "error": unsafe[0][3],
            })
            continue

        if len(dirs) > 1 or len(markers) > 1 or len(raw_ids) > 1:
            results.append({
                "tx_id": primary_tx,
                "canonical_key": low_id,
                "colliding_tx_ids": raw_ids,
                "path": primary_path,
                "all_paths": all_paths,
                "remaining_files": _blocked_group_rem(),
                "kind": "blocked",
                "phase": f"corrupt_schema:case_collision:{','.join(raw_ids)}",
                "error": f"Case-colliding transaction namespace '{low_id}': {[p.name for p in all_paths]}.",
            })
            continue

        if non_dirs:
            results.append({
                "tx_id": primary_tx,
                "canonical_key": low_id,
                "colliding_tx_ids": raw_ids,
                "path": non_dirs[0],
                "all_paths": all_paths,
                "remaining_files": _blocked_group_rem(),
                "kind": "blocked",
                "phase": "unexpected_file",
                "error": f"Unexpected non-directory in transaction namespace '{low_id}': {[p.name for p in all_paths]}.",
            })
            continue

        noncanon = [m[0].name for m in markers if not m[2]]
        if noncanon:
            results.append({
                "tx_id": primary_tx,
                "canonical_key": low_id,
                "colliding_tx_ids": raw_ids,
                "path": markers[0][0] if markers else primary_path,
                "all_paths": all_paths,
                "remaining_files": _blocked_group_rem(),
                "kind": "blocked",
                "phase": f"corrupt_retire_marker:noncanonical_marker_name:{noncanon[0]}",
                "error": f"Noncanonical retirement marker filename(s): {', '.join(noncanon)}.",
            })
            continue

        entry_info = _inspect_tx_entry(
            primary_tx,
            tx_root,
            install_dir,
            roots,
            explicit_roots=explicit_roots,
            tx_dir_override=dirs[0] if dirs else None,
            marker_path_override=markers[0][0] if markers else None,
        )
        entry_info["canonical_key"] = low_id
        entry_info["colliding_tx_ids"] = raw_ids
        results.append(entry_info)

    results.extend(standalone_blocked)
    return tx_root, results, None


def _info_matches_target_tx(info: Dict[str, Any], target_tx_id: str) -> bool:
    if info["tx_id"] == target_tx_id:
        return True
    if target_tx_id in info.get("colliding_tx_ids", ()):
        return True
    cand_key = info.get("canonical_key")
    if isinstance(cand_key, str) and cand_key == target_tx_id.lower():
        return True
    if info.get("kind") == "blocked" and str(info.get("tx_id", "")).lower() == target_tx_id.lower():
        return True
    return False


def _canonical_case_mismatch_error(tx_root: Path, info: Dict[str, Any], target_tx_id: str) -> Optional[Tuple[str, List[str]]]:
    """
    Returns (error_message, remaining_files) when target_tx_id matches an existing
    non-blocked group via canonical_key only with a mismatched exact case.
    """
    if info.get("kind") == "blocked":
        return None
    if target_tx_id == info["tx_id"] or target_tx_id in info.get("colliding_tx_ids", ()):
        return None
    rem = _collect_tx_outstanding_files(
        tx_root,
        info["tx_id"],
        tx_dir=info.get("tx_dir"),
        marker_path=info.get("marker_path"),
        info=info,
    )
    msg = (
        f"Canonical transaction identity case mismatch: requested '{target_tx_id}' "
        f"conflicts with existing '{info['tx_id']}'; refusing operation and preserving artifacts."
    )
    return msg, rem


def _find_tx_classification(
    install_dir: Path,
    target_tx_id: str,
    trusted_roots: Optional[List[Path]] = None,
) -> Tuple[Optional[Path], Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
    tx_root, items, root_err = _scan_tx_root_classifications(install_dir, trusted_roots=trusted_roots)
    if root_err is not None:
        return tx_root, root_err, None
    for info in items:
        if _info_matches_target_tx(info, target_tx_id):
            return tx_root, None, info
    return tx_root, None, None


def find_unresolved_transactions(
    install_dir: Path,
    trusted_roots: Optional[List[Path]] = None,
) -> List[Tuple[Path, Dict[str, Any]]]:
    """
    Scans lifecycle/transactions/* using the shared classifier for unresolved, pending-retirement,
    or malformed/corrupt prior transactions. Deduplicates matching dir + marker by canonical tx_id.
    """
    _tx_root, items, root_err = _scan_tx_root_classifications(install_dir, trusted_roots=trusted_roots)
    if root_err is not None:
        return [(root_err["path"], {"phase": root_err["phase"], "tx_id": root_err["tx_id"]})]

    unresolved: List[Tuple[Path, Dict[str, Any]]] = []
    for info in items:
        kind = info["kind"]
        if kind == "absent":
            continue
        if kind == "blocked":
            unresolved.append((info["path"], {"phase": info["phase"], "tx_id": info["tx_id"]}))
        else:
            unresolved.append((info["path"], info["data"]))
    return unresolved


def _cleanup_empty_dir_chain(dir_path: Path, stop_at: Path) -> None:
    cur = dir_path
    while cur != stop_at and cur.parent != cur:
        try:
            if (
                os.path.lexists(os.fspath(cur))
                and not is_reparse_or_symlink(cur)
                and cur.is_dir()
                and not any(cur.iterdir())
            ):
                cur.rmdir()
            else:
                break
        except Exception:
            break
        cur = cur.parent


def _prune_empty_subdirs_bottom_up_with_paths(root_dir: Path) -> Tuple[bool, Optional[str], List[Path]]:
    """
    Safely removes empty subdirectories inside root_dir bottom-up (never traversing
    symlinks/junctions and never deleting non-empty dirs or files), then removes root_dir if empty.
    Returns (removed_or_missing, error_message, remaining_paths) without swallowing permission/IO failures.
    """
    safe_r, reason_r = inspect_path_safety(root_dir)
    if not safe_r:
        return False, f"Directory fails path safety check ({reason_r}): '{root_dir.name}'", [root_dir]
    if reason_r == "missing":
        return True, None, []
    if not root_dir.is_dir():
        return False, f"Expected directory for cleanup, found non-directory: '{root_dir.name}'", [root_dir]
    try:
        children = list(root_dir.iterdir())
    except Exception as exc:
        return False, f"Cannot enumerate directory '{root_dir.name}': {exc}", [root_dir]
    all_children_cleared = True
    first_err: Optional[str] = None
    rem_paths: List[Path] = []
    for child in children:
        safe_c, reason_c = inspect_path_safety(child)
        if not safe_c:
            all_children_cleared = False
            rem_paths.append(child)
            if first_err is None:
                first_err = f"Unsafe child entry ({reason_c}) in '{root_dir.name}': '{child.name}'"
            continue
        if child.is_dir():
            sub_ok, sub_err, sub_paths = _prune_empty_subdirs_bottom_up_with_paths(child)
            if not sub_ok:
                all_children_cleared = False
                rem_paths.extend(sub_paths)
                if first_err is None:
                    first_err = sub_err
        else:
            all_children_cleared = False
            rem_paths.append(child)
            if first_err is None:
                first_err = f"Unexpected remaining file '{child.name}' inside '{root_dir.name}'"
    if all_children_cleared:
        try:
            rem_children = list(root_dir.iterdir())
        except Exception as exc:
            return False, f"Cannot re-check directory emptiness for '{root_dir.name}': {exc}", rem_paths + [root_dir]
        if not rem_children:
            try:
                root_dir.rmdir()
            except Exception as exc:
                return False, f"Cannot remove empty directory '{root_dir.name}': {exc}", rem_paths + [root_dir]
    post_safe, post_reason = inspect_path_safety(root_dir)
    if not post_safe:
        return False, f"Cannot verify removal of '{root_dir.name}' ({post_reason})", rem_paths + [root_dir]
    if post_reason == "missing":
        return True, None, []
    return False, first_err or f"Directory still present after cleanup: '{root_dir.name}'", rem_paths + [root_dir]


def _prune_empty_subdirs_bottom_up(root_dir: Path) -> Tuple[bool, Optional[str]]:
    ok, err, _ = _prune_empty_subdirs_bottom_up_with_paths(root_dir)
    return ok, err


def _retire_verified_terminal_tx_dir(
    info: Dict[str, Any],
    tx_root: Path,
    install_dir: Path,
    trusted_roots: List[Path],
) -> Dict[str, Any]:
    """
    Single shared transaction-scoped retirement protocol for a classified retirable transaction.
    Enforces strict ordering: backups/ -> publish exclusive .tx_retire marker -> unlink journal ->
    rmdir empty tx_dir -> unlink marker. Preserves evidence and reports all known required artifacts.
    """
    tx_id = info["tx_id"]
    tx_dir: Path = info["tx_dir"]
    marker_path: Path = info["marker_path"]
    state = info.get("retire_state")

    def _fail(msg: str, *, extra_paths: Optional[List[Any]] = None) -> Dict[str, Any]:
        return {
            "tx_id": tx_id,
            "retired": False,
            "remaining_files": _collect_tx_outstanding_files(
                tx_root,
                tx_id,
                tx_dir=tx_dir,
                marker_path=marker_path,
                extra_paths=extra_paths,
            ),
            "warnings": [msg],
            "errors": [msg],
        }

    if state == "journal_ready":
        j_path: Path = info["journal_path"]
        phase: str = info["terminal_phase"]
        backups_d = tx_dir / "backups"
        existing_marker = info.get("marker_data")

        if existing_marker is None:
            # Step 1: Prune empty backups/ hierarchy FIRST before publishing marker or unlinking journal
            b_ok, b_err, b_rem_paths = _prune_empty_subdirs_bottom_up_with_paths(backups_d)
            if not b_ok:
                return _fail(
                    b_err or f"Cannot retire empty backups hierarchy in '{tx_id}'.",
                    extra_paths=b_rem_paths,
                )
        else:
            # V300-S2-R2-A02: Existing retirement marker must never prune a backups hierarchy
            safe_bd, reason_bd = inspect_path_safety(backups_d)
            if not safe_bd or reason_bd != "missing":
                return _fail(
                    f"Refusing retirement: backups directory '{backups_d.name}' coexists with existing marker in '{tx_id}'.",
                    extra_paths=[backups_d],
                )

        # Step 2: Verify journal.json is literally the ONLY entry inside tx_dir
        try:
            tx_entries = sorted(tx_dir.iterdir(), key=lambda p: p.name)
        except Exception as exc:
            return _fail(f"Cannot enumerate '{tx_dir.name}' before marker publication: {exc}")
        if len(tx_entries) != 1 or tx_entries[0].name != TRANSACTION_JOURNAL_FILENAME:
            extra = [p for p in tx_entries if p.name != TRANSACTION_JOURNAL_FILENAME]
            return _fail(
                f"Unexpected entries alongside terminal journal in '{tx_id}'; preserving directory.",
                extra_paths=extra,
            )

        # Step 3: Re-read raw bytes from persisted journal.json and exclusively publish/verify marker
        try:
            j_bytes = j_path.read_bytes()
            j_sha = hashlib.sha256(j_bytes).hexdigest().lower()
        except Exception as exc:
            return _fail(f"Cannot read persisted journal '{tx_id}' for retirement marker: {exc}")

        pub_ok, pub_err = _publish_retire_marker_exclusive(
            marker_path,
            tx_root,
            tx_id=tx_id,
            terminal_phase=phase,
            journal_sha256=j_sha,
        )
        if not pub_ok:
            return _fail(
                pub_err or f"Cannot publish retirement marker for '{tx_id}'.",
                extra_paths=[marker_path],
            )

        # Step 4: Unlink journal.json while keeping valid marker intact if unlink fails
        try:
            j_path.unlink(missing_ok=False)
        except Exception as exc:
            return _fail(f"Cannot retire terminal journal '{tx_id}': {exc}")

        safe_j_post, reason_j_post = inspect_path_safety(j_path)
        if not safe_j_post or reason_j_post != "missing":
            return _fail(
                f"Terminal journal '{tx_id}' still present or inaccessible after unlink ({reason_j_post})."
            )

        state = "marker_backed_empty_dir"

    if state == "marker_backed_empty_dir":
        # Revalidate marker and literally empty non-reparse tx_dir immediately before rmdir()
        m_data, m_err = _validate_retire_marker_file(marker_path, tx_id, tx_root)
        if m_err is not None or m_data is None:
            return _fail(m_err or f"Missing or invalid retirement marker before removing '{tx_dir.name}'.")

        safe_d, reason_d = inspect_path_safety(tx_dir)
        if not safe_d:
            return _fail(f"Transaction directory '{tx_dir.name}' fails safety check ({reason_d}).")
        if reason_d == "ok":
            if find_reparse_in_chain(tx_dir, anchor=install_dir, check_anchor_parent=True) is not None or not tx_dir.is_dir():
                return _fail(f"Transaction directory '{tx_dir.name}' fails ancestor safety check.")
            try:
                rem_items = list(tx_dir.iterdir())
            except Exception as exc:
                return _fail(f"Cannot enumerate '{tx_dir.name}' before removal: {exc}")
            if rem_items:
                return _fail(
                    f"Marker-backed directory '{tx_dir.name}' is not literally empty "
                    f"({', '.join(x.name for x in rem_items[:5])}); preserving contents.",
                    extra_paths=rem_items,
                )
            try:
                tx_dir.rmdir()
            except Exception as exc:
                return _fail(f"Cannot remove empty transaction directory '{tx_dir.name}': {exc}")

            safe_d_post, reason_d_post = inspect_path_safety(tx_dir)
            if not safe_d_post or reason_d_post != "missing":
                return _fail(f"Transaction directory '{tx_dir.name}' still present after rmdir ({reason_d_post}).")

        state = "marker_only"

    if state == "marker_only":
        safe_d_chk, reason_d_chk = inspect_path_safety(tx_dir)
        if not safe_d_chk or reason_d_chk != "missing":
            return _fail(f"Cannot retire marker while directory '{tx_dir.name}' still present or unsafe ({reason_d_chk}).")

        m_data, m_err = _validate_retire_marker_file(marker_path, tx_id, tx_root)
        if m_err is not None:
            return _fail(m_err)
        if m_data is not None:
            try:
                marker_path.unlink(missing_ok=False)
            except Exception as exc:
                return _fail(f"Cannot retire transaction marker '{marker_path.name}': {exc}")
            safe_m_post, reason_m_post = inspect_path_safety(marker_path)
            if not safe_m_post or reason_m_post != "missing":
                return _fail(f"Transaction marker '{marker_path.name}' still present after unlink ({reason_m_post}).")

    return {"tx_id": tx_id, "retired": True, "remaining_files": [], "warnings": [], "errors": []}


def prune_finalized_transactions(
    install_dir: Path,
    trusted_roots: Optional[List[Path]] = None,
    target_tx_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Safely retires finalized ('committed'/'rolled_back') validated empty transaction directories
    and validated `.tx_retire.*` residues via a single shared retirement protocol without suppressing errors.
    Preserves corrupt journals, mismatch markers, unknown artifacts, and unsafe reparse entries.
    """
    pruned_tx_ids: List[str] = []
    per_tx: Dict[str, Dict[str, Any]] = {}
    remaining_files: List[str] = []
    warnings: List[str] = []
    errors: List[str] = []
    root_dir_warning: Optional[str] = None

    tx_root, items, root_err = _scan_tx_root_classifications(install_dir, trusted_roots=trusted_roots)
    assert tx_root is not None
    if root_err is not None:
        errors.append(root_err["error"])
        warnings.append(root_err["error"])
        rem_root = _dedup_path_strs(list(root_err.get("remaining_files") or [root_err["path"]]))
        remaining_files.extend(rem_root)
        return {
            "pruned_tx_ids": pruned_tx_ids,
            "per_tx": per_tx,
            "remaining_files": remaining_files,
            "warnings": warnings,
            "errors": errors,
            "root_dir_warning": root_dir_warning,
        }

    roots = list(trusted_roots) if trusted_roots is not None else [install_dir, get_target_directories()[2]]
    for info in items:
        tx_id = info["tx_id"]
        if target_tx_id is not None and not _info_matches_target_tx(info, target_tx_id):
            continue
        if target_tx_id is not None:
            mismatch = _canonical_case_mismatch_error(tx_root, info, target_tx_id)
            if mismatch is not None:
                err_msg, info_rem = mismatch
                per_tx[tx_id] = {
                    "tx_id": tx_id,
                    "retired": False,
                    "remaining_files": info_rem,
                    "warnings": [err_msg],
                    "errors": [err_msg],
                }
                remaining_files.extend(info_rem)
                warnings.append(err_msg)
                errors.append(err_msg)
                continue
        kind = info["kind"]
        if kind == "retirable":
            res = _retire_verified_terminal_tx_dir(info, tx_root, install_dir, roots)
            per_tx[tx_id] = res
            if res["retired"]:
                pruned_tx_ids.append(tx_id)
            else:
                remaining_files.extend(res["remaining_files"])
                warnings.extend(res["warnings"])
                errors.extend(res["errors"])
        elif kind in ("blocked", "unresolved_terminal_artifacts"):
            err_msg = info.get("error") or f"Transaction '{tx_id}' not eligible for pruning ({info['phase']})."
            info_rem = _collect_tx_outstanding_files(
                tx_root,
                tx_id,
                tx_dir=info.get("tx_dir"),
                marker_path=info.get("marker_path"),
                info=info,
            ) or list(info.get("remaining_files") or [os.fspath(info["path"])])
            per_tx[tx_id] = {
                "tx_id": tx_id,
                "retired": False,
                "remaining_files": info_rem,
                "warnings": [err_msg],
                "errors": [err_msg],
            }
            remaining_files.extend(info_rem)
            warnings.append(err_msg)
            errors.append(err_msg)

    # Optional empty parent tx_root directory cleanup: failure never invalidates per-tx retirement!
    try:
        safe_tr, reason_tr = inspect_path_safety(tx_root)
        if safe_tr and reason_tr == "ok" and tx_root.is_dir():
            if not any(tx_root.iterdir()):
                tx_root.rmdir()
    except Exception as exc:
        root_dir_warning = f"Optional empty transaction root directory cleanup skipped: {exc}"
        warnings.append(root_dir_warning)

    return {
        "pruned_tx_ids": pruned_tx_ids,
        "per_tx": per_tx,
        "remaining_files": _dedup_nonempty_strs(remaining_files),
        "warnings": _dedup_nonempty_strs(warnings),
        "errors": _dedup_nonempty_strs(errors),
        "root_dir_warning": root_dir_warning,
    }


class TransactionJournal:
    """Durable, transaction-scoped snapshot & phase journal inside lifecycle/transactions/<tx_id>/."""

    def __init__(self, install_dir: Path, tx_id: Optional[str] = None, trusted_roots: Optional[List[Path]] = None):
        self.install_dir = install_dir
        stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        self.tx_id = tx_id or f"{stamp}_{uuid.uuid4().hex[:8]}"
        if not _is_valid_tx_id(self.tx_id):
            raise ValueError(f"Unsafe transaction id '{self.tx_id}'")
        self.tx_root = get_transactions_dir(install_dir)
        self.tx_dir = self.tx_root / self.tx_id
        self.backups_dir = self.tx_dir / "backups"
        self.journal_file = self.tx_dir / TRANSACTION_JOURNAL_FILENAME
        self.trusted_roots = list(trusted_roots) if trusted_roots else [install_dir]
        self.data: Dict[str, Any] = {
            "schema_version": 1,
            "tx_id": self.tx_id,
            "owner_pid": os.getpid(),
            "phase": "initializing",
            "created_at": datetime.datetime.now().astimezone().isoformat(),
            "updated_at": datetime.datetime.now().astimezone().isoformat(),
            "items": [],
            "recovery_preserved": [],
        }

    @classmethod
    def load_for_recovery(
        cls,
        tx_dir: Path,
        install_dir: Path,
        trusted_roots: List[Path],
    ) -> "TransactionJournal":
        """
        Loads an existing on-disk TransactionJournal exclusively for validated inspection/recovery
        without creating or reusing new transaction namespaces.
        """
        validate_safe_mutation_path(tx_dir, trusted_root=install_dir)
        tx_root = get_transactions_dir(install_dir)
        validate_safe_mutation_path(tx_root, trusted_root=install_dir)
        if os.path.normcase(os.fspath(tx_dir.parent.resolve(strict=False))) != os.path.normcase(os.fspath(tx_root.resolve(strict=False))):
            raise ValueError(f"Transaction target '{tx_dir}' must be a direct child of '{tx_root}'.")
        j_path = tx_dir / TRANSACTION_JOURNAL_FILENAME
        validate_safe_mutation_path(j_path, trusted_root=tx_dir)
        raw_text = j_path.read_text(encoding="utf-8")
        data = _load_json_strict_unique_keys(raw_text)
        if not isinstance(data, dict):
            raise ValueError(f"Transaction journal '{tx_dir.name}' root must be a JSON object.")
        val_errors = validate_transaction_journal_data(
            data,
            tx_dir=tx_dir,
            install_dir=install_dir,
            trusted_roots=trusted_roots,
            require_destination_allowlist=True,
            check_unknown_files=True,
        )
        if val_errors:
            raise ValueError(f"Invalid interrupted transaction '{tx_dir.name}': {val_errors[0]}")
        inst = cls(install_dir=install_dir, tx_id=tx_dir.name, trusted_roots=trusted_roots)
        inst.data = data
        return inst

    def _reserve_exclusive_namespace(self) -> None:
        # V300-S2-FINAL-A03: Validate ancestors & tx_root, inspect namespace occupancy & canonical
        # collisions BEFORE probing nested child paths (backups_dir/journal_file) so occupied
        # regular-file names raise FileExistsError uniformly on POSIX (ENOTDIR) and Windows.
        if find_reparse_in_chain(self.tx_root, anchor=self.install_dir, check_anchor_parent=True) is not None:
            raise RuntimeError(f"Unsafe transaction root '{self.tx_root}' (Fail-Closed).")
        self.tx_root.mkdir(parents=True, exist_ok=True)
        validate_safe_mutation_path(self.tx_root, trusted_root=self.install_dir)
        if is_reparse_or_symlink(self.tx_root) or not self.tx_root.is_dir():
            raise RuntimeError(f"Transaction root is not a safe directory: '{self.tx_root}' (Fail-Closed).")

        safe_dir, reason_dir = inspect_path_safety(self.tx_dir)
        if reason_dir == "ok":
            raise FileExistsError(
                f"Transaction directory '{self.tx_id}' already exists; refusing to overwrite or reuse."
            )
        if not safe_dir:
            raise FileExistsError(
                f"Transaction directory '{self.tx_id}' already exists or is unsafe ({reason_dir}); refusing to overwrite or reuse."
            )
        marker_path = _tx_retire_marker_path(self.tx_root, self.tx_id)
        safe_mk, reason_mk = inspect_path_safety(marker_path)
        if not safe_mk or reason_mk == "ok":
            raise FileExistsError(
                f"Transaction retirement marker '{marker_path.name}' already exists or is unsafe ({reason_mk}); refusing reuse."
            )
        # Check Windows & POSIX case-insensitive collisions against existing namespaces or markers
        try:
            existing_children = list(self.tx_root.iterdir())
        except Exception as exc:
            raise RuntimeError(f"Cannot enumerate transaction root '{self.tx_root}': {exc}") from exc
        for existing_child in existing_children:
            cand_tx, is_mk, _is_canon = _classify_marker_filename(existing_child.name)
            if is_mk:
                if cand_tx is not None and cand_tx.lower() == self.tx_id.lower():
                    raise FileExistsError(
                        f"Transaction id '{self.tx_id}' collides case-insensitively with marker '{existing_child.name}'."
                    )
            elif existing_child.name.lower() == self.tx_id.lower():
                raise FileExistsError(
                    f"Transaction id '{self.tx_id}' collides case-insensitively with '{existing_child.name}'."
                )

        validate_safe_mutation_path(self.tx_dir, trusted_root=self.install_dir)
        validate_safe_mutation_path(self.backups_dir, trusted_root=self.install_dir)
        validate_safe_mutation_path(self.journal_file, trusted_root=self.install_dir)
        os.mkdir(os.fspath(self.tx_dir), 0o700)
        os.mkdir(os.fspath(self.backups_dir), 0o700)

    def initialize(self) -> None:
        self._reserve_exclusive_namespace()
        self.advance_phase("snapshotting")

    def flush(self) -> None:
        self.data["updated_at"] = datetime.datetime.now().astimezone().isoformat()
        atomic_write_text(
            self.journal_file,
            json.dumps(self.data, indent=2, ensure_ascii=False),
            trusted_root=self.tx_dir,
            nonce_prefix=".journal.json.txstage",
        )

    def _reload_persisted_data(self) -> Optional[Dict[str, Any]]:
        try:
            if (
                not os.path.lexists(os.fspath(self.journal_file))
                or is_reparse_or_symlink(self.journal_file)
                or not self.journal_file.is_file()
            ):
                return None
            loaded = _load_json_strict_unique_keys(self.journal_file.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                return loaded
        except Exception:
            return None
        return None

    def advance_phase(self, phase: str, *, rollback_mode: Optional[str] = None) -> None:
        if phase not in VALID_TX_PHASES:
            raise ValueError(f"Unsupported transaction phase: '{phase}'")
        cur_phase = self.data.get("phase")
        allowed_targets = ALLOWED_TX_PHASE_TRANSITIONS.get(str(cur_phase), set())
        if phase not in allowed_targets:
            raise ValueError(f"Prohibited transaction phase transition '{cur_phase}' -> '{phase}' in '{self.tx_id}'.")
        if phase == "applying":
            for idx, item in enumerate(self.data.get("items", [])):
                snap_state = item.get("snapshot_state") if isinstance(item, dict) else None
                if snap_state in ("pending_copy", "collision_aborted"):
                    raise ValueError(
                        f"Refusing advance to 'applying': item #{idx} has incomplete snapshot_state='{snap_state}'."
                    )

        prev_data = copy.deepcopy(self.data)
        self.data["phase"] = phase
        if rollback_mode is not None:
            if rollback_mode not in VALID_ROLLBACK_MODES:
                self.data = prev_data
                raise ValueError(f"Unsupported rollback_mode: '{rollback_mode}'")
            self.data["rollback_mode"] = rollback_mode
        elif phase == "snapshot_abort":
            self.data["rollback_mode"] = "snapshot_abort"
        elif phase == "rolled_back" and "rollback_mode" not in self.data:
            self.data["rollback_mode"] = "restore"

        try:
            self.flush()
        except Exception:
            persisted = self._reload_persisted_data()
            self.data = persisted if persisted is not None else prev_data
            raise

    def reconcile_commit_boundary(self) -> Dict[str, Any]:
        """
        Reconciles durable on-disk journal.json and any .txstage files under the owned
        lifecycle lease at the verified_committed transition boundary.
        Never trusts in-memory phase or exception types alone.
        """
        baks, stage_files, fs_err = _collect_tx_dir_state(self.tx_dir)
        preserved = [os.fspath(b) for b in baks]
        if fs_err is not None:
            return {"status": "ambiguous", "persisted_phase": None, "preserved_backups": preserved, "reason": fs_err}

        persisted = self._reload_persisted_data()
        if persisted is None:
            return {
                "status": "ambiguous",
                "persisted_phase": None,
                "preserved_backups": preserved,
                "reason": "Persisted journal.json missing or unreadable at commit boundary.",
            }

        val_errs = validate_transaction_journal_data(
            persisted,
            tx_dir=self.tx_dir,
            install_dir=self.install_dir,
            trusted_roots=self.trusted_roots,
            require_destination_allowlist=True,
            check_unknown_files=True,
        )
        if val_errs:
            return {
                "status": "ambiguous",
                "persisted_phase": persisted.get("phase"),
                "preserved_backups": preserved,
                "reason": f"Persisted journal validation failed: {val_errs[0]}",
            }

        for sf in stage_files:
            try:
                st_data = _load_json_strict_unique_keys(sf.read_text(encoding="utf-8"))
                st_phase = st_data.get("phase") if isinstance(st_data, dict) else None
                if not isinstance(st_data, dict) or st_phase in (TX_RECOVERABLE_FORWARD_PHASES | TERMINAL_TX_PHASES):
                    return {
                        "status": "ambiguous",
                        "persisted_phase": persisted.get("phase"),
                        "preserved_backups": preserved,
                        "reason": f"Ambiguous unreplaced commit journal stage '{sf.name}' found on disk.",
                    }
            except Exception as exc:
                return {
                    "status": "ambiguous",
                    "persisted_phase": persisted.get("phase"),
                    "preserved_backups": preserved,
                    "reason": f"Unreadable journal stage '{sf.name}' ({exc}) at commit boundary.",
                }

        self.data = persisted
        persisted_phase = str(persisted.get("phase"))
        if persisted_phase in (TX_RECOVERABLE_FORWARD_PHASES | TERMINAL_TX_PHASES):
            return {
                "status": "already_verified_committed",
                "persisted_phase": persisted_phase,
                "preserved_backups": preserved,
                "reason": None,
            }
        if persisted_phase in (TX_PRE_MUTATION_PHASES | TX_RECOVERABLE_ROLLBACK_PHASES):
            return {
                "status": "rollback_legal",
                "persisted_phase": persisted_phase,
                "preserved_backups": preserved,
                "reason": None,
            }
        return {
            "status": "ambiguous",
            "persisted_phase": persisted_phase,
            "preserved_backups": preserved,
            "reason": f"Unexpected persisted phase '{persisted_phase}'.",
        }

    def _find_trusted_root_for_dst(self, dst_item: Path) -> Path:
        dst_resolved = dst_item.resolve(strict=False)
        for r in self.trusted_roots:
            try:
                rel = dst_resolved.relative_to(r.resolve(strict=False))
                if rel.parts:
                    return r
            except Exception:
                continue
        raise RuntimeError(f"Destination path '{dst_item}' escapes trusted transaction roots (Fail-Closed).")

    def _update_item_snapshot_state(self, dst_item: Path, state: str) -> None:
        if state not in VALID_SNAPSHOT_STATES:
            raise ValueError(f"Invalid snapshot_state: '{state}'")
        dst_norm = os.path.normcase(os.fspath(dst_item.resolve(strict=False)))
        for item in self.data.get("items", []):
            if os.path.normcase(os.fspath(Path(item["dst"]).resolve(strict=False))) == dst_norm:
                item["snapshot_state"] = state
                self.flush()
                return
        raise KeyError(f"Destination '{dst_item}' not recorded in transaction journal.")

    def capture_snapshot(
        self,
        dst_item: Path,
        bak_item: Path,
        target_sha256: Optional[str] = None,
    ) -> None:
        """
        Validates backup namespace absence BEFORE claiming bak_rel, records pending_copy
        intent BEFORE exclusive O_CREAT|O_EXCL backup creation, and distinguishes interrupted
        backup copies from pre-existing FileExistsError collisions.
        """
        matched_root = self._find_trusted_root_for_dst(dst_item)
        validate_safe_mutation_path(dst_item, trusted_root=matched_root)
        try:
            bak_rel = bak_item.relative_to(self.tx_dir).as_posix()
        except ValueError as exc:
            raise ValueError(f"Backup path must reside inside transaction dir '{self.tx_dir}': {bak_item}") from exc
        resolve_tx_backup_path(self.tx_dir, self.backups_dir, bak_rel, allow_staging_prefix=False)
        if os.path.lexists(os.fspath(bak_item)):
            raise FileExistsError(
                f"Refusing to claim pre-existing backup file '{bak_rel}' in transaction '{self.tx_id}'."
            )

        had_item = os.path.lexists(os.fspath(dst_item))
        orig_sha: Optional[str] = None
        if had_item:
            if not dst_item.is_file():
                raise RuntimeError(f"Destination snapshot target is not a regular file: {dst_item}")
            orig_sha = compute_sha256(dst_item).lower()

        self.record_snapshot(
            dst_item,
            bak_item,
            had_item=had_item,
            orig_sha256=orig_sha,
            target_sha256=target_sha256,
            snapshot_state=("pending_copy" if had_item else "none_needed"),
        )
        if had_item:
            try:
                _copy_file_durable_exclusive(dst_item, bak_item)
            except FileExistsError:
                self._update_item_snapshot_state(dst_item, "collision_aborted")
                raise
            if compute_sha256(bak_item).lower() != orig_sha:
                raise RuntimeError(f"Snapshot backup verification mismatch for '{dst_item.name}'.")
            self._update_item_snapshot_state(dst_item, "verified")

    def record_snapshot(
        self,
        dst_item: Path,
        bak_item: Path,
        had_item: bool,
        orig_sha256: Optional[str] = None,
        target_sha256: Optional[str] = None,
        snapshot_state: Optional[str] = None,
        item_type: str = "file",
    ) -> None:
        if item_type not in VALID_TX_ITEM_TYPES:
            raise ValueError(f"Invalid transaction item_type: {item_type!r}")
        matched_root = self._find_trusted_root_for_dst(dst_item)
        validate_safe_mutation_path(dst_item, trusted_root=matched_root)
        allowed_map = get_tx_allowed_destinations(self.install_dir, self.trusted_roots)
        dst_norm = os.path.normcase(os.fspath(dst_item.resolve(strict=False)))
        if dst_norm not in allowed_map:
            raise RuntimeError(f"Destination path not in lifecycle allowlist: '{dst_item}'")

        if not isinstance(had_item, bool):
            raise ValueError("had_item must be strict boolean")
        if had_item and not is_valid_sha256_hex(orig_sha256):
            raise ValueError(f"Valid 64-hex orig_sha256 required when had_item=True for {dst_item.name}")
        if not had_item and orig_sha256 is not None:
            raise ValueError("orig_sha256 must be None when had_item=False")
        if target_sha256 is not None and not is_valid_sha256_hex(target_sha256):
            raise ValueError(f"Invalid target_sha256 for {dst_item.name}")
        if snapshot_state is not None and snapshot_state not in VALID_SNAPSHOT_STATES:
            raise ValueError(f"Invalid snapshot_state: '{snapshot_state}'")

        try:
            bak_rel = bak_item.relative_to(self.tx_dir).as_posix()
        except ValueError as exc:
            raise ValueError(f"Backup path must reside inside transaction dir '{self.tx_dir}': {bak_item}") from exc
        resolved_bak = resolve_tx_backup_path(self.tx_dir, self.backups_dir, bak_rel, allow_staging_prefix=False)
        bak_norm = os.path.normcase(os.fspath(resolved_bak.resolve(strict=False)))

        for existing in self.data.get("items", []):
            if os.path.normcase(os.fspath(Path(existing["dst"]).resolve(strict=False))) == dst_norm:
                raise ValueError(f"Duplicate destination '{dst_item}' in transaction '{self.tx_id}'.")
            if existing.get("bak_rel") == bak_rel or (
                os.path.normcase(os.fspath(resolve_tx_backup_path(self.tx_dir, self.backups_dir, existing["bak_rel"], allow_staging_prefix=False).resolve(strict=False)))
                == bak_norm
            ):
                raise ValueError(f"Duplicate backup path '{bak_rel}' in transaction '{self.tx_id}'.")

        record: Dict[str, Any] = {
            "dst": os.fspath(dst_item),
            "bak_rel": bak_rel,
            "had_item": had_item,
            "orig_sha256": str(orig_sha256).lower() if orig_sha256 is not None else None,
            "restored": False,
        }
        if target_sha256 is not None:
            record["target_sha256"] = str(target_sha256).lower()
        if snapshot_state is not None:
            record["snapshot_state"] = snapshot_state
        if item_type != "file":
            record["item_type"] = item_type
        self.data["items"].append(record)
        self.flush()

    def capture_dir_snapshot(
        self,
        dst_dir: Path,
        bak_item: Path,
        target_sha256: Optional[str] = None,
    ) -> None:
        """
        Captures a deterministic ZIP rollback snapshot for canonical `bin/_internal` directory
        with identical exclusive backup collision safety and `pending_copy -> verified` protocol.
        """
        import tempfile

        matched_root = self._find_trusted_root_for_dst(dst_dir)
        validate_safe_mutation_path(dst_dir, trusted_root=matched_root)
        try:
            bak_rel = bak_item.relative_to(self.tx_dir).as_posix()
        except ValueError as exc:
            raise ValueError(f"Backup path must reside inside transaction dir '{self.tx_dir}': {bak_item}") from exc
        resolve_tx_backup_path(self.tx_dir, self.backups_dir, bak_rel, allow_staging_prefix=False)
        if os.path.lexists(os.fspath(bak_item)):
            raise FileExistsError(
                f"Refusing to claim pre-existing backup file '{bak_rel}' in transaction '{self.tx_id}'."
            )

        had_item = os.path.lexists(os.fspath(dst_dir))
        if not had_item:
            self.record_snapshot(
                dst_dir,
                bak_item,
                had_item=False,
                orig_sha256=None,
                target_sha256=target_sha256,
                snapshot_state="none_needed",
                item_type="dir_archive",
            )
            return

        if is_reparse_or_symlink(dst_dir) or not dst_dir.is_dir():
            raise RuntimeError(f"Destination directory snapshot target is invalid or reparse: {dst_dir}")

        with tempfile.TemporaryDirectory(prefix="di_dir_snap_") as snap_tmp:
            temp_zip = Path(snap_tmp) / "snapshot.zip"
            orig_sha, _file_hashes = build_deterministic_dir_zip(
                dst_dir, temp_zip, trusted_root=matched_root
            )
            self.record_snapshot(
                dst_dir,
                bak_item,
                had_item=True,
                orig_sha256=orig_sha,
                target_sha256=target_sha256,
                snapshot_state="pending_copy",
                item_type="dir_archive",
            )
            try:
                _copy_file_durable_exclusive(temp_zip, bak_item)
            except FileExistsError:
                self._update_item_snapshot_state(dst_dir, "collision_aborted")
                raise
            if compute_sha256(bak_item).lower() != orig_sha:
                raise RuntimeError(f"Directory snapshot backup verification mismatch for '{dst_dir.name}'.")
            self._update_item_snapshot_state(dst_dir, "verified")

    def set_expected_target_sha256(self, dst_item: Path, target_sha256: str) -> None:
        """Persists expected transaction-created SHA-256 for dst_item before mutation (D05)."""
        if not is_valid_sha256_hex(target_sha256):
            raise ValueError(f"Invalid target_sha256 for {dst_item.name}")
        dst_norm = os.path.normcase(os.fspath(dst_item.resolve(strict=False)))
        for item in self.data.get("items", []):
            if os.path.normcase(os.fspath(Path(item["dst"]).resolve(strict=False))) == dst_norm:
                item["target_sha256"] = str(target_sha256).lower()
                self.flush()
                return
        raise KeyError(f"Destination '{dst_item}' not recorded in transaction journal.")

    def validate(self, check_unknown_files: bool = True) -> List[str]:
        """Runs complete upfront schema, allowlist, destination, and backup boundary checks."""
        return validate_transaction_journal_data(
            self.data,
            tx_dir=self.tx_dir,
            install_dir=self.install_dir,
            trusted_roots=self.trusted_roots,
            require_destination_allowlist=True,
            check_unknown_files=check_unknown_files,
        )

    def _retire_restored_item_artifacts(
        self,
        item: Dict[str, Any],
        bak_item: Path,
        active_stage_path: Optional[Path],
    ) -> None:
        """
        Retires a restored item's staging file BEFORE removing staging_rel from journal.json,
        and retires bak_item ONLY AFTER staging_rel has been removed and flushed (A08).
        """
        if active_stage_path is not None:
            if os.path.lexists(os.fspath(active_stage_path)):
                if is_reparse_or_symlink(active_stage_path):
                    raise RuntimeError(f"Unsafe reparse staging path '{active_stage_path.name}' during retirement.")
                active_stage_path.unlink(missing_ok=True)
            if os.path.lexists(os.fspath(active_stage_path)):
                raise RuntimeError(f"Could not retire staging backup '{active_stage_path.name}'.")
        if "staging_rel" in item:
            item.pop("staging_rel", None)
            self.flush()

        if os.path.lexists(os.fspath(bak_item)):
            if is_reparse_or_symlink(bak_item):
                raise RuntimeError(f"Unsafe reparse backup path '{bak_item.name}' during retirement.")
            bak_item.unlink(missing_ok=True)
        if os.path.lexists(os.fspath(bak_item)):
            raise RuntimeError(f"Could not retire primary backup '{bak_item.name}'.")

    def restore_all(
        self,
        replace_fn: Callable[[str, str], None] = os.replace,
    ) -> Tuple[bool, List[str], List[Dict[str, str]]]:
        """
        Independently restores each journaled destination item with strict starting-phase gating,
        full upfront validation, pre-replacement backup SHA-256 verification, unique staging copies,
        durable per-item progress/staging-reference persistence, and user-modification protection.
        """
        cur_phase = self.data.get("phase")
        if cur_phase not in ({"snapshotting"} | TX_RECOVERABLE_ROLLBACK_PHASES):
            return False, [
                f"Refusing rollback from non-rollbackable phase '{cur_phase}' in transaction '{self.tx_id}'."
            ], []

        val_errors = self.validate(check_unknown_files=True)
        if val_errors:
            return False, [f"Invalid transaction journal ({self.tx_id}): {e}" for e in val_errors], []

        self.advance_phase("rolling_back")
        rollback_errors: List[str] = []
        preserved_recovery: List[Dict[str, str]] = []
        allowed_map = get_tx_allowed_destinations(self.install_dir, self.trusted_roots)

        for item in self.data.get("items", []):
            dst_item = Path(item["dst"])
            bak_item = resolve_tx_backup_path(
                self.tx_dir,
                self.backups_dir,
                item["bak_rel"],
                allow_staging_prefix=False,
            )
            had_item = bool(item["had_item"])
            dst_norm = os.path.normcase(os.fspath(dst_item.resolve(strict=False)))
            _canon_dst, exact_root = allowed_map[dst_norm]

            active_stage_path: Optional[Path] = None
            if item.get("staging_rel") is not None:
                active_stage_path = resolve_tx_backup_path(
                    self.tx_dir,
                    self.backups_dir,
                    item["staging_rel"],
                    allow_staging_prefix=True,
                )

            try:
                if item.get("restored"):
                    # D05: Never overwrite destination once marked restored (user may have edited it afterward)
                    # A08: Retire staging file BEFORE dropping staging_rel, then retire original bak_item
                    self._retire_restored_item_artifacts(item, bak_item, active_stage_path)
                    continue

                item_type = str(item.get("item_type") or "file")
                validate_safe_mutation_path(dst_item, trusted_root=exact_root)
                if item_type == "dir_archive":
                    if had_item:
                        expected_sha = str(item["orig_sha256"]).lower()
                        if os.path.lexists(os.fspath(dst_item)):
                            if is_reparse_or_symlink(dst_item) or not dst_item.is_dir():
                                raise RuntimeError(f"Unsafe or non-directory destination '{dst_item.name}' during recovery.")
                            curr_dir_sha = compute_dir_archive_sha256(dst_item, trusted_root=exact_root)
                            if curr_dir_sha == expected_sha:
                                item["restored"] = True
                                self.flush()
                                self._retire_restored_item_artifacts(item, bak_item, active_stage_path)
                                continue
                            expected_target_sha = item.get("target_sha256")
                            if expected_target_sha and curr_dir_sha != str(expected_target_sha).lower():
                                raise RuntimeError(
                                    f"Recovery conflict for '{dst_item.name}': unexpected user-created or modified content preserved."
                                )

                        if not os.path.lexists(os.fspath(bak_item)):
                            raise FileNotFoundError(f"Missing rollback archive for {dst_item.name}: {bak_item}")
                        validate_safe_mutation_path(bak_item, trusted_root=self.backups_dir)
                        if not bak_item.is_file() or compute_sha256(bak_item).lower() != expected_sha:
                            raise RuntimeError(f"Pre-restore rollback archive SHA-256 mismatch for {dst_item.name}")

                        if active_stage_path is not None:
                            if os.path.lexists(os.fspath(active_stage_path)) and not is_reparse_or_symlink(active_stage_path):
                                active_stage_path.unlink(missing_ok=True)
                            if not os.path.lexists(os.fspath(active_stage_path)):
                                item.pop("staging_rel", None)
                                self.flush()
                            else:
                                raise RuntimeError(f"Stale staging file '{active_stage_path.name}' could not be cleared.")

                        stage_name = f"staging_{uuid.uuid4().hex[:12]}_{bak_item.name}"
                        stage_item = bak_item.parent / stage_name
                        stage_rel = stage_item.relative_to(self.tx_dir).as_posix()
                        resolve_tx_backup_path(self.tx_dir, self.backups_dir, stage_rel, allow_staging_prefix=True)
                        item["staging_rel"] = stage_rel
                        self.flush()

                        _copy_file_durable_exclusive(bak_item, stage_item)
                        try:
                            extract_verified_dir_zip(
                                stage_item,
                                dst_item,
                                trusted_root=exact_root,
                                expected_zip_sha256=expected_sha,
                            )
                            if compute_dir_archive_sha256(dst_item, trusted_root=exact_root) != expected_sha:
                                raise RuntimeError(f"Post-restore directory archive SHA-256 mismatch for {dst_item.name}")
                        except Exception:
                            if os.path.lexists(os.fspath(stage_item)) and not is_reparse_or_symlink(stage_item):
                                try:
                                    stage_item.unlink(missing_ok=True)
                                except Exception:
                                    pass
                            if not os.path.lexists(os.fspath(stage_item)):
                                item.pop("staging_rel", None)
                                self.flush()
                            raise

                        item["restored"] = True
                        self.flush()
                        self._retire_restored_item_artifacts(item, bak_item, stage_item)
                    else:
                        if not os.path.lexists(os.fspath(dst_item)):
                            item["restored"] = True
                            self.flush()
                            self._retire_restored_item_artifacts(item, bak_item, active_stage_path)
                            continue
                        if is_reparse_or_symlink(dst_item) or not dst_item.is_dir():
                            raise RuntimeError(f"Refusing to remove unsafe or non-directory destination '{dst_item.name}'.")
                        expected_target_sha = item.get("target_sha256")
                        if not expected_target_sha:
                            raise RuntimeError(
                                f"Recovery conflict for '{dst_item.name}': missing expected target archive digest; preserving user content."
                            )
                        curr_dir_sha = compute_dir_archive_sha256(dst_item, trusted_root=exact_root)
                        if curr_dir_sha != str(expected_target_sha).lower():
                            raise RuntimeError(
                                f"Recovery conflict for '{dst_item.name}': unexpected user-created or modified content preserved."
                            )
                        _safe_remove_dir_tree_unchecked_children(dst_item, trusted_root=exact_root)
                        item["restored"] = True
                        self.flush()
                        self._retire_restored_item_artifacts(item, bak_item, active_stage_path)
                    continue

                if had_item:
                    expected_sha = str(item["orig_sha256"]).lower()

                    # Step 2 (D03/D05): Reconcile destination BEFORE touching backup; reject unexpected non-target edits
                    if os.path.lexists(os.fspath(dst_item)):
                        if is_reparse_or_symlink(dst_item) or not dst_item.is_file():
                            raise RuntimeError(f"Unsafe or non-file destination '{dst_item.name}' during recovery.")
                        curr_dst_sha = compute_sha256(dst_item).lower()
                        if curr_dst_sha == expected_sha:
                            item["restored"] = True
                            self.flush()
                            self._retire_restored_item_artifacts(item, bak_item, active_stage_path)
                            continue
                        expected_target_sha = item.get("target_sha256")
                        if not expected_target_sha or not is_valid_sha256_hex(expected_target_sha):
                            raise RuntimeError(
                                f"Recovery conflict for '{dst_item.name}': missing expected target_sha256; preserving existing content."
                            )
                        if curr_dst_sha != str(expected_target_sha).lower():
                            raise RuntimeError(
                                f"Recovery conflict for '{dst_item.name}': unexpected user-created or modified content preserved."
                            )

                    # Step 3 (D03): Verify backup existence and SHA-256 BEFORE staging or destination mutation
                    if not os.path.lexists(os.fspath(bak_item)):
                        raise FileNotFoundError(f"Missing rollback backup for {dst_item.name}: {bak_item}")
                    validate_safe_mutation_path(bak_item, trusted_root=self.backups_dir)
                    if not bak_item.is_file():
                        raise RuntimeError(f"Rollback backup is not a regular file: {bak_item}")

                    actual_bak_sha = compute_sha256(bak_item).lower()
                    if actual_bak_sha != expected_sha:
                        raise RuntimeError(
                            f"Pre-restore rollback backup SHA-256 mismatch for {dst_item.name} "
                            f"(expected {expected_sha[:12]}..., got {actual_bak_sha[:12]}...)"
                        )

                    # Clean stale previous staging copy belonging to this exact item if any
                    if active_stage_path is not None:
                        if os.path.lexists(os.fspath(active_stage_path)) and not is_reparse_or_symlink(active_stage_path):
                            active_stage_path.unlink(missing_ok=True)
                        if not os.path.lexists(os.fspath(active_stage_path)):
                            item.pop("staging_rel", None)
                            self.flush()
                        else:
                            raise RuntimeError(f"Stale staging file '{active_stage_path.name}' could not be cleared.")

                    # Step 4 (D03): Create exclusive transaction-owned staging copy; keep bak_item intact
                    stage_name = f"staging_{uuid.uuid4().hex[:12]}_{bak_item.name}"
                    stage_item = bak_item.parent / stage_name
                    stage_rel = stage_item.relative_to(self.tx_dir).as_posix()
                    resolve_tx_backup_path(self.tx_dir, self.backups_dir, stage_rel, allow_staging_prefix=True)
                    item["staging_rel"] = stage_rel
                    self.flush()

                    _copy_file_durable_exclusive(bak_item, stage_item)
                    try:
                        # Step 5 (D03): Replace destination from staging copy
                        atomic_replace_or_cross_volume(
                            stage_item,
                            dst_item,
                            trusted_root=exact_root,
                            replace_fn=replace_fn,
                            remove_src=False,
                        )
                    except Exception:
                        # Retire failed staging copy ONLY if confirmed absent before removing staging_rel
                        if os.path.lexists(os.fspath(stage_item)) and not is_reparse_or_symlink(stage_item):
                            try:
                                stage_item.unlink(missing_ok=True)
                            except Exception:
                                pass
                        if not os.path.lexists(os.fspath(stage_item)):
                            item.pop("staging_rel", None)
                            self.flush()
                        raise

                    # Step 6 (D03): Verify restored destination bytes & SHA-256
                    if not os.path.lexists(os.fspath(dst_item)) or compute_sha256(dst_item).lower() != expected_sha:
                        if os.path.lexists(os.fspath(stage_item)) and not is_reparse_or_symlink(stage_item):
                            try:
                                stage_item.unlink(missing_ok=True)
                            except Exception:
                                pass
                        if not os.path.lexists(os.fspath(stage_item)):
                            item.pop("staging_rel", None)
                            self.flush()
                        raise RuntimeError(f"Post-restore SHA-256 mismatch for {dst_item.name}")

                    # Step 7 (A08): Flush restored=True WHILE staging_rel stays tracked in journal.json
                    item["restored"] = True
                    self.flush()

                    # Step 8 (A08): Retire staging file -> flush removal of staging_rel -> retire original bak_item
                    self._retire_restored_item_artifacts(item, bak_item, stage_item)
                else:
                    # had_item == False
                    if not os.path.lexists(os.fspath(dst_item)):
                        item["restored"] = True
                        self.flush()
                        self._retire_restored_item_artifacts(item, bak_item, active_stage_path)
                        continue

                    if is_reparse_or_symlink(dst_item) or not dst_item.is_file():
                        raise RuntimeError(f"Refusing to remove unsafe or non-file destination '{dst_item.name}'.")

                    # D05 / REG13: Require verified target_sha256 match before removing newly created file
                    expected_target_sha = item.get("target_sha256")
                    if not expected_target_sha:
                        raise RuntimeError(
                            f"Recovery conflict for '{dst_item.name}': missing expected target digest; preserving user content."
                        )
                    curr_dst_sha = compute_sha256(dst_item).lower()
                    if curr_dst_sha != str(expected_target_sha).lower():
                        raise RuntimeError(
                            f"Recovery conflict for '{dst_item.name}': unexpected user-created or modified content preserved."
                        )

                    dst_item.unlink()
                    if os.path.lexists(os.fspath(dst_item)):
                        raise RuntimeError(f"Target {dst_item.name} still exists after unlink")
                    item["restored"] = True
                    self.flush()
                    self._retire_restored_item_artifacts(item, bak_item, active_stage_path)
            except Exception as step_err:
                msg = f"Restore {dst_item.name}: {step_err}"
                rollback_errors.append(msg)
                bak_present = bool(
                    os.path.lexists(os.fspath(bak_item))
                    and not is_reparse_or_symlink(bak_item)
                )
                rec_entry: Dict[str, str] = {
                    "target": os.fspath(dst_item),
                    "backup_present": "true" if bak_present else "false",
                    "had_item": "true" if had_item else "false",
                    "reason": str(step_err),
                }
                if bak_present:
                    rec_entry["backup"] = os.fspath(bak_item)
                preserved_recovery.append(rec_entry)

        if rollback_errors:
            self.data["recovery_preserved"] = preserved_recovery
            self.advance_phase("rollback_partial_failed")
            return False, rollback_errors, preserved_recovery

        self.advance_phase("rolled_back", rollback_mode="restore")
        term_res = self.complete_terminal_cleanup()
        if term_res["cleanup_pending"]:
            preserved_term = [
                {
                    "target": p,
                    "backup": p,
                    "backup_present": "true",
                    "reason": "; ".join(term_res["warnings"]) or "pending_terminal_cleanup",
                }
                for p in term_res["remaining_cleanup_files"]
            ]
            return False, list(term_res["warnings"]), preserved_term
        return True, [], []

    def _retire_journal_stage_files(self) -> Tuple[List[str], List[str]]:
        _, stage_files, fs_err = _collect_tx_dir_state(self.tx_dir)
        if fs_err is not None:
            return [], [fs_err]
        remaining: List[str] = []
        errors: List[str] = []
        for sf in stage_files:
            safe_pre, reason_pre = inspect_path_safety(sf)
            if not safe_pre:
                remaining.append(os.fspath(sf))
                errors.append(f"Refusing to delete unsafe journal stage '{sf.name}' ({reason_pre}).")
                continue
            if reason_pre == "missing":
                continue
            try:
                sf.unlink(missing_ok=True)
            except Exception as exc:
                errors.append(f"Cannot retire journal stage '{sf.name}': {exc}")
            safe_post, reason_post = inspect_path_safety(sf)
            if not safe_post or reason_post != "missing":
                remaining.append(os.fspath(sf))
                if not errors or sf.name not in errors[-1]:
                    errors.append(f"Journal stage still present or inaccessible after unlink ({reason_post}): '{sf.name}'.")
        return remaining, errors

    def _collect_outstanding_tx_artifacts(
        self,
        resolved_paths: List[Path],
        *,
        info: Optional[Dict[str, Any]] = None,
        extra_paths: Optional[List[str]] = None,
    ) -> List[str]:
        return _collect_tx_outstanding_files(
            self.tx_root,
            self.tx_id,
            tx_dir=self.tx_dir,
            resolved_paths=resolved_paths,
            extra_paths=extra_paths,
            info=info,
        )

    def complete_terminal_cleanup(self) -> Dict[str, Any]:
        """
        Idempotently retires validated declared backups and journal stage files for a terminal
        ('committed' or 'rolled_back') transaction without swallowing errors or deleting unknown files.
        Pre-validates persisted journal, retirement marker, and collision-free namespace BEFORE
        touching any recovery artifacts, and reports all known required outstanding artifacts.
        """
        current_phase = self.data.get("phase")
        if current_phase not in TERMINAL_TX_PHASES:
            raise ValueError(
                f"complete_terminal_cleanup requires terminal phase, got '{current_phase}' in '{self.tx_id}'."
            )

        # Validate upfront before ever dereferencing or resolving declared journal item paths
        val_errors = self.validate(check_unknown_files=True)
        if val_errors:
            outstanding = self._collect_outstanding_tx_artifacts([])
            return {
                "committed": current_phase == "committed",
                "cleanup_complete": False,
                "cleanup_pending": True,
                "remaining_cleanup_files": outstanding,
                "warnings": [f"Refusing terminal cleanup on invalid journal '{self.tx_id}': {val_errors[0]}"],
                "root_dir_warning": None,
            }

        resolved_paths: List[Path] = []
        try:
            for item in self.data.get("items", []):
                if not isinstance(item, dict):
                    continue
                if item.get("bak_rel") is not None:
                    resolved_paths.append(
                        resolve_tx_backup_path(
                            self.tx_dir,
                            self.backups_dir,
                            item["bak_rel"],
                            allow_staging_prefix=False,
                        )
                    )
                if item.get("staging_rel") is not None:
                    resolved_paths.append(
                        resolve_tx_backup_path(
                            self.tx_dir,
                            self.backups_dir,
                            item["staging_rel"],
                            allow_staging_prefix=True,
                        )
                    )
        except Exception:
            resolved_paths = []

        # B01/A01: Authoritative pre-validation BEFORE any destructive unlink or pruning!
        _tx_root, root_err, pre_info = _find_tx_classification(
            self.install_dir, self.tx_id, trusted_roots=self.trusted_roots
        )
        if root_err is not None:
            outstanding = self._collect_outstanding_tx_artifacts(resolved_paths, info=root_err)
            return {
                "committed": current_phase == "committed",
                "cleanup_complete": False,
                "cleanup_pending": True,
                "remaining_cleanup_files": outstanding,
                "warnings": [root_err["error"]],
                "root_dir_warning": None,
            }
        if pre_info is not None:
            pre_kind = pre_info["kind"]
            if pre_kind == "blocked":
                outstanding = self._collect_outstanding_tx_artifacts(resolved_paths, info=pre_info)
                return {
                    "committed": current_phase == "committed",
                    "cleanup_complete": False,
                    "cleanup_pending": True,
                    "remaining_cleanup_files": outstanding,
                    "warnings": [pre_info.get("error") or pre_info["phase"]],
                    "root_dir_warning": None,
                }
            if pre_kind not in ("unresolved_terminal_artifacts", "retirable"):
                msg = (
                    f"Refusing terminal cleanup in '{self.tx_id}': persisted classification is "
                    f"'{pre_info['phase']}' (not terminal)."
                )
                outstanding = self._collect_outstanding_tx_artifacts(resolved_paths, info=pre_info)
                return {
                    "committed": current_phase == "committed",
                    "cleanup_complete": False,
                    "cleanup_pending": True,
                    "remaining_cleanup_files": outstanding,
                    "warnings": [msg],
                    "root_dir_warning": None,
                }
            persisted_term_phase = pre_info.get("terminal_phase")
            if persisted_term_phase != current_phase:
                msg = (
                    f"Refusing terminal cleanup in '{self.tx_id}': persisted phase '{persisted_term_phase}' "
                    f"differs from in-memory phase '{current_phase}'."
                )
                outstanding = self._collect_outstanding_tx_artifacts(resolved_paths, info=pre_info)
                return {
                    "committed": current_phase == "committed",
                    "cleanup_complete": False,
                    "cleanup_pending": True,
                    "remaining_cleanup_files": outstanding,
                    "warnings": [msg],
                    "root_dir_warning": None,
                }

        remaining_unlinks: List[str] = []
        warnings: List[str] = []
        for bp in resolved_paths:
            safe_bp, reason_bp = inspect_path_safety(bp)
            if not safe_bp:
                remaining_unlinks.append(os.fspath(bp))
                warnings.append(f"Refusing to unlink unsafe backup '{bp.name}' ({reason_bp}).")
                continue
            if reason_bp == "missing":
                continue
            try:
                bp.unlink(missing_ok=True)
            except Exception as exc:
                warnings.append(f"Cannot retire transaction backup '{bp.name}': {exc}")
            safe_bp_post, reason_bp_post = inspect_path_safety(bp)
            if not safe_bp_post or reason_bp_post != "missing":
                remaining_unlinks.append(os.fspath(bp))
                if not warnings or bp.name not in warnings[-1]:
                    warnings.append(f"Transaction backup still present or inaccessible after unlink ({reason_bp_post}): '{bp.name}'.")

        stage_rem, stage_errs = self._retire_journal_stage_files()
        remaining_unlinks.extend(stage_rem)
        warnings.extend(stage_errs)
        has_error = bool(remaining_unlinks or stage_errs or warnings)

        marker_path = _tx_retire_marker_path(self.tx_root, self.tx_id)
        root_dir_warning: Optional[str] = None
        prune_rem: List[str] = []
        if not has_error:
            prune_res = prune_finalized_transactions(
                self.install_dir,
                trusted_roots=self.trusted_roots,
                target_tx_id=self.tx_id,
            )
            root_dir_warning = prune_res.get("root_dir_warning")
            tx_res = prune_res["per_tx"].get(self.tx_id)
            if tx_res is not None:
                if tx_res.get("remaining_files"):
                    prune_rem.extend(tx_res["remaining_files"])
                if tx_res.get("warnings"):
                    for w in tx_res["warnings"]:
                        if w not in warnings:
                            warnings.append(w)
                if tx_res.get("errors"):
                    has_error = True
            elif prune_res.get("errors"):
                has_error = True
                for err in prune_res["errors"]:
                    if err not in warnings:
                        warnings.append(err)
                prune_rem.extend(prune_res.get("remaining_files") or [])
            if root_dir_warning and root_dir_warning not in warnings:
                warnings.append(root_dir_warning)

        # Enforce S2-ALIGN-A04 & V300-S2-R1-A04: all required outstanding artifacts reported
        safe_d, reason_d = inspect_path_safety(self.tx_dir)
        d_rem = not (safe_d and reason_d == "missing")
        safe_m, reason_m = inspect_path_safety(marker_path)
        m_rem = not (safe_m and reason_m == "missing")
        outstanding = self._collect_outstanding_tx_artifacts(
            resolved_paths,
            extra_paths=_dedup_nonempty_strs(remaining_unlinks + prune_rem),
        )
        if not warnings:
            if d_rem:
                warnings.append(f"Transaction directory still present or inaccessible after cleanup ({reason_d}).")
            if m_rem:
                warnings.append(f"Retirement marker still present or inaccessible after cleanup ({reason_m}).")

        cleanup_complete = (not d_rem) and (not m_rem) and (not has_error) and (not outstanding)
        return {
            "committed": current_phase == "committed",
            "cleanup_complete": cleanup_complete,
            "cleanup_pending": not cleanup_complete,
            "remaining_cleanup_files": [] if cleanup_complete else outstanding,
            "warnings": warnings,
            "root_dir_warning": root_dir_warning,
        }

    def finalize_commit(self) -> Dict[str, Any]:
        """
        Validates entire transaction journal upfront, enforces forward-verified phase boundary,
        marks committed, and runs structured terminal backup/stage/journal/dir retirement without
        ever invoking rollback or swallowing incomplete-cleanup failures.
        """
        current_phase = self.data.get("phase")
        if current_phase not in TX_RECOVERABLE_FORWARD_PHASES:
            raise ValueError(
                f"Refusing finalize_commit from unverified phase '{current_phase}' in '{self.tx_id}'"
            )
        val_errors = self.validate(check_unknown_files=True)
        if val_errors:
            raise ValueError(f"Refusing finalize_commit on invalid journal '{self.tx_id}': {val_errors[0]}")

        self.advance_phase("committed")
        return self.complete_terminal_cleanup()


def _preservation_records_from_paths(paths: List[Any], reason: str) -> List[Dict[str, str]]:
    """Normalizes unique remaining or inaccessible boundary paths into recovery preservation records."""
    return [
        {
            "target": rp,
            "backup": rp,
            "backup_present": "true",
            "reason": reason,
        }
        for rp in _dedup_path_strs(list(paths))
    ]


def _collect_recovery_failure_preserved(
    tx_root: Path,
    install_dir: Path,
    target_tx_id: str,
    target_path: Path,
    canonical_tx_dir: Path,
    *,
    classified_info: Optional[Dict[str, Any]] = None,
    declared_paths: Optional[List[Path]] = None,
) -> List[str]:
    """
    Fails closed when collecting outstanding artifacts or offending boundaries for an in-scope
    failed recovery attempt without traversing unsafe paths or fabricating uninspected descendants.
    """
    anc_hit = find_reparse_in_chain(tx_root, anchor=install_dir, check_anchor_parent=True)
    if anc_hit is not None:
        return [os.fspath(anc_hit)]
    safe_r, reason_r = inspect_path_safety(tx_root)
    if not safe_r:
        return [os.fspath(tx_root)]
    if reason_r != "missing":
        try:
            is_root_dir = tx_root.is_dir()
        except Exception:
            return [os.fspath(tx_root)]
        if not is_root_dir:
            return [os.fspath(tx_root)]
    extra: List[Any] = [target_path] if target_path != canonical_tx_dir else []
    eff_tx_id = (
        str(classified_info["tx_id"])
        if classified_info is not None and classified_info.get("tx_id")
        else target_tx_id
    )
    eff_tx_dir = (
        classified_info["tx_dir"]
        if classified_info is not None and classified_info.get("tx_dir") is not None
        else canonical_tx_dir
    )
    eff_marker = classified_info.get("marker_path") if classified_info is not None else None
    return _collect_tx_outstanding_files(
        tx_root,
        eff_tx_id,
        tx_dir=eff_tx_dir,
        marker_path=eff_marker,
        resolved_paths=declared_paths,
        extra_paths=extra or None,
        info=classified_info,
    )


def recover_interrupted_transaction(
    tx_dir: Path,
    install_dir: Path,
    trusted_roots: List[Path],
    replace_fn: Callable[[str, str], None] = os.replace,
) -> Tuple[bool, List[str], List[Dict[str, str]]]:
    """
    Strictly validates and recovers an interrupted transaction or pending retirement residue during `--repair`:
    - Verifies target is a direct child of canonical lifecycle/transactions/ and safe against junctions/symlinks.
    - Delegates terminal journal/marker-backed-empty-dir/marker-only retirement through the single shared
      retirement protocol without overwriting unknown artifacts or arbitrary journal-less directories.
    - Idempotent when already retired (both tx_dir and marker absent -> returns True without recreating dirs).
    """
    scope_verified = False
    tx_root: Optional[Path] = None
    target_tx_id: Optional[str] = None
    canonical_tx_dir: Optional[Path] = None
    classified_info: Optional[Dict[str, Any]] = None
    try:
        tx_root = get_transactions_dir(install_dir)
        if ".." in Path(os.fspath(install_dir)).parts or ".." in Path(os.fspath(tx_dir)).parts:
            raise ValueError(f"Recovery path traversal rejected: '{tx_dir}'.")
        abs_tx_root = os.path.normcase(os.path.abspath(os.fspath(tx_root)))
        abs_parent = os.path.normcase(os.path.abspath(os.fspath(tx_dir.parent)))
        if abs_parent != abs_tx_root:
            raise ValueError(f"Recovery target '{tx_dir}' must be a direct child of '{tx_root}'.")

        parsed_tx, is_marker_cand, _is_canon_mk = _classify_marker_filename(tx_dir.name)
        if is_marker_cand:
            if parsed_tx is None:
                raise ValueError(f"Malformed retirement marker target '{tx_dir.name}'.")
            target_tx_id = parsed_tx
        else:
            if not _is_valid_tx_id(tx_dir.name):
                raise ValueError(f"Unsafe transaction id '{tx_dir.name}'.")
            target_tx_id = tx_dir.name

        canonical_tx_dir = tx_root / target_tx_id
        scope_verified = True

        _root_p, root_err, info = _find_tx_classification(
            install_dir, target_tx_id, trusted_roots=list(trusted_roots)
        )
        classified_info = info
        if root_err is not None:
            err_root = root_err.get("error") or root_err["phase"]
            rem_root = list(root_err.get("remaining_files") or [os.fspath(root_err["path"])])
            return False, [err_root], _preservation_records_from_paths(rem_root, err_root)
        if info is None:
            return True, [], []
        mismatch = _canonical_case_mismatch_error(tx_root, info, target_tx_id)
        if mismatch is not None:
            err_mm, rem_mm = mismatch
            return False, [err_mm], _preservation_records_from_paths(rem_mm, err_mm)
        kind = info["kind"]

        if kind == "absent":
            return True, [], []
        if kind == "blocked":
            err_msg = info.get("error") or info["phase"]
            rem_blk = _collect_tx_outstanding_files(
                tx_root,
                info["tx_id"],
                tx_dir=info.get("tx_dir"),
                marker_path=info.get("marker_path"),
                info=info,
            ) or (info.get("remaining_files") or [os.fspath(info["path"])])
            return False, [err_msg], _preservation_records_from_paths(rem_blk, err_msg)

        # V300-S3-R1-A01: Authorize mutation/journal load only AFTER shared classification clears
        # unsafe-entry and boundary checks, so blocked/symlink entries preserve diagnostic parity
        # without ever permitting traversal or mutation of unsafe paths.
        validate_safe_mutation_path(tx_root, trusted_root=install_dir)
        validate_safe_mutation_path(tx_dir, trusted_root=install_dir)
        validate_safe_mutation_path(canonical_tx_dir, trusted_root=install_dir)

        if kind == "unresolved_init_stage":
            # Keep inherited initializing_stage_interrupted cleanup path
            _, stages, fs_err = _collect_tx_dir_state(canonical_tx_dir)
            if fs_err is not None:
                rem_is = _collect_recovery_failure_preserved(
                    tx_root, install_dir, target_tx_id, tx_dir, canonical_tx_dir, classified_info=info
                )
                return False, [fs_err], _preservation_records_from_paths(rem_is, fs_err)
            stage_errs: List[str] = []
            for sf in stages:
                try:
                    sf.unlink(missing_ok=True)
                except Exception as exc:
                    stage_errs.append(f"Cannot remove interrupted init stage '{sf.name}': {exc}")
                safe_sf, reason_sf = inspect_path_safety(sf)
                if not safe_sf or reason_sf != "missing":
                    stage_errs.append(f"Init stage still present after unlink: '{sf.name}'")
            if stage_errs:
                rem_is = _collect_recovery_failure_preserved(
                    tx_root, install_dir, target_tx_id, tx_dir, canonical_tx_dir, classified_info=info
                )
                return False, stage_errs, _preservation_records_from_paths(rem_is, "; ".join(stage_errs))
            b_ok, b_err = _prune_empty_subdirs_bottom_up(canonical_tx_dir / "backups")
            if not b_ok:
                rem_is = _collect_recovery_failure_preserved(
                    tx_root, install_dir, target_tx_id, tx_dir, canonical_tx_dir, classified_info=info
                )
                msg_b = b_err or "Cannot remove backups subdir during init stage recovery"
                return False, [msg_b], _preservation_records_from_paths(rem_is, msg_b)
            try:
                if not any(canonical_tx_dir.iterdir()):
                    canonical_tx_dir.rmdir()
            except Exception as exc:
                rem_is = _collect_recovery_failure_preserved(
                    tx_root, install_dir, target_tx_id, tx_dir, canonical_tx_dir, classified_info=info
                )
                msg_cd = f"Cannot remove empty init stage directory '{canonical_tx_dir.name}': {exc}"
                return False, [msg_cd], _preservation_records_from_paths(rem_is, msg_cd)
            safe_cd, reason_cd = inspect_path_safety(canonical_tx_dir)
            if not safe_cd or reason_cd != "missing":
                rem_is = _collect_recovery_failure_preserved(
                    tx_root, install_dir, target_tx_id, tx_dir, canonical_tx_dir, classified_info=info
                )
                msg_pcd = f"Init stage directory still present after recovery ({reason_cd})"
                return False, [msg_pcd], _preservation_records_from_paths(rem_is, msg_pcd)
            try:
                if tx_root.is_dir() and not any(tx_root.iterdir()):
                    tx_root.rmdir()
            except Exception:
                pass
            return True, [], []

        if kind == "retirable" and info.get("retire_state") in ("marker_backed_empty_dir", "marker_only"):
            prune_res = prune_finalized_transactions(
                install_dir,
                trusted_roots=list(trusted_roots),
                target_tx_id=target_tx_id,
            )
            tx_res = prune_res["per_tx"].get(target_tx_id, {})
            if tx_res.get("retired"):
                return True, [], []
            errs_r = list(tx_res.get("errors") or prune_res.get("errors") or ["Pending terminal retirement failed"])
            rem_r = list(tx_res.get("remaining_files") or prune_res.get("remaining_files") or [])
            if not rem_r:
                rem_r = _collect_recovery_failure_preserved(
                    tx_root, install_dir, target_tx_id, tx_dir, canonical_tx_dir, classified_info=info
                )
            return False, errs_r, _preservation_records_from_paths(rem_r, "; ".join(errs_r))

        journal = TransactionJournal.load_for_recovery(canonical_tx_dir, install_dir, trusted_roots)
        phase = str(journal.data["phase"])

        if phase in TX_PRE_MUTATION_PHASES:
            if phase != "snapshot_abort":
                journal.advance_phase("snapshot_abort", rollback_mode="snapshot_abort")
            declared_baks: List[Path] = []
            for item in journal.data["items"]:
                declared_baks.append(
                    resolve_tx_backup_path(journal.tx_dir, journal.backups_dir, item["bak_rel"], allow_staging_prefix=False)
                )
                if item.get("staging_rel") is not None:
                    declared_baks.append(
                        resolve_tx_backup_path(journal.tx_dir, journal.backups_dir, item["staging_rel"], allow_staging_prefix=True)
                    )
            abort_errors: List[str] = []
            abort_preserved: List[Dict[str, str]] = []
            for bak_item in declared_baks:
                if os.path.lexists(os.fspath(bak_item)) and not is_reparse_or_symlink(bak_item):
                    try:
                        bak_item.unlink(missing_ok=True)
                    except Exception as exc:
                        abort_errors.append(f"Cannot retire snapshot backup '{bak_item.name}': {exc}")
                    if os.path.lexists(os.fspath(bak_item)):
                        abort_preserved.append({
                            "target": os.fspath(bak_item),
                            "backup": os.fspath(bak_item),
                            "backup_present": "true",
                            "reason": abort_errors[-1] if abort_errors else "snapshot_backup_still_present",
                        })
            if abort_errors or abort_preserved:
                rem_ab = _collect_tx_outstanding_files(
                    tx_root,
                    journal.tx_id,
                    tx_dir=journal.tx_dir,
                    resolved_paths=declared_baks,
                )
                reason_ab = "; ".join(abort_errors) or "pending_snapshot_abort_cleanup"
                return False, abort_errors or [reason_ab], _preservation_records_from_paths(rem_ab, reason_ab)
            journal.advance_phase("rolled_back", rollback_mode="snapshot_abort")
            term_res = journal.complete_terminal_cleanup()
            if term_res["cleanup_pending"]:
                reason_term = "; ".join(term_res["warnings"]) or "pending_terminal_cleanup"
                rem_term = term_res["remaining_cleanup_files"] or _collect_recovery_failure_preserved(
                    tx_root, install_dir, target_tx_id, tx_dir, canonical_tx_dir, classified_info=info
                )
                return False, list(term_res["warnings"]), _preservation_records_from_paths(rem_term, reason_term)
            return True, [], []

        if phase in TX_RECOVERABLE_ROLLBACK_PHASES:
            ok_rb, errs_rb, pres_rb = journal.restore_all(replace_fn=replace_fn)
            if not ok_rb and not pres_rb:
                reason_rb = "; ".join(errs_rb) or "pending_rollback_recovery"
                rem_rb = _collect_recovery_failure_preserved(
                    tx_root, install_dir, target_tx_id, tx_dir, canonical_tx_dir, classified_info=info
                )
                pres_rb = _preservation_records_from_paths(rem_rb, reason_rb)
            return ok_rb, errs_rb, pres_rb

        if phase in TX_RECOVERABLE_FORWARD_PHASES:
            fin_res = journal.finalize_commit()
            if fin_res["cleanup_pending"]:
                reason_fin = "; ".join(fin_res["warnings"]) or "pending_terminal_cleanup"
                rem_fin = fin_res["remaining_cleanup_files"] or _collect_recovery_failure_preserved(
                    tx_root, install_dir, target_tx_id, tx_dir, canonical_tx_dir, classified_info=info
                )
                return False, list(fin_res["warnings"]), _preservation_records_from_paths(rem_fin, reason_fin)
            return True, [], []

        if phase in TERMINAL_TX_PHASES:
            term_res = journal.complete_terminal_cleanup()
            if term_res["cleanup_pending"]:
                reason_term = "; ".join(term_res["warnings"]) or "pending_terminal_cleanup"
                rem_term = term_res["remaining_cleanup_files"] or _collect_recovery_failure_preserved(
                    tx_root, install_dir, target_tx_id, tx_dir, canonical_tx_dir, classified_info=info
                )
                return False, list(term_res["warnings"]), _preservation_records_from_paths(rem_term, reason_term)
            return True, [], []

        msg_unsup = f"Unsupported interrupted transaction phase '{phase}' in {tx_dir.name}"
        rem_unsup = _collect_recovery_failure_preserved(
            tx_root, install_dir, target_tx_id, tx_dir, canonical_tx_dir, classified_info=info
        )
        return False, [msg_unsup], _preservation_records_from_paths(rem_unsup, msg_unsup)
    except Exception as exc:
        if not scope_verified or tx_root is None or target_tx_id is None or canonical_tx_dir is None:
            return False, [str(exc)], []
        try:
            rem_exc = _collect_recovery_failure_preserved(
                tx_root,
                install_dir,
                target_tx_id,
                tx_dir,
                canonical_tx_dir,
                classified_info=classified_info,
            )
        except Exception:
            rem_exc = []
        return False, [str(exc)], _preservation_records_from_paths(rem_exc, str(exc))


# ==============================================================================
# Shared Ownership-Safe Canonical Skill Deployment Helper
# ==============================================================================


def deploy_canonical_skill_package(
    *,
    target_skill_dir: Path,
    src_readme: Path,
    src_skill_file: Optional[Path] = None,
    src_skill_bundle_dir: Optional[Path] = None,
    bundle_rel_files: Optional[Tuple[str, ...]] = None,
    prev_manifest: Optional[Dict[str, Any]] = None,
    require_full_bundle: bool = True,
    ts_str: Optional[str] = None,
    on_before_write: Optional[Callable[[Path], None]] = None,
    log_fn: Optional[Callable[[str, str], None]] = None,
) -> Dict[str, Any]:
    """
    Shared canonical deployment engine for Disk Investigator skills (`SKILL.md`,
    `references/README.md`, and portable Codex/Claude/reference files).
    Enforces full ancestor reparse checks, ownership-verified collision backups,
    same-second backup disambiguation, and atomic temp staging before replacement.
    """
    def _log(msg: str, level: str = "info") -> None:
        if log_fn is not None:
            log_fn(msg, level)

    effective_skill_src = src_skill_file or (
        src_skill_bundle_dir / "SKILL.md" if src_skill_bundle_dir else None
    )
    if effective_skill_src is None or not effective_skill_src.is_file():
        return {"success": False, "error": f"Thiếu tệp Skill nguồn: {effective_skill_src}"}
    if not src_readme.is_file():
        return {"success": False, "error": f"Thiếu tệp README.md nguồn: {src_readme}"}

    effective_bundle_rel = SKILL_BUNDLE_REL_FILES if bundle_rel_files is None else bundle_rel_files
    bundle_sources: List[Tuple[str, Path]] = []
    if src_skill_bundle_dir is not None and src_skill_bundle_dir.is_dir():
        for rel_posix in effective_bundle_rel:
            src_asset = src_skill_bundle_dir / Path(rel_posix)
            if not src_asset.is_file():
                if require_full_bundle:
                    return {
                        "success": False,
                        "error": f"Gói skill chuẩn bị thiếu tài nguyên bắt buộc: {rel_posix}",
                    }
                continue
            bundle_sources.append((rel_posix, src_asset))
    elif require_full_bundle:
        return {
            "success": False,
            "error": f"Không tìm thấy thư mục gói skill chuẩn: {src_skill_bundle_dir}",
        }

    target_skill = target_skill_dir / "SKILL.md"
    target_ref_dir = target_skill_dir / "references"
    target_ref_docs = target_ref_dir / "README.md"

    # Validate full lexical chain of all parent directories and destination targets BEFORE mutation
    try:
        validate_safe_mutation_path(target_skill_dir.parent, trusted_root=target_skill_dir.parent)
        validate_safe_mutation_path(target_skill_dir, trusted_root=target_skill_dir.parent)
        validate_safe_mutation_path(target_ref_dir, trusted_root=target_skill_dir)
        validate_safe_mutation_path(target_skill, trusted_root=target_skill_dir)
        validate_safe_mutation_path(target_ref_docs, trusted_root=target_skill_dir)
        for rel_posix, _src_asset in bundle_sources:
            dst_asset = target_skill_dir / Path(rel_posix)
            validate_safe_mutation_path(dst_asset.parent, trusted_root=target_skill_dir)
            validate_safe_mutation_path(dst_asset, trusted_root=target_skill_dir)
    except Exception as exc:
        return {"success": False, "error": str(exc)}

    # Strict authoritative skill ownership verification (D07 / REG14):
    # Invalid version/schema, missing skill_file, unrelated path, or corrupt manifest NEVER
    # suppresses user-customization backups.
    is_owner_valid, verified_rel_hashes, _owner_warn = validate_skill_manifest_record(
        prev_manifest,
        target_skill_dir,
        CANONICAL_SKILL_MANAGED_REL_FILES,
        require_legacy_2x=False,
    )
    prev_recorded_skill_sha: Optional[str] = verified_rel_hashes.get("SKILL.md") if is_owner_valid else None
    prev_recorded_ref_docs_sha: Optional[str] = verified_rel_hashes.get("references/README.md") if is_owner_valid else None
    prev_assets: Dict[str, str] = verified_rel_hashes if is_owner_valid else {}

    stamp = ts_str or datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    backups_created: List[str] = []
    skill_backup_path: Optional[str] = None

    def _backup_if_customized(dst: Path, src: Path, recorded_sha: Optional[str]) -> Optional[Path]:
        if not os.path.lexists(os.fspath(dst)):
            return None
        curr_sha = compute_sha256(dst).lower()
        new_sha = compute_sha256(src).lower()
        if curr_sha != new_sha and (recorded_sha is None or curr_sha != recorded_sha):
            bk = allocate_unique_backup_path(
                dst.parent,
                dst.name,
                ts_str=stamp,
                trusted_root=target_skill_dir,
            )
            shutil.copy2(dst, bk)
            backups_created.append(os.fspath(bk))
            _log(f"[+] Bảo lưu tùy chỉnh người dùng: {bk.name}", "info")
            return bk
        return None

    try:
        target_ref_dir.mkdir(parents=True, exist_ok=True)

        # Collision-safe user backup checks BEFORE snapshotting/replacing destination files
        sk_bk = _backup_if_customized(target_skill, effective_skill_src, prev_recorded_skill_sha)
        if sk_bk is not None:
            skill_backup_path = os.fspath(sk_bk)
        _backup_if_customized(target_ref_docs, src_readme, prev_recorded_ref_docs_sha)

        for rel_posix, src_asset in bundle_sources:
            dst_asset = target_skill_dir / Path(rel_posix)
            dst_asset.parent.mkdir(parents=True, exist_ok=True)
            raw_rec = prev_assets.get(rel_posix)
            rec_sha = str(raw_rec).strip().lower() if is_valid_sha256_hex(raw_rec) else None
            _backup_if_customized(dst_asset, src_asset, rec_sha)

        # Optional transaction snapshot hook before replacing destination files
        if on_before_write is not None:
            on_before_write(target_skill)
            on_before_write(target_ref_docs)
            for rel_posix, _src_asset in bundle_sources:
                on_before_write(target_skill_dir / Path(rel_posix))

        # Atomic temp copy + os.replace for every managed skill file
        atomic_copy_replace(effective_skill_src, target_skill, trusted_root=target_skill_dir)
        atomic_copy_replace(src_readme, target_ref_docs, trusted_root=target_skill_dir)

        installed_skill_assets: Dict[str, str] = {
            "references/README.md": compute_sha256(target_ref_docs).lower(),
        }
        for rel_posix, src_asset in bundle_sources:
            dst_asset = target_skill_dir / Path(rel_posix)
            atomic_copy_replace(src_asset, dst_asset, trusted_root=target_skill_dir)
            installed_skill_assets[rel_posix] = compute_sha256(dst_asset).lower()

        return {
            "success": True,
            "skill_file": os.fspath(target_skill),
            "skill_sha256": compute_sha256(target_skill).lower(),
            "refs_readme_sha256": installed_skill_assets["references/README.md"],
            "installed_skill_assets": installed_skill_assets,
            "skill_backup": skill_backup_path,
            "backups_created": backups_created,
        }
    except Exception as exc:
        return {"success": False, "error": f"Lỗi khi triển khai skill chuẩn: {exc}"}
