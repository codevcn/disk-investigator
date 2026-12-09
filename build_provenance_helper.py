#!/usr/bin/env python3
"""
build_provenance_helper.py - Generates and verifies per-EXE build-input provenance
(`build_provenance.json`) across build_exe.py, build_installer.py, and build_uninstaller.py.

Distinguishes:
1. source_inputs: Exact deterministic source/asset inputs used for the EXE target.
2. generated_intermediate_inputs: Ephemeral generated metadata (e.g., per-EXE build_info.json).
3. embedded_payloads: Actual CArchiveReader-extracted payloads bound to source/output SHA-256s.
4. final_output: Compiled executable identity (filename, size, SHA-256).
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import platform
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


CANDIDATE_EXCLUDED_FILES = {
    "sha256sums.txt",
    "build_info.json",
    "build_provenance.json",
    "disk-investigator-runtime.zip",
}
CANDIDATE_EXCLUDED_DIRS = {
    "__pycache__",
    ".git",
    ".pytest_cache",
    "dist",
    "build",
    "disk-investigator",
    "tfi-001",
    "tasks",
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as handle:
        while chunk := handle.read(65536):
            h.update(chunk)
    return h.hexdigest()


def should_exclude_source_path(rel_posix: str) -> bool:
    low = rel_posix.lower()
    if low.endswith(".exe") or low.endswith(".pyc") or low.endswith(".spec") or low.endswith(".log"):
        return True
    if low.startswith("disk-investigator/"):
        return True
    if low in CANDIDATE_EXCLUDED_FILES:
        return True
    parts = low.split("/")
    if set(parts) & CANDIDATE_EXCLUDED_DIRS:
        return True
    if any(p.startswith("_pyinstaller_") or p.startswith(".staging_") or p.startswith(".old_") for p in parts):
        return True
    return False


def _is_build_input_path(rel_posix: str) -> bool:
    low = rel_posix.lower()
    return (
        (low.startswith("disk_investigator/") and not low.startswith("disk_investigator/tests/"))
        or low in (
            "installer.py",
            "uninstaller.py",
            "update_from_github.py",
            "build_exe.py",
            "build_installer.py",
            "build_uninstaller.py",
            "build_provenance_helper.py",
            "build.cmd",
            "readme.md",
        )
        or low.startswith("assets/")
        or low.startswith("skills/disk-investigator/")
    )


def compute_candidate_source_inventory(repo_root: Path) -> List[Dict[str, Any]]:
    """Collects canonical sorted path/size/sha256 inventory of non-excluded repo source files."""
    rel_paths: Set[str] = set()
    try:
        tracked = subprocess.check_output(
            ["git", "ls-files", "-z"],
            cwd=str(repo_root),
            stderr=subprocess.DEVNULL,
        )
        untracked = subprocess.check_output(
            ["git", "ls-files", "-z", "--others", "--exclude-standard"],
            cwd=str(repo_root),
            stderr=subprocess.DEVNULL,
        )
        for blob in (tracked, untracked):
            for raw in blob.split(b"\0"):
                if raw:
                    rel = raw.decode("utf-8", errors="replace").replace("\\", "/")
                    if not should_exclude_source_path(rel) and (repo_root / rel).is_file():
                        rel_paths.add(rel)
    except Exception:
        for fp in repo_root.rglob("*"):
            if fp.is_file():
                rel = fp.relative_to(repo_root).as_posix()
                if not should_exclude_source_path(rel):
                    rel_paths.add(rel)

    entries = []
    for rel in sorted(rel_paths, key=lambda s: (s.lower(), s)):
        fp = repo_root / rel
        entries.append({"path": rel, "size": fp.stat().st_size, "sha256": sha256_file(fp)})
    return entries


def compute_candidate_source_digest(repo_root: Path) -> str:
    """Computes canonical JSON digest of current non-excluded repo source files."""
    entries = compute_candidate_source_inventory(repo_root)
    payload = json.dumps(entries, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256_bytes(payload)


def compute_build_inputs_digest(repo_root: Path) -> Tuple[str, int]:
    """Computes canonical JSON digest of deterministic PyInstaller build inputs."""
    entries = [e for e in compute_candidate_source_inventory(repo_root) if _is_build_input_path(e["path"])]
    payload = json.dumps(entries, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256_bytes(payload), len(entries)


def redact_build_command(
    cmd: List[str],
    repo_root: Path,
    work_dir: Path,
    dist_dir: Path,
) -> List[str]:
    """Redacts host/user/filesystem paths from PyInstaller invocation commands."""
    repo_str = str(repo_root)
    work_str = str(work_dir)
    dist_str = str(dist_dir)
    redacted: List[str] = []
    for idx, token in enumerate(cmd):
        if idx == 0 or token == sys.executable:
            redacted.append("<PYTHON>")
            continue
        t = token
        t = t.replace(work_str, "<WORK_DIR>")
        t = t.replace(dist_str, "<DIST_DIR>")
        t = t.replace(repo_str, "<REPO_ROOT>")
        redacted.append(t)
    return redacted


def collect_source_input_records(
    repo_root: Path,
    source_paths: List[Path],
) -> List[Dict[str, Any]]:
    """Collects canonical path/size/sha256 entries for deterministic source inputs."""
    seen: Set[str] = set()
    records: List[Dict[str, Any]] = []
    for sp in source_paths:
        if not sp.is_file():
            continue
        try:
            rel = sp.resolve(strict=False).relative_to(repo_root.resolve(strict=False)).as_posix()
        except Exception:
            rel = sp.name
        if rel in seen:
            continue
        seen.add(rel)
        records.append({
            "path": rel,
            "size": sp.stat().st_size,
            "sha256": sha256_file(sp),
        })
    records.sort(key=lambda r: (r["path"].lower(), r["path"]))
    return records


def verify_and_extract_embedded_payloads(
    exe_path: Path,
    expected_payload_hashes: Dict[str, str],
    runtime_dir: Optional[Path] = None,
) -> List[Dict[str, Any]]:
    """
    Opens compiled PyInstaller archive via CArchiveReader and verifies actual embedded
    (or `--onedir` `_internal/`) resource hashes match expected input hashes.
    Raises AssertionError on any mismatch.
    """
    from PyInstaller.archive.readers import CArchiveReader

    reader = CArchiveReader(str(exe_path))
    extracted: List[Dict[str, Any]] = []
    seen_names: Set[str] = set()

    for key in sorted(reader.toc.keys(), key=lambda x: (x.lower(), x)):
        k_norm = key.replace("\\", "/")
        if k_norm in expected_payload_hashes or k_norm in ("PYZ-00.pyz", "PYZ.pyz"):
            if k_norm in ("PYZ-00.pyz", "PYZ.pyz"):
                continue
            raw = reader.extract(key)
            actual_sha = sha256_bytes(raw)
            expected_sha = expected_payload_hashes[k_norm]
            if actual_sha != expected_sha:
                raise AssertionError(
                    f"Embedded payload mismatch in {exe_path.name} for '{k_norm}': "
                    f"expected={expected_sha}, archive={actual_sha}"
                )
            seen_names.add(k_norm)
            extracted.append({
                "archive_path": k_norm,
                "size": len(raw),
                "sha256": actual_sha,
                "matches_input": True,
            })

    # In --onedir builds, `--add-data` payloads live under `runtime_dir/_internal/`
    if runtime_dir is not None:
        internal_dir = runtime_dir / "_internal"
        for k_norm in sorted(set(expected_payload_hashes.keys()) - seen_names):
            cand = internal_dir / Path(k_norm)
            if cand.is_file():
                actual_sha = sha256_file(cand)
                expected_sha = expected_payload_hashes[k_norm]
                if actual_sha != expected_sha:
                    raise AssertionError(
                        f"Onedir payload mismatch in {internal_dir.name} for '{k_norm}': "
                        f"expected={expected_sha}, disk={actual_sha}"
                    )
                seen_names.add(k_norm)
                extracted.append({
                    "archive_path": f"_internal/{k_norm}",
                    "size": cand.stat().st_size,
                    "sha256": actual_sha,
                    "matches_input": True,
                })

    missing = sorted(set(expected_payload_hashes.keys()) - seen_names)
    if missing:
        raise AssertionError(f"Missing expected embedded payloads in {exe_path.name}: {missing}")
    return extracted


def collect_onedir_runtime_summary(runtime_dir: Path) -> Dict[str, Any]:
    """Computes deterministic runtime file count, total byte size, and canonical digest for `--onedir`."""
    entries: List[Dict[str, Any]] = []
    total_size = 0
    for fp in sorted(runtime_dir.rglob("*"), key=lambda p: p.as_posix().lower()):
        if fp.is_file():
            rel = fp.relative_to(runtime_dir).as_posix()
            sz = fp.stat().st_size
            total_size += sz
            entries.append({
                "path": rel,
                "size": sz,
                "sha256": sha256_file(fp),
            })
    entries.sort(key=lambda r: (r["path"].lower(), r["path"]))
    digest = sha256_bytes(json.dumps(entries, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    return {
        "runtime_dir": runtime_dir.name,
        "file_count": len(entries),
        "total_size": total_size,
        "runtime_digest": digest,
    }


def write_release_sha256sums(repo_root: Path, asset_names: List[str]) -> Path:
    """Writes canonical LF `SHA256SUMS.txt` for existing compiled release executables."""
    lines: List[str] = []
    for name in asset_names:
        asset_path = repo_root / name
        if asset_path.is_file():
            lines.append(f"{sha256_file(asset_path)}  {name}")
    out_path = repo_root / "SHA256SUMS.txt"
    out_path.write_text(("\n".join(lines) + "\n") if lines else "", encoding="utf-8", newline="\n")
    return out_path


def record_exe_build_provenance(
    *,
    repo_root: Path,
    target: str,
    version: str,
    exe_path: Path,
    build_cmd: List[str],
    work_dir: Path,
    dist_dir: Path,
    pyinstaller_version: str,
    source_input_paths: List[Path],
    expected_embedded_hashes: Dict[str, str],
    build_info_record: Optional[Dict[str, Any]] = None,
    exit_code: int = 0,
    packaging_mode: str = "onefile",
    runtime_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Verifies compiled archive payloads against declared inputs and persists an atomic
    per-EXE invocation record into `build_provenance.json`.
    """
    embedded_payloads = verify_and_extract_embedded_payloads(
        exe_path, expected_embedded_hashes, runtime_dir=runtime_dir
    )
    source_inputs = collect_source_input_records(repo_root, source_input_paths)
    generated_intermediates: List[Dict[str, Any]] = []
    if build_info_record is not None:
        generated_intermediates.append(build_info_record)

    build_inputs_digest, build_inputs_count = compute_build_inputs_digest(repo_root)
    invocation_id = f"{target}-{datetime.datetime.now().strftime('%Y%m%dT%H%M%S')}-{uuid.uuid4().hex[:8]}"
    try:
        output_filename = exe_path.resolve(strict=False).relative_to(repo_root.resolve(strict=False)).as_posix()
    except Exception:
        output_filename = exe_path.name
    final_output: Dict[str, Any] = {
        "filename": output_filename,
        "packaging_mode": packaging_mode,
        "size": exe_path.stat().st_size,
        "sha256": sha256_file(exe_path),
    }
    if runtime_dir is not None and runtime_dir.is_dir():
        final_output.update(collect_onedir_runtime_summary(runtime_dir))

    record: Dict[str, Any] = {
        "invocation_id": invocation_id,
        "target": target,
        "version": version,
        "packaging_mode": packaging_mode,
        "recorded_at": datetime.datetime.now().astimezone().isoformat(),
        "build_inputs_count": build_inputs_count,
        "build_inputs_digest": build_inputs_digest,
        "candidate_source_digest": compute_candidate_source_digest(repo_root),
        "build_command": redact_build_command(build_cmd, repo_root, work_dir, dist_dir),
        "toolchain": {
            "python_version": platform.python_version(),
            "pyinstaller_version": pyinstaller_version,
            "platform": f"{platform.system()} {platform.release()} ({platform.machine()})",
        },
        "source_inputs": source_inputs,
        "generated_intermediate_inputs": generated_intermediates,
        "embedded_payloads": embedded_payloads,
        "final_output": final_output,
        "exit_code": exit_code,
    }

    prov_path = repo_root / "build_provenance.json"
    existing: Dict[str, Any] = {
        "schema_version": 1,
        "version": version,
        "targets": {},
        "invocations": [],
    }
    if prov_path.is_file():
        try:
            loaded = json.loads(prov_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                existing["targets"] = dict(loaded.get("targets") or {})
                existing["invocations"] = list(loaded.get("invocations") or [])
        except Exception:
            pass

    existing["version"] = version
    existing["updated_at"] = record["recorded_at"]
    existing["targets"][target] = record
    existing["invocations"].append(record)

    tmp_path = None
    for _ in range(32):
        cand = prov_path.with_name(f".{prov_path.name}.{os.getpid()}.{uuid.uuid4().hex[:10]}.tmp")
        if os.path.lexists(os.fspath(cand)):
            continue
        try:
            fd = os.open(os.fspath(cand), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            tmp_path = cand
            break
        except FileExistsError:
            continue
    if tmp_path is None:
        raise RuntimeError(f"Unable to allocate exclusive temp path for {prov_path.name}")
    try:
        try:
            handle = os.fdopen(fd, "w", encoding="utf-8", newline="")
        except Exception:
            os.close(fd)
            raise
        with handle:
            handle.write(json.dumps(existing, indent=2, ensure_ascii=False) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(os.fspath(tmp_path), os.fspath(prov_path))
    except Exception:
        try:
            if os.path.lexists(os.fspath(tmp_path)):
                tmp_path.unlink(missing_ok=True)
        except Exception:
            pass
        raise
    return record
