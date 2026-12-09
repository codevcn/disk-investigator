"""
uninstall_core.py - Shared Core Uninstallation Engine for Disk Investigator.
Used identically by installer.py (--uninstall) and standalone uninstaller.py.

Guarantees:
- Safe preflight checks (process active check, fail-closed on UNKNOWN, manifest scope validation).
- Never terminates user processes.
- Never deletes unknown user files (even with --purge-data or inside known directories).
- Ownership-aware purge semantics: unknown subdirectories inside known roots are preserved wholly without descent.
- Self-preservation: uninstaller NEVER deletes itself or the directory tree containing it.
- Preserves customized SKILL.md and user backup files.
- Never performs recursive raw destructive directory deletes (no blind rmtree).
- Post-delete verification before reporting removal (zero false SUCCESS).
- Strict junction/reparse point canonicalization against target roots (blocks junction escape attacks).
- Reports typed UninstallResult with standard exit codes (0=SUCCESS, 1=FAILED, 2=CANCELLED, 3=PARTIAL, 4=BLOCKED).
"""

from __future__ import annotations

import os
import shutil
import stat
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .common import (
    APP_NAME,
    APP_DISPLAY_NAME,
    KNOWN_OWNED_FILES,
    KNOWN_OWNED_SUBDIRS,
    LEGACY_EXE_NAME,
    PRIMARY_EXE_NAME,
    PROCESS_GUARD_EXE_NAMES,
    RUNTIME_INTERNAL_DIR_NAME,
    SECONDARY_AGENT_DEFS,
    SKILL_BUNDLE_REL_FILES,
    ProcessState,
    build_lifecycle_trusted_roots,
    check_process_state,
    check_process_states,
    compute_sha256,
    get_legacy_skill_dir,
    get_resource_path,
    get_secondary_agent_skill_dirs,
    get_target_directories,
    load_manifest,
    remove_bin_from_user_path,
    resolve_profile_root_from_skill_dir,
)
from .models import UninstallResult, UninstallStatus
from .safety import (
    CANONICAL_SKILL_MANAGED_REL_FILES,
    LEGACY_OWNERSHIP_FILENAME,
    LEGACY_SKILL_ALLOWLIST,
    acquire_lifecycle_lease,
    clear_legacy_ownership_snapshot,
    default_pid_liveness,
    find_reparse_in_chain as _shared_find_reparse_in_chain,
    find_unresolved_transactions,
    inspect_lock_file,
    inspect_path_safety,
    is_reparse_or_symlink as _shared_is_reparse_or_symlink,
    is_user_backup_file,
    is_valid_sha256_hex,
    load_legacy_ownership_snapshot,
    parse_semver_tuple,
    prune_finalized_transactions,
    release_lifecycle_lease,
    try_cleanup_lifecycle_guard,
    validate_skill_manifest_record,
    verify_legacy_binary_ownership,
)

# Explicit known nested subdirectories inside tool-owned directories
KNOWN_NESTED_SUBDIRS: Set[str] = {
    "snapshots",
    "plans",
    "updates",
}


def is_self_or_ancestor_of_self(path: Path) -> bool:
    """
    Checks if a given path is the currently executing file or an ancestor directory of it.
    Prevents self-deletion in all modes (UNINSTALL-FINAL-11).
    """
    try:
        resolved = path.resolve()
        current_exe = Path(sys.executable).resolve()
        if resolved == current_exe:
            return True
        try:
            current_exe.relative_to(resolved)
            return True
        except ValueError:
            pass

        if sys.argv and sys.argv[0]:
            argv_exe = Path(sys.argv[0]).resolve()
            if resolved == argv_exe:
                return True
            try:
                argv_exe.relative_to(resolved)
                return True
            except ValueError:
                pass

        return False
    except Exception:
        return False


def is_reparse_or_symlink(path: Path) -> bool:
    """
    Fail-closed symlink/NTFS reparse check via shared lifecycle safety helper.
    Returns True for symlinks, junctions/reparse points, and metadata access errors.
    """
    return _shared_is_reparse_or_symlink(path)


def find_reparse_in_chain(
    target: Path,
    anchor: Optional[Path] = None,
    check_anchor_parent: bool = True,
) -> Optional[Path]:
    """
    Inspects all lexical path segments from filesystem root down to anchor and target
    without dereferencing junctions/symlinks, failing closed on any unsafe or unreadable node.
    """
    hit = _shared_find_reparse_in_chain(
        target,
        anchor=anchor,
        check_anchor_parent=check_anchor_parent,
    )
    if hit is not None:
        return hit

    # Also honor direct checks on is_reparse_or_symlink so unit test mocks on this module apply cleanly
    check_list: List[Path] = []
    if anchor is not None:
        if check_anchor_parent and anchor.parent != anchor:
            check_list.append(anchor.parent)
        check_list.append(anchor)
        try:
            rel = target.relative_to(anchor)
            cur = anchor
            for part in rel.parts:
                cur = cur / part
                check_list.append(cur)
        except ValueError:
            if target != anchor:
                check_list.append(target)
    else:
        check_list.append(target)

    for seg in check_list:
        if is_reparse_or_symlink(seg):
            return seg
    return None


def _legacy_manifest_owns_skill_dir(prev_manifest: Dict[str, Any], legacy_skill_dir: Path) -> bool:
    """
    Returns True only when prev_manifest strictly passes v2.x ownership validation
    for legacy_skill_dir via shared validate_skill_manifest_record().
    """
    is_valid, _verified, _reason = validate_skill_manifest_record(
        prev_manifest,
        legacy_skill_dir,
        LEGACY_SKILL_ALLOWLIST,
        require_legacy_2x=True,
    )
    return is_valid


def cleanup_legacy_skill_directory(
    legacy_skill_dir: Optional[Path],
    prev_manifest: Optional[Dict[str, Any]],
    manifest_existed: bool = True,
) -> Dict[str, List[str]]:
    """
    Ownership-verified, fail-closed cleanup for the legacy v2.x 'disk-cleanup' skill folder.
    - Never deletes anything if manifest is missing/corrupt or points to a non-legacy skill.
    - Never follows junctions/symlinks/inaccessible ancestors or descends into unknown directories.
    - Strictly preserves user-modified managed files, untracked user files, and *.user-backup-*.
    - Removes empty known subdirectories and legacy_skill_dir only when completely empty.
    """
    summary: Dict[str, List[str]] = {"removed": [], "preserved": [], "warnings": []}
    if legacy_skill_dir is None:
        return summary

    safe_root, reason_root = inspect_path_safety(legacy_skill_dir)
    if safe_root and reason_root == "missing":
        # Even if legacy_skill_dir is missing, ensure parent chain isn't failing if checked elsewhere
        return summary
    if not safe_root or is_reparse_or_symlink(legacy_skill_dir):
        summary["preserved"].append(str(legacy_skill_dir))
        summary["warnings"].append(
            f"Bỏ qua thư mục skill cũ '{legacy_skill_dir.name}' vì lỗi kiểm tra an toàn ({reason_root}) (Fail-Closed)."
        )
        return summary

    reparse_hit = find_reparse_in_chain(
        legacy_skill_dir,
        legacy_skill_dir.parent,
        check_anchor_parent=True,
    )
    if reparse_hit is not None or not legacy_skill_dir.is_dir():
        summary["preserved"].append(str(legacy_skill_dir))
        summary["warnings"].append(
            f"Bỏ qua thư mục skill cũ '{legacy_skill_dir.name}' vì phát hiện junction/symlink/tổ tiên không an toàn ({reparse_hit or legacy_skill_dir}) hoặc không phải thư mục thường (Fail-Closed)."
        )
        return summary

    parent_root = legacy_skill_dir.parent.resolve(strict=False)
    if not UninstallEngine.is_within_scope(legacy_skill_dir, [parent_root]):
        summary["preserved"].append(str(legacy_skill_dir))
        summary["warnings"].append(
            f"Bỏ qua thư mục skill cũ ngoài phạm vi an toàn: {legacy_skill_dir}."
        )
        return summary

    if prev_manifest is None:
        summary["preserved"].append(str(legacy_skill_dir))
        reason = (
            "Bản ghi 'install_manifest.json' bị hỏng"
            if manifest_existed
            else "Thiếu 'install_manifest.json'"
        )
        summary["warnings"].append(
            f"{reason}; không thể xác minh quyền sở hữu tệp trong '{legacy_skill_dir.name}'. "
            "Bảo toàn toàn bộ thư mục skill cũ (Fail-Closed)."
        )
        return summary

    is_owner_ok, expected_hashes, owner_reason = validate_skill_manifest_record(
        prev_manifest,
        legacy_skill_dir,
        LEGACY_SKILL_ALLOWLIST,
        require_legacy_2x=True,
    )
    if not is_owner_ok or not expected_hashes:
        summary["preserved"].append(str(legacy_skill_dir))
        summary["warnings"].append(
            owner_reason
            or (
                f"Manifest hiện tại không xác minh được quyền sở hữu thư mục skill cũ '{legacy_skill_dir.name}'. "
                "Bảo toàn toàn bộ tệp (Fail-Closed)."
            )
        )
        return summary

    legacy_root_resolved = legacy_skill_dir.resolve(strict=False)
    allowed_subdirs: List[Path] = [
        legacy_skill_dir,
        legacy_skill_dir / "references",
        legacy_skill_dir / "agents",
        legacy_skill_dir / "adapters",
        legacy_skill_dir / "adapters" / "claude-code",
    ]
    allowed_dir_resolved = {d.resolve(strict=False) for d in allowed_subdirs}

    for folder in allowed_subdirs:
        safe_sub, reason_sub = inspect_path_safety(folder)
        if safe_sub and reason_sub == "missing":
            continue
        reparse_sub = find_reparse_in_chain(folder, legacy_skill_dir, check_anchor_parent=True)
        if not safe_sub or reparse_sub is not None or not folder.is_dir():
            summary["preserved"].append(str(folder))
            summary["warnings"].append(
                f"Bỏ qua thư mục/liên kết không an toàn trong skill cũ ({reparse_sub or reason_sub or folder}): {folder.name}."
            )
            continue
        if not UninstallEngine.is_within_scope(folder, [legacy_root_resolved]):
            summary["preserved"].append(str(folder))
            summary["warnings"].append(
                f"Bỏ qua thư mục thoát phạm vi trong skill cũ: {folder}."
            )
            continue

        try:
            children = list(folder.iterdir())
        except Exception as e:
            summary["preserved"].append(str(folder))
            summary["warnings"].append(
                f"Không thể liệt kê thư mục skill cũ '{folder.name}': {e}. Bảo toàn an toàn (Fail-Closed)."
            )
            continue

        for child in children:
            if is_user_backup_file(child):
                summary["preserved"].append(str(child))
                continue

            safe_c, _reason_c = inspect_path_safety(child)
            if not safe_c or is_reparse_or_symlink(child):
                summary["preserved"].append(str(child))
                summary["warnings"].append(
                    f"Bảo toàn junction/symlink hoặc tệp không đọc được metadata trong skill cũ: {child.name}."
                )
                continue

            if child.is_dir():
                if child.resolve(strict=False) not in allowed_dir_resolved:
                    summary["preserved"].append(str(child))
                continue

            if not child.is_file():
                continue

            try:
                rel_posix = child.relative_to(legacy_skill_dir).as_posix()
            except ValueError:
                summary["preserved"].append(str(child))
                continue

            expected_sha = expected_hashes.get(rel_posix)
            if not expected_sha or not UninstallEngine.is_within_scope(child, [legacy_root_resolved]):
                summary["preserved"].append(str(child))
                continue

            try:
                curr_sha = compute_sha256(child).lower()
            except Exception as e:
                summary["preserved"].append(str(child))
                summary["warnings"].append(
                    f"Không thể đọc tệp skill cũ '{rel_posix}' để đối chiếu SHA-256: {e}."
                )
                continue

            if curr_sha == expected_sha:
                try:
                    child.unlink()
                    if os.path.lexists(str(child)):
                        summary["preserved"].append(str(child))
                        summary["warnings"].append(
                            f"Tệp skill cũ vẫn tồn tại sau khi xóa: {rel_posix}."
                        )
                    else:
                        summary["removed"].append(str(child))
                except Exception as e:
                    summary["preserved"].append(str(child))
                    summary["warnings"].append(
                        f"Không thể xóa tệp skill cũ đã xác minh '{rel_posix}': {e}."
                    )
            else:
                summary["preserved"].append(str(child))

    # Bottom-up cleanup of empty known subdirectories only (never follow junctions)
    for folder in reversed(allowed_subdirs):
        try:
            safe_sub, reason_sub = inspect_path_safety(folder)
            if (
                safe_sub
                and reason_sub != "missing"
                and find_reparse_in_chain(folder, legacy_skill_dir, check_anchor_parent=True) is None
                and folder.is_dir()
                and not any(folder.iterdir())
                and not is_self_or_ancestor_of_self(folder)
            ):
                folder.rmdir()
                if not folder.exists():
                    summary["removed"].append(str(folder))
        except Exception as e:
            summary["warnings"].append(f"Không thể xóa thư mục trống '{folder.name}': {e}.")

    return summary


def is_known_tool_owned_file(file_path: Path) -> bool:
    """
    Checks if a file strictly matches the explicit ownership schema of Disk Investigator.
    Never matches user backup files, update locks, rollback journals/backups, or unverified legacy binaries.
    """
    if is_user_backup_file(file_path):
        return False
    name_lower = file_path.name.lower()
    if name_lower == LEGACY_EXE_NAME.lower():
        return False
    if name_lower in {"update.lock", "journal.json", LEGACY_OWNERSHIP_FILENAME.lower()}:
        return False
    if name_lower.endswith(".rollback"):
        return False
    if name_lower.startswith(".tx_retire."):
        return False
    if name_lower in {f.lower() for f in KNOWN_OWNED_FILES}:
        return True
    if name_lower.endswith(".tmp") or name_lower.endswith(".log"):
        return True
    if name_lower in {"cache.db", "update_status.json", "metadata.json", "build_info.json"}:
        return True
    if name_lower.startswith("plan_") and name_lower.endswith(".json"):
        return True
    if name_lower.startswith("snap_") and name_lower.endswith(".json"):
        return True
    return False


def safe_delete_file(file_path: Path, result: UninstallResult, allowed_roots: List[Path]) -> bool:
    """
    Safely deletes a single file with scope validation, self-preservation check,
    backup protection, metadata access guard, and post-delete verification.
    """
    safe_f, reason_f = inspect_path_safety(file_path)
    if not safe_f or is_reparse_or_symlink(file_path):
        result.preserved_paths.append(str(file_path))
        result.warnings.append(
            f"Cảnh báo bảo mật ({reason_f}): Bỏ qua junction/symlink hoặc lỗi kiểm tra tệp: {file_path}"
        )
        return False

    if reason_f == "missing":
        return True

    if is_user_backup_file(file_path):
        result.preserved_paths.append(str(file_path))
        return False

    if not UninstallEngine.is_within_scope(file_path, allowed_roots):
        result.warnings.append(
            f"Cảnh báo bảo mật: Bỏ qua tệp ngoài phạm vi an toàn: {file_path}"
        )
        return False

    if is_self_or_ancestor_of_self(file_path):
        result.preserved_paths.append(str(file_path))
        return False

    try:
        file_path.unlink()
        if os.path.lexists(str(file_path)):
            result.errors.append(f"Tệp vẫn tồn tại sau thao tác xóa (có thể đang bị khóa): {file_path.name}")
            return False
        result.removed_paths.append(str(file_path))
        return True
    except Exception as e:
        result.errors.append(f"Lỗi khi xóa tệp {file_path.name}: {e}")
        return False


def safe_clean_owned_directory(
    dir_path: Path,
    result: UninstallResult,
    allowed_roots: List[Path],
    preserve_names: Optional[Set[str]] = None,
) -> None:
    """
    Safely cleans a known tool-owned directory without blindly destroying unknown user files,
    active locks, or unresolved transaction recovery artifacts.
    """
    safe_d, reason_d = inspect_path_safety(dir_path)
    if not safe_d or is_reparse_or_symlink(dir_path):
        result.preserved_paths.append(str(dir_path))
        result.warnings.append(
            f"Cảnh báo bảo mật ({reason_d}): Phát hiện junction/symlink hoặc lỗi kiểm tra thư mục: {dir_path}. Không duyệt qua."
        )
        return

    if reason_d == "missing":
        return

    if not dir_path.is_dir():
        return

    for root in allowed_roots:
        try:
            dir_path.relative_to(root)
        except ValueError:
            continue
        reparse_chain = find_reparse_in_chain(dir_path, root, check_anchor_parent=True)
        if reparse_chain is not None:
            result.preserved_paths.append(str(dir_path))
            result.warnings.append(
                f"Cảnh báo bảo mật: Phát hiện junction/symlink tổ tiên ({reparse_chain}) cho {dir_path}. Không duyệt qua."
            )
            return

    if not UninstallEngine.is_within_scope(dir_path, allowed_roots):
        result.warnings.append(f"Cảnh báo bảo mật: Thư mục ngoài phạm vi an toàn: {dir_path}")
        return

    # If the directory is self or contains self, preserve it and only clean non-self children
    is_self_tree = is_self_or_ancestor_of_self(dir_path)
    if is_self_tree:
        result.preserved_paths.append(str(dir_path))

    try:
        children = list(dir_path.iterdir())
    except Exception as e:
        result.preserved_paths.append(str(dir_path))
        result.warnings.append(f"Không thể liệt kê thư mục {dir_path.name}: {e}. Bảo toàn an toàn.")
        return

    preserve_lower = {p.lower() for p in (preserve_names or set())}

    for child in children:
        if is_self_or_ancestor_of_self(child):
            result.preserved_paths.append(str(child))
            continue

        if child.name.lower() in preserve_lower:
            result.preserved_paths.append(str(child))
            continue

        safe_c, reason_c = inspect_path_safety(child)
        if not safe_c or is_reparse_or_symlink(child):
            result.preserved_paths.append(str(child))
            result.warnings.append(
                f"Cảnh báo bảo mật ({reason_c}): Bỏ qua junction/symlink hoặc tệp không an toàn: {child}."
            )
            continue

        if child.is_file():
            if is_known_tool_owned_file(child):
                safe_delete_file(child, result, allowed_roots)
            else:
                result.preserved_paths.append(str(child))
                if child.name.lower() not in {"update.lock", "journal.json", LEGACY_OWNERSHIP_FILENAME.lower()}:
                    result.warnings.append(
                        f"Phát hiện tệp không thuộc sở hữu công cụ: {child.name}. Bảo toàn an toàn."
                    )
        elif child.is_dir():
            child_name_lower = child.name.lower()
            if child_name_lower in KNOWN_NESTED_SUBDIRS:
                safe_clean_owned_directory(child, result, allowed_roots, preserve_names=preserve_names)
            else:
                # UNKNOWN OR PROTECTED SUBDIRECTORY (including unresolved transactions) -> PRESERVE WHOLE TREE!
                result.preserved_paths.append(str(child))
                result.warnings.append(
                    f"Phát hiện thư mục con không thuộc sở hữu công cụ trong {dir_path.name}: {child.name}. Bảo toàn toàn bộ cây thư mục."
                )

    # Only remove dir_path if empty and not self/ancestor
    try:
        if dir_path.exists() and not any(dir_path.iterdir()) and not is_self_tree:
            dir_path.rmdir()
            if not dir_path.exists():
                result.removed_paths.append(str(dir_path))
            else:
                result.warnings.append(f"Không thể xóa thư mục rỗng {dir_path.name}.")
        elif dir_path.exists() and not is_self_tree:
            result.preserved_paths.append(str(dir_path))
    except Exception as e:
        result.warnings.append(f"Lỗi khi xóa thư mục {dir_path.name}: {e}")


class UninstallEngine:
    """Core transactional uninstallation engine."""

    @staticmethod
    def is_within_scope(path: Path, allowed_roots: List[Path]) -> bool:
        """
        Validates that a path resides strictly within one of the allowed roots.
        Canonicalizes reparse points, symlinks, and junctions before checking.
        Prevents path traversal or destructive deletion of arbitrary system files.
        """
        try:
            resolved = path.resolve(strict=False)
            for root in allowed_roots:
                resolved_root = root.resolve(strict=False)
                try:
                    resolved.relative_to(resolved_root)
                    return True
                except ValueError:
                    continue
            return False
        except Exception:
            return False

    @classmethod
    def preflight_check(
        cls,
        install_dir: Path,
        bin_dir: Path,
        skill_dir: Path,
    ) -> Tuple[bool, Optional[UninstallStatus], List[str], List[str]]:
        """
        Executes preflight verification before any mutation:
        1. Checks if disk-investigator.exe or legacy disk_investigator.exe is running (fail-closed).
        2. Validates manifest paths against allowed directory scopes.
        Returns:
            (can_proceed: bool, status_override: Optional[UninstallStatus], errors: List[str], warnings: List[str])
        """
        errors: List[str] = []
        warnings: List[str] = []

        # 1. Process Check (FAIL-CLOSED across new and legacy executables)
        # UNINSTALL-FINAL-08, 09, 10
        proc_name, state = check_process_states(PROCESS_GUARD_EXE_NAMES, check_fn=check_process_state)
        if state == ProcessState.RUNNING:
            errors.append(
                f"Tiến trình '{proc_name}' đang hoạt động trên hệ thống.\n"
                "Vui lòng đóng tất cả phiên làm việc trước khi thực hiện gỡ cài đặt."
            )
            return False, UninstallStatus.BLOCKED, errors, warnings

        if state == ProcessState.UNKNOWN:
            errors.append(
                f"Không thể xác định trạng thái tiến trình '{proc_name}' (Trạng thái: UNKNOWN).\n"
                "Quy trình gỡ cài đặt bị chặn theo nguyên tắc Fail-Closed để bảo vệ an toàn hệ thống."
            )
            return False, UninstallStatus.BLOCKED, errors, warnings

        # 1b. Target directory reparse/junction/metadata-error guard (Fail-Closed across full lexical chains)
        for critical_dir in (install_dir, bin_dir, install_dir / "updates", install_dir / "lifecycle"):
            reparse_crit = find_reparse_in_chain(
                critical_dir,
                anchor=critical_dir.parent,
                check_anchor_parent=True,
            )
            if reparse_crit is not None:
                errors.append(
                    f"Đường dẫn hệ thống '{reparse_crit}' là junction/symlink hoặc lỗi kiểm tra an toàn (Fail-Closed)."
                )
                return False, UninstallStatus.BLOCKED, errors, warnings

        # 1c. Unified lifecycle lock check (Fail-Closed against active/unknown/malformed foreign locks)
        lock_file = install_dir / "updates" / "update.lock"
        lock_status, lock_data, lock_err = inspect_lock_file(lock_file)
        if lock_status in ("unsafe", "malformed"):
            errors.append(
                lock_err
                or f"Phát hiện khóa vòng đời không hợp lệ/không an toàn tại '{lock_file.name}' (Fail-Closed)."
            )
            return False, UninstallStatus.BLOCKED, errors, warnings
        if lock_status == "valid" and lock_data is not None:
            owner_pid = lock_data.get("owner_pid")
            if not isinstance(owner_pid, int) or owner_pid <= 0:
                errors.append(
                    f"Khóa vòng đời '{lock_file.name}' không chứa owner_pid hợp lệ (Fail-Closed)."
                )
                return False, UninstallStatus.BLOCKED, errors, warnings
            pid_state = default_pid_liveness(owner_pid)
            if pid_state in ("RUNNING", "UNKNOWN"):
                errors.append(
                    f"Tiến trình cài đặt/cập nhật khác đang giữ khóa vòng đời (PID {owner_pid}, {pid_state}). "
                    "Bỏ qua gỡ cài đặt để tránh xung đột dữ liệu (Fail-Closed)."
                )
                return False, UninstallStatus.BLOCKED, errors, warnings

        reparse_skill_hit = find_reparse_in_chain(skill_dir, skill_dir.parent, check_anchor_parent=True)
        if reparse_skill_hit is not None:
            warnings.append(
                f"Cảnh báo bảo mật: Phát hiện junction/symlink hoặc tổ tiên không an toàn ở đường dẫn skill ({reparse_skill_hit}). "
                "Bỏ qua việc xóa thư mục skill để bảo toàn đích ngoài."
            )

        # 2. Manifest Path Scope Validation (UNINSTALL-FINAL-06, 07)
        manifest_file = install_dir / "install_manifest.json"
        safe_mf, reason_mf = inspect_path_safety(manifest_file)
        if not safe_mf:
            warnings.append(
                f"Cảnh báo bảo mật: 'install_manifest.json' không an toàn ({reason_mf}). "
                "Chuyển sang cơ chế gỡ cài đặt an toàn dự phòng (Fail-Closed)."
            )
        elif reason_mf != "missing":
            manifest = load_manifest(install_dir)
            if manifest is None:
                warnings.append(
                    "Bản ghi 'install_manifest.json' bị hỏng hoặc sai định dạng. "
                    "Chuyển sang cơ chế gỡ cài đặt an toàn dự phòng (Conservative Fallback)."
                )
            else:
                allowed_roots = build_lifecycle_trusted_roots(install_dir, skill_dir, prev_manifest=manifest)
                allowed_resolved = [r.resolve(strict=False) for r in allowed_roots]
                path_keys = ["bin_file", "docs_file", "skill_file", "skill_backup"]
                for k in path_keys:
                    p_str = manifest.get(k)
                    if p_str:
                        p_val = Path(str(p_str))
                        if not cls.is_within_scope(p_val, allowed_resolved):
                            warnings.append(
                                f"Cảnh báo bảo mật: Bản ghi manifest chứa đường dẫn ngoài phạm vi cho phép: {p_str}. "
                                f"Đường dẫn này sẽ bị loại trừ và không bao giờ bị xóa."
                            )
                sec_map = manifest.get("secondary_skills")
                if isinstance(sec_map, dict):
                    for agent_key, sec_rec in sec_map.items():
                        if not isinstance(sec_rec, dict):
                            continue
                        for k in ("skill_dir", "skill_file", "skill_backup"):
                            p_str = sec_rec.get(k)
                            if p_str:
                                p_val = Path(str(p_str))
                                if not cls.is_within_scope(p_val, allowed_resolved):
                                    warnings.append(
                                        f"Cảnh báo bảo mật: Bản ghi secondary skill '{agent_key}' chứa đường dẫn ngoài phạm vi: {p_str}."
                                    )

        return True, None, errors, warnings

    @classmethod
    def _remove_verified_skill_directory(
        cls,
        *,
        target_skill_dir: Path,
        manifest_record: Optional[Dict[str, Any]],
        allowed_roots: List[Path],
        result: UninstallResult,
        silent: bool,
        agent_label: str,
        allow_resource_default_fallback: bool,
        track_skill_removed_flag: bool,
    ) -> None:
        """
        Safely deletes unmodified managed skill files inside `target_skill_dir` using strict
        SHA-256 verification while preserving customized files, unknown notes, and `.user-backup-*`.
        """
        skill_ref_dir = target_skill_dir / "references"
        target_skill = target_skill_dir / "SKILL.md"
        skill_reparse_hit = find_reparse_in_chain(
            target_skill_dir, target_skill_dir.parent, check_anchor_parent=True
        )

        is_skill_manifest_valid, verified_skill_hashes, skill_manifest_warn = validate_skill_manifest_record(
            manifest_record,
            target_skill_dir,
            CANONICAL_SKILL_MANAGED_REL_FILES,
            require_legacy_2x=False,
        )
        if manifest_record is not None and not is_skill_manifest_valid and skill_manifest_warn:
            result.warnings.append(skill_manifest_warn)

        if skill_reparse_hit is not None:
            if os.path.lexists(str(target_skill_dir)):
                result.preserved_paths.append(str(target_skill_dir))
                result.warnings.append(
                    f"Cảnh báo bảo mật: Phát hiện junction/symlink tại skill {agent_label} ({skill_reparse_hit}). Bảo toàn an toàn."
                )
            return

        # Guard SKILL.md
        safe_sk, reason_sk = inspect_path_safety(target_skill)
        if not safe_sk or find_reparse_in_chain(target_skill, target_skill_dir, check_anchor_parent=True) is not None:
            if safe_sk is False or os.path.lexists(str(target_skill)):
                result.skill_preserved = True
                result.preserved_paths.append(str(target_skill))
        elif reason_sk != "missing" and cls.is_within_scope(target_skill, allowed_roots):
            curr_skill_hash = compute_sha256(target_skill).lower()
            recorded_hash = verified_skill_hashes.get("SKILL.md")
            if recorded_hash:
                if curr_skill_hash != recorded_hash:
                    result.skill_preserved = True
                    result.preserved_paths.append(str(target_skill))
                    if not silent:
                        print(f"[*] Phát hiện tùy chỉnh người dùng trong SKILL.md ({agent_label}). Giữ lại tệp để bảo toàn:")
                        print(f"    {target_skill}")
                else:
                    if safe_delete_file(target_skill, result, allowed_roots):
                        if track_skill_removed_flag:
                            result.skill_removed = True
                        if not silent:
                            print(f"[+] Đã gỡ bỏ Skill {agent_label}: {target_skill}")
            elif allow_resource_default_fallback:
                default_skill = get_resource_path("SKILL.md")
                if default_skill.exists() and curr_skill_hash == compute_sha256(default_skill).lower():
                    if safe_delete_file(target_skill, result, allowed_roots):
                        if track_skill_removed_flag:
                            result.skill_removed = True
                        if not silent:
                            print(f"[+] Đã gỡ bỏ Skill {agent_label} (theo default hash): {target_skill}")
                else:
                    result.skill_preserved = True
                    result.preserved_paths.append(str(target_skill))
                    if not silent:
                        print(f"[*] Bảo toàn SKILL.md không khớp xác minh ({agent_label}): {target_skill}")
            else:
                result.skill_preserved = True
                result.preserved_paths.append(str(target_skill))
                if not silent:
                    print(f"[*] Bảo toàn SKILL.md không khớp xác minh ({agent_label}): {target_skill}")

        # Guard references/README.md symmetrically (never blind-delete modified files!)
        target_skill_ref_docs = skill_ref_dir / "README.md"
        safe_rd, reason_rd = inspect_path_safety(target_skill_ref_docs)
        if not safe_rd or find_reparse_in_chain(target_skill_ref_docs, target_skill_dir, check_anchor_parent=True) is not None:
            result.preserved_paths.append(str(target_skill_ref_docs))
        elif reason_rd != "missing" and cls.is_within_scope(target_skill_ref_docs, allowed_roots):
            curr_ref_hash = compute_sha256(target_skill_ref_docs).lower()
            recorded_ref_hash = verified_skill_hashes.get("references/README.md")
            if recorded_ref_hash:
                if curr_ref_hash == recorded_ref_hash:
                    safe_delete_file(target_skill_ref_docs, result, allowed_roots)
                else:
                    result.skill_preserved = True
                    result.preserved_paths.append(str(target_skill_ref_docs))
            elif allow_resource_default_fallback:
                default_readme = get_resource_path("README.md")
                if default_readme.exists() and curr_ref_hash == compute_sha256(default_readme).lower():
                    safe_delete_file(target_skill_ref_docs, result, allowed_roots)
                else:
                    result.skill_preserved = True
                    result.preserved_paths.append(str(target_skill_ref_docs))
            else:
                result.skill_preserved = True
                result.preserved_paths.append(str(target_skill_ref_docs))

        # Check allowlisted portable skill bundle assets strictly via validated manifest hashes
        for rel_posix in SKILL_BUNDLE_REL_FILES:
            recorded_asset_hash = verified_skill_hashes.get(rel_posix)
            asset_path = target_skill_dir / Path(rel_posix)
            safe_a, reason_a = inspect_path_safety(asset_path)
            if reason_a == "missing" and safe_a:
                continue
            if (
                not safe_a
                or find_reparse_in_chain(asset_path, target_skill_dir, check_anchor_parent=True) is not None
                or not cls.is_within_scope(asset_path, allowed_roots)
                or is_user_backup_file(asset_path)
            ):
                result.preserved_paths.append(str(asset_path))
                continue
            if not recorded_asset_hash:
                result.preserved_paths.append(str(asset_path))
                continue
            try:
                curr_hash = compute_sha256(asset_path).lower()
            except Exception:
                result.preserved_paths.append(str(asset_path))
                continue
            if curr_hash == recorded_asset_hash:
                safe_delete_file(asset_path, result, allowed_roots)
            else:
                result.preserved_paths.append(str(asset_path))

        # Preserve any user backups (*.user-backup-*)
        if target_skill_dir.exists() and not is_reparse_or_symlink(target_skill_dir):
            for bk in target_skill_dir.rglob("*.user-backup-*"):
                if str(bk) not in result.preserved_paths:
                    result.preserved_paths.append(str(bk))

        # Safely remove skill folders ONLY IF empty (bottom-up)
        try:
            for sub in (
                target_skill_dir / "adapters" / "claude-code",
                target_skill_dir / "adapters",
                target_skill_dir / "agents",
                skill_ref_dir,
                target_skill_dir,
            ):
                safe_sub, reason_sub = inspect_path_safety(sub)
                if (
                    safe_sub
                    and reason_sub != "missing"
                    and find_reparse_in_chain(sub, target_skill_dir, check_anchor_parent=True) is None
                    and sub.is_dir()
                    and not any(sub.iterdir())
                ):
                    sub.rmdir()
                    result.removed_paths.append(str(sub))
        except Exception:
            pass

    @classmethod
    def execute(
        cls,
        purge_data: bool = False,
        silent: bool = False,
        install_dir_override: Optional[Path] = None,
        bin_dir_override: Optional[Path] = None,
        skill_dir_override: Optional[Path] = None,
    ) -> UninstallResult:
        """
        Executes complete uninstallation of Disk Investigator.
        """
        install_dir, bin_dir, skill_dir, skill_ref_dir = get_target_directories()
        if install_dir_override:
            install_dir = install_dir_override
        if bin_dir_override:
            bin_dir = bin_dir_override
        if skill_dir_override:
            skill_dir = skill_dir_override
            skill_ref_dir = skill_dir / "references"

        result = UninstallResult()

        if not silent:
            print("=======================================================")
            print(f"       GỠ CÀI ĐẶT {APP_DISPLAY_NAME}")
            print("=======================================================")
            print(f"Thư mục cài đặt:   {install_dir}")
            print(f"Xóa dữ liệu phụ:   {purge_data}")
            print("=======================================================\n")

        # Step 0: Preflight check
        can_proceed, status_override, pre_errors, pre_warnings = cls.preflight_check(
            install_dir=install_dir,
            bin_dir=bin_dir,
            skill_dir=skill_dir,
        )
        result.errors.extend(pre_errors)
        result.warnings.extend(pre_warnings)

        if not can_proceed:
            result.status = status_override or UninstallStatus.BLOCKED
            if not silent:
                for err in result.errors:
                    print(f"[ERROR] {err}")
            return result

        lock_file = install_dir / "updates" / "update.lock"
        had_install_dir = install_dir.exists()
        had_updates_dir = (install_dir / "updates").exists()

        lease, lock_err = acquire_lifecycle_lease(
            lock_file,
            phase="uninstall",
            pid_checker=default_pid_liveness,
            allow_stale_timeout_recovery=False,
            allow_malformed_stale_recovery=False,
        )
        if lease is None:
            result.errors.append(
                lock_err or "Không thể giành khóa vòng đời gỡ cài đặt (Fail-Closed)."
            )
            result.status = UninstallStatus.BLOCKED
            if not silent:
                for err in result.errors:
                    print(f"[ERROR] {err}")
            return result

        try:
            manifest_pre = load_manifest(install_dir)
            trusted_roots = build_lifecycle_trusted_roots(install_dir, skill_dir, prev_manifest=manifest_pre)
            prune_step0 = prune_finalized_transactions(install_dir, trusted_roots=trusted_roots)
            unresolved_txs = find_unresolved_transactions(install_dir, trusted_roots=trusted_roots)
            if prune_step0.get("root_dir_warning"):
                result.warnings.append(prune_step0["root_dir_warning"])
            if unresolved_txs:
                tx_summary = ", ".join(
                    f"{tx_p.name}({tx_d.get('phase', 'unknown')})" for tx_p, tx_d in unresolved_txs
                )
                err_msg = (
                    f"Phát hiện giao dịch cài đặt/cập nhật bị gián đoạn chưa hoàn tất [{tx_summary}]. "
                    "Từ chối gỡ cài đặt để bảo toàn nhật ký và bản sao lưu khôi phục (Fail-Closed); "
                    "vui lòng chạy 'disk-investigator-setup.exe --repair' trước."
                )
                result.errors.append(err_msg)
                result.status = UninstallStatus.BLOCKED
                if not silent:
                    print(f"[ERROR] {err_msg}")
                return result

            manifest_file = install_dir / "install_manifest.json"
            manifest_existed = os.path.lexists(str(manifest_file))
            manifest = load_manifest(install_dir)
            allowed_roots = [r.resolve(strict=False) for r in trusted_roots]

            # Resolve historical v2.x ownership evidence BEFORE install_manifest.json is removed in Step 3
            legacy_owner_manifest: Optional[Dict[str, Any]] = None
            if isinstance(manifest, dict):
                mf_ver = parse_semver_tuple(manifest.get("version"))
                if mf_ver is not None and mf_ver[0] < 3 and manifest.get("app_name") == APP_NAME:
                    legacy_owner_manifest = manifest
            if legacy_owner_manifest is None:
                legacy_owner_manifest = load_legacy_ownership_snapshot(install_dir)

            # Step 1: Remove bin from User PATH
            if not silent:
                print("[1/4] Gỡ bỏ thư mục bin khỏi biến môi trường User PATH...")
            path_ok = remove_bin_from_user_path(bin_dir)
            result.path_removed = path_ok
            if not path_ok and sys.platform == "win32":
                result.errors.append("Không thể gỡ bỏ thư mục bin khỏi Registry User PATH.")

            # Step 2: Handle Antigravity + Codex + Claude Code Skills (Ownership-Verified)
            if not silent:
                print("[2/4] Kiểm tra và gỡ bỏ AI Agent Skills (Antigravity, Codex, Claude)...")
            cls._remove_verified_skill_directory(
                target_skill_dir=skill_dir,
                manifest_record=manifest,
                allowed_roots=allowed_roots,
                result=result,
                silent=silent,
                agent_label="Antigravity",
                allow_resource_default_fallback=True,
                track_skill_removed_flag=True,
            )

            canonical_sec_dirs = get_secondary_agent_skill_dirs(skill_dir, include_absent=True)
            sec_manifest_map = (
                manifest.get("secondary_skills")
                if isinstance(manifest, dict) and isinstance(manifest.get("secondary_skills"), dict)
                else {}
            )
            for agent_key, agent_label, _dotdir, _bundle_rels in SECONDARY_AGENT_DEFS:
                sec_dir = canonical_sec_dirs.get(agent_key)
                if sec_dir is None:
                    continue
                if not os.path.lexists(str(sec_dir)):
                    continue
                sec_rec = sec_manifest_map.get(agent_key)
                cls._remove_verified_skill_directory(
                    target_skill_dir=sec_dir,
                    manifest_record=(sec_rec if isinstance(sec_rec, dict) else None),
                    allowed_roots=allowed_roots,
                    result=result,
                    silent=silent,
                    agent_label=agent_label,
                    allow_resource_default_fallback=False,
                    track_skill_removed_flag=False,
                )

            # Also safely clean up leftover legacy v2.x 'disk-cleanup' skill assets (Fail-Closed)
            legacy_skill_dir = get_legacy_skill_dir(skill_dir)
            if legacy_skill_dir is not None:
                legacy_skill_res = cleanup_legacy_skill_directory(
                    legacy_skill_dir=legacy_skill_dir,
                    prev_manifest=legacy_owner_manifest if legacy_owner_manifest is not None else manifest,
                    manifest_existed=bool(manifest_existed or legacy_owner_manifest is not None),
                )
                result.removed_paths.extend(legacy_skill_res["removed"])
                result.preserved_paths.extend(legacy_skill_res["preserved"])
                result.warnings.extend(legacy_skill_res["warnings"])

            # Step 3: Remove binary and core files (verified ownership for legacy EXE!)
            if not silent:
                print("[3/4] Xóa tệp nhị phân và tài nguyên...")

            target_primary = bin_dir / PRIMARY_EXE_NAME
            safe_p, reason_p = inspect_path_safety(target_primary)
            if not safe_p or (reason_p != "missing" and target_primary.exists()):
                bin_deleted = safe_delete_file(target_primary, result, allowed_roots)
                if bin_deleted:
                    result.binary_removed = True
                    if not silent:
                        print(f"[+] Đã xóa: {target_primary.name}")
                else:
                    result.errors.append(f"Không thể xóa tệp executable: {target_primary.name}")

            # Clean --onedir _internal runtime directory using strict manifest SHA-256 verification
            target_internal = bin_dir / RUNTIME_INTERNAL_DIR_NAME
            safe_int, reason_int = inspect_path_safety(target_internal)
            if not safe_int or find_reparse_in_chain(target_internal, bin_dir, check_anchor_parent=True) is not None:
                if os.path.lexists(str(target_internal)):
                    result.preserved_paths.append(str(target_internal))
                    result.warnings.append(
                        f"Cảnh báo bảo mật: Phát hiện junction/symlink hoặc lỗi kiểm tra tại '{target_internal.name}' ({reason_int}). Bảo toàn an toàn."
                    )
            elif reason_int != "missing" and target_internal.is_dir() and cls.is_within_scope(target_internal, allowed_roots):
                verified_runtime_hashes: Dict[str, str] = {}
                raw_rt_map = manifest.get("bin_runtime_files") if isinstance(manifest, dict) else None
                if (
                    isinstance(manifest, dict)
                    and manifest.get("app_name") == APP_NAME
                    and isinstance(raw_rt_map, dict)
                ):
                    for raw_rel, raw_sha in raw_rt_map.items():
                        if (
                            isinstance(raw_rel, str)
                            and "\\" not in raw_rel
                            and ":" not in raw_rel
                            and ".." not in Path(raw_rel).parts
                            and raw_rel.startswith(f"{RUNTIME_INTERNAL_DIR_NAME}/")
                            and is_valid_sha256_hex(raw_sha)
                        ):
                            verified_runtime_hashes[raw_rel] = str(raw_sha).strip().lower()

                dirs_for_cleanup: List[Path] = []
                walk_stack: List[Path] = [target_internal]
                while walk_stack:
                    cur_dir = walk_stack.pop()
                    if is_reparse_or_symlink(cur_dir):
                        result.preserved_paths.append(str(cur_dir))
                        continue
                    dirs_for_cleanup.append(cur_dir)
                    try:
                        entries = sorted(cur_dir.iterdir(), key=lambda p: p.name)
                    except Exception:
                        result.preserved_paths.append(str(cur_dir))
                        continue
                    for child in entries:
                        safe_ch, reason_ch = inspect_path_safety(child)
                        if not safe_ch or is_reparse_or_symlink(child) or not cls.is_within_scope(child, allowed_roots):
                            result.preserved_paths.append(str(child))
                            continue
                        if child.is_dir():
                            walk_stack.append(child)
                        elif child.is_file():
                            rel_under_bin = f"{RUNTIME_INTERNAL_DIR_NAME}/{child.relative_to(target_internal).as_posix()}"
                            expected_rt_sha = verified_runtime_hashes.get(rel_under_bin)
                            if not expected_rt_sha:
                                result.preserved_paths.append(str(child))
                                result.warnings.append(
                                    f"Bảo toàn tệp chưa xác minh trong {RUNTIME_INTERNAL_DIR_NAME}: {rel_under_bin}"
                                )
                                continue
                            try:
                                actual_rt_sha = compute_sha256(child).lower()
                            except Exception:
                                result.preserved_paths.append(str(child))
                                continue
                            if actual_rt_sha == expected_rt_sha:
                                safe_delete_file(child, result, allowed_roots)
                            else:
                                result.preserved_paths.append(str(child))
                                result.warnings.append(
                                    f"Bảo toàn tệp runtime bị thay đổi: {rel_under_bin}"
                                )

                for empty_d in reversed(dirs_for_cleanup):
                    try:
                        if (
                            os.path.lexists(str(empty_d))
                            and not is_reparse_or_symlink(empty_d)
                            and empty_d.is_dir()
                            and not any(empty_d.iterdir())
                        ):
                            empty_d.rmdir()
                            result.removed_paths.append(str(empty_d))
                    except Exception:
                        pass

            target_legacy = bin_dir / LEGACY_EXE_NAME
            safe_l, reason_l = inspect_path_safety(target_legacy)
            if not safe_l:
                result.preserved_paths.append(str(target_legacy))
                result.warnings.append(
                    f"Bảo toàn tệp '{LEGACY_EXE_NAME}' vì lỗi kiểm tra an toàn ({reason_l}) (Fail-Closed)."
                )
            elif reason_l != "missing":
                legacy_ok, legacy_warn = verify_legacy_binary_ownership(
                    target_legacy,
                    legacy_owner_manifest,
                    bin_dir,
                )
                if legacy_ok:
                    if safe_delete_file(target_legacy, result, allowed_roots):
                        result.binary_removed = True
                        if not silent:
                            print(f"[+] Đã xóa binary cũ đã xác minh: {target_legacy.name}")
                    else:
                        result.errors.append(f"Không thể xóa tệp executable cũ: {target_legacy.name}")
                else:
                    result.preserved_paths.append(str(target_legacy))
                    if legacy_warn:
                        result.warnings.append(legacy_warn)

            docs_file = install_dir / "README.md"
            if os.path.lexists(str(docs_file)):
                safe_delete_file(docs_file, result, allowed_roots)

            uninst_cmd = install_dir / "uninstall.cmd"
            if os.path.lexists(str(uninst_cmd)):
                safe_delete_file(uninst_cmd, result, allowed_roots)

            if os.path.lexists(str(manifest_file)):
                safe_delete_file(manifest_file, result, allowed_roots)

            # Decide whether legacy_ownership.json can now be retired cleanly
            legacy_bin_remains = not inspect_path_safety(target_legacy)[0] or os.path.lexists(str(target_legacy))
            legacy_skill_remains = bool(
                legacy_skill_dir is not None
                and (not inspect_path_safety(legacy_skill_dir)[0] or os.path.lexists(str(legacy_skill_dir)))
            )
            if not legacy_bin_remains and not legacy_skill_remains:
                clear_legacy_ownership_snapshot(install_dir)

            # Lifecycle directory: UNINSTALL-FINAL-11 (never delete self, unresolved txs, or needed legacy snapshot)
            lifecycle_dir = install_dir / "lifecycle"
            if lifecycle_dir.exists() and cls.is_within_scope(lifecycle_dir, allowed_roots):
                preserve_lc: Set[str] = {"transactions"}
                if legacy_bin_remains or legacy_skill_remains:
                    preserve_lc.add(LEGACY_OWNERSHIP_FILENAME.lower())
                safe_clean_owned_directory(lifecycle_dir, result, allowed_roots, preserve_names=preserve_lc)

            # Step 4: Handle Data & Cleanup
            if not silent:
                print("[4/4] Dọn dẹp thư mục cài đặt...")

            if purge_data:
                result.runtime_data_removed = True
                prune_late = prune_finalized_transactions(install_dir, trusted_roots=trusted_roots)
                unresolved_txs = find_unresolved_transactions(install_dir, trusted_roots=trusted_roots)
                if prune_late.get("root_dir_warning"):
                    result.warnings.append(prune_late["root_dir_warning"])
                if unresolved_txs:
                    tx_late_summary = ", ".join(
                        f"{tx_p.name}({tx_d.get('phase', 'unknown')})" for tx_p, tx_d in unresolved_txs
                    )
                    err_late = (
                        f"Phát hiện giao dịch cài đặt/cập nhật chưa hoàn tất ở bước dọn dữ liệu [{tx_late_summary}]. "
                        "Bảo toàn thư mục transactions để tránh mất trạng thái khôi phục (Fail-Closed)."
                    )
                    result.errors.append(err_late)
                    result.warnings.append(err_late)
                    if not silent:
                        print(f"[ERROR] {err_late}")
                if install_dir.exists() and cls.is_within_scope(install_dir, allowed_roots):
                    for item in list(install_dir.iterdir()):
                        item_name_lower = item.name.lower()
                        safe_it, reason_it = inspect_path_safety(item)
                        if not safe_it or is_reparse_or_symlink(item):
                            result.preserved_paths.append(str(item))
                            result.warnings.append(
                                f"Cảnh báo bảo mật ({reason_it}): Bảo toàn junction/symlink/lỗi truy cập '{item.name}'."
                            )
                            continue
                        if item.is_dir():
                            if item_name_lower == "lifecycle" and (
                                unresolved_txs or os.path.lexists(str(item / "transactions"))
                            ):
                                safe_clean_owned_directory(
                                    item,
                                    result,
                                    allowed_roots,
                                    preserve_names={"transactions"},
                                )
                            elif item_name_lower in KNOWN_OWNED_SUBDIRS:
                                # Preserve our own active update.lock and persistent lifecycle.guard until release
                                preserve_sub: Optional[Set[str]] = None
                                if item_name_lower == "updates":
                                    preserve_sub = {"update.lock", "lifecycle.guard"}
                                safe_clean_owned_directory(item, result, allowed_roots, preserve_names=preserve_sub)
                            else:
                                result.preserved_paths.append(str(item))
                                result.warnings.append(
                                    f"Phát hiện thư mục không thuộc sở hữu công cụ: {item.name}. Bảo toàn an toàn."
                                )
                        elif item.is_file():
                            if is_known_tool_owned_file(item):
                                safe_delete_file(item, result, allowed_roots)
                            else:
                                result.preserved_paths.append(str(item))
                                result.warnings.append(
                                    f"Phát hiện tệp không thuộc sở hữu công cụ: {item.name}. Bảo toàn an toàn."
                                )

                    # Release ONLY our own lock before attempting final empty updates/install_dir removal
                    release_lifecycle_lease(lease)
                    try:
                        updates_dir = install_dir / "updates"
                        if not unresolved_txs:
                            try_cleanup_lifecycle_guard(updates_dir, trusted_root=install_dir)
                        if (
                            os.path.lexists(str(updates_dir))
                            and not is_reparse_or_symlink(updates_dir)
                            and updates_dir.is_dir()
                            and not any(updates_dir.iterdir())
                            and not is_self_or_ancestor_of_self(updates_dir)
                        ):
                            updates_dir.rmdir()
                            result.removed_paths.append(str(updates_dir))
                    except Exception:
                        pass

                    # Remove install_dir only if completely empty and not self-tree
                    try:
                        if (
                            install_dir.exists()
                            and not is_reparse_or_symlink(install_dir)
                            and not any(install_dir.iterdir())
                            and not is_self_or_ancestor_of_self(install_dir)
                        ):
                            install_dir.rmdir()
                            result.removed_paths.append(str(install_dir))
                        elif install_dir.exists():
                            result.preserved_paths.append(str(install_dir))
                    except Exception:
                        pass
            else:
                # Release own lock before checking empty bin_dir / transient dirs
                release_lifecycle_lease(lease)
                try:
                    updates_dir = install_dir / "updates"
                    if not had_updates_dir:
                        try_cleanup_lifecycle_guard(updates_dir, trusted_root=install_dir)
                    if (
                        not had_updates_dir
                        and os.path.lexists(str(updates_dir))
                        and not is_reparse_or_symlink(updates_dir)
                        and updates_dir.is_dir()
                        and not any(updates_dir.iterdir())
                    ):
                        updates_dir.rmdir()
                except Exception:
                    pass
                try:
                    if (
                        not had_install_dir
                        and os.path.lexists(str(install_dir))
                        and not is_reparse_or_symlink(install_dir)
                        and install_dir.is_dir()
                        and not any(install_dir.iterdir())
                        and not is_self_or_ancestor_of_self(install_dir)
                    ):
                        install_dir.rmdir()
                except Exception:
                    pass
                try:
                    if bin_dir.exists() and not any(bin_dir.iterdir()) and not is_self_or_ancestor_of_self(bin_dir):
                        bin_dir.rmdir()
                        result.removed_paths.append(str(bin_dir))
                except Exception:
                    pass
                if install_dir.exists():
                    result.preserved_paths.append(str(install_dir))
                    if not silent:
                        print(f"[*] Đã hoàn tất gỡ cài đặt. Dữ liệu báo cáo/cache được giữ lại tại: {install_dir}")
        finally:
            release_lifecycle_lease(lease)
            if not purge_data or result.status == UninstallStatus.BLOCKED:
                try:
                    updates_dir = install_dir / "updates"
                    if not had_updates_dir:
                        try_cleanup_lifecycle_guard(updates_dir, trusted_root=install_dir)
                    if (
                        not had_updates_dir
                        and os.path.lexists(str(updates_dir))
                        and not is_reparse_or_symlink(updates_dir)
                        and updates_dir.is_dir()
                        and not any(updates_dir.iterdir())
                    ):
                        updates_dir.rmdir()
                    if (
                        not had_install_dir
                        and os.path.lexists(str(install_dir))
                        and not is_reparse_or_symlink(install_dir)
                        and install_dir.is_dir()
                        and not any(install_dir.iterdir())
                        and not is_self_or_ancestor_of_self(install_dir)
                    ):
                        install_dir.rmdir()
                except Exception:
                    pass

        # Final Status Resolution (UNINSTALL-FINAL-13: ZERO FALSE SUCCESS)
        if result.errors:
            if result.binary_removed or result.path_removed:
                result.status = UninstallStatus.PARTIAL
            else:
                result.status = UninstallStatus.FAILED
        else:
            result.status = UninstallStatus.SUCCESS

        if not silent:
            if result.status == UninstallStatus.SUCCESS:
                print("\n[+] Gỡ cài đặt hoàn tất thành công.\n")
            elif result.status == UninstallStatus.PARTIAL:
                print("\n[!] Gỡ cài đặt hoàn tất một phần (có một số cảnh báo/lỗi không nghiêm trọng).\n")
            else:
                print("\n[ERROR] Quá trình gỡ cài đặt thất bại.\n")

        return result
