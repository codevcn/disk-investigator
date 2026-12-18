#!/usr/bin/env python3
"""
installer.py - 1-Click All-in-One Installer & Environment Setup Engine
for Disk Investigator (https://github.com/codevcn/disk-investigator).

Delivers a single-file, zero-dependency setup executable (disk-investigator-setup.exe)
that completely sets up a Windows 11 machine for both human users and AI Agents:
1. Transactionally deploys the standalone binary (disk-investigator.exe) into
   %LOCALAPPDATA%\\DiskInvestigator\\bin\\
2. Safely configures the current user's PATH via Windows Registry (HKCU\\Environment)
   using winreg and broadcasts WM_SETTINGCHANGE (never uses setx to avoid truncation bugs).
3. Safely installs the Antigravity AI Agent Skill:
   %USERPROFILE%\\.gemini\\config\\skills\\disk-investigator\\SKILL.md
   (with smart backup if user customized the skill file) and safely cleans up
   unmodified legacy v2.x 'disk_investigator.exe' / 'disk-cleanup' artifacts.
4. Deploys reference manuals and documentation for deep AI agent context.
5. Writes an install_manifest.json with cryptographic SHA-256 digests.
6. Generates an atomic uninstaller (uninstall.cmd and --uninstall CLI flag).
"""

from __future__ import annotations

import argparse
import contextlib
import ctypes
from ctypes import wintypes
import datetime
import enum
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple


class _NullStream:
    """Safe no-op text stream fallback when running under --noconsole with None stdio."""

    encoding = "utf-8"

    def write(self, msg: str) -> int:
        return len(msg) if msg else 0

    def writelines(self, lines: Any) -> None:
        pass

    def flush(self) -> None:
        pass

    def isatty(self) -> bool:
        return False


def _is_missing_or_null_stream(stream: Any) -> bool:
    return stream is None or isinstance(stream, _NullStream)


def configure_safe_stdio(attach_parent_console: bool = False) -> None:
    """
    Ensures sys.stdout / sys.stderr are safe under Windows GUI subsystem (--noconsole).
    - Never crashes if sys.stdout or sys.stderr is None.
    - When running CLI flags from an interactive terminal without pipes, optionally
      attaches to parent console so --version / --help print cleanly.
    - Falls back to _NullStream when no console/pipe is attached.
    """
    if sys.platform == "win32" and attach_parent_console:
        if _is_missing_or_null_stream(sys.stdout) or _is_missing_or_null_stream(sys.stderr):
            try:
                ATTACH_PARENT_PROCESS = 0xFFFFFFFF
                if ctypes.windll.kernel32.AttachConsole(ATTACH_PARENT_PROCESS):
                    if _is_missing_or_null_stream(sys.stdout):
                        sys.stdout = open("CONOUT$", "w", encoding="utf-8", errors="replace")
                    if _is_missing_or_null_stream(sys.stderr):
                        sys.stderr = open("CONOUT$", "w", encoding="utf-8", errors="replace")
                    if sys.stdin is None:
                        sys.stdin = open("CONIN$", "r", encoding="utf-8", errors="replace")
            except Exception:
                pass

    for stream_name in ("stdout", "stderr"):
        stream = getattr(sys, stream_name, None)
        if stream is None:
            setattr(sys, stream_name, _NullStream())
        elif hasattr(stream, "reconfigure") and sys.platform == "win32":
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _safe_print(msg: str = "") -> None:
    """Prints safely even when stdout is None or detached under --noconsole."""
    if sys.stdout is None:
        return
    try:
        print(msg)
    except Exception:
        pass


# Guard stdout/stderr early at module import so --noconsole double-clicks never crash
configure_safe_stdio(attach_parent_console=False)

CURRENT_DIR = Path(__file__).resolve().parent
if str(CURRENT_DIR) not in sys.path:
    sys.path.insert(0, str(CURRENT_DIR))

from disk_investigator.lifecycle import (
    APP_NAME,
    APP_DISPLAY_NAME,
    GITHUB_REPO,
    LEGACY_EXE_NAME,
    PRIMARY_EXE_NAME,
    PROCESS_GUARD_EXE_NAMES,
    RELEASE_ASSETS,
    RUNTIME_BUNDLE_ARCHIVE_NAME,
    RUNTIME_INTERNAL_DIR_NAME,
    SECONDARY_AGENT_DEFS,
    SKILL_FOLDER_NAME,
    KNOWN_OWNED_FILES,
    KNOWN_OWNED_SUBDIRS,
    TERMINAL_TX_PHASES,
    TX_PRE_MUTATION_PHASES,
    TX_RECOVERABLE_FORWARD_PHASES,
    TX_RECOVERABLE_ROLLBACK_PHASES,
    LifecycleLease,
    ProcessState,
    TransactionJournal,
    UninstallEngine,
    UninstallResult,
    UninstallStatus,
    acquire_lifecycle_lease,
    acquire_os_lease_guard,
    adopt_handoff_lease,
    allocate_unique_backup_path,
    atomic_copy_replace,
    atomic_write_text,
    build_claude_code_standalone_skill_md,
    build_deterministic_dir_zip,
    build_lifecycle_trusted_roots,
    check_process_state,
    check_process_states,
    clear_legacy_ownership_snapshot,
    collect_safe_tree_hashes,
    compute_dir_archive_sha256,
    compute_sha256,
    deploy_canonical_skill_package,
    extract_verified_dir_zip,
    find_unresolved_transactions,
    get_app_version,
    get_legacy_skill_dir,
    get_resource_path,
    get_secondary_agent_skill_dirs,
    get_target_directories,
    inspect_lock_file,
    inspect_path_safety,
    is_user_backup_file,
    load_legacy_ownership_snapshot,
    load_manifest,
    parse_semver_tuple,
    prune_finalized_transactions,
    recover_interrupted_transaction,
    release_lifecycle_lease,
    save_legacy_ownership_snapshot,
    serialize_manifest_text,
    stage_runtime_zip_exe_and_digest,
    strict_release_update_lock,
    swap_staged_directory,
    validate_safe_mutation_path,
    verify_legacy_binary_ownership,
    write_manifest,
)
import disk_investigator.lifecycle.common as common_lifecycle
from disk_investigator.lifecycle.uninstall_core import (
    cleanup_legacy_skill_directory,
    find_reparse_in_chain,
    is_reparse_or_symlink,
)


def broadcast_environment_change() -> None:
    """Broadcasts WM_SETTINGCHANGE message."""
    common_lifecycle.broadcast_environment_change()


def add_bin_to_user_path(bin_dir: Path) -> Tuple[bool, bool]:
    """Safely adds bin_dir to HKCU\\Environment\\Path using winreg."""
    return common_lifecycle.add_bin_to_user_path(
        bin_dir, broadcast_fn=broadcast_environment_change
    )


def remove_bin_from_user_path(bin_dir: Path) -> bool:
    """Safely removes bin_dir from HKCU\\Environment\\Path using winreg."""
    return common_lifecycle.remove_bin_from_user_path(
        bin_dir, broadcast_fn=broadcast_environment_change
    )


def get_installer_version() -> str:
    """Returns application version."""
    return get_app_version()


class PidWaitState(str, enum.Enum):
    EXITED = "exited"
    RUNNING = "running"
    UNKNOWN = "unknown"


def check_pid_state(pid: int) -> PidWaitState:
    """
    Checks if a PID is alive, exited, or in an unknown/inaccessible state.
    Returns PidWaitState.EXITED, RUNNING, or UNKNOWN (Fail-Closed).
    """
    if pid <= 0:
        return PidWaitState.EXITED

    if sys.platform == "win32":
        SYNCHRONIZE = 0x00100000
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        handle = ctypes.windll.kernel32.OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            err = ctypes.GetLastError()
            # ERROR_INVALID_PARAMETER (87): PID does not exist -> EXITED
            if err == 87:
                return PidWaitState.EXITED
            # If Access Denied (5) or any other API error, fail-closed -> UNKNOWN
            return PidWaitState.UNKNOWN
        try:
            exit_code = wintypes.DWORD()
            if ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                STILL_ACTIVE = 259
                if exit_code.value != STILL_ACTIVE:
                    return PidWaitState.EXITED
                return PidWaitState.RUNNING
            return PidWaitState.UNKNOWN
        finally:
            ctypes.windll.kernel32.CloseHandle(handle)
    else:
        try:
            os.kill(pid, 0)
            return PidWaitState.RUNNING
        except ProcessLookupError:
            return PidWaitState.EXITED
        except (PermissionError, OSError):
            return PidWaitState.UNKNOWN


def wait_for_pid_to_exit(pid: int, timeout_seconds: float = 30.0) -> PidWaitState:
    """
    Waits for process with PID to exit without force-killing.
    Returns PidWaitState.EXITED if process exited cleanly,
    PidWaitState.RUNNING if timed out,
    or PidWaitState.UNKNOWN if status cannot be safely determined (Fail-Closed).
    """
    if pid <= 0:
        return PidWaitState.EXITED

    deadline = time.time() + timeout_seconds
    while time.time() < deadline:
        state = check_pid_state(pid)
        if state == PidWaitState.EXITED:
            return PidWaitState.EXITED
        if state == PidWaitState.UNKNOWN:
            return PidWaitState.UNKNOWN
        time.sleep(0.2)

    return PidWaitState.RUNNING


def release_update_lock(
    expected_update_id: Optional[str] = None,
    expected_owner_pid: Optional[int] = None,
    lock_file: Optional[Path] = None,
) -> bool:
    """Releases updates/update.lock strictly ONLY if ownership matches expected update transaction."""
    target_lock = lock_file
    if target_lock is None:
        local_app_data = os.environ.get("LOCALAPPDATA")
        if local_app_data:
            target_lock = Path(local_app_data) / APP_NAME / "updates" / "update.lock"
    return strict_release_update_lock(
        target_lock,
        expected_update_id=expected_update_id,
        expected_owner_pid=expected_owner_pid,
        allow_parent_pid=True,
    )


def write_update_receipt(
    receipt_path: Optional[Path],
    status: str,
    from_ver: str,
    to_ver: str,
    exit_code: int,
    error_msg: Optional[str] = None,
    rollback: bool = False,
    warning_messages: Optional[List[str]] = None,
    rollback_succeeded: Optional[bool] = None,
    migration_status: Optional[str] = None,
    preserved_recovery_files: Optional[List[Dict[str, str]]] = None,
    cleanup_complete: Optional[bool] = None,
    cleanup_pending: Optional[bool] = None,
    remaining_cleanup_files: Optional[List[str]] = None,
) -> None:
    """Writes update receipt atomically with safe path validation."""
    receipt_data: Dict[str, Any] = {
        "schema_version": 1,
        "status": status,
        "from_version": from_ver,
        "to_version": to_ver,
        "completed_at": datetime.datetime.now().astimezone().isoformat(),
        "installer_exit_code": exit_code,
        "error_message": error_msg,
        "rollback_attempted": rollback,
    }
    if rollback_succeeded is not None:
        receipt_data["rollback_succeeded"] = rollback_succeeded
    if migration_status is not None:
        receipt_data["migration_status"] = migration_status
    if preserved_recovery_files:
        receipt_data["preserved_recovery_files"] = list(preserved_recovery_files)
    if cleanup_complete is not None:
        receipt_data["cleanup_complete"] = bool(cleanup_complete)
    if cleanup_pending is not None:
        receipt_data["cleanup_pending"] = bool(cleanup_pending)
    if remaining_cleanup_files:
        receipt_data["remaining_cleanup_files"] = list(remaining_cleanup_files)
    if warning_messages:
        receipt_data["warnings"] = list(warning_messages)

    targets = []
    if receipt_path:
        targets.append(Path(receipt_path))

    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        targets.append(Path(local_app_data) / APP_NAME / "updates" / "last_update_result.json")

    receipt_json = json.dumps(receipt_data, indent=2, ensure_ascii=False)
    for p in targets:
        try:
            validate_safe_mutation_path(p, trusted_root=p.parent)
            atomic_write_text(
                p,
                receipt_json,
                trusted_root=p.parent,
            )
        except Exception:
            pass


def render_uninstaller_script_text(install_dir: Path, bin_dir: Path, skill_path: Path) -> str:
    """Deterministically renders uninstall.cmd content using CRLF line endings for Windows."""
    batch_content = f"""@echo off
chcp 65001 >nul
title {APP_NAME} - Gỡ cài đặt

if exist "%~dp0lifecycle\\disk-investigator-uninstall.exe" (
    "%~dp0lifecycle\\disk-investigator-uninstall.exe" %*
    exit /b %ERRORLEVEL%
)

if exist "%~dp0lifecycle\\disk-investigator-setup.exe" (
    "%~dp0lifecycle\\disk-investigator-setup.exe" --uninstall %*
    exit /b %ERRORLEVEL%
)

echo =======================================================
echo          GỠ BỎ CÀI ĐẶT {APP_NAME}
echo =======================================================
echo [!] Không tìm thấy công cụ gỡ cài đặt nội bộ trong lifecycle/
echo.
echo Vui lòng tải 'disk-investigator-uninstall.exe' chính thức từ:
echo https://github.com/{GITHUB_REPO}/releases
echo để tiến hành gỡ cài đặt sạch sẽ và an toàn.
echo =======================================================
pause
exit /b 1
"""
    return batch_content.replace("\r\n", "\n").replace("\n", "\r\n")


def generate_uninstaller_script(install_dir: Path, bin_dir: Path, skill_path: Path) -> Path:
    """
    Generates a standalone uninstall.cmd script in the install directory.
    Enables one-click uninstallation from Windows Explorer or CMD.
    Never executes raw destructive recursive directory deletes (rd /s /q).
    """
    uninstaller_path = install_dir / "uninstall.cmd"
    batch_content = render_uninstaller_script_text(install_dir, bin_dir, skill_path)
    atomic_write_text(
        uninstaller_path,
        batch_content,
        trusted_root=install_dir,
    )
    return uninstaller_path


def _allocate_unique_backup_path(
    dest_dir: Path,
    filename: str,
    ts_str: Optional[str] = None,
    trusted_root: Optional[Path] = None,
) -> Path:
    """
    Allocates a collision-safe .user-backup-* destination path via shared safety helper.
    """
    stamp = ts_str or datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    return allocate_unique_backup_path(
        dest_dir,
        filename,
        ts_str=stamp,
        trusted_root=trusted_root,
    )


def check_is_admin() -> bool:
    """Checks if current process has Administrator privileges."""
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def run_smoke_test(
    target_exe: Path,
    emit: Optional[Callable[[str, str], None]] = None,
) -> bool:
    """Executes a fast smoke test on the installed executable."""
    def _log(msg: str, level: str = "info") -> None:
        if emit is not None:
            emit(msg, level)
        else:
            _safe_print(msg)

    run_kwargs: Dict[str, Any] = {
        "capture_output": True,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "timeout": 10,
    }
    if sys.platform == "win32":
        run_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

    try:
        res_ver = subprocess.run([str(target_exe), "--version"], **run_kwargs)
        if res_ver.returncode != 0:
            _log(f"[!] Cảnh báo smoke test --version thất bại: {res_ver.stderr.strip()}", "warning")
            return False

        ver_text = res_ver.stdout.strip() or res_ver.stderr.strip()
        expected_ver = get_installer_version()
        if expected_ver not in ver_text:
            _log(
                f"[!] Cảnh báo smoke test: Phiên bản binary ({ver_text}) không khớp với bộ cài ({expected_ver})!",
                "warning",
            )
            return False
        _log(f"[+] Smoke test --version OK: {ver_text}", "success")

        res_doc = subprocess.run([str(target_exe), "doctor"], **run_kwargs)
        if res_doc.returncode != 0:
            _log(f"[!] Cảnh báo smoke test doctor thất bại: {res_doc.stderr.strip()}", "warning")
            return False

        _log("[+] Smoke test doctor OK (Hệ thống sẵn sàng).", "success")
        return True
    except Exception as e:
        _log(f"[!] Không thể hoàn thành smoke test: {e}", "warning")
        return False


def _safe_staging_temp_parent() -> Optional[str]:
    """
    Avoids staging inside C:\\Windows\\Temp when inherited TEMP/TMP points there;
    returns None otherwise to preserve standard tempfile resolution.
    """
    cur_tmp = tempfile.gettempdir().strip()
    win_root = (os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows").strip().lower()
    win_root_slash = win_root.rstrip("\\") + "\\"
    cur_low = cur_tmp.lower()
    if "\\windows\\" not in cur_low and not cur_low.startswith(win_root_slash) and cur_low != win_root:
        return None

    candidates: List[Path] = []
    local_app = os.environ.get("LOCALAPPDATA", "").strip()
    if local_app:
        candidates.append(Path(local_app) / "Temp")
    elif sys.platform == "win32" and hasattr(ctypes, "windll"):
        try:
            buf = ctypes.create_unicode_buffer(260)
            if ctypes.windll.shell32.SHGetFolderPathW(None, 0x001C, None, 0, buf) == 0 and buf.value:
                candidates.append(Path(buf.value) / "Temp")
        except Exception:
            pass
    user_prof = os.environ.get("USERPROFILE", "").strip()
    if user_prof:
        candidates.append(Path(user_prof) / "AppData" / "Local" / "Temp")

    for cand in candidates:
        c_low = str(cand).lower()
        if "\\windows\\" in c_low or c_low.startswith(win_root_slash):
            continue
        try:
            safe_parent, _ = inspect_path_safety(cand.parent)
            safe_cand, _ = inspect_path_safety(cand)
            if not safe_parent or not safe_cand:
                continue
            cand.mkdir(parents=True, exist_ok=True)
            if is_reparse_or_symlink(cand):
                continue
            return str(cand)
        except Exception:
            continue
    return None


def install(
    silent: bool = False,
    repair: bool = False,
    wait_for_pid: int = 0,
    update_result: Optional[Path] = None,
    update_id: Optional[str] = None,
    on_progress: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> bool:
    """
    Main 1-Click All-in-One installation procedure.
    Guarantees transactional execution, unified lifecycle locking, full-chain path validation,
    verified legacy cleanup, interrupted transaction recovery, user PATH setup, and skill sync.
    """
    current_version = get_installer_version()
    install_dir, bin_dir, skill_dir, skill_ref_dir = get_target_directories()
    updates_dir = install_dir / "updates"
    lifecycle_dir = install_dir / "lifecycle"
    manifest_file = install_dir / "install_manifest.json"
    manifest_existed_prior = os.path.lexists(str(manifest_file))
    prev_manifest = load_manifest(install_dir)
    prev_version = prev_manifest.get("version", "unknown") if prev_manifest else "unknown"
    trusted_roots = build_lifecycle_trusted_roots(install_dir, skill_dir, prev_manifest=prev_manifest)
    secondary_agent_dirs = get_secondary_agent_skill_dirs(skill_dir, include_absent=False)
    skill_staging_tmpdir: Optional[tempfile.TemporaryDirectory[str]] = None
    runtime_staging_tmpdir: Optional[tempfile.TemporaryDirectory[str]] = None

    receipt_status = "failed"
    receipt_exit_code = 1
    receipt_error: Optional[str] = None
    receipt_rollback = False
    rollback_succeeded: Optional[bool] = False
    migration_status: Optional[str] = None
    preserved_recovery_files: List[Dict[str, str]] = []
    cleanup_complete: Optional[bool] = None
    cleanup_pending: Optional[bool] = None
    remaining_cleanup_files: List[str] = []
    success = False
    skill_backup_path: Optional[str] = None
    migration_warnings: List[str] = []
    legacy_cleanup_summary: Dict[str, List[str]] = {"removed": [], "preserved": [], "warnings": []}
    acquired_lease: Optional[LifecycleLease] = None

    target_exe = bin_dir / PRIMARY_EXE_NAME
    legacy_exe = bin_dir / LEGACY_EXE_NAME
    legacy_skill_dir = get_legacy_skill_dir(skill_dir)
    target_docs = install_dir / "README.md"
    target_skill = skill_dir / "SKILL.md"
    target_skill_ref_docs = skill_ref_dir / "README.md"
    lifecycle_exe = lifecycle_dir / "disk-investigator-setup.exe"
    lifecycle_uninst = lifecycle_dir / "disk-investigator-uninstall.exe"
    uninstaller_cmd = install_dir / "uninstall.cmd"

    def emit_log(msg: str, level: str = "info") -> None:
        if on_progress is not None:
            on_progress({"type": "log", "level": level, "message": msg})
        else:
            _safe_print(msg)

    def emit_step(step_num: int, status_text: str, percent: float, message: Optional[str] = None) -> None:
        full_msg = message or f"[{step_num}/6] {status_text}"
        if on_progress is not None:
            on_progress(
                {
                    "type": "step",
                    "step": step_num,
                    "total_steps": 6,
                    "status_text": status_text,
                    "percent": percent,
                    "message": full_msg,
                    "level": "step",
                }
            )
        else:
            _safe_print(full_msg)

    def emit_lock(locked: bool) -> None:
        if on_progress is not None:
            on_progress({"type": "lock_ui", "locked": locked})

    def call_lifecycle_fn(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        if on_progress is None:
            return fn(*args, **kwargs)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            res = fn(*args, **kwargs)
        captured = buf.getvalue()
        for line in captured.splitlines():
            stripped = line.strip()
            if stripped:
                emit_log(stripped)
        return res

    try:
        emit_log("=======================================================")
        emit_log(f"       CÀI ĐẶT {APP_DISPLAY_NAME}")
        emit_log("=======================================================")

        if check_is_admin():
            emit_log("[!] Lưu ý: Bạn đang chạy với quyền Administrator.", "warning")
            emit_log("[!] Disk Investigator được thiết kế cài đặt theo User-scope an toàn", "warning")
            emit_log("[!] (%LOCALAPPDATA% và HKCU Registry). Tiếp tục cài đặt cho User hiện tại...\n", "warning")

        local_app_data = os.environ.get("LOCALAPPDATA")
        global_lock_file = (
            Path(local_app_data) / APP_NAME / "updates" / "update.lock"
            if local_app_data
            else updates_dir / "update.lock"
        )
        is_handoff_mode = wait_for_pid > 0 or update_id is not None

        if wait_for_pid > 0 and (not isinstance(update_id, str) or not update_id.strip()):
            err_desc = "Cờ --wait-for-pid bắt buộc phải đi kèm --update-id hợp lệ để xác thực bàn giao (Fail-Closed)"
            emit_log(f"[ERROR] {err_desc}. HỦY CÀI ĐẶT.", "error")
            receipt_error = err_desc
            return False

        if wait_for_pid > 0:
            emit_log(f"[*] Đang chờ tiến trình cha (PID: {wait_for_pid}) kết thúc...")
            pid_state = wait_for_pid_to_exit(wait_for_pid, timeout_seconds=30.0)
            if pid_state != PidWaitState.EXITED:
                err_desc = (
                    f"Timeout waiting for parent PID {wait_for_pid} to exit"
                    if pid_state == PidWaitState.RUNNING
                    else f"Unable to safely verify parent PID {wait_for_pid} state ({pid_state.value}, Fail-Closed)"
                )
                emit_log(f"[ERROR] {err_desc}. HỦY CÀI ĐẶT.", "error")
                receipt_error = err_desc
                return False
            emit_log(f"[+] Tiến trình cha PID {wait_for_pid} đã kết thúc an toàn.", "success")

        if is_handoff_mode:
            handoff_lock_file = global_lock_file
            acquired_lease, lock_err = adopt_handoff_lease(
                handoff_lock_file,
                expected_version=current_version,
                expected_update_id=update_id,
            )
            if acquired_lease is None:
                err_desc = lock_err or "Cannot verify handoff update lock (Fail-Closed)"
                emit_log(f"[ERROR] {err_desc}. HỦY CÀI ĐẶT.", "error")
                receipt_error = err_desc
                return False
            emit_log("[+] Xác thực bản quyền update.lock thành công (Owner PID & Transaction ID verified).", "success")

        emit_log(f"Thư mục cài đặt:   {install_dir}")
        emit_log(f"Đường dẫn binary:  {target_exe}")
        emit_log(f"Skill AI Agent:    {target_skill}")
        emit_log(f"Tài liệu hướng dẫn:{target_docs}")
        emit_log("=======================================================\n")

        # Step 1: Pre-flight check - process guard, full-chain destination & staging safety, lock & journal check
        emit_step(1, "Kiểm tra quyền truy cập và tiến trình hệ thống...", 15.0)
        proc_name, proc_state = check_process_states(PROCESS_GUARD_EXE_NAMES, check_fn=check_process_state)
        if proc_state == ProcessState.RUNNING:
            err_desc = (
                f"Tiến trình '{proc_name}' đang hoạt động trên hệ thống. "
                "Vui lòng đóng tất cả phiên làm việc trước khi cài đặt/nâng cấp."
            )
            emit_log(f"[ERROR] {err_desc}", "error")
            receipt_error = err_desc
            return False
        if proc_state == ProcessState.UNKNOWN:
            err_desc = (
                f"Không thể xác định trạng thái tiến trình '{proc_name}' (Trạng thái: UNKNOWN, Fail-Closed)."
            )
            emit_log(f"[ERROR] {err_desc}", "error")
            receipt_error = err_desc
            return False

        critical_path_checks: List[Tuple[Path, Path]] = [
            (install_dir.parent, install_dir.parent),
            (install_dir, install_dir.parent),
            (bin_dir, install_dir),
            (updates_dir, install_dir),
            (lifecycle_dir, install_dir),
            (lifecycle_dir / "transactions", install_dir),
            (skill_dir.parent, skill_dir.parent),
            (skill_dir, skill_dir.parent),
            (skill_ref_dir, skill_dir),
            (target_exe, bin_dir),
            (target_docs, install_dir),
            (target_skill, skill_dir),
            (target_skill_ref_docs, skill_dir),
            (manifest_file, install_dir),
            (uninstaller_cmd, install_dir),
            (lifecycle_exe, lifecycle_dir),
            (lifecycle_uninst, lifecycle_dir),
        ]
        try:
            for dest_check, anchor_root in critical_path_checks:
                if is_reparse_or_symlink(dest_check):
                    raise RuntimeError(
                        f"Đường dẫn đích hoặc thư mục cha là junction/symlink hoặc lỗi kiểm tra an toàn: {dest_check} (Fail-Closed)."
                    )
                rep_hit = find_reparse_in_chain(dest_check, anchor=anchor_root, check_anchor_parent=True)
                if rep_hit is not None:
                    raise RuntimeError(
                        f"Phát hiện junction/symlink/lỗi truy cập tổ tiên tại: {rep_hit} (Fail-Closed)."
                    )
                validate_safe_mutation_path(dest_check, trusted_root=anchor_root)
        except Exception as path_err:
            err_desc = str(path_err)
            emit_log(f"[ERROR] {err_desc}", "error")
            receipt_error = err_desc
            return False

        # Manual install acquires unified lifecycle lock (fail-closed against concurrent updater/uninstaller/installer)
        if acquired_lease is None:
            manual_lock_file = updates_dir / "update.lock"
            if global_lock_file.resolve(strict=False) != manual_lock_file.resolve(strict=False):
                def _check_global_lock() -> Tuple[str, Optional[Dict[str, Any]], Optional[str]]:
                    return inspect_lock_file(global_lock_file)

                if global_lock_file.parent.exists():
                    with acquire_os_lease_guard(global_lock_file):
                        g_status, g_data, g_err = _check_global_lock()
                else:
                    g_status, g_data, g_err = _check_global_lock()

                if g_status in ("unsafe", "malformed"):
                    err_desc = g_err or f"Phát hiện khóa vòng đời toàn cục không hợp lệ tại '{global_lock_file}' (Fail-Closed)."
                    emit_log(f"[ERROR] {err_desc}", "error")
                    receipt_error = err_desc
                    return False
                if g_status == "valid" and g_data is not None:
                    g_pid = g_data.get("owner_pid")
                    if not isinstance(g_pid, int) or isinstance(g_pid, bool) or g_pid <= 0 or check_pid_state(g_pid) != PidWaitState.EXITED:
                        err_desc = f"Tiến trình cập nhật/cài đặt khác đang giữ khóa toàn cục (PID {g_pid}). Hủy để tránh xung đột."
                        emit_log(f"[ERROR] {err_desc}", "error")
                        receipt_error = err_desc
                        return False

            acquired_lease, lock_err = acquire_lifecycle_lease(
                manual_lock_file,
                phase="manual_install",
                target_version=current_version,
                pid_checker=check_pid_state,
                allow_stale_timeout_recovery=False,
                allow_malformed_stale_recovery=False,
            )
            if acquired_lease is None:
                err_desc = lock_err or "Không thể giành khóa vòng đời cài đặt (Fail-Closed)."
                emit_log(f"[ERROR] {err_desc}", "error")
                receipt_error = err_desc
                return False

        # Interrupted prior transaction check (Fail-Closed unless --repair recovers cleanly)
        prune_finalized_transactions(install_dir, trusted_roots=trusted_roots)
        unresolved_txs = find_unresolved_transactions(install_dir, trusted_roots=trusted_roots)
        recoverable_tx_phases = (
            TX_PRE_MUTATION_PHASES
            | {"initializing_stage_interrupted", "terminal_stage_interrupted", "terminal_cleanup_pending"}
            | TX_RECOVERABLE_ROLLBACK_PHASES
            | TX_RECOVERABLE_FORWARD_PHASES
            | TERMINAL_TX_PHASES
        )
        if unresolved_txs:
            if not repair:
                tx_summary = ", ".join(
                    f"{tx_p.name}({tx_d.get('phase', 'unknown')})" for tx_p, tx_d in unresolved_txs
                )
                err_desc = (
                    f"Phát hiện giao dịch cài đặt trước bị gián đoạn chưa hoàn tất [{tx_summary}]. "
                    "Bảo toàn các bản sao lưu khôi phục (Fail-Closed); chạy lại với --repair để khôi phục."
                )
                emit_log(f"[ERROR] {err_desc}", "error")
                receipt_error = err_desc
                return False

            for tx_dir, tx_data in unresolved_txs:
                tx_phase = str(tx_data.get("phase", ""))
                if tx_phase not in recoverable_tx_phases:
                    err_desc = (
                        f"Nhật ký giao dịch '{tx_dir.name}' ở trạng thái không thể tự động khôi phục ({tx_phase}). "
                        "Bảo toàn thư mục khôi phục để tránh mất dữ liệu (Fail-Closed)."
                    )
                    emit_log(f"[ERROR] {err_desc}", "error")
                    receipt_error = err_desc
                    return False

                ok_rec, errs_rec, pres_rec = recover_interrupted_transaction(
                    tx_dir,
                    install_dir,
                    trusted_roots,
                    replace_fn=os.replace,
                )
                if not ok_rec:
                    preserved_recovery_files.extend(pres_rec)
                    migration_warnings.extend(errs_rec)
                    err_desc = (
                        f"Khôi phục giao dịch gián đoạn '{tx_dir.name}' thất bại: {'; '.join(errs_rec)}"
                    )
                    emit_log(f"[ERROR] {err_desc}", "error")
                    receipt_error = err_desc
                    return False
                emit_log(f"[+] Đã khôi phục an toàn giao dịch gián đoạn trước đó: {tx_dir.name}", "info")

            # Re-scan after --repair finishes BEFORE creating a new installation transaction (S2-ALIGN-A05)
            prune_finalized_transactions(install_dir, trusted_roots=trusted_roots)
            post_repair_unresolved = find_unresolved_transactions(install_dir, trusted_roots=trusted_roots)
            if post_repair_unresolved:
                post_summary = ", ".join(
                    f"{tx_p.name}({tx_d.get('phase', 'unknown')})" for tx_p, tx_d in post_repair_unresolved
                )
                err_desc = (
                    f"Sau khi sửa chữa vẫn còn giao dịch chưa hoàn tất [{post_summary}]. "
                    "Bảo toàn trạng thái khôi phục trước khi tạo giao dịch mới (Fail-Closed)."
                )
                emit_log(f"[ERROR] {err_desc}", "error")
                receipt_error = err_desc
                return False

            manifest_existed_prior = os.path.lexists(str(manifest_file))
            prev_manifest = load_manifest(install_dir)
            prev_version = prev_manifest.get("version", "unknown") if prev_manifest else "unknown"
            trusted_roots = build_lifecycle_trusted_roots(install_dir, skill_dir, prev_manifest=prev_manifest)

        # Check binary & existing _internal runtime locks before payload extraction / tx
        target_internal_dir = bin_dir / RUNTIME_INTERNAL_DIR_NAME
        lock_check_paths: List[Path] = [target_exe, legacy_exe]
        safe_int_pre, reason_int_pre = inspect_path_safety(target_internal_dir)
        if not safe_int_pre:
            err_desc = f"Đường dẫn runtime '{RUNTIME_INTERNAL_DIR_NAME}' không an toàn ({reason_int_pre}, Fail-Closed)."
            emit_log(f"[ERROR] {err_desc}", "error")
            receipt_error = err_desc
            return False
        if reason_int_pre != "missing" and target_internal_dir.is_dir():
            for rt_probe in sorted(target_internal_dir.iterdir(), key=lambda p: p.name):
                if rt_probe.is_file() and rt_probe.suffix.lower() in (".dll", ".pyd"):
                    lock_check_paths.append(rt_probe)
                    if len(lock_check_paths) >= 10:
                        break

        for lock_check_exe in lock_check_paths:
            safe_lk, reason_lk = inspect_path_safety(lock_check_exe)
            if not safe_lk:
                err_desc = f"Đường dẫn thực thi '{lock_check_exe.name}' không an toàn ({reason_lk}, Fail-Closed)."
                emit_log(f"[ERROR] {err_desc}", "error")
                receipt_error = err_desc
                return False
            if reason_lk != "missing" and lock_check_exe.is_file():
                try:
                    with open(lock_check_exe, "a+b"):
                        pass
                except PermissionError:
                    err_desc = f"File '{lock_check_exe.name}' đang bị khóa bởi một tiến trình đang chạy."
                    emit_log(f"[ERROR] {err_desc}", "error")
                    emit_log("[ERROR] Vui lòng tắt các cửa sổ dòng lệnh hoặc ứng dụng đang dùng tool trước khi cài đặt lại.", "error")
                    receipt_error = err_desc
                    return False
                except Exception as e:
                    err_desc = f"Kiểm tra ghi file '{lock_check_exe.name}' thất bại: {e}"
                    emit_log(f"[ERROR] {err_desc}", "error")
                    receipt_error = err_desc
                    return False

        # Step 2: Locate and verify source payload (preferring --onedir runtime archive + full portable skill bundle!)
        emit_step(2, "Trích xuất tài nguyên cài đặt (Payload)...", 30.0)
        is_onedir_runtime = False
        src_internal_dir: Optional[Path] = None
        runtime_internal_target_sha: Optional[str] = None
        runtime_files_hashes: Dict[str, str] = {}

        src_runtime_zip = get_resource_path(RUNTIME_BUNDLE_ARCHIVE_NAME)
        src_runtime_dir = get_resource_path("disk-investigator")
        use_zip_runtime = False
        staging_parent = _safe_staging_temp_parent()
        if src_runtime_zip.is_file():
            runtime_staging_tmpdir = tempfile.TemporaryDirectory(prefix="di_rt_stage_", dir=staging_parent)
            staged_exe_path = Path(runtime_staging_tmpdir.name) / PRIMARY_EXE_NAME
            try:
                runtime_internal_target_sha, runtime_files_hashes = stage_runtime_zip_exe_and_digest(
                    src_runtime_zip,
                    staged_exe_path,
                    trusted_root=Path(runtime_staging_tmpdir.name),
                )
            except Exception as rt_err:
                err_desc = f"Không thể giải nén/xác minh gói runtime --onedir: {rt_err}"
                emit_log(f"[ERROR] {err_desc}", "error")
                receipt_error = err_desc
                return False
            src_exe = staged_exe_path
            use_zip_runtime = True
            is_onedir_runtime = True
        elif (
            src_runtime_dir.is_dir()
            and (src_runtime_dir / PRIMARY_EXE_NAME).is_file()
            and (src_runtime_dir / RUNTIME_INTERNAL_DIR_NAME).is_dir()
        ):
            src_exe = src_runtime_dir / PRIMARY_EXE_NAME
            src_internal_dir = src_runtime_dir / RUNTIME_INTERNAL_DIR_NAME
            runtime_internal_target_sha = compute_dir_archive_sha256(src_internal_dir, trusted_root=src_runtime_dir)
            runtime_files_hashes = collect_safe_tree_hashes(
                src_internal_dir, trusted_root=src_runtime_dir, rel_prefix=RUNTIME_INTERNAL_DIR_NAME
            )
            is_onedir_runtime = True
        elif getattr(sys, "frozen", False):
            err_desc = f"Thiếu gói runtime --onedir '{RUNTIME_BUNDLE_ARCHIVE_NAME}' trong bộ cài đóng gói (Fail-Closed)."
            emit_log(f"[ERROR] {err_desc}", "error")
            receipt_error = err_desc
            return False
        else:
            src_exe = get_resource_path(PRIMARY_EXE_NAME)

        src_skill = get_resource_path("SKILL.md")
        src_readme = get_resource_path("README.md")

        if not src_exe.is_file():
            err_desc = f"Không tìm thấy tệp nhị phân nguồn: {src_exe}"
            emit_log(f"[ERROR] {err_desc}", "error")
            receipt_error = err_desc
            return False
        if not src_skill.is_file():
            err_desc = f"Không tìm thấy tệp Skill AI nguồn: {src_skill}"
            emit_log(f"[ERROR] {err_desc}", "error")
            receipt_error = err_desc
            return False
        if not src_readme.is_file():
            err_desc = f"Không tìm thấy tệp hướng dẫn nguồn: {src_readme}"
            emit_log(f"[ERROR] {err_desc}", "error")
            receipt_error = err_desc
            return False

        src_skill_bundle: Optional[Path] = get_resource_path(f"skills/{common_lifecycle.SKILL_FOLDER_NAME}")
        if src_skill_bundle.is_dir():
            require_full_bundle = True
        elif src_skill.parent.name == common_lifecycle.SKILL_FOLDER_NAME:
            src_skill_bundle = src_skill.parent
            require_full_bundle = True
        elif getattr(sys, "frozen", False):
            err_desc = f"Thiếu thư mục gói skill chuẩn trong installer đóng gói: {src_skill_bundle}"
            emit_log(f"[ERROR] {err_desc}", "error")
            receipt_error = err_desc
            return False
        else:
            src_skill_bundle = None
            require_full_bundle = False

        if src_skill_bundle is not None and require_full_bundle:
            for rel_posix in common_lifecycle.SKILL_BUNDLE_REL_FILES:
                src_asset = src_skill_bundle / Path(rel_posix)
                if not src_asset.is_file():
                    err_desc = f"Thiếu tài nguyên skill bắt buộc trong gói cài đặt: {rel_posix}"
                    emit_log(f"[ERROR] {err_desc}", "error")
                    receipt_error = err_desc
                    return False

        # Validate every nested skill asset parent, target, and staging .tmp path BEFORE mkdir
        try:
            for rel_posix in common_lifecycle.SKILL_BUNDLE_REL_FILES:
                dst_asset = skill_dir / Path(rel_posix)
                if is_reparse_or_symlink(dst_asset.parent) or is_reparse_or_symlink(dst_asset):
                    raise RuntimeError(
                        f"Phát hiện junction/symlink/lỗi truy cập tại đích tài nguyên skill: {dst_asset} (Fail-Closed)."
                    )
                validate_safe_mutation_path(dst_asset.parent, trusted_root=skill_dir)
                validate_safe_mutation_path(dst_asset, trusted_root=skill_dir)

            for agent_key, _label, _dotdir, agent_bundle_rels in SECONDARY_AGENT_DEFS:
                sec_dir = secondary_agent_dirs.get(agent_key)
                if sec_dir is None:
                    continue
                sec_home = sec_dir.parents[1]
                validate_safe_mutation_path(sec_home, trusted_root=sec_home.parent)
                validate_safe_mutation_path(sec_dir.parent, trusted_root=sec_home)
                validate_safe_mutation_path(sec_dir, trusted_root=sec_home)
                validate_safe_mutation_path(sec_dir / "SKILL.md", trusted_root=sec_dir)
                validate_safe_mutation_path(sec_dir / "references", trusted_root=sec_dir)
                validate_safe_mutation_path(sec_dir / "references" / "README.md", trusted_root=sec_dir)
                for rel_posix in agent_bundle_rels:
                    dst_sec = sec_dir / Path(rel_posix)
                    if is_reparse_or_symlink(dst_sec.parent) or is_reparse_or_symlink(dst_sec):
                        raise RuntimeError(
                            f"Phát hiện junction/symlink/lỗi truy cập tại đích skill {agent_key}: {dst_sec} (Fail-Closed)."
                        )
                    validate_safe_mutation_path(dst_sec.parent, trusted_root=sec_dir)
                    validate_safe_mutation_path(dst_sec, trusted_root=sec_dir)
        except Exception as bundle_path_err:
            err_desc = str(bundle_path_err)
            emit_log(f"[ERROR] {err_desc}", "error")
            receipt_error = err_desc
            return False

        had_old_skill_dir = os.path.lexists(str(skill_dir))
        had_old_sec_skills_roots: Dict[str, bool] = {
            k: os.path.lexists(str(p.parent)) for k, p in secondary_agent_dirs.items()
        }
        had_old_sec_dirs: Dict[str, bool] = {
            k: os.path.lexists(str(p)) for k, p in secondary_agent_dirs.items()
        }

        secondary_skill_sources: Dict[str, Path] = {}
        if "claude_code" in secondary_agent_dirs:
            skill_staging_tmpdir = tempfile.TemporaryDirectory(prefix="di_skill_stage_", dir=staging_parent)
            claude_stage_file = Path(skill_staging_tmpdir.name) / "SKILL.md"
            claude_stage_file.write_text(
                build_claude_code_standalone_skill_md(src_skill.read_text(encoding="utf-8")),
                encoding="utf-8",
                newline="\n",
            )
            secondary_skill_sources["claude_code"] = claude_stage_file
        if "codex" in secondary_agent_dirs:
            secondary_skill_sources["codex"] = src_skill

        try:
            install_dir.mkdir(parents=True, exist_ok=True)
            bin_dir.mkdir(parents=True, exist_ok=True)
            skill_dir.mkdir(parents=True, exist_ok=True)
            skill_ref_dir.mkdir(parents=True, exist_ok=True)
            lifecycle_dir.mkdir(parents=True, exist_ok=True)
            for sec_dir in secondary_agent_dirs.values():
                sec_dir.mkdir(parents=True, exist_ok=True)
                (sec_dir / "references").mkdir(parents=True, exist_ok=True)
        except Exception as e:
            err_desc = f"Không thể tạo thư mục cài đặt: {e}"
            emit_log(f"[ERROR] {err_desc}", "error")
            receipt_error = err_desc
            return False

        # Persist legacy v2.x ownership evidence BEFORE install_manifest.json is upgraded to v3
        if isinstance(prev_manifest, dict) and prev_manifest.get("app_name") == APP_NAME:
            pm_ver = parse_semver_tuple(prev_manifest.get("version"))
            if pm_ver is not None and pm_ver[0] < 3:
                try:
                    save_legacy_ownership_snapshot(install_dir, prev_manifest)
                except Exception as snap_err:
                    err_desc = f"Không thể lưu ảnh chụp quyền sở hữu bản cũ: {snap_err}"
                    emit_log(f"[ERROR] {err_desc}", "error")
                    receipt_error = err_desc
                    return False

        legacy_owner_manifest = (
            prev_manifest
            if (
                isinstance(prev_manifest, dict)
                and prev_manifest.get("app_name") == APP_NAME
                and parse_semver_tuple(prev_manifest.get("version")) is not None
                and parse_semver_tuple(prev_manifest.get("version"))[0] < 3  # type: ignore[index]
            )
            else load_legacy_ownership_snapshot(install_dir)
        )

        # Resolve expected target digests upfront (including lifecycle binaries and bundle files)
        # Note: Premature legacy cleanup during --repair has been removed (B01/A02).
        # Verified legacy cleanup occurs ONLY after run_smoke_test confirms verified_committed.
        curr_proc = Path(sys.executable)
        src_setup_bin: Optional[Path] = None
        if curr_proc.name.lower() == "disk-investigator-setup.exe" and curr_proc.exists():
            src_setup_bin = curr_proc
        elif Path(sys.argv[0]).name.lower() == "disk-investigator-setup.exe" and Path(sys.argv[0]).exists():
            src_setup_bin = Path(sys.argv[0])
        else:
            dev_setup = get_resource_path("disk-investigator-setup.exe")
            if dev_setup.is_file():
                src_setup_bin = dev_setup

        dev_uninstaller = get_resource_path("disk-investigator-uninstall.exe")
        src_uninst_bin: Optional[Path] = dev_uninstaller if dev_uninstaller.is_file() else None

        # Step 3: Initialize durable transaction journal & snapshot all existing targets
        emit_step(3, "Cấu hình và đồng bộ Skill cho AI Agents (Antigravity, Codex, Claude)...", 50.0)
        tx = TransactionJournal(
            install_dir=install_dir,
            tx_id=update_id,
            trusted_roots=trusted_roots,
        )
        try:
            tx.initialize()

            snapshot_targets: List[Tuple[Path, Path, Optional[str]]] = [
                (target_exe, tx.backups_dir / "bin" / f"{PRIMARY_EXE_NAME}.rollback", compute_sha256(src_exe).lower()),
                (target_skill, tx.backups_dir / "skill" / "SKILL.md.rollback", compute_sha256(src_skill).lower()),
                (target_docs, tx.backups_dir / "root" / "README.md.rollback", compute_sha256(src_readme).lower()),
                (target_skill_ref_docs, tx.backups_dir / "skill" / "references" / "README.md.rollback", compute_sha256(src_readme).lower()),
                (manifest_file, tx.backups_dir / "root" / "install_manifest.json.rollback", None),
                (
                    lifecycle_exe,
                    tx.backups_dir / "lifecycle" / "disk-investigator-setup.exe.rollback",
                    compute_sha256(src_setup_bin).lower() if src_setup_bin is not None else None,
                ),
                (
                    lifecycle_uninst,
                    tx.backups_dir / "lifecycle" / "disk-investigator-uninstall.exe.rollback",
                    compute_sha256(src_uninst_bin).lower() if src_uninst_bin is not None else None,
                ),
                (
                    uninstaller_cmd,
                    tx.backups_dir / "root" / "uninstall.cmd.rollback",
                    hashlib.sha256(
                        render_uninstaller_script_text(install_dir, bin_dir, target_skill).encode("utf-8")
                    ).hexdigest().lower(),
                ),
            ]
            for rel_posix in common_lifecycle.SKILL_BUNDLE_REL_FILES:
                dst_asset = skill_dir / Path(rel_posix)
                bak_asset = tx.backups_dir / "skill" / f"{rel_posix}.rollback"
                asset_target_sha: Optional[str] = None
                if src_skill_bundle is not None:
                    cand_src = src_skill_bundle / Path(rel_posix)
                    if cand_src.is_file():
                        asset_target_sha = compute_sha256(cand_src).lower()
                snapshot_targets.append((dst_asset, bak_asset, asset_target_sha))

            for agent_key, _label, _dotdir, agent_bundle_rels in SECONDARY_AGENT_DEFS:
                sec_dir = secondary_agent_dirs.get(agent_key)
                if sec_dir is None:
                    continue
                sec_skill_src = secondary_skill_sources[agent_key]
                snapshot_targets.append((
                    sec_dir / "SKILL.md",
                    tx.backups_dir / f"skill_{agent_key}" / "SKILL.md.rollback",
                    compute_sha256(sec_skill_src).lower(),
                ))
                snapshot_targets.append((
                    sec_dir / "references" / "README.md",
                    tx.backups_dir / f"skill_{agent_key}" / "references" / "README.md.rollback",
                    compute_sha256(src_readme).lower(),
                ))
                for rel_posix in agent_bundle_rels:
                    dst_sec = sec_dir / Path(rel_posix)
                    bak_sec = tx.backups_dir / f"skill_{agent_key}" / f"{rel_posix}.rollback"
                    sec_asset_sha: Optional[str] = None
                    if src_skill_bundle is not None:
                        cand_sec = src_skill_bundle / Path(rel_posix)
                        if cand_sec.is_file():
                            sec_asset_sha = compute_sha256(cand_sec).lower()
                    snapshot_targets.append((dst_sec, bak_sec, sec_asset_sha))

            for dst_item, bak_item, expected_target_sha in snapshot_targets:
                tx.capture_snapshot(dst_item, bak_item, target_sha256=expected_target_sha)
            if is_onedir_runtime:
                tx.capture_dir_snapshot(
                    target_internal_dir,
                    tx.backups_dir / "bin" / f"{RUNTIME_INTERNAL_DIR_NAME}.dir.rollback",
                    target_sha256=runtime_internal_target_sha,
                )
        except Exception as e:
            err_desc = f"Không thể tạo rollback journal: {e}"
            emit_log(f"[ERROR] {err_desc}", "error")
            receipt_error = err_desc
            return False

        # Execute full installation transaction within single exception boundary
        path_changed = False
        emit_lock(True)
        try:
            tx.advance_phase("applying")

            # Binary (+ optional --onedir _internal runtime) atomic replace
            if is_onedir_runtime and use_zip_runtime:
                extract_verified_dir_zip(
                    src_runtime_zip,
                    target_internal_dir,
                    trusted_root=bin_dir,
                    strip_prefix=RUNTIME_INTERNAL_DIR_NAME,
                )
            elif is_onedir_runtime and src_internal_dir is not None:
                staged_internal = bin_dir / f".stage_{RUNTIME_INTERNAL_DIR_NAME}_{os.getpid()}_{uuid.uuid4().hex[:8]}"
                try:
                    shutil.copytree(src_internal_dir, staged_internal, symlinks=False)
                    staged_hashes = collect_safe_tree_hashes(
                        staged_internal, trusted_root=bin_dir, rel_prefix=RUNTIME_INTERNAL_DIR_NAME
                    )
                    if staged_hashes != runtime_files_hashes:
                        raise RuntimeError("Xác minh SHA-256 thư mục staging _internal thất bại.")
                    swap_staged_directory(staged_internal, target_internal_dir, trusted_root=bin_dir)
                except Exception:
                    if os.path.lexists(str(staged_internal)):
                        shutil.rmtree(staged_internal, ignore_errors=True)
                    raise
            atomic_copy_replace(src_exe, target_exe, trusted_root=bin_dir)

            # Deploy canonical skill package with ownership backup protection (SKILL.md, references/README.md, 6 assets)
            skill_ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            skill_deploy_res = deploy_canonical_skill_package(
                target_skill_dir=skill_dir,
                src_readme=src_readme,
                src_skill_file=src_skill,
                src_skill_bundle_dir=src_skill_bundle,
                prev_manifest=prev_manifest,
                require_full_bundle=require_full_bundle,
                ts_str=skill_ts,
                log_fn=emit_log,
            )
            if not skill_deploy_res.get("success"):
                raise RuntimeError(skill_deploy_res.get("error") or "Không thể triển khai Skill Antigravity.")

            skill_backup_path = skill_deploy_res.get("skill_backup")
            installed_skill_assets = dict(skill_deploy_res.get("installed_skill_assets") or {})
            refs_readme_sha = skill_deploy_res.get("refs_readme_sha256") or compute_sha256(target_skill_ref_docs)

            current_version = get_installer_version()
            prev_secondary_map = (
                prev_manifest.get("secondary_skills")
                if isinstance(prev_manifest, dict) and isinstance(prev_manifest.get("secondary_skills"), dict)
                else {}
            )
            secondary_skills_manifest: Dict[str, Dict[str, Any]] = {}
            for agent_key, agent_label, _dotdir, agent_bundle_rels in SECONDARY_AGENT_DEFS:
                sec_dir = secondary_agent_dirs.get(agent_key)
                if sec_dir is None:
                    continue
                sec_deploy_res = deploy_canonical_skill_package(
                    target_skill_dir=sec_dir,
                    src_readme=src_readme,
                    src_skill_file=secondary_skill_sources[agent_key],
                    src_skill_bundle_dir=src_skill_bundle,
                    bundle_rel_files=agent_bundle_rels,
                    prev_manifest=(
                        prev_secondary_map.get(agent_key)
                        if isinstance(prev_secondary_map.get(agent_key), dict)
                        else None
                    ),
                    require_full_bundle=require_full_bundle,
                    ts_str=skill_ts,
                    log_fn=emit_log,
                )
                if not sec_deploy_res.get("success"):
                    raise RuntimeError(
                        sec_deploy_res.get("error") or f"Không thể triển khai Skill {agent_label}."
                    )
                secondary_skills_manifest[agent_key] = {
                    "app_name": APP_NAME,
                    "version": current_version,
                    "skill_dir": str(sec_dir),
                    "skill_file": sec_deploy_res["skill_file"],
                    "skill_sha256": sec_deploy_res["skill_sha256"],
                    "refs_readme_sha256": sec_deploy_res["refs_readme_sha256"],
                    "skill_backup": sec_deploy_res.get("skill_backup"),
                    "installed_skill_assets": dict(sec_deploy_res.get("installed_skill_assets") or {}),
                }
                emit_log(f"[+] Đã đồng bộ Skill cho {agent_label}: {sec_dir}", "info")

            # Local docs atomic replace
            atomic_copy_replace(src_readme, target_docs, trusted_root=install_dir)

            # Deploy lifecycle binaries atomically for self-contained uninstallation/upgrades
            if src_setup_bin is not None:
                atomic_copy_replace(src_setup_bin, lifecycle_exe, trusted_root=lifecycle_dir)
            if src_uninst_bin is not None:
                atomic_copy_replace(src_uninst_bin, lifecycle_uninst, trusted_root=lifecycle_dir)

            emit_log("[+] Đã cài đặt binary, Skill AI Agent, lifecycle engine và tài liệu kỹ thuật.", "success")

            # Step 4: Configure User PATH (FAIL-CLOSED)
            emit_step(4, "Cập nhật biến môi trường User PATH (Registry an toàn)...", 68.0)
            path_ok, path_changed = call_lifecycle_fn(add_bin_to_user_path, bin_dir)
            if not path_ok:
                raise RuntimeError("Thất bại khi cấu hình biến môi trường User PATH trong Registry.")

            # Step 5: Generate uninstaller & commit manifest
            emit_step(5, "Tạo bộ gỡ cài đặt và ghi nhận Install Manifest...", 82.0)
            generate_uninstaller_script(install_dir, bin_dir, target_skill)

            manifest_data: Dict[str, Any] = {
                "app_name": APP_NAME,
                "version": current_version,
                "installed_at": datetime.datetime.now().astimezone().isoformat(),
                "install_dir": str(install_dir),
                "bin_dir": str(bin_dir),
                "bin_file": str(target_exe),
                "bin_sha256": compute_sha256(target_exe),
                "bin_packaging_mode": ("onedir" if is_onedir_runtime else "onefile"),
                "docs_file": str(target_docs),
                "docs_sha256": compute_sha256(target_docs),
                "skill_file": str(target_skill),
                "skill_sha256": compute_sha256(target_skill),
                "refs_readme_sha256": refs_readme_sha,
                "skill_backup": skill_backup_path,
                "installed_skill_assets": installed_skill_assets,
                "path_configured": path_ok,
            }
            if is_onedir_runtime:
                manifest_data["bin_runtime_files"] = runtime_files_hashes
            if secondary_skills_manifest:
                manifest_data["secondary_skills"] = secondary_skills_manifest
            manifest_target_sha = hashlib.sha256(
                serialize_manifest_text(manifest_data).encode("utf-8")
            ).hexdigest().lower()
            tx.set_expected_target_sha256(manifest_file, manifest_target_sha)
            call_lifecycle_fn(write_manifest, install_dir, manifest_data)
            tx.advance_phase("manifest_committed")

            # Step 6: Post-install verification smoke test
            emit_step(6, "Kiểm tra xác thực vận hành (Smoke Test)...", 95.0)
            smoke_ok = run_smoke_test(target_exe, emit=emit_log)
            if not smoke_ok:
                raise RuntimeError("Smoke test vận hành thất bại.")

            # Durable verified commit point: only AFTER smoke test passes is forward commit finalized!
            tx.advance_phase("verified_committed")

        except Exception as e:
            boundary = tx.reconcile_commit_boundary()
            if boundary.get("status") != "rollback_legal":
                receipt_rollback = False
                rollback_succeeded = None
                for bkp in boundary.get("preserved_backups") or []:
                    preserved_recovery_files.append({
                        "target": bkp,
                        "backup": bkp,
                        "backup_present": "true",
                        "reason": str(boundary.get("reason") or boundary.get("status") or "non_rollback_boundary"),
                    })
                if boundary.get("status") == "already_verified_committed":
                    migration_status = "verified_committed_pending_cleanup"
                    receipt_error = (
                        f"Giao dịch đã ghi nhận verified_committed trên đĩa trước khi phát sinh lỗi hoàn tất: {e}"
                    )
                else:
                    migration_status = "uncertain_commit_state"
                    receipt_error = (
                        f"Trạng thái commit trên đĩa không xác định ({boundary.get('reason')}): {e}"
                    )
                emit_log(f"[ERROR] {receipt_error}", "error")
                migration_warnings.append(receipt_error)
                return False

            emit_log(f"[ERROR] Quá trình cài đặt thất bại: {e}", "error")
            receipt_error = str(e)
            receipt_rollback = True
            emit_log("[!] ĐANG THỰC HIỆN ROLLBACK...", "warning")
            rb_ok, rb_errors, rb_preserved = tx.restore_all(replace_fn=os.replace)

            empty_subs_with_anchors: List[Tuple[Path, Path]] = [
                (skill_dir / "adapters" / "claude-code", skill_dir.parent),
                (skill_dir / "adapters", skill_dir.parent),
                (skill_dir / "agents", skill_dir.parent),
                (skill_ref_dir, skill_dir.parent),
            ]
            if not had_old_skill_dir:
                empty_subs_with_anchors.append((skill_dir, skill_dir.parent))
            for agent_key, sec_dir in secondary_agent_dirs.items():
                sec_home = sec_dir.parents[1]
                empty_subs_with_anchors.extend([
                    (sec_dir / "adapters" / "claude-code", sec_home),
                    (sec_dir / "adapters", sec_home),
                    (sec_dir / "agents", sec_home),
                    (sec_dir / "references", sec_home),
                ])
                if not had_old_sec_dirs.get(agent_key, True):
                    empty_subs_with_anchors.append((sec_dir, sec_home))
                if not had_old_sec_skills_roots.get(agent_key, True):
                    empty_subs_with_anchors.append((sec_dir.parent, sec_home))
            for empty_sub, anchor_root in empty_subs_with_anchors:
                try:
                    if (
                        os.path.lexists(str(empty_sub))
                        and find_reparse_in_chain(empty_sub, anchor_root, check_anchor_parent=True) is None
                        and not is_reparse_or_symlink(empty_sub)
                        and empty_sub.is_dir()
                        and not any(empty_sub.iterdir())
                    ):
                        empty_sub.rmdir()
                except Exception:
                    pass

            path_revert_err = False
            if path_changed:
                try:
                    if not call_lifecycle_fn(remove_bin_from_user_path, bin_dir):
                        rb_ok = False
                        path_revert_err = True
                        rb_errors.append("remove_bin_from_user_path returned False")
                except Exception as path_err:
                    rb_ok = False
                    path_revert_err = True
                    rb_errors.append(f"remove_bin_from_user_path: {path_err}")

            dest_rolled_back = bool(tx.data.get("phase") == "rolled_back" and not path_revert_err)
            if rb_preserved:
                preserved_recovery_files.extend(rb_preserved)
            if rb_ok and not rb_errors and not rb_preserved:
                rollback_succeeded = True
                emit_log("[+] Hoàn tất Rollback. Trạng thái cũ được bảo toàn 100%.", "success")
            elif dest_rolled_back:
                # Destinations were cleanly rolled back; only post-rollback terminal cleanup remains pending
                rollback_succeeded = True
                cleanup_complete = False
                cleanup_pending = True
                remaining_cleanup_files = [
                    str(item.get("backup")) for item in rb_preserved if item.get("backup")
                ]
                migration_status = "rolled_back_cleanup_pending"
                for rb_err in rb_errors:
                    emit_log(f"[!] Rollback khôi phục tệp thành công nhưng còn dọn dẹp sau rollback đang chờ: {rb_err}", "warning")
                rb_note = "; ".join(rb_errors)
                if rb_note:
                    receipt_error = f"{receipt_error} | Post-rollback cleanup pending: {rb_note}"
                migration_warnings.extend(rb_errors)
            else:
                rollback_succeeded = False
                if rb_errors:
                    for rb_err in rb_errors:
                        emit_log(f"[ERROR] Lỗi trong quá trình rollback: {rb_err}", "error")
                    rb_note = "; ".join(rb_errors)
                    receipt_error = f"{receipt_error} | Rollback errors: {rb_note}"
                    migration_warnings.extend(rb_errors)
            return False

        # Post-commit safe legacy migration cleanup (never before smoke test succeeds!)
        try:
            tx.advance_phase("post_commit_cleanup")

            safe_leg_bin, reason_leg_bin = inspect_path_safety(legacy_exe)
            if not safe_leg_bin:
                warn_msg = f"Bảo toàn binary cũ '{legacy_exe.name}' vì lỗi kiểm tra an toàn ({reason_leg_bin}) (Fail-Closed)."
                migration_warnings.append(warn_msg)
                legacy_cleanup_summary["preserved"].append(str(legacy_exe))
                emit_log(f"[!] {warn_msg}", "warning")
            elif reason_leg_bin != "missing":
                leg_bin_ok, leg_bin_warn = verify_legacy_binary_ownership(
                    legacy_exe,
                    legacy_owner_manifest,
                    bin_dir,
                )
                if leg_bin_ok:
                    try:
                        legacy_exe.unlink()
                        if os.path.lexists(str(legacy_exe)):
                            warn_msg = f"Không thể xác nhận đã xóa binary cũ '{legacy_exe.name}'."
                            migration_warnings.append(warn_msg)
                            legacy_cleanup_summary["preserved"].append(str(legacy_exe))
                            emit_log(f"[!] {warn_msg}", "warning")
                        else:
                            legacy_cleanup_summary["removed"].append(str(legacy_exe))
                            emit_log(f"[+] Đã dọn binary cũ v2.x đã xác minh: {legacy_exe.name}", "info")
                    except Exception as e:
                        warn_msg = f"Không thể dọn binary cũ '{legacy_exe.name}': {e}"
                        migration_warnings.append(warn_msg)
                        legacy_cleanup_summary["preserved"].append(str(legacy_exe))
                        emit_log(f"[!] {warn_msg}", "warning")
                else:
                    legacy_cleanup_summary["preserved"].append(str(legacy_exe))
                    if leg_bin_warn:
                        migration_warnings.append(leg_bin_warn)
                        emit_log(f"[!] {leg_bin_warn}", "warning")

            if legacy_skill_dir is not None and (
                not inspect_path_safety(legacy_skill_dir)[0] or os.path.lexists(str(legacy_skill_dir))
            ):
                legacy_skill_res = cleanup_legacy_skill_directory(
                    legacy_skill_dir=legacy_skill_dir,
                    prev_manifest=legacy_owner_manifest if legacy_owner_manifest is not None else prev_manifest,
                    manifest_existed=bool(manifest_existed_prior or legacy_owner_manifest is not None),
                )
                legacy_cleanup_summary["removed"].extend(legacy_skill_res["removed"])
                legacy_cleanup_summary["preserved"].extend(legacy_skill_res["preserved"])
                legacy_cleanup_summary["warnings"].extend(legacy_skill_res["warnings"])
                for w in legacy_skill_res["warnings"]:
                    migration_warnings.append(w)
                    emit_log(f"[!] {w}", "warning")
                if legacy_skill_res["removed"]:
                    emit_log(
                        f"[+] Đã dọn {len(legacy_skill_res['removed'])} tài nguyên cũ đã xác minh quyền sở hữu trong {legacy_skill_dir.name}.",
                        "info",
                    )
                if legacy_skill_res["preserved"]:
                    emit_log(
                        f"[*] Đã bảo toàn {len(legacy_skill_res['preserved'])} tệp tùy chỉnh/bản sao lưu trong {legacy_skill_dir.name}.",
                        "info",
                    )

            # Retire persistent legacy ownership snapshot only if no legacy artifacts remain
            legacy_still_present = (
                not inspect_path_safety(legacy_exe)[0]
                or os.path.lexists(str(legacy_exe))
                or (
                    legacy_skill_dir is not None
                    and (not inspect_path_safety(legacy_skill_dir)[0] or os.path.lexists(str(legacy_skill_dir)))
                )
            )
            if not legacy_still_present:
                clear_legacy_ownership_snapshot(install_dir)

            fin_res = tx.finalize_commit()
            cleanup_complete = bool(fin_res.get("cleanup_complete", True))
            cleanup_pending = bool(fin_res.get("cleanup_pending", False))
            remaining_cleanup_files = list(fin_res.get("remaining_cleanup_files") or [])
            for fin_w in fin_res.get("warnings") or []:
                migration_warnings.append(fin_w)
                emit_log(f"[!] {fin_w}", "warning")
        except Exception as post_err:
            receipt_rollback = False
            rollback_succeeded = None
            cleanup_complete = False
            cleanup_pending = True
            migration_status = "post_commit_cleanup_failed"
            receipt_error = (
                f"Cài đặt đã xác thực (verified_committed) nhưng hoàn tất dọn dẹp sau commit thất bại: {post_err}"
            )
            migration_warnings.append(receipt_error)
            emit_log(f"[ERROR] {receipt_error}", "error")
            return False

        if cleanup_pending:
            migration_status = "completed_with_cleanup_pending"
            for rem_p in remaining_cleanup_files:
                preserved_recovery_files.append({
                    "target": rem_p,
                    "backup": rem_p,
                    "backup_present": "true",
                    "reason": "pending_terminal_cleanup",
                })
        elif migration_warnings or legacy_cleanup_summary["preserved"]:
            migration_status = "completed_with_legacy_warnings"
        else:
            migration_status = "completed"
        receipt_status = "success"
        receipt_exit_code = 0
        receipt_error = None
        receipt_rollback = False
        success = True

        emit_log("\n=======================================================", "success")
        if migration_warnings:
            emit_log(
                f"  CÀI ĐẶT THÀNH CÔNG {APP_DISPLAY_NAME} (CÓ CẢNH BÁO DI CHUYỂN LEGACY)!  ",
                "warning",
            )
        else:
            emit_log(f"       CÀI ĐẶT THÀNH CÔNG {APP_DISPLAY_NAME}!       ", "success")
        emit_log("=======================================================", "success")
        emit_log("1. Khởi động công cụ:  Mở PowerShell / CMD mới và gõ:")
        emit_log("       disk-investigator --help")
        emit_log("2. Với AI Agent:       Yêu cầu Antigravity dọn ổ đĩa bất kỳ:")
        emit_log("       'Hãy kiểm tra dung lượng ổ C và tìm thư mục chiếm nhiều chỗ'")
        emit_log(f"3. Gỡ bỏ cài đặt:      Chạy file {install_dir}\\uninstall.cmd")
        emit_log("=======================================================\n", "success")

        return True

    finally:
        write_update_receipt(
            update_result,
            status=receipt_status,
            from_ver=prev_version,
            to_ver=current_version,
            exit_code=receipt_exit_code,
            error_msg=receipt_error,
            rollback=receipt_rollback,
            warning_messages=migration_warnings or None,
            rollback_succeeded=(rollback_succeeded if receipt_rollback else None),
            migration_status=migration_status,
            preserved_recovery_files=preserved_recovery_files or None,
            cleanup_complete=cleanup_complete,
            cleanup_pending=cleanup_pending,
            remaining_cleanup_files=remaining_cleanup_files or None,
        )
        release_lifecycle_lease(acquired_lease)
        if skill_staging_tmpdir is not None:
            try:
                skill_staging_tmpdir.cleanup()
            except Exception:
                pass
        if runtime_staging_tmpdir is not None:
            try:
                runtime_staging_tmpdir.cleanup()
            except Exception:
                pass
        emit_lock(False)
        if on_progress is not None:
            on_progress(
                {
                    "type": "result",
                    "success": success,
                    "version": current_version,
                    "error": receipt_error,
                    "rollback_attempted": receipt_rollback,
                    "rollback_succeeded": rollback_succeeded,
                    "migration_status": migration_status,
                    "cleanup_complete": cleanup_complete,
                    "cleanup_pending": cleanup_pending,
                    "remaining_cleanup_files": remaining_cleanup_files,
                    "preserved_recovery_files": preserved_recovery_files,
                    "install_dir": str(install_dir),
                    "target_exe": str(target_exe),
                    "target_skill": str(target_skill),
                    "skill_backup": skill_backup_path,
                    "legacy_cleanup": legacy_cleanup_summary,
                    "warnings": migration_warnings,
                }
            )


def uninstall(silent: bool = False, purge_data: bool = False) -> bool:
    """
    Cleans up the installation, restoring user PATH and removing skill (if unmodified).
    Delegates directly to UninstallEngine to ensure unified lifecycle logic.
    """
    result = UninstallEngine.execute(purge_data=purge_data, silent=silent)
    return result.status == UninstallStatus.SUCCESS


def should_launch_gui(args: argparse.Namespace) -> bool:
    """
    Determines whether the installer should launch the Tkinter GUI.
    GUI runs ONLY for normal interactive installation (no --silent, no --wait-for-pid, no --uninstall).
    """
    if getattr(args, "uninstall", False):
        return False
    if getattr(args, "silent", False):
        return False
    if getattr(args, "wait_for_pid", 0) > 0:
        return False
    return True


def _has_cli_console_flag(argv: List[str]) -> bool:
    cli_flags = {
        "--version", "-V",
        "--help", "-h",
        "--silent", "-s",
        "--uninstall", "-u",
        "--wait-for-pid",
    }
    return any(arg in cli_flags or arg.startswith("--wait-for-pid=") for arg in argv)


def main() -> int:
    if _has_cli_console_flag(sys.argv[1:]):
        configure_safe_stdio(attach_parent_console=True)
    else:
        configure_safe_stdio(attach_parent_console=False)

    parser = argparse.ArgumentParser(
        prog="disk-investigator-setup",
        description=f"1-Click All-in-One Installer for {APP_DISPLAY_NAME}",
    )
    parser.add_argument(
        "--version", "-V",
        action="version",
        version=f"%(prog)s {get_installer_version()}",
        help="Show installer version and exit.",
    )
    parser.add_argument(
        "--silent", "-s",
        action="store_true",
        help="Run unattended installation without interactive prompts.",
    )
    parser.add_argument(
        "--uninstall", "-u",
        action="store_true",
        help="Uninstall Disk Investigator from the system.",
    )
    parser.add_argument(
        "--purge-data",
        action="store_true",
        help="Purge all user cache, logs, and state during uninstallation.",
    )
    parser.add_argument(
        "--repair", "-r",
        action="store_true",
        help="Reinstall or repair all binaries, PATH, and Skill integration.",
    )
    parser.add_argument(
        "--no-pause",
        action="store_true",
        help="Skip final pause in interactive mode.",
    )
    parser.add_argument(
        "--wait-for-pid",
        type=int,
        default=0,
        help="Wait for specified PID to exit before starting installation.",
    )
    parser.add_argument(
        "--update-result",
        type=Path,
        default=None,
        help="Optional path to write update result receipt JSON.",
    )
    parser.add_argument(
        "--update-id",
        type=str,
        default=None,
        help="Expected update transaction ID matching update.lock metadata.",
    )

    args = parser.parse_args()

    interactive = not args.silent

    if args.uninstall:
        result = UninstallEngine.execute(purge_data=args.purge_data, silent=args.silent)
        if interactive and not args.no_pause and sys.stdin is not None and sys.stdin.isatty():
            try:
                input("\nNhấn Enter để đóng cửa sổ...")
            except (EOFError, KeyboardInterrupt):
                pass
        return result.exit_code

    if should_launch_gui(args):
        from disk_investigator.lifecycle.installer_gui import run_installer_gui

        return run_installer_gui(
            version=get_installer_version(),
            app_display_name=APP_DISPLAY_NAME,
            install_fn=install,
            repair=args.repair,
            update_result=args.update_result,
            update_id=args.update_id,
        )

    success = install(
        silent=args.silent,
        repair=args.repair,
        wait_for_pid=args.wait_for_pid,
        update_result=args.update_result,
        update_id=args.update_id,
    )
    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
