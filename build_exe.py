#!/usr/bin/env python3
"""
build_exe.py - Standalone Onedir CLI Packaging Script
for disk_investigator (AI-native Windows 11 Disk Investigation Harness).

Rules enforced:
1. Outputs `--onedir` runtime folder into the project root: 'disk-investigator/'
   (`disk-investigator/disk-investigator.exe` + `disk-investigator/_internal/`),
   eliminating repeated `--onefile` `_MEI*` unpack startup latency on every CLI call.
2. Removes any stale legacy single-file 'disk-investigator.exe' in project root
   and cleans temporary PyInstaller directories (build, dist, .spec).
3. Records every build event into 'build_history.json' with build number, version, ISO timestamp,
   file/runtime size, SHA-256 digest, Python/PyInstaller runtime environment, and duration.
4. Verifies the newly compiled executable post-build via `--version` and `doctor` gates.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from build_provenance_helper import (
    collect_onedir_runtime_summary,
    record_exe_build_provenance,
    sha256_file,
)
from disk_investigator.lifecycle.safety import swap_staged_directory

# Root directory of the repository
ROOT_DIR = Path(__file__).resolve().parent
ENTRY_POINT = ROOT_DIR / "disk_investigator" / "__main__.py"
HISTORY_FILE = ROOT_DIR / "build_history.json"
TARGET_BUNDLE_NAME = "disk-investigator"
TARGET_EXE_NAME = "disk-investigator.exe"
TARGET_DIR_PATH = ROOT_DIR / TARGET_BUNDLE_NAME
TARGET_EXE_PATH = TARGET_DIR_PATH / TARGET_EXE_NAME
LEGACY_ROOT_ONEFILE_EXE = ROOT_DIR / TARGET_EXE_NAME
ICON_FILE = ROOT_DIR / "assets" / "app_icon.ico"

# Temporary directories used during PyInstaller compilation
BUILD_WORK_DIR = ROOT_DIR / "_pyinstaller_work"
BUILD_DIST_DIR = ROOT_DIR / "_pyinstaller_dist"


def get_current_package_version() -> str:
    """Reads current __version__ from disk_investigator/__init__.py."""
    init_path = ROOT_DIR / "disk_investigator" / "__init__.py"
    if init_path.exists():
        with open(init_path, "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("__version__"):
                    parts = line.split("=")
                    if len(parts) == 2:
                        return parts[1].strip().strip('"').strip("'")
    return "2.0.3"


def compute_sha256(filepath: Path) -> str:
    """Computes SHA-256 checksum of a file in 64KB blocks."""
    sha = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(65536):
            sha.update(chunk)
    return sha.hexdigest()


def format_bytes(size: int) -> str:
    """Formats raw bytes to human-readable string (KB, MB, GB)."""
    for unit in ["B", "KB", "MB", "GB"]:
        if size < 1024.0:
            return f"{size:.2f} {unit}"
        size /= 1024.0
    return f"{size:.2f} TB"


def check_target_lock() -> None:
    """
    Checks if the target binary or active runtime DLLs/PYDs are locked by a running process.
    Raises PermissionError early before starting compilation.
    """
    probe_paths: List[Path] = []
    if TARGET_EXE_PATH.exists():
        probe_paths.append(TARGET_EXE_PATH)
    if LEGACY_ROOT_ONEFILE_EXE.exists():
        probe_paths.append(LEGACY_ROOT_ONEFILE_EXE)
    internal_dir = TARGET_DIR_PATH / "_internal"
    if internal_dir.is_dir():
        for rt in sorted(internal_dir.iterdir(), key=lambda p: p.name):
            if rt.is_file() and rt.suffix.lower() in (".dll", ".pyd"):
                probe_paths.append(rt)
                if len(probe_paths) >= 12:
                    break

    for target_p in probe_paths:
        try:
            with open(target_p, "a+b"):
                pass
        except PermissionError as pe:
            print(f"[ERROR] Cannot replace '{target_p.name}': file is locked by a running process.")
            print("[ERROR] Please terminate any running instances of disk-investigator.exe or disk_investigator.exe and try again.")
            raise pe
        except OSError as oe:
            print(f"[ERROR] Target binary check failed for '{target_p.name}': {oe}")
            raise oe


def clean_project_executable() -> bool:
    """
    Safely removes compiled `--onedir` runtime folder and any stale root `--onefile` binary.
    """
    removed_any = False
    if TARGET_DIR_PATH.exists():
        try:
            shutil.rmtree(TARGET_DIR_PATH)
            print(f"[+] Removed project runtime folder: {TARGET_BUNDLE_NAME}/")
            removed_any = True
        except PermissionError as pe:
            print(f"[ERROR] Cannot delete '{TARGET_BUNDLE_NAME}/': runtime is locked by a running process.")
            raise pe
        except OSError as oe:
            print(f"[ERROR] Failed to delete '{TARGET_BUNDLE_NAME}/': {oe}")
            raise oe
    if LEGACY_ROOT_ONEFILE_EXE.exists():
        try:
            LEGACY_ROOT_ONEFILE_EXE.unlink()
            print(f"[+] Removed stale legacy binary: {LEGACY_ROOT_ONEFILE_EXE.name}")
            removed_any = True
        except PermissionError as pe:
            print(f"[ERROR] Cannot delete '{LEGACY_ROOT_ONEFILE_EXE.name}': file is locked by a running process.")
            raise pe
        except OSError as oe:
            print(f"[ERROR] Failed to delete '{LEGACY_ROOT_ONEFILE_EXE.name}': {oe}")
            raise oe
    return removed_any


def clean_temporary_build_dirs() -> None:
    """Removes PyInstaller temporary build artifacts to keep root pristine."""
    dirs_to_clean = [
        BUILD_WORK_DIR,
        BUILD_DIST_DIR,
        ROOT_DIR / "build",
        ROOT_DIR / "dist",
    ]
    for d in dirs_to_clean:
        if d.exists() and d.is_dir():
            try:
                shutil.rmtree(d, ignore_errors=True)
            except Exception as e:
                print(f"[!] Warning: Could not remove temporary dir {d}: {e}")

    # Remove lingering .spec files in root
    for spec_file in ROOT_DIR.glob("*.spec"):
        try:
            spec_file.unlink()
        except Exception:
            pass


def load_build_history() -> Dict[str, Any]:
    """Loads existing build_history.json or initializes empty schema."""
    if HISTORY_FILE.exists():
        try:
            with open(HISTORY_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, dict) and "history" in data:
                    return data
        except Exception as e:
            print(f"[!] Warning: Could not parse existing build_history.json: {e}")
    return {"latest": None, "history": []}


def save_build_history(history_data: Dict[str, Any]) -> None:
    """Saves build history cleanly to build_history.json."""
    with open(HISTORY_FILE, "w", encoding="utf-8") as f:
        json.dump(history_data, f, indent=2, ensure_ascii=False)
    print(f"[+] Updated build manifest: {HISTORY_FILE.name}")


def show_build_history() -> None:
    """Prints formatted build history table."""
    data = load_build_history()
    history = data.get("history", [])
    if not history:
        print("[*] No builds recorded yet in build_history.json.")
        return

    print("\n=======================================================")
    print("               DISK INVESTIGATOR BUILD HISTORY        ")
    print("=======================================================")
    print(f"Total builds recorded: {len(history)}\n")
    for item in history:
        b_num = item.get("build_number", "?")
        ver = item.get("version", "?")
        ts = item.get("timestamp", "?")
        size = item.get("file_size_formatted", "?")
        sha = item.get("sha256", "?")[:16] + "..." if item.get("sha256") else "?"
        dur = f"{item.get('build_duration_sec', 0):.1f}s"
        print(f"Build #{b_num:02d} | v{ver:<7} | {ts} | {size:>9} | SHA: {sha} | Time: {dur}")
    print("=======================================================\n")


def build_executable(version_override: Optional[str] = None) -> bool:
    """
    Executes the PyInstaller packaging workflow.
    Ensures single executable in root, clean temporary folders, and history tracking.
    """
    start_time = time.time()
    version = version_override or get_current_package_version()

    print(f"=======================================================")
    print(f" Packaging disk_investigator v{version} as Onedir CLI ")
    print(f"=======================================================")
    print(f"Python Runtime:    {sys.executable} ({platform.python_version()})")
    print(f"Platform:          {platform.system()} {platform.release()} ({platform.machine()})")
    print(f"Workspace Root:    {ROOT_DIR}")
    print(f"Target Output:     {TARGET_BUNDLE_NAME}/ ({TARGET_EXE_NAME})")
    print(f"=======================================================\n")

    # Step 1: Pre-build lock check on target executable
    print("[1/6] Checking write availability for target executable...")
    try:
        check_target_lock()
    except Exception:
        return False

    # Step 2: Clean up previous temporary build artifacts
    print("[2/6] Cleaning up previous temporary build directories...")
    clean_temporary_build_dirs()

    # Step 3: Check PyInstaller availability
    print("[3/6] Verifying PyInstaller availability...")
    try:
        import PyInstaller  # type: ignore
        pyinstaller_version = getattr(PyInstaller, "__version__", "unknown")
        print(f"[+] Found PyInstaller v{pyinstaller_version}")
    except ImportError:
        print("[ERROR] PyInstaller is not installed in the current Python environment.")
        print("[ERROR] Please install it using: pip install pyinstaller")
        return False

    # Prepare directories
    BUILD_WORK_DIR.mkdir(parents=True, exist_ok=True)
    BUILD_DIST_DIR.mkdir(parents=True, exist_ok=True)

    # Step 4: Run PyInstaller into temporary dist directory (--onedir)
    print("[4/6] Compiling onedir CLI runtime bundle with PyInstaller...")
    add_data_delimiter = ";" if sys.platform == "win32" else ":"
    rules_dir = ROOT_DIR / "disk_investigator" / "rules"
    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onedir",
        "--contents-directory=_internal",
        f"--name={TARGET_BUNDLE_NAME}",
        f"--distpath={str(BUILD_DIST_DIR)}",
        f"--workpath={str(BUILD_WORK_DIR)}",
        f"--specpath={str(BUILD_WORK_DIR)}",
        "--hidden-import=tkinter",
        "--hidden-import=tkinter.ttk",
        "--hidden-import=disk_investigator.cleanup.approval_gui",
    ]
    if rules_dir.is_dir():
        cmd.append(f"--add-data={str(rules_dir)}{add_data_delimiter}disk_investigator/rules")
    if ICON_FILE.exists():
        cmd.append(f"--icon={str(ICON_FILE)}")
    cmd.append(str(ENTRY_POINT))

    print(f"[*] Running: {' '.join(cmd)}")
    proc = subprocess.run(cmd, cwd=str(ROOT_DIR))

    if proc.returncode != 0:
        print(f"[ERROR] PyInstaller compilation failed with exit code {proc.returncode}")
        clean_temporary_build_dirs()
        return False

    compiled_dir = BUILD_DIST_DIR / TARGET_BUNDLE_NAME
    compiled_binary = compiled_dir / TARGET_EXE_NAME
    compiled_internal = compiled_dir / "_internal"
    if not compiled_binary.is_file() or not compiled_internal.is_dir():
        print(f"[ERROR] Expected onedir runtime not found at: {compiled_dir}")
        clean_temporary_build_dirs()
        return False

    # Step 5: Verification Quality Gate on staging binary BEFORE replacing root output
    print("[5/6] Verifying staged --onedir executable (--version and doctor smoke test)...")
    try:
        ver_proc = subprocess.run(
            [str(compiled_binary), "--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
        if ver_proc.returncode != 0:
            print(f"[ERROR] Staged binary self-test failed with exit code {ver_proc.returncode}")
            print(ver_proc.stderr)
            clean_temporary_build_dirs()
            return False

        version_output = ver_proc.stdout.strip() or ver_proc.stderr.strip()
        print(f"[+] Staged binary --version OK: '{version_output}'")

        doc_proc = subprocess.run(
            [str(compiled_binary), "doctor"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
        if doc_proc.returncode != 0:
            print(f"[ERROR] Staged binary doctor check failed with exit code {doc_proc.returncode}")
            print(doc_proc.stderr)
            clean_temporary_build_dirs()
            return False
        print("[+] Staged binary doctor check OK.")
    except Exception as e:
        print(f"[ERROR] Quality gate test exception: {e}")
        clean_temporary_build_dirs()
        return False

    # Step 6: Atomic swap into project root & cleanup
    print("[6/6] Atomic swap of new --onedir runtime to project root & recording history...")
    staging_swap_dir = ROOT_DIR / f".staging_cli_{os.getpid()}_{uuid.uuid4().hex[:8]}"
    try:
        shutil.move(str(compiled_dir), str(staging_swap_dir))
        swap_staged_directory(staging_swap_dir, TARGET_DIR_PATH, trusted_root=ROOT_DIR)
        if LEGACY_ROOT_ONEFILE_EXE.exists():
            LEGACY_ROOT_ONEFILE_EXE.unlink()
    except Exception as e:
        print(f"[ERROR] Failed atomic swap to {TARGET_DIR_PATH}: {e}")
        if staging_swap_dir.exists():
            shutil.rmtree(staging_swap_dir, ignore_errors=True)
        clean_temporary_build_dirs()
        return False

    clean_temporary_build_dirs()

    # Compute binary & runtime bundle metadata
    file_size = TARGET_EXE_PATH.stat().st_size
    formatted_size = format_bytes(file_size)
    sha256_hash = compute_sha256(TARGET_EXE_PATH)
    runtime_summary = collect_onedir_runtime_summary(TARGET_DIR_PATH)
    bundle_size_bytes = runtime_summary["total_size"]
    duration_sec = time.time() - start_time
    iso_timestamp = datetime.datetime.now().astimezone().isoformat()

    print(f"[+] Output directory:  {TARGET_BUNDLE_NAME}/")
    print(f"[+] Output executable: {TARGET_BUNDLE_NAME}/{TARGET_EXE_NAME}")
    print(f"[+] EXE Size:          {formatted_size} ({file_size:,} bytes)")
    print(f"[+] Bundle Size:       {format_bytes(bundle_size_bytes)} ({bundle_size_bytes:,} bytes, {runtime_summary['file_count']} files)")
    print(f"[+] EXE SHA-256:       {sha256_hash}")
    print(f"[+] Runtime Digest:    {runtime_summary['runtime_digest']}")
    print(f"[+] Build Time:        {duration_sec:.2f} seconds")

    # Update build_history.json
    history_data = load_build_history()
    existing_history: List[Dict[str, Any]] = history_data.get("history", [])
    next_build_number = len(existing_history) + 1

    build_entry: Dict[str, Any] = {
        "build_number": next_build_number,
        "version": version,
        "packaging_mode": "onedir",
        "timestamp": iso_timestamp,
        "executable": f"{TARGET_BUNDLE_NAME}/{TARGET_EXE_NAME}",
        "file_size_bytes": file_size,
        "file_size_formatted": formatted_size,
        "bundle_size_bytes": bundle_size_bytes,
        "bundle_file_count": runtime_summary["file_count"],
        "runtime_digest": runtime_summary["runtime_digest"],
        "sha256": sha256_hash,
        "build_duration_sec": round(duration_sec, 2),
        "python_version": platform.python_version(),
        "pyinstaller_version": pyinstaller_version,
        "platform": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "status": "SUCCESS",
    }

    existing_history.append(build_entry)
    history_data["latest"] = build_entry
    history_data["history"] = existing_history
    save_build_history(history_data)

    pkg_dir = ROOT_DIR / "disk_investigator"
    cli_sources: List[Path] = [
        ENTRY_POINT,
        Path(__file__),
        ROOT_DIR / "build_provenance_helper.py",
        ICON_FILE,
    ]
    for fp in sorted(pkg_dir.rglob("*")):
        if fp.is_file() and "tests" not in fp.relative_to(pkg_dir).parts and "__pycache__" not in fp.parts:
            cli_sources.append(fp)
    expected_cli_embedded: Dict[str, str] = {}
    if rules_dir.is_dir():
        for rf in sorted(rules_dir.glob("*.json")):
            expected_cli_embedded[f"disk_investigator/rules/{rf.name}"] = sha256_file(rf)

    record_exe_build_provenance(
        repo_root=ROOT_DIR,
        target="cli",
        version=version,
        exe_path=TARGET_EXE_PATH,
        build_cmd=cmd,
        work_dir=BUILD_WORK_DIR,
        dist_dir=BUILD_DIST_DIR,
        pyinstaller_version=pyinstaller_version,
        source_input_paths=cli_sources,
        expected_embedded_hashes=expected_cli_embedded,
        build_info_record=None,
        exit_code=0,
        packaging_mode="onedir",
        runtime_dir=TARGET_DIR_PATH,
    )
    print(f"[+] Updated per-EXE provenance: build_provenance.json (target=cli)")

    print("\n=======================================================")
    print("           PACKAGING COMPLETED SUCCESSFULLY           ")
    print(f" Build #{next_build_number} | v{version} | {TARGET_BUNDLE_NAME}/{TARGET_EXE_NAME} ")
    print("=======================================================\n")
    return True


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="build_exe.py",
        description="Packager for disk_investigator into a single root .exe with build history.",
    )
    parser.add_argument(
        "--clean-only",
        action="store_true",
        help="Remove existing root .exe and temporary build folders without building.",
    )
    parser.add_argument(
        "--history",
        action="store_true",
        help="Display build history from build_history.json and exit.",
    )
    parser.add_argument(
        "--version",
        dest="version_override",
        default=None,
        help="Override version recorded in manifest and build.",
    )

    args = parser.parse_args()

    if args.history:
        show_build_history()
        return 0

    if args.clean_only:
        print("[*] Cleaning project executable and temporary build directories...")
        clean_project_executable()
        clean_temporary_build_dirs()
        print("[+] Cleanup complete.")
        return 0

    success = build_executable(version_override=args.version_override)
    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
