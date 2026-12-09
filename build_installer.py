#!/usr/bin/env python3
"""
build_installer.py - Builds the Canonical 1-Click All-in-One Installer
(disk-investigator-setup.exe) for Disk Investigator.

Embeds:
1. disk-investigator-runtime.zip (Deterministic --onedir CLI runtime archive: disk-investigator.exe + _internal/)
2. skills/disk-investigator/ (Antigravity, Codex CLI, Claude Code AI Agent Skill Bundle)
3. README.md (Technical Reference & User Guide)

Outputs:
Exactly one self-contained, single-file offline installer executable into the project root:
'disk-investigator-setup.exe'.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Dict, List

from build_provenance_helper import record_exe_build_provenance, sha256_file

ROOT_DIR = Path(__file__).resolve().parent
ENTRY_POINT = ROOT_DIR / "installer.py"
TARGET_EXE_NAME = "disk-investigator-setup.exe"
TARGET_EXE_PATH = ROOT_DIR / TARGET_EXE_NAME

CLI_RUNTIME_DIR = ROOT_DIR / "disk-investigator"
BINARY_PAYLOAD = CLI_RUNTIME_DIR / "disk-investigator.exe"
CLI_INTERNAL_DIR = CLI_RUNTIME_DIR / "_internal"
SKILL_PAYLOAD = ROOT_DIR / "skills" / "disk-investigator" / "SKILL.md"
README_PAYLOAD = ROOT_DIR / "README.md"
BUILD_INFO_PAYLOAD = ROOT_DIR / "build_info.json"
ICON_PAYLOAD = ROOT_DIR / "assets" / "app_icon.ico"
ICON_PNG_PAYLOAD = ROOT_DIR / "assets" / "app_icon.png"
LOGO_GUI_PAYLOAD = ROOT_DIR / "assets" / "logo_48.png"


def get_current_version() -> str:
    """Reads current __version__ from disk_investigator/__init__.py."""
    init_file = ROOT_DIR / "disk_investigator" / "__init__.py"
    if init_file.exists():
        with open(init_file, "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("__version__"):
                    parts = line.split("=")
                    if len(parts) == 2:
                        return parts[1].strip().strip('"').strip("'")
    raise RuntimeError("Cannot resolve __version__ from disk_investigator/__init__.py")

BUILD_WORK_DIR = ROOT_DIR / "_pyinstaller_installer_work"
BUILD_DIST_DIR = ROOT_DIR / "_pyinstaller_installer_dist"


def compute_sha256(filepath: Path) -> str:
    """Computes SHA-256 digest in 64KB chunks."""
    sha = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(65536):
            sha.update(chunk)
    return sha.hexdigest()


def format_bytes(size: int) -> str:
    """Formats bytes into human-readable string."""
    for unit in ["B", "KB", "MB", "GB"]:
        if size < 1024.0:
            return f"{size:.2f} {unit}"
        size /= 1024.0
    return f"{size:.2f} TB"


def clean_temporary_dirs() -> None:
    """Cleans temporary compilation directories."""
    for d in [BUILD_WORK_DIR, BUILD_DIST_DIR]:
        if d.exists() and d.is_dir():
            try:
                shutil.rmtree(d, ignore_errors=True)
            except Exception:
                pass


def verify_payload_exists() -> bool:
    """Ensures all required embedded assets and portable skill bundle files exist before packaging."""
    if str(ROOT_DIR) not in sys.path:
        sys.path.insert(0, str(ROOT_DIR))
    from disk_investigator.lifecycle.common import SKILL_BUNDLE_REL_FILES

    missing = []
    if not CLI_RUNTIME_DIR.is_dir():
        missing.append(f"Onedir runtime folder: {CLI_RUNTIME_DIR.name}/")
    if not BINARY_PAYLOAD.is_file():
        missing.append(f"CLI launcher: {CLI_RUNTIME_DIR.name}/{BINARY_PAYLOAD.name}")
    if not CLI_INTERNAL_DIR.is_dir():
        missing.append(f"CLI internal dir: {CLI_RUNTIME_DIR.name}/{CLI_INTERNAL_DIR.name}/")
    if not SKILL_PAYLOAD.exists():
        missing.append(f"Skill payload: {SKILL_PAYLOAD}")
    if not README_PAYLOAD.exists():
        missing.append(f"Readme payload: {README_PAYLOAD.name}")

    skill_root = SKILL_PAYLOAD.parent
    for rel_posix in SKILL_BUNDLE_REL_FILES:
        bundle_asset = skill_root / Path(rel_posix)
        if not bundle_asset.is_file():
            missing.append(f"Skill bundle asset: {rel_posix} ({bundle_asset})")

    if missing:
        print("[ERROR] Cannot build installer because required assets are missing:")
        for m in missing:
            print(f"  - {m}")
        if not CLI_RUNTIME_DIR.is_dir() or not BINARY_PAYLOAD.is_file():
            print("[*] Hint: Run 'python build_exe.py' first to compile disk-investigator/ (--onedir).")
        return False
    return True


def build_installer() -> bool:
    """Executes PyInstaller to bundle installer.py and its assets."""
    start_time = time.time()
    print("=======================================================")
    print("   BUILDING CANONICAL 1-CLICK ALL-IN-ONE SETUP EXE    ")
    print("=======================================================")
    print(f"Target Binary:     {TARGET_EXE_NAME}")
    print(f"Workspace Root:    {ROOT_DIR}")
    print("=======================================================\n")

    # Step 1: Check payload assets
    print("[1/5] Verifying embedded assets...")
    if not verify_payload_exists():
        return False

    # Check lock on destination
    if TARGET_EXE_PATH.exists():
        try:
            with open(TARGET_EXE_PATH, "a+b"):
                pass
        except PermissionError:
            print(f"[ERROR] '{TARGET_EXE_NAME}' is currently running or locked by another process.")
            return False

    # Step 2: Clean temp dirs & write build_info.json
    print("[2/5] Cleaning temporary build folders & writing build_info.json...")
    clean_temporary_dirs()
    BUILD_WORK_DIR.mkdir(parents=True, exist_ok=True)
    BUILD_DIST_DIR.mkdir(parents=True, exist_ok=True)

    try:
        import PyInstaller  # type: ignore
        pyinstaller_version = getattr(PyInstaller, "__version__", "unknown")
    except Exception:
        pyinstaller_version = "unknown"

    if str(ROOT_DIR) not in sys.path:
        sys.path.insert(0, str(ROOT_DIR))
    from disk_investigator.lifecycle.common import RUNTIME_BUNDLE_ARCHIVE_NAME, SKILL_BUNDLE_REL_FILES
    from disk_investigator.lifecycle.safety import build_deterministic_dir_zip

    runtime_zip_payload = BUILD_WORK_DIR / RUNTIME_BUNDLE_ARCHIVE_NAME
    runtime_zip_sha, _runtime_file_hashes = build_deterministic_dir_zip(
        CLI_RUNTIME_DIR,
        runtime_zip_payload,
        trusted_root=BUILD_WORK_DIR,
    )
    print(
        f"[+] Packed deterministic CLI runtime archive: {runtime_zip_payload.name} "
        f"({format_bytes(runtime_zip_payload.stat().st_size)})"
    )

    version = get_current_version()
    build_info_data = {
        "version": version,
        "release_tag": f"v{version}",
        "cli_packaging_mode": "onedir",
        "cli_exe_sha256": sha256_file(BINARY_PAYLOAD),
        "cli_runtime_archive_sha256": runtime_zip_sha,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    with open(BUILD_INFO_PAYLOAD, "w", encoding="utf-8", newline="") as f:
        json.dump(build_info_data, f, indent=2)
    setup_build_info_record = {
        "path": "build_info.json",
        "size": BUILD_INFO_PAYLOAD.stat().st_size,
        "sha256": sha256_file(BUILD_INFO_PAYLOAD),
        "content": build_info_data,
    }

    # Step 3: Run PyInstaller
    print(f"[3/5] Compiling single-file Setup EXE (v{version}) with embedded --onedir CLI runtime...")
    add_data_delimiter = ";" if sys.platform == "win32" else ":"

    skill_bundle_dir = ROOT_DIR / "skills" / "disk-investigator"
    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--noconsole",
        f"--name={TARGET_EXE_PATH.stem}",
        f"--distpath={str(BUILD_DIST_DIR)}",
        f"--workpath={str(BUILD_WORK_DIR)}",
        f"--specpath={str(BUILD_WORK_DIR)}",
        "--hidden-import=tkinter",
        "--hidden-import=tkinter.ttk",
        "--hidden-import=disk_investigator.lifecycle.installer_gui",
        f"--add-data={str(runtime_zip_payload)}{add_data_delimiter}.",
        f"--add-data={str(SKILL_PAYLOAD)}{add_data_delimiter}.",
        f"--add-data={str(README_PAYLOAD)}{add_data_delimiter}.",
        f"--add-data={str(BUILD_INFO_PAYLOAD)}{add_data_delimiter}.",
    ]
    if skill_bundle_dir.is_dir():
        cmd.append(f"--add-data={str(skill_bundle_dir)}{add_data_delimiter}skills/disk-investigator")
    if ICON_PAYLOAD.exists():
        cmd.append(f"--icon={str(ICON_PAYLOAD)}")
        cmd.append(f"--add-data={str(ICON_PAYLOAD)}{add_data_delimiter}.")
    if ICON_PNG_PAYLOAD.exists():
        cmd.append(f"--add-data={str(ICON_PNG_PAYLOAD)}{add_data_delimiter}.")
    if LOGO_GUI_PAYLOAD.exists():
        cmd.append(f"--add-data={str(LOGO_GUI_PAYLOAD)}{add_data_delimiter}.")
    cmd.append(str(ENTRY_POINT))

    print(f"[*] Running: {' '.join(cmd)}")
    proc = subprocess.run(cmd, cwd=str(ROOT_DIR))

    if proc.returncode != 0:
        print(f"[ERROR] PyInstaller failed with exit code {proc.returncode}")
        clean_temporary_dirs()
        return False

    compiled_installer = BUILD_DIST_DIR / TARGET_EXE_NAME
    if not compiled_installer.exists():
        print(f"[ERROR] Compiled installer not found at {compiled_installer}")
        clean_temporary_dirs()
        return False

    # Step 4: Quality Gate verification
    print("[4/5] Verifying compiled Setup EXE (--help & --version smoke tests)...")
    try:
        smoke_proc = subprocess.run(
            [str(compiled_installer), "--help"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
        if smoke_proc.returncode != 0:
            print(f"[ERROR] Setup EXE self-test failed with code {smoke_proc.returncode}")
            print(smoke_proc.stderr)
            clean_temporary_dirs()
            return False

        ver_proc = subprocess.run(
            [str(compiled_installer), "--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
        if ver_proc.returncode != 0:
            print(f"[ERROR] Setup EXE --version self-test failed with code {ver_proc.returncode}")
            print(ver_proc.stderr)
            clean_temporary_dirs()
            return False

        ver_output = ver_proc.stdout.strip() or ver_proc.stderr.strip()
        if version not in ver_output:
            print(f"[ERROR] Version mismatch! Expected {version}, got: {ver_output}")
            clean_temporary_dirs()
            return False
        print(f"[+] Setup EXE self-test OK (--help & --version: {ver_output}).")
    except Exception as e:
        print(f"[ERROR] Setup EXE smoke test exception: {e}")
        clean_temporary_dirs()
        return False

    # Step 5: Atomic swap to root
    print("[5/5] Performing atomic swap to root folder...")
    try:
        os.replace(str(compiled_installer), str(TARGET_EXE_PATH))
    except Exception as e:
        print(f"[ERROR] Failed atomic swap to {TARGET_EXE_PATH}: {e}")
        clean_temporary_dirs()
        return False

    expected_setup_embedded: Dict[str, str] = {
        RUNTIME_BUNDLE_ARCHIVE_NAME: runtime_zip_sha,
        "SKILL.md": sha256_file(SKILL_PAYLOAD),
        "README.md": sha256_file(README_PAYLOAD),
        "build_info.json": setup_build_info_record["sha256"],
    }
    if skill_bundle_dir.is_dir():
        expected_setup_embedded["skills/disk-investigator/SKILL.md"] = sha256_file(SKILL_PAYLOAD)
        for rel_posix in SKILL_BUNDLE_REL_FILES:
            asset_p = skill_bundle_dir / Path(rel_posix)
            if asset_p.is_file():
                expected_setup_embedded[f"skills/disk-investigator/{rel_posix}"] = sha256_file(asset_p)
    for opt_icon in (ICON_PAYLOAD, ICON_PNG_PAYLOAD, LOGO_GUI_PAYLOAD):
        if opt_icon.exists():
            expected_setup_embedded[opt_icon.name] = sha256_file(opt_icon)

    setup_intermediate_inputs = [
        setup_build_info_record,
        {
            "path": RUNTIME_BUNDLE_ARCHIVE_NAME,
            "size": runtime_zip_payload.stat().st_size,
            "sha256": runtime_zip_sha,
        },
    ]

    clean_temporary_dirs()

    setup_sources: List[Path] = [
        ENTRY_POINT,
        Path(__file__),
        ROOT_DIR / "build_provenance_helper.py",
        SKILL_PAYLOAD,
        README_PAYLOAD,
        ICON_PAYLOAD,
        ICON_PNG_PAYLOAD,
        LOGO_GUI_PAYLOAD,
    ]
    pkg_dir = ROOT_DIR / "disk_investigator"
    for fp in sorted(pkg_dir.rglob("*")):
        if fp.is_file() and "tests" not in fp.relative_to(pkg_dir).parts and "__pycache__" not in fp.parts:
            setup_sources.append(fp)
    if skill_bundle_dir.is_dir():
        for sp in sorted(skill_bundle_dir.rglob("*")):
            if sp.is_file():
                setup_sources.append(sp)

    record_exe_build_provenance(
        repo_root=ROOT_DIR,
        target="setup",
        version=version,
        exe_path=TARGET_EXE_PATH,
        build_cmd=cmd,
        work_dir=BUILD_WORK_DIR,
        dist_dir=BUILD_DIST_DIR,
        pyinstaller_version=pyinstaller_version,
        source_input_paths=setup_sources,
        expected_embedded_hashes=expected_setup_embedded,
        build_info_record=setup_intermediate_inputs[0],
        exit_code=0,
    )
    print("[+] Updated per-EXE provenance: build_provenance.json (target=setup)")

    file_size = TARGET_EXE_PATH.stat().st_size
    duration_sec = time.time() - start_time
    sha256_hash = compute_sha256(TARGET_EXE_PATH)

    print("\n=======================================================")
    print("      SETUP EXE PACKAGING COMPLETED SUCCESSFULLY       ")
    print(f" Output:   {TARGET_EXE_PATH.name}")
    print(f" Size:     {format_bytes(file_size)} ({file_size:,} bytes)")
    print(f" SHA-256:  {sha256_hash}")
    print(f" Duration: {duration_sec:.2f} seconds")
    print("=======================================================\n")
    return True


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="build_installer.py",
        description="Packager for disk-investigator-setup.exe.",
    )
    args = parser.parse_args()
    success = build_installer()
    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
