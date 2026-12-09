"""
Shared lifecycle utilities and constants for Disk Investigator.
Used across installer, uninstaller, CLI, and CI build systems.
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import hashlib
import json
import os
import shutil
import subprocess
import sys
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

APP_NAME = "DiskInvestigator"
APP_DISPLAY_NAME = "Disk Investigator"
PRIMARY_EXE_NAME = "disk-investigator.exe"
LEGACY_EXE_NAME = "disk_investigator.exe"
PROCESS_GUARD_EXE_NAMES: Tuple[str, ...] = (PRIMARY_EXE_NAME, LEGACY_EXE_NAME)
SKILL_FOLDER_NAME = "disk-investigator"
LEGACY_SKILL_FOLDER_NAME = "disk-cleanup"
RUNTIME_INTERNAL_DIR_NAME = "_internal"
RUNTIME_BUNDLE_ARCHIVE_NAME = "disk-investigator-runtime.zip"
SKILL_BUNDLE_REL_FILES: Tuple[str, ...] = (
    "agents/openai.yaml",
    "adapters/claude-code/SKILL.md",
    "references/cli-contract.md",
    "references/safety-policy.md",
    "references/workflow.md",
    "references/troubleshooting.md",
)
CODEX_SKILL_BUNDLE_REL_FILES: Tuple[str, ...] = (
    "agents/openai.yaml",
    "references/cli-contract.md",
    "references/safety-policy.md",
    "references/workflow.md",
    "references/troubleshooting.md",
)
CLAUDE_SKILL_BUNDLE_REL_FILES: Tuple[str, ...] = (
    "references/cli-contract.md",
    "references/safety-policy.md",
    "references/workflow.md",
    "references/troubleshooting.md",
)
SECONDARY_AGENT_DEFS: Tuple[Tuple[str, str, str, Tuple[str, ...]], ...] = (
    ("codex", "OpenAI Codex CLI", ".codex", CODEX_SKILL_BUNDLE_REL_FILES),
    ("claude_code", "Claude Code", ".claude", CLAUDE_SKILL_BUNDLE_REL_FILES),
)
LEGACY_SKILL_MANAGED_REL_FILES: Tuple[str, ...] = (
    "SKILL.md",
    "references/README.md",
) + SKILL_BUNDLE_REL_FILES
GITHUB_REPO = "codevcn/disk-investigator"

RELEASE_ASSETS: List[str] = [
    "disk-investigator-setup.exe",
    "disk-investigator-uninstall.exe",
]

KNOWN_OWNED_SUBDIRS: Set[str] = {
    "bin",
    "lifecycle",
    "logs",
    "cache",
    "plans",
    "updates",
    ".investigation_cache",
}

KNOWN_OWNED_FILES: Set[str] = {
    "readme.md",
    "install_manifest.json",
    "uninstall.cmd",
    "disk-investigator.exe",
    "disk_investigator.exe",
    "disk-investigator-setup.exe",
    "disk-investigator-uninstall.exe",
}


class ProcessState(str, Enum):
    """Tri-state process verification status."""
    NOT_RUNNING = "NOT_RUNNING"
    RUNNING = "RUNNING"
    UNKNOWN = "UNKNOWN"


def check_process_state(exe_name: str) -> ProcessState:
    """
    Check if an executable is actively running on Windows without terminating it.
    Strict fail-closed: returns ProcessState.UNKNOWN on any error, timeout, or non-zero exit.
    """
    if sys.platform != "win32":
        return ProcessState.NOT_RUNNING

    try:
        proc = subprocess.run(
            ["tasklist", "/FI", f"IMAGENAME eq {exe_name}", "/NH"],
            capture_output=True,
            text=True,
            timeout=3,
            shell=False,
        )
        if proc.returncode != 0:
            return ProcessState.UNKNOWN
        stdout = proc.stdout.lower()
        if exe_name.lower() in stdout:
            return ProcessState.RUNNING
        return ProcessState.NOT_RUNNING
    except Exception:
        return ProcessState.UNKNOWN


def check_process_states(
    exe_names: Tuple[str, ...] = PROCESS_GUARD_EXE_NAMES,
    check_fn: Optional[Callable[[str], ProcessState]] = None,
) -> Tuple[Optional[str], ProcessState]:
    """
    Evaluates tri-state running status across one or more executable image names.
    Fail-closed: returns the first RUNNING or UNKNOWN executable immediately.
    """
    probe = check_fn or check_process_state
    for exe_name in exe_names:
        state = probe(exe_name)
        if state != ProcessState.NOT_RUNNING:
            return exe_name, state
    return None, ProcessState.NOT_RUNNING


def compute_sha256(filepath: Path) -> str:
    """Computes SHA-256 hash of a file safely in 64KB blocks."""
    sha = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(65536):
            sha.update(chunk)
    return sha.hexdigest()


def get_resource_path(relative_name: str) -> Path:
    """
    Returns absolute path to embedded or project resource.
    Supports PyInstaller bundled mode (_MEIPASS) and source repository mode.
    """
    if hasattr(sys, "_MEIPASS"):
        candidate = Path(sys._MEIPASS) / relative_name  # type: ignore
        if candidate.exists():
            return candidate

    # Find project root by searching upwards for marker files
    current = Path(__file__).resolve().parent
    for parent in [current] + list(current.parents):
        if (parent / "disk_investigator").is_dir() or (parent / "build_exe.py").is_file():
            root_candidate = parent / relative_name
            if root_candidate.exists():
                return root_candidate
            # Check specific subfolder candidates
            if relative_name == "SKILL.md":
                sk = parent / "skills" / SKILL_FOLDER_NAME / "SKILL.md"
                if sk.exists():
                    return sk
            elif relative_name == "README.md":
                rm = parent / "README.md"
                if rm.exists():
                    return rm
            elif relative_name == PRIMARY_EXE_NAME:
                de = parent / PRIMARY_EXE_NAME
                if de.exists():
                    return de
            elif relative_name == "disk-investigator-setup.exe":
                se = parent / "disk-investigator-setup.exe"
                if se.exists():
                    return se
            elif relative_name == "disk-investigator-uninstall.exe":
                ue = parent / "disk-investigator-uninstall.exe"
                if ue.exists():
                    return ue
            asset_candidate = parent / "assets" / relative_name
            if asset_candidate.exists():
                return asset_candidate
            return root_candidate

    return Path(relative_name).resolve()


def get_app_version() -> str:
    """
    Retrieves authoritative version from embedded build_info.json (in frozen EXE mode)
    or disk_investigator/__init__.py (in source mode).
    Prevents stale untracked build_info.json files from overriding source __version__.
    """
    # 1. Check embedded build_info.json in PyInstaller frozen bundled mode only
    if hasattr(sys, "_MEIPASS"):
        build_info_path = get_resource_path("build_info.json")
        if build_info_path and build_info_path.exists():
            try:
                with open(build_info_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    if data.get("version"):
                        return str(data["version"]).strip()
            except Exception:
                pass

    # 2. Check disk_investigator/__init__.py (authoritative source of truth)
    try:
        from disk_investigator import __version__
        return __version__
    except Exception:
        pass

    # 3. Fallback to reading file directly
    current = Path(__file__).resolve().parent
    for parent in [current] + list(current.parents):
        init_file = parent / "disk_investigator" / "__init__.py"
        if init_file.exists():
            try:
                with open(init_file, "r", encoding="utf-8") as f:
                    for line in f:
                        if line.startswith("__version__"):
                            return line.split("=")[1].strip().strip('"').strip("'")
            except Exception:
                pass

    return "unknown"


def get_target_directories() -> Tuple[Path, Path, Path, Path]:
    """
    Returns canonical target installation directories:
    1. install_dir: %LOCALAPPDATA%\\DiskInvestigator
    2. bin_dir: %LOCALAPPDATA%\\DiskInvestigator\\bin
    3. skill_dir: %USERPROFILE%\\.gemini\\config\\skills\\disk-investigator
    4. skill_ref_dir: %USERPROFILE%\\.gemini\\config\\skills\\disk-investigator\\references
    """
    local_app_data = os.environ.get("LOCALAPPDATA")
    if not local_app_data:
        local_app_data = str(Path.home() / "AppData" / "Local")

    user_profile = os.environ.get("USERPROFILE")
    if not user_profile:
        user_profile = str(Path.home())

    install_dir = Path(local_app_data) / APP_NAME
    bin_dir = install_dir / "bin"
    skill_dir = Path(user_profile) / ".gemini" / "config" / "skills" / SKILL_FOLDER_NAME
    skill_ref_dir = skill_dir / "references"

    return install_dir, bin_dir, skill_dir, skill_ref_dir


def get_legacy_skill_dir(skill_dir: Path) -> Optional[Path]:
    """
    Resolves the companion v2.x legacy skill directory ('disk-cleanup') safely next to
    a canonical 'disk-investigator' skill_dir, returning None for unrelated custom paths.
    """
    if skill_dir.name.lower() != SKILL_FOLDER_NAME.lower():
        return None
    return skill_dir.parent / LEGACY_SKILL_FOLDER_NAME


def resolve_profile_root_from_skill_dir(skill_dir: Path) -> Optional[Path]:
    """
    Returns the user profile directory iff `skill_dir` matches the canonical Antigravity
    layout `<home>/.gemini/config/skills/disk-investigator`; returns None for custom test paths.
    """
    parts = [p.lower() for p in skill_dir.parts]
    if len(parts) < 5:
        return None
    if tuple(parts[-4:]) != (".gemini", "config", "skills", SKILL_FOLDER_NAME.lower()):
        return None
    return skill_dir.parents[3]


def get_secondary_agent_skill_dirs(
    primary_skill_dir: Path,
    include_absent: bool = False,
) -> Dict[str, Path]:
    """
    Resolves secondary agent skill directories (`codex`, `claude_code`) when `primary_skill_dir`
    lies inside `<profile>/.gemini/config/skills/disk-investigator`.
    When `include_absent` is False, includes only agents whose host root directory (`.codex`, `.claude`)
    already exists on disk so we do not create unsolicited dot-directories.
    """
    profile_root = resolve_profile_root_from_skill_dir(primary_skill_dir)
    if profile_root is None:
        return {}

    result: Dict[str, Path] = {}
    for agent_key, _label, dotdir, _rel_files in SECONDARY_AGENT_DEFS:
        agent_home = profile_root / dotdir
        target_dir = agent_home / "skills" / SKILL_FOLDER_NAME
        if include_absent:
            result[agent_key] = target_dir
            continue
        if os.path.lexists(str(agent_home)) and (agent_home.is_dir() or os.path.islink(str(agent_home))):
            result[agent_key] = target_dir
    return result


def build_lifecycle_trusted_roots(
    install_dir: Path,
    primary_skill_dir: Path,
    prev_manifest: Optional[Dict[str, Any]] = None,
) -> List[Path]:
    """
    Builds a deduplicated list of trusted lifecycle roots covering install_dir, primary Antigravity
    skill_dir, canonical Codex/Claude skill dirs, and safe recorded secondary_skills paths.
    """
    candidates: List[Path] = [install_dir, primary_skill_dir]
    candidates.extend(get_secondary_agent_skill_dirs(primary_skill_dir, include_absent=True).values())

    profile_root = resolve_profile_root_from_skill_dir(primary_skill_dir)
    if isinstance(prev_manifest, dict):
        sec_map = prev_manifest.get("secondary_skills")
        if isinstance(sec_map, dict):
            for agent_key, sub in sec_map.items():
                if not isinstance(sub, dict):
                    continue
                sec_dir_str = sub.get("skill_dir")
                if not isinstance(sec_dir_str, str) or not sec_dir_str.strip():
                    continue
                sec_dir_p = Path(sec_dir_str)
                if ".." in sec_dir_p.parts:
                    continue
                if profile_root is not None:
                    expected_canonical = get_secondary_agent_skill_dirs(
                        primary_skill_dir, include_absent=True
                    ).get(str(agent_key))
                    if expected_canonical is None:
                        continue
                    try:
                        if sec_dir_p.resolve(strict=False) != expected_canonical.resolve(strict=False):
                            continue
                    except Exception:
                        continue
                candidates.append(sec_dir_p)

    deduped: List[Path] = []
    seen: Set[str] = set()
    for cand in candidates:
        try:
            key = os.path.normcase(os.fspath(cand.resolve(strict=False)))
        except Exception:
            key = os.path.normcase(os.fspath(cand))
        if key not in seen:
            seen.add(key)
            deduped.append(cand)
    return deduped


def build_claude_code_standalone_skill_md(canonical_skill_text: str) -> str:
    """
    Builds a self-contained Claude Code SKILL.md from canonical SKILL.md by injecting
    `disable-model-invocation: true` into YAML frontmatter while keeping local `references/*` links intact.
    """
    normalized = canonical_skill_text.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")
    if len(lines) >= 3 and lines[0].strip() == "---":
        close_idx: Optional[int] = None
        for idx in range(1, len(lines)):
            if lines[idx].strip() == "---":
                close_idx = idx
                break
        if close_idx is not None:
            fm_lines = lines[1:close_idx]
            if not any(line.strip().lower().startswith("disable-model-invocation:") for line in fm_lines):
                fm_lines.append("disable-model-invocation: true")
            rebuilt = ["---", *fm_lines, "---", *lines[close_idx + 1 :]]
            out = "\n".join(rebuilt)
            return out if out.endswith("\n") else out + "\n"

    header = "---\nname: disk-investigator\ndisable-model-invocation: true\n---\n\n"
    out = header + normalized.lstrip("\n")
    return out if out.endswith("\n") else out + "\n"


def broadcast_environment_change() -> None:
    """
    Broadcasts WM_SETTINGCHANGE message to notify running top-level windows
    that user environment variables have been updated.
    """
    if sys.platform != "win32":
        return

    HWND_BROADCAST = 0xFFFF
    WM_SETTINGCHANGE = 0x001A
    SMTO_ABORTIFHUNG = 0x0002

    try:
        send_message_timeout = ctypes.windll.user32.SendMessageTimeoutW
        result = wintypes.DWORD()
        send_message_timeout(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            "Environment",
            SMTO_ABORTIFHUNG,
            2000,
            ctypes.byref(result),
        )
    except Exception as e:
        print(f"[!] Cảnh báo: Không thể phát thông báo WM_SETTINGCHANGE: {e}")


def _should_skip_path_registry_update() -> bool:
    """Returns True when test/CI isolation disables HKCU\\Environment\\Path mutations."""
    val = os.environ.get("DISK_INVESTIGATOR_SKIP_PATH_UPDATE", "").strip().lower()
    return val in ("1", "true", "yes")


def add_bin_to_user_path(bin_dir: Path, broadcast_fn: Optional[Any] = None) -> Tuple[bool, bool]:
    """
    Safely adds bin_dir to HKCU\\Environment\\Path using winreg.
    Preserves all existing variables and REG_EXPAND_SZ typing.
    Never uses 'setx' to prevent length truncation bugs.
    Returns:
        (success: bool, changed: bool)
    """
    if _should_skip_path_registry_update():
        print(f"[*] Bỏ qua cập nhật Registry User PATH (DISK_INVESTIGATOR_SKIP_PATH_UPDATE=1): {bin_dir}")
        return True, False

    if sys.platform != "win32":
        return False, False

    import winreg

    bin_str = str(bin_dir.resolve())
    bin_norm = bin_str.lower().rstrip("\\")

    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER, r"Environment", 0, winreg.KEY_READ | winreg.KEY_WRITE
        ) as key:
            try:
                current_path_val, val_type = winreg.QueryValueEx(key, "Path")
            except FileNotFoundError:
                current_path_val = ""
                val_type = winreg.REG_EXPAND_SZ

            entries = [p.strip() for p in current_path_val.split(";") if p.strip()]

            for entry in entries:
                if entry.lower().rstrip("\\") == bin_norm:
                    print(f"[*] Thư mục bin đã tồn tại trong User PATH: {bin_dir}")
                    return True, False

            entries.append(bin_str)
            new_path_val = ";".join(entries)

            winreg.SetValueEx(key, "Path", 0, winreg.REG_EXPAND_SZ, new_path_val)
            print(f"[+] Đã thêm vào User PATH: {bin_dir}")

        if broadcast_fn is not None:
            broadcast_fn()
        else:
            broadcast_environment_change()
        return True, True
    except Exception as e:
        print(f"[ERROR] Thất bại khi ghi Registry User PATH: {e}")
        return False, False


def remove_bin_from_user_path(bin_dir: Path, broadcast_fn: Optional[Any] = None) -> bool:
    """
    Safely removes bin_dir from HKCU\\Environment\\Path using winreg.
    """
    if _should_skip_path_registry_update():
        print(f"[*] Bỏ qua gỡ Registry User PATH (DISK_INVESTIGATOR_SKIP_PATH_UPDATE=1): {bin_dir}")
        return True

    if sys.platform != "win32":
        return False

    import winreg

    bin_norm = str(bin_dir.resolve()).lower().rstrip("\\")

    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER, r"Environment", 0, winreg.KEY_READ | winreg.KEY_WRITE
        ) as key:
            try:
                current_path_val, val_type = winreg.QueryValueEx(key, "Path")
            except FileNotFoundError:
                return True

            entries = [p.strip() for p in current_path_val.split(";") if p.strip()]
            new_entries = [p for p in entries if p.lower().rstrip("\\") != bin_norm]

            if len(entries) != len(new_entries):
                new_path_val = ";".join(new_entries)
                winreg.SetValueEx(key, "Path", 0, winreg.REG_EXPAND_SZ, new_path_val)
                print(f"[+] Đã gỡ bỏ khỏi User PATH: {bin_dir}")
                if broadcast_fn is not None:
                    broadcast_fn()
                else:
                    broadcast_environment_change()
            else:
                print(f"[*] Thư mục bin không có trong User PATH.")

        return True
    except Exception as e:
        print(f"[ERROR] Thất bại khi cập nhật Registry User PATH: {e}")
        return False


def load_manifest(install_dir: Path) -> Optional[Dict[str, Any]]:
    """Loads existing install_manifest.json if present, safe (non-reparse), and valid."""
    from .safety import find_reparse_in_chain

    manifest_file = install_dir / "install_manifest.json"
    if not os.path.lexists(str(manifest_file)):
        return None
    if find_reparse_in_chain(manifest_file, anchor=install_dir, check_anchor_parent=True) is not None:
        return None
    try:
        with open(manifest_file, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else None
    except Exception:
        return None


def serialize_manifest_text(manifest_data: Dict[str, Any]) -> str:
    """Deterministically serializes manifest JSON using LF newlines."""
    return json.dumps(manifest_data, indent=2, ensure_ascii=False)


def write_manifest(install_dir: Path, manifest_data: Dict[str, Any]) -> None:
    """Writes install_manifest.json atomically with flush+fsync after path safety validation."""
    from .safety import atomic_write_text

    manifest_file = install_dir / "install_manifest.json"
    atomic_write_text(
        manifest_file,
        serialize_manifest_text(manifest_data),
        trusted_root=install_dir,
    )
    print(f"[+] Đã lưu bản ghi cấu hình cài đặt: {manifest_file.name}")
