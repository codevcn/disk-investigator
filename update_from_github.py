#!/usr/bin/env python3
"""
update_from_github.py - Autonomous Exact-Release Updater for Disk Investigator.

Enables the AI Agent or User to:
1. Query GitHub Releases (codevcn/disk-investigator) for the latest immutable release tag.
2. In Git Workspace mode:
   - Fetches tags and checks out the exact immutable release tag.
   - Executes quality gate tests to guarantee code integrity.
   - Rebuilds standalone executables (disk-investigator.exe, disk-investigator-setup.exe, and disk-investigator-uninstall.exe).
   - Synchronizes Antigravity Agent skill.
3. In Standalone / Installed mode:
   - Downloads the canonical 'disk-investigator-setup.exe' directly from GitHub Releases.
   - Runs 'disk-investigator-setup.exe --silent' to perform atomic, transactional upgrade.
4. Clears update check cache safely in %LOCALAPPDATA%.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

# Ensure UTF-8 output on Windows consoles
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

ROOT_DIR = Path(__file__).resolve().parent
GLOBAL_SKILL_PATH = (
    Path.home() / ".gemini" / "config" / "skills" / "disk-investigator" / "SKILL.md"
)
LOCAL_SKILL_PATH = ROOT_DIR / "skills" / "disk-investigator" / "SKILL.md"
GITHUB_REPO = "codevcn/disk-investigator"


def run_cmd(
    cmd: list[str], cwd: Optional[Path] = None, check: bool = False
) -> subprocess.CompletedProcess[str]:
    """Helper to run command with UTF-8 encoding."""
    return subprocess.run(
        cmd,
        cwd=str(cwd or ROOT_DIR),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=check,
    )


def get_local_version() -> str:
    """Reads current local version from disk_investigator/__init__.py or manifest."""
    # Check manifest if installed
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        manifest_file = Path(local_app_data) / "DiskInvestigator" / "install_manifest.json"
        if manifest_file.exists():
            try:
                with open(manifest_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    if "version" in data:
                        return data["version"]
            except Exception:
                pass

    init_file = ROOT_DIR / "disk_investigator" / "__init__.py"
    if init_file.exists():
        with open(init_file, "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("__version__"):
                    parts = line.split("=")
                    if len(parts) == 2:
                        return parts[1].strip().strip('"').strip("'")
    return "unknown"


def is_git_repo() -> bool:
    """Checks if workspace is a git work tree."""
    res = run_cmd(["git", "rev-parse", "--is-inside-work-tree"])
    return res.returncode == 0 and res.stdout.strip() == "true"


def check_remote_status() -> Dict[str, Any]:
    """Checks GitHub for latest release."""
    sys.path.insert(0, str(ROOT_DIR))
    from disk_investigator.version_checker import check_for_updates

    current_ver = get_local_version()
    info = check_for_updates(current_version=current_ver, repo=GITHUB_REPO, force=True)
    return info


def check_git_origin(allow_legacy_transition: bool = False) -> bool:
    """
    Verifies that Git remote origin strictly points to canonical codevcn/disk-investigator.
    When allow_legacy_transition=True during pre-rename development, also accepts exact
    canonical codevcn/disk-cleaner without relaxing owner/repo matching.
    """
    res = run_cmd(["git", "remote", "get-url", "origin"])
    if res.returncode != 0:
        return False
    url = res.stdout.strip().lower()
    repo_alt = "disk-investigator|disk-cleaner" if allow_legacy_transition else "disk-investigator"
    canonical_pattern = re.compile(
        rf"^(https://github\.com/|git@github\.com:|ssh://git@github\.com/)codevcn/({repo_alt})(\.git|/)?$"
    )
    return bool(canonical_pattern.match(url))


def compute_sha256(filepath: Path) -> str:
    """Computes SHA-256 hash of a file."""
    import hashlib
    sha = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(65536):
            sha.update(chunk)
    return sha.hexdigest()


def sync_antigravity_skill(result_out: Optional[Dict[str, Any]] = None) -> bool:
    """
    Synchronizes the canonical Antigravity Skill package (SKILL.md, references/README.md,
    and all 6 portable Codex/Claude/reference files) using Option B fail-closed eligibility:
    - Refuses source-only deployment when install_manifest.json is missing, corrupt, invalid,
      or belongs to a legacy 2.x installation without replacing it via setup EXE.
    - Refuses when unresolved interrupted transactions or foreign lifecycle locks exist.
    - Executes transactional deployment, atomic manifest update, and verified rollback on error.
    """
    if not LOCAL_SKILL_PATH.is_file():
        print(f"[ERROR] Thiếu tệp Skill nguồn: {LOCAL_SKILL_PATH}")
        return False

    if str(ROOT_DIR) not in sys.path:
        sys.path.insert(0, str(ROOT_DIR))

    import hashlib
    from disk_investigator.lifecycle import (
        APP_NAME,
        CANONICAL_SKILL_MANAGED_REL_FILES,
        SECONDARY_AGENT_DEFS,
        SKILL_BUNDLE_REL_FILES,
        TransactionJournal,
        acquire_lifecycle_lease,
        build_claude_code_standalone_skill_md,
        build_lifecycle_trusted_roots,
        cleanup_legacy_skill_directory,
        deploy_canonical_skill_package,
        find_reparse_in_chain,
        find_unresolved_transactions,
        get_legacy_skill_dir,
        get_secondary_agent_skill_dirs,
        get_target_directories,
        is_reparse_or_symlink,
        load_legacy_ownership_snapshot,
        load_manifest,
        parse_semver_tuple,
        prune_finalized_transactions,
        release_lifecycle_lease,
        serialize_manifest_text,
        validate_safe_mutation_path,
        validate_skill_manifest_record,
        write_manifest,
    )

    target_skill_dir = GLOBAL_SKILL_PATH.parent
    src_bundle_dir = LOCAL_SKILL_PATH.parent
    src_readme = ROOT_DIR / "README.md"
    if not src_readme.is_file():
        fallback_ref = src_bundle_dir / "references" / "README.md"
        if fallback_ref.is_file():
            src_readme = fallback_ref
        else:
            print(f"[ERROR] Thiếu tệp README.md nguồn: {src_readme}")
            return False

    install_dir, _bin_dir, _default_skill_dir, _default_ref_dir = get_target_directories()
    updates_dir = install_dir / "updates"
    had_install_dir = install_dir.exists()
    had_updates_dir = updates_dir.exists()
    lock_file = updates_dir / "update.lock"

    lease, lock_err = acquire_lifecycle_lease(
        lock_file,
        phase="git_skill_sync",
        allow_stale_timeout_recovery=False,
        allow_malformed_stale_recovery=False,
    )
    if lease is None:
        print(f"[ERROR] Không thể giành khóa đồng bộ Skill ({lock_err}) (Fail-Closed).")
        return False

    def _record_result(**updates: Any) -> None:
        if result_out is not None:
            result_out.update(updates)

    _record_result(
        verified_installed=False,
        committed=False,
        cleanup_complete=None,
        cleanup_pending=False,
        remaining_cleanup_files=[],
        warnings=[],
        rollback_attempted=False,
        rollback_succeeded=None,
        ambiguous_state=False,
    )

    skill_staging_tmpdir: Optional[tempfile.TemporaryDirectory[str]] = None
    try:
        manifest_pre = load_manifest(install_dir)
        trusted_roots = build_lifecycle_trusted_roots(
            install_dir, target_skill_dir, prev_manifest=manifest_pre
        )
        # Check unresolved interrupted transactions BEFORE touching anything
        prune_finalized_transactions(install_dir, trusted_roots=trusted_roots)
        unresolved_txs = find_unresolved_transactions(install_dir, trusted_roots=trusted_roots)
        if unresolved_txs:
            print(
                "[ERROR] Phát hiện giao dịch cài đặt gián đoạn chưa hoàn tất; "
                "vui lòng chạy 'disk-investigator-setup.exe --repair' trước khi đồng bộ Skill (Fail-Closed)."
            )
            return False

        # Validate ancestor chain safely before reading/mutating
        target_skill = target_skill_dir / "SKILL.md"
        target_ref_docs = target_skill_dir / "references" / "README.md"
        manifest_file = install_dir / "install_manifest.json"
        if find_reparse_in_chain(target_skill_dir, anchor=target_skill_dir.parent, check_anchor_parent=True) is not None:
            print("[ERROR] Thư mục Skill đích hoặc thư mục cha là junction/symlink (Fail-Closed).")
            return False
        if find_reparse_in_chain(install_dir, anchor=install_dir.parent, check_anchor_parent=True) is not None:
            print("[ERROR] Thư mục cài đặt hoặc thư mục cha là junction/symlink (Fail-Closed).")
            return False

        manifest_existed = os.path.lexists(str(manifest_file))
        if not manifest_existed:
            print(
                "[ERROR] Không tìm thấy install_manifest.json; đồng bộ Skill quản lý từ mã nguồn yêu cầu "
                "cài đặt hợp lệ qua 'disk-investigator-setup.exe' (Fail-Closed)."
            )
            return False

        prev_manifest = load_manifest(install_dir)
        if not isinstance(prev_manifest, dict):
            print(
                "[ERROR] Tệp install_manifest.json bị hỏng hoặc không an toàn; bảo toàn toàn bộ Skill hiện có (Fail-Closed)."
            )
            return False

        ver_t = parse_semver_tuple(prev_manifest.get("version"))
        if prev_manifest.get("app_name") == APP_NAME and ver_t is not None:
            if ver_t[0] < 3:
                print(
                    "[ERROR] Phát hiện bản cài đặt cũ v2.x; vui lòng nâng cấp qua 'disk-investigator-setup.exe' "
                    "trước khi đồng bộ Skill v3.0.0 (Fail-Closed)."
                )
                return False
            if ver_t[0] != 3:
                print(
                    f"[ERROR] Phiên bản manifest '{prev_manifest.get('version')}' không thuộc nhánh v3.x được hỗ trợ (Fail-Closed)."
                )
                return False

        is_owner_valid, _verified_hashes, owner_reason = validate_skill_manifest_record(
            prev_manifest,
            target_skill_dir,
            CANONICAL_SKILL_MANAGED_REL_FILES,
            require_legacy_2x=False,
        )
        if not is_owner_valid:
            print(
                f"[ERROR] Manifest hiện tại không xác minh được quyền sở hữu gói Skill chuẩn v3 "
                f"({owner_reason or 'invalid ownership'}). Vui lòng chạy 'disk-investigator-setup.exe' (Fail-Closed)."
            )
            return False

        secondary_agent_dirs = get_secondary_agent_skill_dirs(target_skill_dir, include_absent=False)
        for agent_key, _label, _dotdir, agent_bundle_rels in SECONDARY_AGENT_DEFS:
            sec_dir = secondary_agent_dirs.get(agent_key)
            if sec_dir is None:
                continue
            sec_home = sec_dir.parents[1]
            validate_safe_mutation_path(sec_home, trusted_root=sec_home.parent)
            validate_safe_mutation_path(sec_dir.parent, trusted_root=sec_home)
            validate_safe_mutation_path(sec_dir, trusted_root=sec_home)
            validate_safe_mutation_path(sec_dir / "SKILL.md", trusted_root=sec_dir)
            validate_safe_mutation_path(sec_dir / "references" / "README.md", trusted_root=sec_dir)
            for rel_posix in agent_bundle_rels:
                validate_safe_mutation_path(sec_dir / Path(rel_posix), trusted_root=sec_dir)

        secondary_skill_sources: Dict[str, Path] = {}
        if "claude_code" in secondary_agent_dirs:
            skill_staging_tmpdir = tempfile.TemporaryDirectory(prefix="di_sync_stage_")
            claude_stage = Path(skill_staging_tmpdir.name) / "SKILL.md"
            claude_stage.write_text(
                build_claude_code_standalone_skill_md(LOCAL_SKILL_PATH.read_text(encoding="utf-8")),
                encoding="utf-8",
                newline="\n",
            )
            secondary_skill_sources["claude_code"] = claude_stage
        if "codex" in secondary_agent_dirs:
            secondary_skill_sources["codex"] = LOCAL_SKILL_PATH

        for sec_dir in secondary_agent_dirs.values():
            sec_dir.mkdir(parents=True, exist_ok=True)
            (sec_dir / "references").mkdir(parents=True, exist_ok=True)

        # Shared transactional journal protecting skill assets & install_manifest.json
        tx = TransactionJournal(
            install_dir=install_dir,
            tx_id=f"sync_{lease.update_id[:12]}",
            trusted_roots=trusted_roots,
        )
        tx.initialize()

        snapshot_targets = [
            (manifest_file, tx.backups_dir / "root" / "install_manifest.json.rollback", None),
            (target_skill, tx.backups_dir / "skill" / "SKILL.md.rollback", compute_sha256(LOCAL_SKILL_PATH).lower()),
            (target_ref_docs, tx.backups_dir / "skill" / "references" / "README.md.rollback", compute_sha256(src_readme).lower()),
        ]
        for rel_posix in SKILL_BUNDLE_REL_FILES:
            dst_asset = target_skill_dir / Path(rel_posix)
            src_asset = src_bundle_dir / Path(rel_posix)
            bak_asset = tx.backups_dir / "skill" / f"{rel_posix}.rollback"
            snapshot_targets.append((dst_asset, bak_asset, compute_sha256(src_asset).lower() if src_asset.is_file() else None))

        for agent_key, _label, _dotdir, agent_bundle_rels in SECONDARY_AGENT_DEFS:
            sec_dir = secondary_agent_dirs.get(agent_key)
            if sec_dir is None:
                continue
            snapshot_targets.append((
                sec_dir / "SKILL.md",
                tx.backups_dir / f"skill_{agent_key}" / "SKILL.md.rollback",
                compute_sha256(secondary_skill_sources[agent_key]).lower(),
            ))
            snapshot_targets.append((
                sec_dir / "references" / "README.md",
                tx.backups_dir / f"skill_{agent_key}" / "references" / "README.md.rollback",
                compute_sha256(src_readme).lower(),
            ))
            for rel_posix in agent_bundle_rels:
                dst_sec = sec_dir / Path(rel_posix)
                src_sec = src_bundle_dir / Path(rel_posix)
                bak_sec = tx.backups_dir / f"skill_{agent_key}" / f"{rel_posix}.rollback"
                snapshot_targets.append((
                    dst_sec,
                    bak_sec,
                    compute_sha256(src_sec).lower() if src_sec.is_file() else None,
                ))

        for dst_item, bak_item, expected_sha in snapshot_targets:
            tx.capture_snapshot(dst_item, bak_item, target_sha256=expected_sha)

        try:
            tx.advance_phase("applying")
            deploy_res = deploy_canonical_skill_package(
                target_skill_dir=target_skill_dir,
                src_readme=src_readme,
                src_skill_file=LOCAL_SKILL_PATH,
                src_skill_bundle_dir=src_bundle_dir,
                prev_manifest=prev_manifest,
                require_full_bundle=True,
                log_fn=lambda m, _lvl="info": print(m),
            )
            if not deploy_res.get("success"):
                raise RuntimeError(deploy_res.get("error") or "Skill deployment failed")

            updated_manifest = dict(prev_manifest)
            updated_manifest["skill_file"] = deploy_res["skill_file"]
            updated_manifest["skill_sha256"] = deploy_res["skill_sha256"]
            updated_manifest["refs_readme_sha256"] = deploy_res["refs_readme_sha256"]
            updated_manifest["installed_skill_assets"] = deploy_res["installed_skill_assets"]
            if deploy_res.get("skill_backup"):
                updated_manifest["skill_backup"] = deploy_res["skill_backup"]

            prev_secondary_map = (
                prev_manifest.get("secondary_skills")
                if isinstance(prev_manifest.get("secondary_skills"), dict)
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
                    src_skill_bundle_dir=src_bundle_dir,
                    bundle_rel_files=agent_bundle_rels,
                    prev_manifest=(
                        prev_secondary_map.get(agent_key)
                        if isinstance(prev_secondary_map.get(agent_key), dict)
                        else None
                    ),
                    require_full_bundle=True,
                    log_fn=lambda m, _lvl="info": print(m),
                )
                if not sec_deploy_res.get("success"):
                    raise RuntimeError(sec_deploy_res.get("error") or f"Skill sync failed for {agent_label}")
                secondary_skills_manifest[agent_key] = {
                    "app_name": APP_NAME,
                    "version": str(prev_manifest.get("version") or "3.0.0"),
                    "skill_dir": str(sec_dir),
                    "skill_file": sec_deploy_res["skill_file"],
                    "skill_sha256": sec_deploy_res["skill_sha256"],
                    "refs_readme_sha256": sec_deploy_res["refs_readme_sha256"],
                    "skill_backup": sec_deploy_res.get("skill_backup"),
                    "installed_skill_assets": dict(sec_deploy_res.get("installed_skill_assets") or {}),
                }
            if secondary_skills_manifest:
                updated_manifest["secondary_skills"] = secondary_skills_manifest

            manifest_target_sha = hashlib.sha256(
                serialize_manifest_text(updated_manifest).encode("utf-8")
            ).hexdigest().lower()
            tx.set_expected_target_sha256(manifest_file, manifest_target_sha)
            write_manifest(install_dir, updated_manifest)

            tx.advance_phase("verified_committed")
            _record_result(verified_installed=True)
        except Exception as sync_err:
            boundary = tx.reconcile_commit_boundary()
            if boundary.get("status") != "rollback_legal":
                _record_result(
                    verified_installed=(boundary.get("status") == "already_verified_committed"),
                    rollback_attempted=False,
                    rollback_succeeded=None,
                    ambiguous_state=(boundary.get("status") != "already_verified_committed"),
                    remaining_cleanup_files=list(boundary.get("preserved_backups") or []),
                )
                print(
                    f"[ERROR] Đồng bộ Skill gặp lỗi tại ranh giới commit ({boundary.get('status')}); "
                    f"không rollback mù để bảo toàn dữ liệu: {sync_err}"
                )
                return False

            print(f"[ERROR] Đồng bộ Skill thất bại: {sync_err}. Đang rollback an toàn...")
            rb_ok, rb_errs, rb_pres = tx.restore_all(replace_fn=os.replace)
            dest_rolled_back = bool(tx.data.get("phase") == "rolled_back")
            _record_result(
                rollback_attempted=True,
                rollback_succeeded=bool((rb_ok and not rb_errs and not rb_pres) or dest_rolled_back),
                cleanup_complete=bool(rb_ok and not rb_errs and not rb_pres),
                cleanup_pending=bool(dest_rolled_back and rb_pres),
                remaining_cleanup_files=[str(item.get("backup")) for item in rb_pres if item.get("backup")] if dest_rolled_back else [],
                warnings=list(rb_errs),
            )
            return False

        # Post-commit boundary: legacy cleanup or finalization failure MUST NOT trigger rollback
        sync_warnings: List[str] = []
        try:
            tx.advance_phase("post_commit_cleanup")
            legacy_owner_manifest = load_legacy_ownership_snapshot(install_dir)
            legacy_skill_dir = get_legacy_skill_dir(target_skill_dir)
            if (
                legacy_owner_manifest is not None
                and legacy_skill_dir is not None
                and os.path.lexists(str(legacy_skill_dir))
            ):
                cleanup_res = cleanup_legacy_skill_directory(
                    legacy_skill_dir=legacy_skill_dir,
                    prev_manifest=legacy_owner_manifest,
                    manifest_existed=True,
                )
                for w in cleanup_res.get("warnings", []):
                    print(f"[!] {w}")
                    sync_warnings.append(w)
            fin_res = tx.finalize_commit()
            fin_warnings = list(fin_res.get("warnings") or [])
            for w in fin_warnings:
                print(f"[!] {w}")
                sync_warnings.append(w)
            _record_result(
                verified_installed=True,
                committed=bool(fin_res.get("committed", True)),
                cleanup_complete=bool(fin_res.get("cleanup_complete", True)),
                cleanup_pending=bool(fin_res.get("cleanup_pending", False)),
                remaining_cleanup_files=list(fin_res.get("remaining_cleanup_files") or []),
                warnings=sync_warnings,
            )
        except Exception as post_err:
            print(f"[ERROR] Hoàn tất sau commit đồng bộ Skill thất bại: {post_err}")
            _record_result(
                verified_installed=True,
                committed=False,
                cleanup_complete=False,
                cleanup_pending=True,
                warnings=sync_warnings + [str(post_err)],
            )
            return False

        # Verify target dir safety before returning
        if find_reparse_in_chain(GLOBAL_SKILL_PATH, anchor=target_skill_dir, check_anchor_parent=True) is not None:
            print("[ERROR] Phát hiện junction/symlink sau khi đồng bộ Skill (Fail-Closed).")
            return False

        print(f"[+] Đã đồng bộ đầy đủ gói Skill cho Antigravity: {target_skill_dir}")
        return True
    except Exception as e:
        print(f"[ERROR] Không thể đồng bộ Skill: {e}")
        return False
    finally:
        release_lifecycle_lease(lease)
        if skill_staging_tmpdir is not None:
            try:
                skill_staging_tmpdir.cleanup()
            except Exception:
                pass
        try:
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
            ):
                install_dir.rmdir()
        except Exception:
            pass


def run_tests() -> bool:
    """Executes full unit test suite."""
    print("[*] Đang chạy kiểm thử tự động (Quality Gate)...")
    res = run_cmd([sys.executable, "-m", "unittest", "discover", "-s", "disk_investigator/tests", "-v"])
    if res.returncode == 0:
        print("[+] Toàn bộ bài kiểm thử đã vượt qua thành công.")
        return True
    else:
        print("[ERROR] Kiểm thử thất bại! Hủy cập nhật để bảo vệ hệ thống hiện tại.")
        print(res.stdout)
        print(res.stderr)
        return False


def rebuild_executables() -> bool:
    """Triggers build_exe.py, build_installer.py, and build_uninstaller.py."""
    print("[*] Đang biên dịch lại binary độc lập (disk-investigator.exe)...")
    res_bin = run_cmd([sys.executable, "build_exe.py"])
    if res_bin.returncode != 0:
        print(f"[ERROR] Thất bại khi đóng gói binary. Code: {res_bin.returncode}")
        print(res_bin.stderr)
        return False
    print("[+] Binary độc lập đã được biên dịch thành công.")

    print("[*] Đang đóng gói bộ cài đặt All-in-One (disk-investigator-setup.exe)...")
    res_inst = run_cmd([sys.executable, "build_installer.py"])
    if res_inst.returncode != 0:
        print(f"[ERROR] Thất bại khi đóng gói setup. Code: {res_inst.returncode}")
        print(res_inst.stderr)
        return False
    print("[+] Setup EXE đã được đóng gói thành công.")

    print("[*] Đang đóng gói bộ gỡ cài đặt độc lập (disk-investigator-uninstall.exe)...")
    res_uninst = run_cmd([sys.executable, "build_uninstaller.py"])
    if res_uninst.returncode != 0:
        print(f"[ERROR] Thất bại khi đóng gói uninstaller. Code: {res_uninst.returncode}")
        print(res_uninst.stderr)
        return False
    print("[+] Uninstaller EXE đã được đóng gói thành công.")
    return True


def clear_update_cache() -> None:
    """Clears cached update status file in %LOCALAPPDATA%."""
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        cache_file = Path(local_app_data) / "DiskInvestigator" / "updates" / "update_status.json"
        if cache_file.exists():
            try:
                cache_file.unlink()
            except Exception:
                pass


def update_via_standalone_download(latest_ver: str) -> int:
    """
    Downloads canonical disk-investigator-setup.exe and SHA256SUMS.txt from GitHub Releases,
    verifies SHA-256 checksum cryptographically, and runs silent upgrade.
    Enforces strict fail-closed security: missing, unparseable, or mismatched checksum
    hard-aborts the update immediately.
    """
    tag = f"v{latest_ver}"
    base_url = f"https://github.com/{GITHUB_REPO}/releases/download/{tag}"
    download_url = f"{base_url}/disk-investigator-setup.exe"
    checksum_url = f"{base_url}/SHA256SUMS.txt"

    print(f"[*] Đang tải bản cài đặt {tag} từ GitHub Releases...")
    print(f"    Binary URL:   {download_url}")
    print(f"    Checksum URL: {checksum_url}")

    with tempfile.TemporaryDirectory() as tmp_dir:
        dest_exe = Path(tmp_dir) / "disk-investigator-setup.exe"
        dest_sums = Path(tmp_dir) / "SHA256SUMS.txt"

        # 1. Download checksum manifest (MANDATORY, FAIL-CLOSED)
        try:
            req_sum = urllib.request.Request(
                checksum_url,
                headers={"User-Agent": "disk-investigator-updater"},
            )
            with urllib.request.urlopen(req_sum, timeout=15) as resp:
                sums_text = resp.read().decode("utf-8", errors="replace")
                dest_sums.write_text(sums_text, encoding="utf-8")
        except Exception as e:
            print(f"[ERROR] Không thể tải SHA256SUMS.txt từ GitHub Release: {e}")
            print("[ERROR] Bảo mật: Thiếu checksum manifest. HỦY CẬP NHẬT để bảo vệ hệ thống.")
            return 1

        # Parse exact SHA-256 pattern: 64 hex characters followed by whitespace and filename
        sha_pattern = re.compile(r"^([0-9a-fA-F]{64})\s+(?:\*|\s)?disk-investigator-setup\.exe$", re.MULTILINE)
        match = sha_pattern.search(sums_text)
        if not match:
            print("[ERROR] SHA256SUMS.txt không chứa mã băm hợp lệ cho disk-investigator-setup.exe!")
            print("[ERROR] Bảo mật: HỦY CẬP NHẬT để bảo vệ hệ thống.")
            return 1

        expected_sha = match.group(1).lower()

        # 2. Download installer
        try:
            req = urllib.request.Request(
                download_url,
                headers={"User-Agent": "disk-investigator-updater"},
            )
            with urllib.request.urlopen(req, timeout=45) as resp, open(dest_exe, "wb") as f:
                shutil.copyfileobj(resp, f)
            print(f"[+] Tải thành công ({dest_exe.stat().st_size:,} bytes).")
        except Exception as e:
            print(f"[ERROR] Tải bản cài đặt thất bại: {e}")
            return 1

        # 3. Verify SHA-256 Checksum (MANDATORY)
        computed_sha = compute_sha256(dest_exe).lower()
        print(f"[*] Kiểm tra SHA-256 Checksum...")
        print(f"    Kỳ vọng:  {expected_sha}")
        print(f"    Thực tế:  {computed_sha}")
        if computed_sha != expected_sha:
            print("[ERROR] Checksum SHA-256 KHÔNG KHỚP! Bản cài đặt có thể bị lỗi hoặc can thiệp.")
            print("[ERROR] HỦY CẬP NHẬT để bảo vệ an toàn hệ thống.")
            return 1
        print("[+] Checksum SHA-256 khớp 100% (Tính toàn vẹn bảo đảm).")

        print("[*] Tiến hành chạy cài đặt tự động...")
        run_res = subprocess.run([str(dest_exe), "--silent"], capture_output=True, text=True, encoding="utf-8", errors="replace")
        if run_res.returncode == 0:
            print("[+] Cập nhật thành công!")
            clear_update_cache()
            return 0
        else:
            print(f"[ERROR] Cài đặt thất bại với mã lỗi {run_res.returncode}: {run_res.stderr}")
            return 1


def update_via_git(latest_ver: str, force: bool = False) -> int:
    """
    Pulls exact Git release tag, runs quality gate tests, and rebuilds binaries.
    Enforces canonical origin and fail-closed behavior (no fallback to main).
    """
    if not check_git_origin():
        print(f"[ERROR] Remote origin không trỏ về {GITHUB_REPO}. Hủy cập nhật để bảo vệ workspace.")
        return 1

    tag = f"v{latest_ver}"
    print(f"[2/5] Lấy danh sách tag từ remote origin...")
    fetch_res = run_cmd(["git", "fetch", "--tags", "origin"])
    if fetch_res.returncode != 0:
        print(f"[ERROR] 'git fetch' thất bại: {fetch_res.stderr.strip()}")
        return 1

    print(f"[3/5] Chuyển sang tag phát hành chính thức: {tag}...")
    tag_check = run_cmd(["git", "tag", "-l", tag])
    if tag not in tag_check.stdout.split():
        print(f"[*] Fetching cụ thể tag {tag}...")
        fetch_tag_res = run_cmd(["git", "fetch", "origin", f"refs/tags/{tag}:refs/tags/{tag}"])
        if fetch_tag_res.returncode != 0:
            print(f"[ERROR] Không thể lấy tag {tag} từ remote: {fetch_tag_res.stderr.strip()}")
            return 1

    # Invariant: Checkout exact tag only, fail closed without falling back to main
    checkout_res = run_cmd(["git", "checkout", tag])
    if checkout_res.returncode != 0:
        print(f"[ERROR] Không thể checkout tag {tag}: {checkout_res.stderr.strip()}")
        print("[ERROR] Invariant Violation: Cập nhật yêu cầu đúng immutable tag phát hành. Hủy cập nhật.")
        return 1

    # Run tests
    print("[4/5] Chạy kiểm thử chất lượng mã nguồn mới...")
    if not run_tests():
        return 1

    # Rebuild binaries
    print("[5/5] Biên dịch lại các tệp thực thi...")
    if not rebuild_executables():
        return 1

    clear_update_cache()
    print("[+] Cập nhật mã nguồn và biên dịch EXE thành công.")

    if not sync_antigravity_skill():
        print(
            "[WARNING] Cập nhật mã nguồn & biên dịch EXE đã xong, nhưng đồng bộ Skill quản lý "
            "bị từ chối/thất bại (không báo thành công hoàn toàn cho phần đồng bộ Skill)."
        )
        return 1
    print("[+] Đồng bộ gói Skill Antigravity thành công.")
    return 0


def perform_update(force: bool = False) -> int:
    """Main update workflow."""
    local_ver = get_local_version()
    print("=======================================================")
    print("       DISK INVESTIGATOR - GITHUB AUTO-UPDATER         ")
    print("=======================================================")
    print(f"Phiên bản hiện tại: v{local_ver}")
    print(f"Repository:        https://github.com/{GITHUB_REPO}")
    print(f"Thư mục làm việc:  {ROOT_DIR}")
    print("=======================================================\n")

    # Step 1: Check remote version
    print("[1/5] Kiểm tra phiên bản mới trên GitHub...")
    update_info = check_remote_status()
    latest_ver = update_info.get("latest_version", local_ver)
    has_update = update_info.get("update_available", False)

    print(f"[*] Local: v{local_ver} | Remote: v{latest_ver}")

    if not has_update and not force:
        print(f"\n[+] Bạn đang sử dụng phiên bản mới nhất (v{local_ver}).")
        print("[*] Dùng tùy chọn --force nếu muốn buộc cập nhật và biên dịch lại.")
        return 0

    if has_update:
        print(f"[!] Đã tìm thấy phiên bản mới v{latest_ver} trên GitHub!")

    if is_git_repo():
        print("[*] Môi trường: Git Workspace -> Cập nhật qua Git Tag & Local Build.")
        ret = update_via_git(latest_ver, force=force)
    else:
        print("[*] Môi trường: Standalone/User -> Tải trực tiếp Setup EXE từ GitHub Releases.")
        ret = update_via_standalone_download(latest_ver)

    if ret == 0:
        new_ver = get_local_version()
        print("\n=======================================================")
        print("             CẬP NHẬT HOÀN TẤT THÀNH CÔNG              ")
        print(f" Phiên bản cũ: v{local_ver}")
        print(f" Phiên bản mới:v{new_ver}")
        print("=======================================================\n")
    return ret


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="update_from_github.py",
        description="Autonomous update runner for Disk Investigator from GitHub.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Check if an update is available without pulling.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Force pull, re-test, and rebuild even if versions match.",
    )

    args = parser.parse_args()

    if args.check:
        info = check_remote_status()
        print(json.dumps(info, indent=2, ensure_ascii=False))
        return 0

    return perform_update(force=args.force)


if __name__ == "__main__":
    sys.exit(main())
