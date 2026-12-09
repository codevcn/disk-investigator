"""
Comprehensive v3.0.0 Rebrand, Transactional Legacy Migration, Process Guard,
Background Self-Invocation, and Repository Origin Verification Tests (`UPGRADE-V300`).
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import build_provenance_helper
import installer
import update_from_github
from disk_investigator import __version__ as PKG_VERSION
from disk_investigator.lifecycle import (
    APP_DISPLAY_NAME,
    APP_NAME,
    CANONICAL_SKILL_MANAGED_REL_FILES,
    GITHUB_REPO,
    LEGACY_EXE_NAME,
    LEGACY_OWNERSHIP_FILENAME,
    PRIMARY_EXE_NAME,
    PROCESS_GUARD_EXE_NAMES,
    SKILL_FOLDER_NAME,
    ProcessState,
    TransactionJournal,
    UninstallEngine,
    UninstallStatus,
    acquire_lifecycle_lease,
    acquire_os_lease_guard,
    adopt_handoff_lease,
    atomic_copy_replace,
    atomic_write_text,
    common as lifecycle_common,
    compute_sha256,
    deploy_canonical_skill_package,
    find_reparse_in_chain,
    find_unresolved_transactions,
    inspect_path_safety,
    is_reparse_or_symlink,
    load_legacy_ownership_snapshot,
    prune_finalized_transactions,
    recover_interrupted_transaction,
    release_lifecycle_lease,
    resolve_tx_backup_path,
    strict_release_update_lock,
    transfer_lifecycle_lease,
    validate_skill_manifest_record,
    validate_transaction_journal_data,
)
from disk_investigator.lifecycle.uninstall_core import cleanup_legacy_skill_directory
from disk_investigator.updates import BackgroundRefreshManager, UpdateCacheManager, UpdateEngine
from disk_investigator.updates.models import (
    CacheFreshness,
    PidWaitState,
    ReleaseAsset,
    ReleaseInfo,
    UpdateCache,
    UpdateState,
)
from disk_investigator.updates.update_engine import SETUP_VERSION_OUTPUT_PATTERN


class TestV30MigrationAndCompatibility(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.repo_root = Path(__file__).resolve().parents[2]
        self.local_app = self.root / "LocalAppData"
        self.user_profile = self.root / "UserProfile"
        self.install_dir = self.local_app / APP_NAME
        self.bin_dir = self.install_dir / "bin"
        self.skill_dir = self.user_profile / ".gemini" / "config" / "skills" / SKILL_FOLDER_NAME
        self.skill_ref_dir = self.skill_dir / "references"
        self.legacy_skill_dir = self.user_profile / ".gemini" / "config" / "skills" / "disk-cleanup"

    def tearDown(self):
        self.tmp.cleanup()

    def _build_payload_dir(self) -> Path:
        payload_dir = self.root / "payload"
        payload_dir.mkdir(parents=True, exist_ok=True)
        (payload_dir / PRIMARY_EXE_NAME).write_bytes(b"V300_EXE_BYTES")
        (payload_dir / "SKILL.md").write_text(
            (self.repo_root / "skills" / "disk-investigator" / "SKILL.md").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        (payload_dir / "README.md").write_text("# Disk Investigator v3.0.0", encoding="utf-8")
        (payload_dir / "disk-investigator-setup.exe").write_bytes(b"V300_SETUP_BYTES")
        (payload_dir / "disk-investigator-uninstall.exe").write_bytes(b"V300_UNINST_BYTES")
        dst_bundle = payload_dir / "skills" / "disk-investigator"
        if dst_bundle.exists():
            shutil.rmtree(dst_bundle)
        shutil.copytree(self.repo_root / "skills" / "disk-investigator", dst_bundle)
        return payload_dir

    def _seed_legacy_install(
        self,
        from_version: str = "2.6.0",
        with_manifest: bool = True,
        corrupt_manifest: bool = False,
        modify_legacy_skill: bool = False,
    ) -> dict[str, Path]:
        self.bin_dir.mkdir(parents=True, exist_ok=True)
        self.legacy_skill_dir.mkdir(parents=True, exist_ok=True)
        (self.legacy_skill_dir / "references").mkdir(parents=True, exist_ok=True)
        (self.legacy_skill_dir / "agents").mkdir(parents=True, exist_ok=True)
        (self.legacy_skill_dir / "adapters" / "claude-code").mkdir(parents=True, exist_ok=True)
        lifecycle_dir = self.install_dir / "lifecycle"
        lifecycle_dir.mkdir(parents=True, exist_ok=True)

        legacy_exe = self.bin_dir / LEGACY_EXE_NAME
        legacy_exe.write_bytes(f"LEGACY_{from_version}".encode("utf-8"))
        readme = self.install_dir / "README.md"
        readme.write_text(f"# Legacy {from_version}", encoding="utf-8")
        uninstall_cmd = self.install_dir / "uninstall.cmd"
        uninstall_cmd.write_text("@echo off\necho legacy", encoding="utf-8")
        (lifecycle_dir / "disk-investigator-setup.exe").write_bytes(b"LEGACY_SETUP")
        (lifecycle_dir / "disk-investigator-uninstall.exe").write_bytes(b"LEGACY_UNINST")

        legacy_skill = self.legacy_skill_dir / "SKILL.md"
        legacy_skill.write_text(f"# Legacy Skill {from_version}", encoding="utf-8")
        legacy_ref_readme = self.legacy_skill_dir / "references" / "README.md"
        legacy_ref_readme.write_bytes(readme.read_bytes())
        legacy_openai = self.legacy_skill_dir / "agents" / "openai.yaml"
        legacy_openai.write_text("interface:\n  display_name: Legacy\n", encoding="utf-8")
        legacy_claude = self.legacy_skill_dir / "adapters" / "claude-code" / "SKILL.md"
        legacy_claude.write_text("# Legacy Claude", encoding="utf-8")

        recorded_skill_sha = compute_sha256(legacy_skill)
        recorded_docs_sha = compute_sha256(readme)
        recorded_assets = {
            "agents/openai.yaml": compute_sha256(legacy_openai),
            "adapters/claude-code/SKILL.md": compute_sha256(legacy_claude),
        }

        if modify_legacy_skill:
            legacy_skill.write_text("# User Modified Legacy Skill", encoding="utf-8")

        manifest_file = self.install_dir / "install_manifest.json"
        if corrupt_manifest:
            manifest_file.write_text("{corrupt json", encoding="utf-8")
        elif with_manifest:
            manifest_file.write_text(
                json.dumps(
                    {
                        "app_name": APP_NAME,
                        "version": from_version,
                        "bin_file": str(legacy_exe),
                        "bin_sha256": compute_sha256(legacy_exe),
                        "docs_file": str(readme),
                        "docs_sha256": recorded_docs_sha,
                        "skill_file": str(legacy_skill),
                        "skill_sha256": recorded_skill_sha,
                        "installed_skill_assets": recorded_assets,
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )

        return {
            "legacy_exe": legacy_exe,
            "legacy_skill": legacy_skill,
            "legacy_ref_readme": legacy_ref_readme,
            "legacy_openai": legacy_openai,
            "legacy_claude": legacy_claude,
            "manifest": manifest_file,
        }

    def test_v251_and_v260_upgrade_clean_migration_and_persistent_data(self):
        """[SIMULATED_LEGACY_STATE] Unit migration from seeded v2.5.1/v2.6.0 state preserves persistent data and cleans verified legacy assets."""
        for from_ver in ("2.5.1", "2.6.0"):
            with self.subTest(from_version=from_ver):
                # Clean sandbox between subtests
                for target in (self.install_dir, self.skill_dir, self.legacy_skill_dir):
                    if target.exists():
                        shutil.rmtree(target)

                seeded = self._seed_legacy_install(from_version=from_ver)
                payload_dir = self._build_payload_dir()

                # Persistent v2.x user data (plans, cache, secret) MUST remain untouched
                plans_dir = self.install_dir / "plans"
                plans_dir.mkdir(parents=True, exist_ok=True)
                plan_file = plans_dir / "plan_v26_saved.json"
                plan_file.write_text('{"schema_version": 3}', encoding="utf-8")
                secret_file = self.install_dir / "secret.dpapi"
                secret_file.write_bytes(b"DPAPI_BLOB_PRESERVED")

                # Extra user backup in legacy skill dir MUST survive
                legacy_backup = self.legacy_skill_dir / "SKILL.md.user-backup-20261206_000649"
                legacy_backup.write_text("# Old backup", encoding="utf-8")

                receipt_path = self.root / f"receipt_{from_ver}.json"
                with (
                    patch.dict(os.environ, {"LOCALAPPDATA": str(self.local_app), "USERPROFILE": str(self.user_profile)}),
                    patch("installer.get_target_directories", return_value=(self.install_dir, self.bin_dir, self.skill_dir, self.skill_ref_dir)),
                    patch("installer.get_resource_path", side_effect=lambda n: payload_dir / n),
                    patch("installer.add_bin_to_user_path", return_value=(True, True)),
                    patch("installer.run_smoke_test", return_value=True),
                    patch("installer.check_process_state", return_value=ProcessState.NOT_RUNNING),
                ):
                    ok = installer.install(silent=True, update_result=receipt_path)
                    self.assertTrue(ok)

                self.assertTrue((self.bin_dir / PRIMARY_EXE_NAME).exists())
                self.assertFalse(seeded["legacy_exe"].exists(), "Verified legacy executable must be cleaned after commit")
                self.assertFalse(seeded["legacy_skill"].exists(), "Unmodified legacy SKILL.md must be removed")
                self.assertFalse(seeded["legacy_openai"].exists())
                self.assertFalse(seeded["legacy_claude"].exists())
                self.assertTrue(legacy_backup.exists(), "*.user-backup-* MUST be strictly preserved")
                self.assertTrue(plan_file.exists(), "Saved plans MUST be preserved")
                self.assertTrue(secret_file.exists(), "DPAPI secret MUST be preserved")
                rec = json.loads(receipt_path.read_text(encoding="utf-8"))
                self.assertEqual(rec["status"], "success")
                self.assertEqual(rec["from_version"], from_ver)
                self.assertEqual(rec["to_version"], PKG_VERSION)

    def test_v300_idempotent_reinstall(self):
        """C05: Reinstalling v3.0.0 over existing v3.0.0 succeeds idempotently without spurious user backups."""
        payload_dir = self._build_payload_dir()
        with (
            patch.dict(os.environ, {"LOCALAPPDATA": str(self.local_app), "USERPROFILE": str(self.user_profile)}),
            patch("installer.get_target_directories", return_value=(self.install_dir, self.bin_dir, self.skill_dir, self.skill_ref_dir)),
            patch("installer.get_resource_path", side_effect=lambda n: payload_dir / n),
            patch("installer.add_bin_to_user_path", return_value=(True, False)),
            patch("installer.run_smoke_test", return_value=True),
            patch("installer.check_process_state", return_value=ProcessState.NOT_RUNNING),
        ):
            self.assertTrue(installer.install(silent=True))
            self.assertTrue(installer.install(silent=True, repair=True))

        self.assertEqual(list(self.skill_dir.rglob("*.user-backup-*")), [])
        self.assertTrue((self.bin_dir / PRIMARY_EXE_NAME).exists())

    def test_process_guard_blocks_legacy_and_new_exes_fail_closed(self):
        """C05 / §3.3: Both installer and uninstaller block if either disk-investigator.exe or disk_investigator.exe is RUNNING or UNKNOWN."""
        self.assertEqual(PROCESS_GUARD_EXE_NAMES, ("disk-investigator.exe", "disk_investigator.exe"))
        payload_dir = self._build_payload_dir()
        self._seed_legacy_install(from_version="2.6.0")

        for target_proc in PROCESS_GUARD_EXE_NAMES:
            for bad_state in (ProcessState.RUNNING, ProcessState.UNKNOWN):
                with self.subTest(proc=target_proc, state=bad_state):
                    def fake_probe(name: str, _t=target_proc, _s=bad_state):
                        return _s if name == _t else ProcessState.NOT_RUNNING

                    with (
                        patch.dict(os.environ, {"LOCALAPPDATA": str(self.local_app), "USERPROFILE": str(self.user_profile)}),
                        patch("installer.get_target_directories", return_value=(self.install_dir, self.bin_dir, self.skill_dir, self.skill_ref_dir)),
                        patch("installer.get_resource_path", side_effect=lambda n: payload_dir / n),
                        patch("installer.check_process_state", side_effect=fake_probe),
                    ):
                        ok = installer.install(silent=True)
                        self.assertFalse(ok)
                        self.assertFalse((self.bin_dir / PRIMARY_EXE_NAME).exists())
                        self.assertTrue((self.bin_dir / LEGACY_EXE_NAME).exists())

                    with patch("disk_investigator.lifecycle.uninstall_core.check_process_state", side_effect=fake_probe):
                        res = UninstallEngine.execute(
                            purge_data=False,
                            silent=True,
                            install_dir_override=self.install_dir,
                            bin_dir_override=self.bin_dir,
                            skill_dir_override=self.skill_dir,
                        )
                        self.assertEqual(res.status, UninstallStatus.BLOCKED)
                        self.assertTrue((self.bin_dir / LEGACY_EXE_NAME).exists())

    def test_legacy_skill_preserves_customized_untracked_and_unknown_manifest(self):
        """C05 / §3.2: Modified files, untracked files, custom subdirs, missing/corrupt manifest MUST preserve legacy skill safely."""
        payload_dir = self._build_payload_dir()
        seeded = self._seed_legacy_install(from_version="2.6.0", modify_legacy_skill=True)
        untracked = self.legacy_skill_dir / "my_custom_prompts.md"
        untracked.write_text("KEEP ME", encoding="utf-8")
        custom_sub = self.legacy_skill_dir / "custom_notes" / "note.txt"
        custom_sub.parent.mkdir(parents=True, exist_ok=True)
        custom_sub.write_text("KEEP SUBDIR", encoding="utf-8")

        with (
            patch.dict(os.environ, {"LOCALAPPDATA": str(self.local_app), "USERPROFILE": str(self.user_profile)}),
            patch("installer.get_target_directories", return_value=(self.install_dir, self.bin_dir, self.skill_dir, self.skill_ref_dir)),
            patch("installer.get_resource_path", side_effect=lambda n: payload_dir / n),
            patch("installer.add_bin_to_user_path", return_value=(True, False)),
            patch("installer.run_smoke_test", return_value=True),
            patch("installer.check_process_state", return_value=ProcessState.NOT_RUNNING),
        ):
            ok = installer.install(silent=True)
            self.assertTrue(ok)

        self.assertTrue(seeded["legacy_skill"].exists(), "Modified SKILL.md in legacy dir must be preserved")
        self.assertTrue(untracked.exists(), "Untracked user file must be preserved")
        self.assertTrue(custom_sub.exists(), "Unknown subdir must be preserved")
        self.assertFalse(seeded["legacy_openai"].exists(), "Unmodified tracked legacy asset should still be cleaned")

        # Now test corrupt manifest fail-closed: ZERO files deleted inside legacy_skill_dir
        shutil.rmtree(self.install_dir)
        shutil.rmtree(self.legacy_skill_dir)
        seeded_corrupt = self._seed_legacy_install(from_version="2.6.0", corrupt_manifest=True)
        receipt_corrupt = self.root / "corrupt_receipt.json"
        with (
            patch.dict(os.environ, {"LOCALAPPDATA": str(self.local_app), "USERPROFILE": str(self.user_profile)}),
            patch("installer.get_target_directories", return_value=(self.install_dir, self.bin_dir, self.skill_dir, self.skill_ref_dir)),
            patch("installer.get_resource_path", side_effect=lambda n: payload_dir / n),
            patch("installer.add_bin_to_user_path", return_value=(True, False)),
            patch("installer.run_smoke_test", return_value=True),
            patch("installer.check_process_state", return_value=ProcessState.NOT_RUNNING),
        ):
            ok2 = installer.install(silent=True, update_result=receipt_corrupt)
            self.assertTrue(ok2)

        self.assertTrue(seeded_corrupt["legacy_skill"].exists(), "Corrupt manifest must fail closed and preserve legacy skill")
        self.assertTrue(seeded_corrupt["legacy_openai"].exists())
        rec2 = json.loads(receipt_corrupt.read_text(encoding="utf-8"))
        self.assertTrue(rec2.get("warnings"), "Fail-closed legacy preservation must surface explicit warning")

    def test_destination_collision_and_junction_safety(self):
        """C05: Pre-existing custom files in disk-investigator/ are backed up, not overwritten; junction legacy dir is never traversed."""
        payload_dir = self._build_payload_dir()
        self._seed_legacy_install(from_version="2.6.0")

        # Pre-existing custom collision in destination 'disk-investigator' prior to v3.0.0 upgrade
        self.skill_dir.mkdir(parents=True, exist_ok=True)
        collision_skill = self.skill_dir / "SKILL.md"
        collision_skill.write_text("# Pre-existing custom v3 destination SKILL", encoding="utf-8")

        with (
            patch.dict(os.environ, {"LOCALAPPDATA": str(self.local_app), "USERPROFILE": str(self.user_profile)}),
            patch("installer.get_target_directories", return_value=(self.install_dir, self.bin_dir, self.skill_dir, self.skill_ref_dir)),
            patch("installer.get_resource_path", side_effect=lambda n: payload_dir / n),
            patch("installer.add_bin_to_user_path", return_value=(True, False)),
            patch("installer.run_smoke_test", return_value=True),
            patch("installer.check_process_state", return_value=ProcessState.NOT_RUNNING),
        ):
            ok = installer.install(silent=True)
            self.assertTrue(ok)

        backups = list(self.skill_dir.glob("SKILL.md.user-backup-*"))
        self.assertEqual(len(backups), 1)
        self.assertEqual(backups[0].read_text(encoding="utf-8"), "# Pre-existing custom v3 destination SKILL")

        # Test NTFS junction at legacy_skill_dir pointing outside
        outside_dir = self.root / "outside_user_folder"
        outside_dir.mkdir(parents=True, exist_ok=True)
        outside_secret = outside_dir / "SKILL.md"
        outside_secret.write_text("OUTSIDE SECRET", encoding="utf-8")

        shutil.rmtree(self.install_dir)
        seeded_j = self._seed_legacy_install(from_version="2.6.0")
        shutil.rmtree(self.legacy_skill_dir)
        if sys.platform == "win32":
            subprocess.run(["cmd", "/c", "mklink", "/J", str(self.legacy_skill_dir), str(outside_dir)], check=True, capture_output=True)
        else:
            os.symlink(str(outside_dir), str(self.legacy_skill_dir), target_is_directory=True)

        try:
            with (
                patch.dict(os.environ, {"LOCALAPPDATA": str(self.local_app), "USERPROFILE": str(self.user_profile)}),
                patch("installer.get_target_directories", return_value=(self.install_dir, self.bin_dir, self.skill_dir, self.skill_ref_dir)),
                patch("installer.get_resource_path", side_effect=lambda n: payload_dir / n),
                patch("installer.add_bin_to_user_path", return_value=(True, False)),
                patch("installer.run_smoke_test", return_value=True),
                patch("installer.check_process_state", return_value=ProcessState.NOT_RUNNING),
            ):
                ok_j = installer.install(silent=True)
                self.assertTrue(ok_j)

            self.assertTrue(outside_secret.exists(), "Junction target MUST NEVER be modified or deleted")
            self.assertEqual(outside_secret.read_text(encoding="utf-8"), "OUTSIDE SECRET")
        finally:
            if os.path.lexists(str(self.legacy_skill_dir)):
                os.rmdir(str(self.legacy_skill_dir))

    def test_failed_migration_rollback_restores_usable_v26_installation(self):
        """[PLACEHOLDER_BYTE_FIXTURE] Unit rollback test restores seeded v2.6.0 placeholder state; genuine runnable EXE rollback is covered by live host E2E."""
        payload_dir = self._build_payload_dir()
        seeded = self._seed_legacy_install(from_version="2.6.0")
        events = []
        with (
            patch.dict(os.environ, {"LOCALAPPDATA": str(self.local_app), "USERPROFILE": str(self.user_profile)}),
            patch("installer.get_target_directories", return_value=(self.install_dir, self.bin_dir, self.skill_dir, self.skill_ref_dir)),
            patch("installer.get_resource_path", side_effect=lambda n: payload_dir / n),
            patch("installer.add_bin_to_user_path", return_value=(True, True)),
            patch("installer.remove_bin_from_user_path", return_value=True),
            patch("installer.run_smoke_test", return_value=False),
            patch("installer.check_process_state", return_value=ProcessState.NOT_RUNNING),
        ):
            ok = installer.install(silent=False, on_progress=events.append)
            self.assertFalse(ok)

        self.assertTrue(seeded["legacy_exe"].exists())
        self.assertEqual(seeded["legacy_exe"].read_bytes(), b"LEGACY_2.6.0")
        self.assertFalse((self.bin_dir / PRIMARY_EXE_NAME).exists())
        self.assertTrue(seeded["legacy_skill"].exists())
        self.assertFalse((self.skill_dir / "SKILL.md").exists())
        self.assertEqual(json.loads(seeded["manifest"].read_text(encoding="utf-8"))["version"], "2.6.0")
        self.assertIn("legacy", (self.install_dir / "uninstall.cmd").read_text(encoding="utf-8"))
        self.assertEqual((self.install_dir / "lifecycle" / "disk-investigator-setup.exe").read_bytes(), b"LEGACY_SETUP")
        res_ev = [e for e in events if e.get("type") == "result"][0]
        self.assertTrue(res_ev["rollback_attempted"] and res_ev["rollback_succeeded"])

    def test_v251_and_v260_fixture_compatibility_with_update_engine_and_uninstaller(self):
        """§3.6 & C03: Real v2.5.1/v2.6.0 version-output strings, cache repo switch, and v3.0.0 uninstaller on legacy install."""
        self.assertIsNotNone(SETUP_VERSION_OUTPUT_PATTERN.match("disk-investigator-setup 2.5.1"))
        self.assertIsNotNone(SETUP_VERSION_OUTPUT_PATTERN.match("disk-investigator-setup 2.6.0"))
        self.assertIsNotNone(SETUP_VERSION_OUTPUT_PATTERN.match(f"disk-investigator-setup {PKG_VERSION}"))

        # Stale cache bound to legacy codevcn/disk-cleaner automatically invalidates under canonical codevcn/disk-investigator
        cache_mgr = UpdateCacheManager(base_dir=self.root / "updates", repo=GITHUB_REPO)
        cache_mgr.write_cache(
            UpdateCache(
                schema_version=1,
                repo="codevcn/disk-cleaner",
                current_version="2.6.0",
                latest_version="2.6.0",
                checked_at=9999999999.0,
                update_available=False,
                freshness=CacheFreshness.FRESH,
            )
        )
        read_back = cache_mgr.read_cache(PKG_VERSION)
        self.assertEqual(read_back.freshness, CacheFreshness.EXPIRED)

        # Direct uninstall of v2.6.0 installation removes legacy exe & unmodified disk-cleanup files cleanly
        seeded = self._seed_legacy_install(from_version="2.6.0")
        with (
            patch("disk_investigator.lifecycle.uninstall_core.check_process_state", return_value=ProcessState.NOT_RUNNING),
            patch("disk_investigator.lifecycle.uninstall_core.remove_bin_from_user_path", return_value=True),
        ):
            res = UninstallEngine.execute(
                purge_data=False,
                silent=True,
                install_dir_override=self.install_dir,
                bin_dir_override=self.bin_dir,
                skill_dir_override=self.skill_dir,
            )
        self.assertEqual(res.status, UninstallStatus.SUCCESS)
        self.assertFalse(seeded["legacy_exe"].exists())
        self.assertFalse(seeded["legacy_skill"].exists())

    def test_background_refresh_frozen_vs_source_self_invocation(self):
        """§3.4 & C03: Frozen mode invokes disk-investigator.exe without -m/legacy exe; source mode uses python -m disk_investigator."""
        mgr = BackgroundRefreshManager(UpdateCacheManager(base_dir=self.root / "upd_bg", repo=GITHUB_REPO))
        with (
            patch.dict(os.environ, {"DISK_INVESTIGATOR_NO_UPDATE_CHECK": ""}),
            patch("subprocess.Popen") as mock_popen,
            patch.object(sys, "executable", r"C:\Users\Test\AppData\Local\DiskInvestigator\bin\disk-investigator.exe"),
            patch.object(sys, "frozen", True, create=True),
        ):
            self.assertTrue(mgr.schedule_refresh())
            cmd = mock_popen.call_args.args[0]
            self.assertEqual(
                cmd,
                [r"C:\Users\Test\AppData\Local\DiskInvestigator\bin\disk-investigator.exe", "_refresh-update-cache"],
            )
            self.assertNotIn("disk_investigator.exe", cmd[0])

        with (
            patch.dict(os.environ, {"DISK_INVESTIGATOR_NO_UPDATE_CHECK": ""}),
            patch("subprocess.Popen") as mock_popen,
            patch.object(sys, "executable", r"D:\Python312\python.exe"),
            patch.object(sys, "frozen", False, create=True),
        ):
            self.assertTrue(mgr.schedule_refresh())
            cmd = mock_popen.call_args.args[0]
            self.assertEqual(cmd, [r"D:\Python312\python.exe", "-m", "disk_investigator", "_refresh-update-cache"])

    def test_check_git_origin_strict_canonical_and_transition(self):
        """§3.5 & C02: Rejects forks/substrings/malformed URLs/unexpected suffixes unless exact canonical pattern matches."""
        cases = [
            ("https://github.com/codevcn/disk-investigator.git", False, True),
            ("https://github.com/codevcn/disk-investigator", False, True),
            ("https://github.com/codevcn/disk-investigator/", False, True),
            ("git@github.com:codevcn/disk-investigator.git", False, True),
            ("ssh://git@github.com/codevcn/disk-investigator", False, True),
            ("https://github.com/codevcn/disk-investigator-evil.git", False, False),
            ("https://github.com/otheruser/disk-investigator.git", False, False),
            ("http://github.com/codevcn/disk-investigator.git", False, False),
            ("git://github.com/codevcn/disk-investigator.git", False, False),
            ("https://" + "alice" + "@github.com/codevcn/disk-investigator.git", False, False),
            ("https://" + "alice" + ":" + "pass" + "@github.com/codevcn/disk-investigator.git", False, False),
            ("https://evilgithub.com/codevcn/disk-investigator.git", False, False),
            ("https://github.com/codevcn/disk-investigator/releases", False, False),
            ("https://github.com/codevcn/disk-investigator.git/", False, False),
            ("https://github.com/codevcn/disk-investigator.git?foo=bar", False, False),
            ("https://github.com/codevcn/disk-investigator#main", False, False),
            ("", False, False),
            ("https://github.com/codevcn/disk-cleaner.git", False, False),
            ("git@github.com:codevcn/disk-cleaner.git", False, False),
            ("https://github.com/codevcn/disk-cleaner.git", True, True),
            ("git@github.com:codevcn/disk-cleaner.git", True, True),
            ("https://github.com/otheruser/disk-cleaner.git", True, False),
            ("https://github.com/codevcn/disk-cleaner-fork.git", True, False),
        ]
        for remote_url, allow_legacy, expected in cases:
            with self.subTest(remote=remote_url, allow_legacy=allow_legacy):
                mock_res = MagicMock(returncode=0, stdout=remote_url + "\n")
                with patch("update_from_github.run_cmd", return_value=mock_res):
                    self.assertEqual(
                        update_from_github.check_git_origin(allow_legacy_transition=allow_legacy),
                        expected,
                    )
        with patch("update_from_github.run_cmd", return_value=MagicMock(returncode=1, stdout="https://github.com/codevcn/disk-investigator.git")):
            self.assertFalse(update_from_github.check_git_origin(allow_legacy_transition=True))

    def test_malformed_legacy_manifests_and_byte_preservation_across_install_uninstall(self):
        """A09: Malformed ownership records fail closed, and user files remain byte-for-byte intact across install + purge uninstall."""
        payload_dir = self._build_payload_dir()
        for label, bad_manifest in (
            ("non_dict", ["not", "a", "dict"]),
            ("non_string_skill_file", {"app_name": APP_NAME, "version": "2.6.0", "skill_file": 12345, "skill_sha256": "abc"}),
            ("missing_hashes", {"app_name": APP_NAME, "version": "2.6.0"}),
            ("traversal_asset", {"app_name": APP_NAME, "version": "2.6.0", "installed_skill_assets": {"../../escape.txt": "abc"}}),
        ):
            with self.subTest(case=label):
                for target in (self.install_dir, self.legacy_skill_dir):
                    if target.exists():
                        shutil.rmtree(target)
                seeded = self._seed_legacy_install(from_version="2.6.0", with_manifest=False)
                expected_sha = compute_sha256(seeded["legacy_skill"])
                summary = cleanup_legacy_skill_directory(
                    legacy_skill_dir=self.legacy_skill_dir,
                    prev_manifest=bad_manifest,  # type: ignore[arg-type]
                    manifest_existed=True,
                )
                self.assertEqual(summary["removed"], [])
                self.assertTrue(summary["warnings"])
                self.assertTrue(seeded["legacy_skill"].exists())
                self.assertEqual(compute_sha256(seeded["legacy_skill"]), expected_sha)

        # Verify byte-for-byte preservation across install AND UninstallEngine(purge_data=True)
        for target in (self.install_dir, self.skill_dir, self.legacy_skill_dir):
            if target.exists():
                shutil.rmtree(target)
        seeded = self._seed_legacy_install(from_version="2.6.0", modify_legacy_skill=True)
        user_binary_notes = self.legacy_skill_dir / "custom_notes.bin"
        user_binary_notes.write_bytes(b"\x00\x01USER_BINARY_PAYLOAD\xff\xfe")
        user_bak = self.skill_dir / "SKILL.md.user-backup-20261206_120000"
        self.skill_dir.mkdir(parents=True, exist_ok=True)
        user_bak.write_bytes(b"PRIOR_BACKUP_EXACT\r\n")
        custom_dst_skill = self.skill_dir / "SKILL.md"
        custom_dst_skill.write_bytes(b"CUSTOM_DEST_SKILL_BYTES_V3")
        custom_app_file = self.install_dir / "user_report.csv"
        custom_app_file.write_bytes(b"col1,col2\r\n1,2\r\n")

        hashes_before = {
            "legacy_skill": compute_sha256(seeded["legacy_skill"]),
            "user_binary_notes": compute_sha256(user_binary_notes),
            "user_bak": compute_sha256(user_bak),
            "custom_app_file": compute_sha256(custom_app_file),
            "custom_dst_skill": compute_sha256(custom_dst_skill),
        }

        with (
            patch.dict(os.environ, {"LOCALAPPDATA": str(self.local_app), "USERPROFILE": str(self.user_profile)}),
            patch("installer.get_target_directories", return_value=(self.install_dir, self.bin_dir, self.skill_dir, self.skill_ref_dir)),
            patch("installer.get_resource_path", side_effect=lambda n: payload_dir / n),
            patch("installer.add_bin_to_user_path", return_value=(True, False)),
            patch("installer.run_smoke_test", return_value=True),
            patch("installer.check_process_state", return_value=ProcessState.NOT_RUNNING),
        ):
            self.assertTrue(installer.install(silent=True))

        # Verify custom destination SKILL.md was backed up verbatim
        new_backups = [p for p in self.skill_dir.glob("SKILL.md.user-backup-*") if p != user_bak]
        self.assertEqual(len(new_backups), 1)
        self.assertEqual(compute_sha256(new_backups[0]), hashes_before["custom_dst_skill"])

        # Uninstall with purge_data=True: owned files go away, every user file stays byte-identical!
        with (
            patch("disk_investigator.lifecycle.uninstall_core.check_process_state", return_value=ProcessState.NOT_RUNNING),
            patch("disk_investigator.lifecycle.uninstall_core.remove_bin_from_user_path", return_value=True),
        ):
            uninst_res = UninstallEngine.execute(
                purge_data=True,
                silent=True,
                install_dir_override=self.install_dir,
                bin_dir_override=self.bin_dir,
                skill_dir_override=self.skill_dir,
            )
        self.assertEqual(uninst_res.status, UninstallStatus.SUCCESS)
        self.assertEqual(compute_sha256(seeded["legacy_skill"]), hashes_before["legacy_skill"])
        self.assertEqual(compute_sha256(user_binary_notes), hashes_before["user_binary_notes"])
        self.assertEqual(compute_sha256(user_bak), hashes_before["user_bak"])
        self.assertEqual(compute_sha256(new_backups[0]), hashes_before["custom_dst_skill"])
        self.assertEqual(compute_sha256(custom_app_file), hashes_before["custom_app_file"])

    def test_same_second_backup_collision_creates_unique_backups(self):
        """A09: Same-second collision backups never overwrite earlier .user-backup-* files."""
        import datetime as real_dt

        class _FrozenDateTime(real_dt.datetime):
            @classmethod
            def now(cls, tz=None):
                base = real_dt.datetime(2026, 12, 7, 20, 0, 0)
                return base.replace(tzinfo=tz) if tz else base

        payload_dir = self._build_payload_dir()
        self.skill_dir.mkdir(parents=True, exist_ok=True)
        (self.skill_dir / "agents").mkdir(parents=True, exist_ok=True)

        existing_bk_0 = self.skill_dir / "SKILL.md.user-backup-20261207_200000"
        existing_bk_0.write_text("EARLIER_BACKUP_0", encoding="utf-8")
        (self.skill_dir / "SKILL.md").write_text("CUSTOM_MOD_1", encoding="utf-8")

        openai_bk_0 = self.skill_dir / "agents" / "openai.yaml.user-backup-20261207_200000"
        openai_bk_0.write_text("EARLIER_OPENAI_0", encoding="utf-8")
        (self.skill_dir / "agents" / "openai.yaml").write_text("CUSTOM_OPENAI_1", encoding="utf-8")

        with (
            patch.dict(os.environ, {"LOCALAPPDATA": str(self.local_app), "USERPROFILE": str(self.user_profile)}),
            patch("installer.get_target_directories", return_value=(self.install_dir, self.bin_dir, self.skill_dir, self.skill_ref_dir)),
            patch("installer.get_resource_path", side_effect=lambda n: payload_dir / n),
            patch("installer.add_bin_to_user_path", return_value=(True, False)),
            patch("installer.run_smoke_test", return_value=True),
            patch("installer.check_process_state", return_value=ProcessState.NOT_RUNNING),
            patch("installer.datetime.datetime", _FrozenDateTime),
        ):
            self.assertTrue(installer.install(silent=True))

        self.assertEqual(existing_bk_0.read_text(encoding="utf-8"), "EARLIER_BACKUP_0")
        bk_1 = self.skill_dir / "SKILL.md.user-backup-20261207_200000_1"
        self.assertTrue(bk_1.exists())
        self.assertEqual(bk_1.read_text(encoding="utf-8"), "CUSTOM_MOD_1")

        self.assertEqual(openai_bk_0.read_text(encoding="utf-8"), "EARLIER_OPENAI_0")
        openai_bk_1 = self.skill_dir / "agents" / "openai.yaml.user-backup-20261207_200000_1"
        self.assertTrue(openai_bk_1.exists())
        self.assertEqual(openai_bk_1.read_text(encoding="utf-8"), "CUSTOM_OPENAI_1")

    def _create_dir_junction(self, link_path: Path, target_path: Path) -> None:
        link_path.parent.mkdir(parents=True, exist_ok=True)
        if sys.platform == "win32":
            subprocess.run(["cmd", "/c", "mklink", "/J", str(link_path), str(target_path)], check=True, capture_output=True)
        else:
            os.symlink(str(target_path), str(link_path), target_is_directory=True)

    def test_nested_reparse_and_parent_directory_junctions_fail_closed(self):
        """A08/A09: Nested reparse points and parent-directory junctions block traversal and preserve targets."""
        outside_nested = self.root / "outside_nested"
        (outside_nested / "claude-code").mkdir(parents=True, exist_ok=True)
        outside_claude_md = outside_nested / "claude-code" / "SKILL.md"
        outside_claude_md.write_text("# Legacy Claude", encoding="utf-8")

        # 1. Nested junction at legacy_skill_dir/adapters -> outside_nested
        seeded = self._seed_legacy_install(from_version="2.6.0")
        shutil.rmtree(self.legacy_skill_dir / "adapters")
        nested_j = self.legacy_skill_dir / "adapters"
        self._create_dir_junction(nested_j, outside_nested)
        try:
            manifest = json.loads(seeded["manifest"].read_text(encoding="utf-8"))
            summary = cleanup_legacy_skill_directory(
                legacy_skill_dir=self.legacy_skill_dir,
                prev_manifest=manifest,
                manifest_existed=True,
            )
            self.assertTrue(outside_claude_md.exists(), "Nested junction target must remain untouched")
            self.assertTrue(any("không an toàn" in w or "junction" in w for w in summary["warnings"]))
        finally:
            if os.path.lexists(str(nested_j)):
                os.rmdir(str(nested_j))

        # 2. Parent-directory junction: skills/ -> outside_skills holding disk-cleanup/SKILL.md
        outside_skills = self.root / "outside_skills_parent"
        outside_legacy_dir = outside_skills / "disk-cleanup"
        outside_legacy_dir.mkdir(parents=True, exist_ok=True)
        outside_skill_file = outside_legacy_dir / "SKILL.md"
        outside_skill_file.write_text("# Legacy Skill 2.6.0", encoding="utf-8")
        skills_parent_junction = self.root / "skills_junction"
        self._create_dir_junction(skills_parent_junction, outside_skills)
        try:
            parent_j_legacy = skills_parent_junction / "disk-cleanup"
            fake_manifest = {
                "app_name": APP_NAME,
                "version": "2.6.0",
                "skill_file": str(parent_j_legacy / "SKILL.md"),
                "skill_sha256": compute_sha256(outside_skill_file),
            }
            summary_p = cleanup_legacy_skill_directory(
                legacy_skill_dir=parent_j_legacy,
                prev_manifest=fake_manifest,
                manifest_existed=True,
            )
            self.assertEqual(summary_p["removed"], [])
            self.assertTrue(outside_skill_file.exists(), "Parent junction target must remain untouched")

            # Installer must also reject installing under a junction parent directory (fail-closed)
            payload_dir = self._build_payload_dir()
            target_v3_skill = skills_parent_junction / "disk-investigator"
            with (
                patch.dict(os.environ, {"LOCALAPPDATA": str(self.local_app), "USERPROFILE": str(self.user_profile)}),
                patch("installer.get_target_directories", return_value=(self.install_dir, self.bin_dir, target_v3_skill, target_v3_skill / "references")),
                patch("installer.get_resource_path", side_effect=lambda n: payload_dir / n),
                patch("installer.check_process_state", return_value=ProcessState.NOT_RUNNING),
            ):
                self.assertFalse(installer.install(silent=True))
            self.assertFalse((outside_skills / "disk-investigator").exists())
        finally:
            if os.path.lexists(str(skills_parent_junction)):
                os.rmdir(str(skills_parent_junction))

    def test_permission_failure_during_legacy_cleanup_and_failed_rollback_reporting(self):
        """A10: Permission errors during legacy cleanup surface warnings cleanly; rollback failure reports honestly without aborting remaining restores."""
        payload_dir = self._build_payload_dir()
        seeded = self._seed_legacy_install(from_version="2.6.0")

        orig_iterdir = Path.iterdir
        def denied_legacy_iterdir(path_self: Path):
            if path_self == self.legacy_skill_dir:
                raise PermissionError("Simulated ACL deny on disk-cleanup")
            return orig_iterdir(path_self)

        receipt_perm = self.root / "perm_receipt.json"
        with (
            patch.dict(os.environ, {"LOCALAPPDATA": str(self.local_app), "USERPROFILE": str(self.user_profile)}),
            patch("installer.get_target_directories", return_value=(self.install_dir, self.bin_dir, self.skill_dir, self.skill_ref_dir)),
            patch("installer.get_resource_path", side_effect=lambda n: payload_dir / n),
            patch("installer.add_bin_to_user_path", return_value=(True, False)),
            patch("installer.run_smoke_test", return_value=True),
            patch("installer.check_process_state", return_value=ProcessState.NOT_RUNNING),
            patch.object(Path, "iterdir", denied_legacy_iterdir),
        ):
            ok_perm = installer.install(silent=True, update_result=receipt_perm)

        self.assertTrue(ok_perm)
        self.assertTrue(seeded["legacy_skill"].exists())
        rec_p = json.loads(receipt_perm.read_text(encoding="utf-8"))
        self.assertTrue(rec_p.get("warnings"))

        # Now verify failed rollback: failing os.replace on target_exe MUST NOT skip restoring skill/manifest, and MUST set rollback_succeeded=False
        for target in (self.install_dir, self.skill_dir, self.legacy_skill_dir):
            if target.exists():
                shutil.rmtree(target)
        seeded_rb = self._seed_legacy_install(from_version="2.6.0")
        events: list[dict] = []
        receipt_rb = self.root / "rb_fail_receipt.json"
        orig_replace = os.replace

        def fail_exe_restore(src: str, dst: str):
            if src.endswith(f"{PRIMARY_EXE_NAME}.rollback") and dst.endswith(PRIMARY_EXE_NAME):
                raise PermissionError("Simulated rollback write lock on EXE")
            return orig_replace(src, dst)

        # Put pre-existing primary exe so rollback tries to restore old_exe_bak -> target_exe
        (self.bin_dir / PRIMARY_EXE_NAME).write_bytes(b"PRIOR_V30_BYTES")
        with (
            patch.dict(os.environ, {"LOCALAPPDATA": str(self.local_app), "USERPROFILE": str(self.user_profile)}),
            patch("installer.get_target_directories", return_value=(self.install_dir, self.bin_dir, self.skill_dir, self.skill_ref_dir)),
            patch("installer.get_resource_path", side_effect=lambda n: payload_dir / n),
            patch("installer.add_bin_to_user_path", return_value=(True, True)),
            patch("installer.remove_bin_from_user_path", return_value=True),
            patch("installer.run_smoke_test", return_value=False),
            patch("installer.check_process_state", return_value=ProcessState.NOT_RUNNING),
            patch("installer.os.replace", side_effect=fail_exe_restore),
        ):
            ok_rb = installer.install(silent=True, update_result=receipt_rb, on_progress=events.append)

        self.assertFalse(ok_rb)
        res_ev = [e for e in events if e.get("type") == "result"][0]
        self.assertTrue(res_ev["rollback_attempted"])
        self.assertFalse(res_ev["rollback_succeeded"])
        # Remaining independent files MUST still be restored!
        self.assertEqual(json.loads(seeded_rb["manifest"].read_text(encoding="utf-8"))["version"], "2.6.0")
        rec_rb = json.loads(receipt_rb.read_text(encoding="utf-8"))
        self.assertEqual(rec_rb["status"], "failed")
        self.assertTrue(rec_rb["rollback_attempted"])
        self.assertIs(rec_rb["rollback_succeeded"], False)
        self.assertIn("Rollback errors", rec_rb["error_message"])

    def test_process_guard_exception_and_concurrent_update_lock_handoff(self):
        """A12: Process probe exceptions fail closed to UNKNOWN; active update.lock blocks concurrent update & rejects foreign lock release."""
        with patch("disk_investigator.lifecycle.common.subprocess.run", side_effect=OSError("tasklist missing")):
            if sys.platform == "win32":
                self.assertEqual(lifecycle_common.check_process_state(PRIMARY_EXE_NAME), ProcessState.UNKNOWN)

        updates_dir = self.install_dir / "updates"
        cache_mgr = UpdateCacheManager(base_dir=self.root / "local_upd", repo=GITHUB_REPO)
        lock_file = cache_mgr.updates_dir / "update.lock"
        cache_mgr.updates_dir.mkdir(parents=True, exist_ok=True)
        lock_file.write_text(
            json.dumps({
                "update_id": "foreign-tx-123",
                "owner_pid": os.getpid(),
                "phase": "installer",
                "target_version": PKG_VERSION,
                "time": 9999999999.0,
            }),
            encoding="utf-8",
        )

        # Concurrent UpdateEngine sees live lock -> IN_PROGRESS and preserves foreign lock
        engine2 = UpdateEngine(cache_mgr)
        res_busy = engine2.execute_update(current_version="2.6.0", yes=True)
        self.assertEqual(res_busy.state, UpdateState.IN_PROGRESS)
        self.assertTrue(lock_file.exists())

        # Installer called with mismatched update_id rejects mutation AND leaves foreign lock intact
        receipt_lk = self.root / "lock_mismatch_receipt.json"
        with (
            patch.dict(os.environ, {"LOCALAPPDATA": str(self.root / "local_upd_parent")}),
            patch("installer.get_target_directories", return_value=(self.install_dir, self.bin_dir, self.skill_dir, self.skill_ref_dir)),
            patch("installer.wait_for_pid_to_exit", return_value=installer.PidWaitState.EXITED),
        ):
            alt_lock = (self.root / "local_upd_parent" / APP_NAME / "updates" / "update.lock")
            alt_lock.parent.mkdir(parents=True, exist_ok=True)
            alt_lock.write_text(
                json.dumps({
                    "update_id": "tx-real",
                    "owner_pid": os.getpid(),
                    "phase": "installer",
                    "target_version": PKG_VERSION,
                }),
                encoding="utf-8",
            )
            ok_mismatch = installer.install(
                silent=True,
                wait_for_pid=99999,
                update_id="tx-wrong",
                update_result=receipt_lk,
            )
            self.assertFalse(ok_mismatch)
            self.assertTrue(alt_lock.exists(), "Mismatched transaction MUST NOT release foreign update.lock")
            rec_lk = json.loads(receipt_lk.read_text(encoding="utf-8"))
            self.assertIn("mismatch", rec_lk["error_message"].lower())

        # Timeout waiting for parent PID aborts fail-closed
        with (
            patch.dict(os.environ, {"LOCALAPPDATA": str(self.root / "local_upd_parent")}),
            patch("installer.get_target_directories", return_value=(self.install_dir, self.bin_dir, self.skill_dir, self.skill_ref_dir)),
            patch("installer.wait_for_pid_to_exit", return_value=installer.PidWaitState.RUNNING),
        ):
            self.assertFalse(installer.install(silent=True, wait_for_pid=12345, update_id="tx-real"))

    def test_restricted_preview_and_cli_doctor_contract(self):
        """A13: Restricted preview mode and REVIEW_ONLY cache purges remain active in doctor report."""
        from disk_investigator.capabilities import get_doctor_report
        report = get_doctor_report()
        self.assertEqual(report.get("restricted_preview", {}).get("mode"), "RESTRICTED_PREVIEW")
        self.assertIs(report.get("restricted_preview", {}).get("destructive_recycle_enabled"), False)
        self.assertEqual(report.get("restricted_preview", {}).get("cli_cache_purges"), "REVIEW_ONLY")

    def _clean_sandbox(self):
        for target in (self.install_dir, self.skill_dir, self.legacy_skill_dir, self.bin_dir):
            if os.path.lexists(str(target)):
                if is_reparse_or_symlink(target):
                    try:
                        os.rmdir(str(target))
                    except Exception:
                        pass
                elif target.is_dir():
                    shutil.rmtree(target)

    def _run_patched_install(self, payload_dir: Path, **install_kwargs) -> bool:
        with (
            patch.dict(os.environ, {"LOCALAPPDATA": str(self.local_app), "USERPROFILE": str(self.user_profile)}),
            patch("installer.get_target_directories", return_value=(self.install_dir, self.bin_dir, self.skill_dir, self.skill_ref_dir)),
            patch("installer.get_resource_path", side_effect=lambda n: payload_dir / n),
            patch("installer.add_bin_to_user_path", return_value=(True, False)),
            patch("installer.remove_bin_from_user_path", return_value=True),
            patch("installer.run_smoke_test", return_value=True),
            patch("installer.check_process_state", return_value=ProcessState.NOT_RUNNING),
        ):
            return installer.install(silent=True, **install_kwargs)

    def test_r3_a01_unverified_legacy_binary_and_rollback_preserved_across_install_and_uninstall(self):
        """R3-A01: Both installer and uninstaller preserve unverified legacy disk_investigator.exe and any .rollback files."""
        payload_dir = self._build_payload_dir()
        scenarios = ("missing_manifest", "corrupt_manifest", "wrong_bin_path", "hash_mismatch")

        for scenario in scenarios:
            with self.subTest(scenario=scenario):
                self._clean_sandbox()
                self.bin_dir.mkdir(parents=True, exist_ok=True)
                self.install_dir.mkdir(parents=True, exist_ok=True)

                leg_exe = self.bin_dir / LEGACY_EXE_NAME
                leg_exe.write_bytes(f"CUSTOM_USER_OR_UNVERIFIED_{scenario}".encode("utf-8"))
                leg_rb = self.bin_dir / f"{LEGACY_EXE_NAME}.rollback"
                leg_rb.write_bytes(b"RECOVERY_ROLLBACK_BYTES")
                manifest_file = self.install_dir / "install_manifest.json"

                if scenario == "corrupt_manifest":
                    manifest_file.write_text("{corrupt", encoding="utf-8")
                elif scenario == "wrong_bin_path":
                    manifest_file.write_text(
                        json.dumps({
                            "app_name": APP_NAME,
                            "version": "2.6.0",
                            "bin_file": str(self.root / "elsewhere" / LEGACY_EXE_NAME),
                            "bin_sha256": compute_sha256(leg_exe),
                        }),
                        encoding="utf-8",
                    )
                elif scenario == "hash_mismatch":
                    manifest_file.write_text(
                        json.dumps({
                            "app_name": APP_NAME,
                            "version": "2.6.0",
                            "bin_file": str(leg_exe),
                            "bin_sha256": "0" * 64,
                        }),
                        encoding="utf-8",
                    )

                receipt_path = self.root / f"receipt_a01_{scenario}.json"
                ok = self._run_patched_install(payload_dir, update_result=receipt_path)
                self.assertTrue(ok)
                self.assertTrue(leg_exe.exists(), f"{scenario}: unverified legacy EXE MUST be preserved")
                self.assertTrue(leg_rb.exists(), f"{scenario}: .rollback artifact MUST NEVER be blindly deleted")
                rec = json.loads(receipt_path.read_text(encoding="utf-8"))
                self.assertEqual(rec["migration_status"], "completed_with_legacy_warnings")

                # Uninstall (default & --purge-data) must also preserve unverified legacy EXE & .rollback
                with (
                    patch("disk_investigator.lifecycle.uninstall_core.remove_bin_from_user_path", return_value=True),
                    patch("disk_investigator.lifecycle.uninstall_core.check_process_state", return_value=ProcessState.NOT_RUNNING),
                ):
                    res_un = UninstallEngine.execute(
                        purge_data=True,
                        silent=True,
                        install_dir_override=self.install_dir,
                        bin_dir_override=self.bin_dir,
                        skill_dir_override=self.skill_dir,
                    )
                self.assertEqual(res_un.status, UninstallStatus.SUCCESS)
                self.assertTrue(leg_exe.exists(), f"{scenario}: uninstaller purge MUST preserve unverified legacy EXE")
                self.assertTrue(leg_rb.exists(), f"{scenario}: uninstaller purge MUST preserve .rollback")

    def test_r3_a02_partial_rollback_preserves_backup_bytes_and_recovers_on_repair(self):
        """R3-A02: Failed rollback keeps exact backup bytes & blocks subsequent install until --repair recovers cleanly."""
        seeded = self._seed_legacy_install(from_version="2.6.0")
        payload_dir = self._build_payload_dir()

        # Pre-seed an existing v3 target binary so rollback must restore target_exe.rollback
        existing_v3_bytes = b"PREVIOUS_WORKING_TARGET_EXE_BYTES_A02"
        target_exe = self.bin_dir / PRIMARY_EXE_NAME
        target_exe.write_bytes(existing_v3_bytes)
        expected_sha = compute_sha256(target_exe).lower()

        real_replace = os.replace
        receipt_fail = self.root / "receipt_a02_fail.json"

        def fail_target_restore(src: str, dst: str) -> None:
            if src.endswith(f"{PRIMARY_EXE_NAME}.rollback") and dst == os.fspath(target_exe):
                raise PermissionError("Simulated lock on target_exe during rollback")
            real_replace(src, dst)

        with (
            patch.dict(os.environ, {"LOCALAPPDATA": str(self.local_app), "USERPROFILE": str(self.user_profile)}),
            patch("installer.get_target_directories", return_value=(self.install_dir, self.bin_dir, self.skill_dir, self.skill_ref_dir)),
            patch("installer.get_resource_path", side_effect=lambda n: payload_dir / n),
            patch("installer.add_bin_to_user_path", return_value=(True, False)),
            patch("installer.remove_bin_from_user_path", return_value=True),
            patch("installer.run_smoke_test", return_value=False),
            patch("installer.check_process_state", return_value=ProcessState.NOT_RUNNING),
            patch("installer.os.replace", side_effect=fail_target_restore),
        ):
            ok_fail = installer.install(silent=True, update_result=receipt_fail)

        self.assertFalse(ok_fail)
        rec = json.loads(receipt_fail.read_text(encoding="utf-8"))
        self.assertIs(rec["rollback_succeeded"], False)
        self.assertTrue(rec.get("preserved_recovery_files"))

        # Verify actual backup bytes still exist inside lifecycle/transactions/*/backups/...
        unresolved = find_unresolved_transactions(self.install_dir)
        self.assertEqual(len(unresolved), 1)
        tx_dir, tx_data = unresolved[0]
        self.assertEqual(tx_data["phase"], "rollback_partial_failed")
        preserved_backup = Path(rec["preserved_recovery_files"][0]["backup"])
        self.assertTrue(preserved_backup.exists(), "Preserved recovery backup MUST still exist on disk")
        self.assertEqual(preserved_backup.read_bytes(), existing_v3_bytes)
        self.assertEqual(compute_sha256(preserved_backup).lower(), expected_sha)

        # Normal non-repair install MUST fail closed without discarding unresolved tx/backup
        self.assertFalse(self._run_patched_install(payload_dir))
        self.assertTrue(preserved_backup.exists(), "Normal install MUST NOT discard recovery backup")

        # --repair install recovers interrupted tx (restoring original binary first) then finishes upgrade cleanly
        ok_rep = self._run_patched_install(payload_dir, repair=True)
        self.assertTrue(ok_rep)
        self.assertEqual(find_unresolved_transactions(self.install_dir), [])
        self.assertFalse(preserved_backup.exists(), "Finalized commit cleans up obsolete recovery backup")
        self.assertFalse(seeded["legacy_exe"].exists())

    def test_r3_a03_a04_unified_lifecycle_concurrency_and_strict_lock_release(self):
        """R3-A03/A04: Manual installer, updater, and uninstaller enforce shared lock and never delete foreign locks."""
        payload_dir = self._build_payload_dir()
        updates_dir = self.install_dir / "updates"
        updates_dir.mkdir(parents=True, exist_ok=True)
        lock_file = updates_dir / "update.lock"

        # 1. Active foreign lock blocks both manual installer and uninstaller without modifying lock
        active_lock_payload = {
            "update_id": "foreign-active-tx",
            "owner_pid": os.getpid(),
            "phase": "staging",
            "target_version": PKG_VERSION,
            "time": 9999999999.0,
        }
        lock_file.write_text(json.dumps(active_lock_payload), encoding="utf-8")

        self.assertFalse(self._run_patched_install(payload_dir))
        self.assertTrue(lock_file.exists())
        self.assertEqual(json.loads(lock_file.read_text(encoding="utf-8"))["update_id"], "foreign-active-tx")

        # release_update_lock(None, None) MUST NOT delete foreign lock
        self.assertFalse(installer.release_update_lock(None, None, lock_file=lock_file))
        self.assertTrue(lock_file.exists())

        with patch("disk_investigator.lifecycle.uninstall_core.check_process_state", return_value=ProcessState.NOT_RUNNING):
            res_blocked = UninstallEngine.execute(
                silent=True,
                install_dir_override=self.install_dir,
                bin_dir_override=self.bin_dir,
                skill_dir_override=self.skill_dir,
            )
        self.assertEqual(res_blocked.status, UninstallStatus.BLOCKED)
        self.assertTrue(lock_file.exists())

        # UpdateEngine never initialized its own lock -> release_update_lock() no-ops
        fresh_engine = UpdateEngine(UpdateCacheManager(base_dir=self.local_app, repo=GITHUB_REPO))
        fresh_engine.release_update_lock()
        self.assertTrue(lock_file.exists())

        # 2. Malformed foreign lock blocks both manual installer and uninstaller without deleting lock
        lock_file.write_text("{corrupt-lock-json", encoding="utf-8")
        self.assertFalse(self._run_patched_install(payload_dir))
        self.assertEqual(lock_file.read_text(encoding="utf-8"), "{corrupt-lock-json")

        with patch("disk_investigator.lifecycle.uninstall_core.check_process_state", return_value=ProcessState.NOT_RUNNING):
            res_mal = UninstallEngine.execute(
                silent=True,
                install_dir_override=self.install_dir,
                bin_dir_override=self.bin_dir,
                skill_dir_override=self.skill_dir,
            )
        self.assertEqual(res_mal.status, UninstallStatus.BLOCKED)
        self.assertEqual(lock_file.read_text(encoding="utf-8"), "{corrupt-lock-json")

        # 3. UNKNOWN owner PID fails closed across manual installer & uninstaller
        lock_file.write_text(
            json.dumps({
                "update_id": "unknown-pid-tx",
                "owner_pid": 54321,
                "phase": "manual_install",
                "time": 9999999999.0,
            }),
            encoding="utf-8",
        )
        with patch("installer.check_pid_state", return_value=installer.PidWaitState.UNKNOWN):
            self.assertFalse(self._run_patched_install(payload_dir))
        self.assertTrue(lock_file.exists())

        with (
            patch("disk_investigator.lifecycle.uninstall_core.check_process_state", return_value=ProcessState.NOT_RUNNING),
            patch("disk_investigator.lifecycle.uninstall_core.default_pid_liveness", return_value="UNKNOWN"),
        ):
            res_unk = UninstallEngine.execute(
                silent=True,
                install_dir_override=self.install_dir,
                bin_dir_override=self.bin_dir,
                skill_dir_override=self.skill_dir,
            )
        self.assertEqual(res_unk.status, UninstallStatus.BLOCKED)
        self.assertTrue(lock_file.exists())

    def test_r3_a05_ancestor_reparse_staging_symlink_and_inaccessible_lstat_fail_closed(self):
        """R3-A05: Higher ancestor junctions, staging .tmp junctions, and os.lstat PermissionError all fail closed."""
        payload_dir = self._build_payload_dir()
        outside_dir = self.root / "outside_escape_target"
        outside_dir.mkdir(parents=True, exist_ok=True)
        marker = outside_dir / "should_never_be_touched.txt"
        marker.write_text("KEEP", encoding="utf-8")

        def _make_junction(link_path: Path, target_dir: Path) -> bool:
            link_path.parent.mkdir(parents=True, exist_ok=True)
            if sys.platform == "win32":
                proc = subprocess.run(
                    ["cmd", "/c", "mklink", "/J", str(link_path), str(target_dir)],
                    capture_output=True,
                )
                if proc.returncode == 0:
                    return True
            try:
                os.symlink(str(target_dir), str(link_path), target_is_directory=True)
                return True
            except Exception:
                return False

        # 1. Higher ancestor junction (.gemini -> outside_dir)
        ancestor_gemini = self.user_profile / ".gemini"
        if _make_junction(ancestor_gemini, outside_dir):
            try:
                self.assertIsNotNone(find_reparse_in_chain(self.skill_dir, anchor=self.skill_dir.parent, check_anchor_parent=True))
                self.assertFalse(self._run_patched_install(payload_dir))
                self.assertTrue(marker.exists())
                self.assertFalse((outside_dir / "config").exists())
            finally:
                try:
                    os.rmdir(str(ancestor_gemini))
                except Exception:
                    pass

        # 2. Pre-existing regular .tmp file MUST NOT be clobbered or block install;
        #    junction at destination target OR explicit tmp_path MUST fail closed.
        self._clean_sandbox()
        user_tmp_probe = self.bin_dir / f"{PRIMARY_EXE_NAME}.tmp"
        user_tmp_probe.parent.mkdir(parents=True, exist_ok=True)
        user_tmp_probe.write_bytes(b"KEEP_USER_REGULAR_TMP_BYTES")
        self.assertTrue(self._run_patched_install(payload_dir))
        self.assertEqual(user_tmp_probe.read_bytes(), b"KEEP_USER_REGULAR_TMP_BYTES")

        self._clean_sandbox()
        junc_target = self.bin_dir / PRIMARY_EXE_NAME
        if _make_junction(junc_target, outside_dir):
            try:
                self.assertFalse(self._run_patched_install(payload_dir))
                self.assertTrue(marker.exists())
            finally:
                try:
                    os.rmdir(str(junc_target))
                except Exception:
                    pass
        explicit_junc_tmp = self.root / "explicit_junc.tmp"
        if _make_junction(explicit_junc_tmp, outside_dir):
            try:
                self.bin_dir.mkdir(parents=True, exist_ok=True)
                with self.assertRaises(RuntimeError):
                    atomic_copy_replace(
                        payload_dir / PRIMARY_EXE_NAME,
                        self.bin_dir / PRIMARY_EXE_NAME,
                        trusted_root=self.bin_dir,
                        tmp_path=explicit_junc_tmp,
                    )
                self.assertTrue(marker.exists())
            finally:
                try:
                    os.rmdir(str(explicit_junc_tmp))
                except Exception:
                    pass

        # 3. Inaccessible os.lstat raising PermissionError fails closed (NEVER returns False / safe)
        self._clean_sandbox()
        self.install_dir.mkdir(parents=True, exist_ok=True)
        real_lstat = os.lstat

        def deny_target_lstat(path_arg, *args, **kwargs):
            if os.path.normcase(os.fspath(path_arg)).endswith(os.path.normcase("disk-investigator")):
                raise PermissionError("Simulated access denied on lstat")
            return real_lstat(path_arg, *args, **kwargs)

        with patch("disk_investigator.lifecycle.safety.os.lstat", side_effect=deny_target_lstat):
            safe_ok, reason = inspect_path_safety(self.skill_dir)
            self.assertFalse(safe_ok)
            self.assertIn("metadata_access_error", reason)
            self.assertTrue(is_reparse_or_symlink(self.skill_dir))
            self.assertFalse(self._run_patched_install(payload_dir))

    def test_r3_a06_a07_refs_readme_customization_and_strict_skill_manifest_validation(self):
        """R3-A06/A07: references/README.md edits are backed up & preserved; invalid or backup-claiming manifests are rejected."""
        payload_dir = self._build_payload_dir()
        self.assertTrue(self._run_patched_install(payload_dir))

        ref_readme = self.skill_ref_dir / "README.md"
        self.assertTrue(ref_readme.is_file())
        ref_readme.write_text("# User customized reference README", encoding="utf-8")

        # Upgrade/reinstall with changed upstream README must back up user customization
        (payload_dir / "README.md").write_text("# New v3.0.1 Upstream README", encoding="utf-8")
        self.assertTrue(self._run_patched_install(payload_dir))
        ref_backups = list(self.skill_ref_dir.glob("README.md.user-backup-*"))
        self.assertEqual(len(ref_backups), 1)
        self.assertEqual(ref_backups[0].read_text(encoding="utf-8"), "# User customized reference README")

        # Modify references/README.md again -> UninstallEngine MUST preserve user edit AND backups
        ref_readme.write_text("# Post-upgrade user note in references/README.md", encoding="utf-8")
        with (
            patch("disk_investigator.lifecycle.uninstall_core.remove_bin_from_user_path", return_value=True),
            patch("disk_investigator.lifecycle.uninstall_core.check_process_state", return_value=ProcessState.NOT_RUNNING),
        ):
            res_un = UninstallEngine.execute(
                purge_data=False,
                silent=True,
                install_dir_override=self.install_dir,
                bin_dir_override=self.bin_dir,
                skill_dir_override=self.skill_dir,
            )
        self.assertEqual(res_un.status, UninstallStatus.SUCCESS)
        self.assertTrue(res_un.skill_preserved)
        self.assertTrue(ref_readme.exists(), "Customized references/README.md MUST be preserved during uninstall")
        self.assertTrue(ref_backups[0].exists(), "references/README.md user backup MUST be preserved")

        # Strict skill manifest schema rejection tests (wrong app, unrelated target, non-hex digest, backup claim)
        valid_hex = "a" * 64
        self.assertFalse(
            validate_skill_manifest_record(
                {"app_name": "WrongApp", "version": "3.0.0", "skill_file": str(self.skill_dir / "SKILL.md"), "skill_sha256": valid_hex},
                self.skill_dir,
                {"SKILL.md"},
            )[0]
        )
        self.assertFalse(
            validate_skill_manifest_record(
                {"app_name": APP_NAME, "version": "3.0.0", "skill_file": str(self.root / "other" / "SKILL.md"), "skill_sha256": valid_hex},
                self.skill_dir,
                {"SKILL.md"},
            )[0]
        )
        self.assertFalse(
            validate_skill_manifest_record(
                {"app_name": APP_NAME, "version": "3.0.0", "skill_file": str(self.skill_dir / "SKILL.md"), "skill_sha256": "not-hex"},
                self.skill_dir,
                {"SKILL.md"},
            )[0]
        )
        ok_claim, hashes_claim, _ = validate_skill_manifest_record(
            {
                "app_name": APP_NAME,
                "version": "3.0.0",
                "skill_file": str(self.skill_dir / "SKILL.md"),
                "skill_sha256": valid_hex,
                "installed_skill_assets": {
                    "SKILL.md.user-backup-20261207_010203": valid_hex,
                    "../../escape.txt": valid_hex,
                    "agents/openai.yaml": valid_hex,
                },
            },
            self.skill_dir,
            {"SKILL.md", "agents/openai.yaml"},
        )
        self.assertTrue(ok_claim)
        self.assertEqual(set(hashes_claim.keys()), {"SKILL.md", "agents/openai.yaml"})

    def test_r3_a08_git_updater_sync_antigravity_skill_canonical_bundle(self):
        """REG16 / REG17: Option B source sync refuses missing/corrupt/invalid/legacy-2.x/unresolved-tx and succeeds transactionally on valid v3."""
        target_skill_path = self.skill_dir / "SKILL.md"
        local_skill_path = self.repo_root / "skills" / "disk-investigator" / "SKILL.md"
        manifest_file = self.install_dir / "install_manifest.json"
        skill_ownership_legacy_path = self.install_dir / "lifecycle" / "skill_ownership.json"

        # REG16: Missing, corrupt, invalid-v3 ownership, legacy v2.x, and unresolved-tx MUST all refuse cleanly
        self.skill_dir.mkdir(parents=True, exist_ok=True)
        target_skill_path.write_bytes(b"KEEP_EXISTING_USER_SKILL")
        for scenario in ("missing_manifest", "corrupt_manifest", "invalid_v3_owner", "legacy_2x", "unresolved_tx"):
            with self.subTest(option_b_refusal=scenario):
                if self.install_dir.exists():
                    shutil.rmtree(self.install_dir)
                self.install_dir.mkdir(parents=True, exist_ok=True)
                if scenario == "corrupt_manifest":
                    manifest_file.write_text("{corrupt manifest", encoding="utf-8")
                elif scenario == "invalid_v3_owner":
                    manifest_file.write_text(
                        json.dumps({
                            "app_name": APP_NAME,
                            "version": "3.0.0",
                            "skill_file": str(self.root / "other_skill" / "SKILL.md"),
                            "skill_sha256": compute_sha256(target_skill_path),
                        }),
                        encoding="utf-8",
                    )
                elif scenario == "legacy_2x":
                    if self.legacy_skill_dir.exists():
                        shutil.rmtree(self.legacy_skill_dir)
                    self._seed_legacy_install(from_version="2.6.0")
                elif scenario == "unresolved_tx":
                    payload_dir = self._build_payload_dir()
                    self.assertTrue(self._run_patched_install(payload_dir))
                    stuck_tx = self.install_dir / "lifecycle" / "transactions" / "stuck_sync"
                    stuck_tx.mkdir(parents=True, exist_ok=True)
                    (stuck_tx / "journal.json").write_text(
                        json.dumps({"schema_version": 1, "tx_id": "stuck_sync", "owner_pid": 99999, "phase": "applying", "items": []}),
                        encoding="utf-8",
                    )

                with (
                    patch.dict(os.environ, {"LOCALAPPDATA": str(self.local_app), "USERPROFILE": str(self.user_profile)}),
                    patch.object(update_from_github, "GLOBAL_SKILL_PATH", target_skill_path),
                    patch.object(update_from_github, "LOCAL_SKILL_PATH", local_skill_path),
                    patch("disk_investigator.lifecycle.get_target_directories", return_value=(self.install_dir, self.bin_dir, self.skill_dir, self.skill_ref_dir)),
                ):
                    self.assertFalse(update_from_github.sync_antigravity_skill(), f"Option B MUST refuse {scenario}")

                self.assertFalse(skill_ownership_legacy_path.exists(), "No secondary skill_ownership.json authority allowed")
                if scenario != "unresolved_tx":
                    self.assertEqual(target_skill_path.read_bytes(), b"KEEP_EXISTING_USER_SKILL")

        # REG17: Valid v3 installation permits shared transactional skill synchronization
        self._clean_sandbox()
        payload_dir = self._build_payload_dir()
        self.assertTrue(self._run_patched_install(payload_dir))
        # Customize installed SKILL.md locally first -> valid v3 sync backs it up cleanly
        with (
            patch.dict(os.environ, {"LOCALAPPDATA": str(self.local_app), "USERPROFILE": str(self.user_profile)}),
            patch.object(update_from_github, "GLOBAL_SKILL_PATH", target_skill_path),
            patch.object(update_from_github, "LOCAL_SKILL_PATH", local_skill_path),
            patch("disk_investigator.lifecycle.get_target_directories", return_value=(self.install_dir, self.bin_dir, self.skill_dir, self.skill_ref_dir)),
        ):
            target_skill_path.write_text("# Valid v3 user edit", encoding="utf-8")
            self.assertTrue(update_from_github.sync_antigravity_skill())

        self.assertEqual(len(list(self.skill_dir.glob("SKILL.md.user-backup-*"))), 1)
        for rel_posix in lifecycle_common.SKILL_BUNDLE_REL_FILES:
            dst = self.skill_dir / Path(rel_posix)
            src = local_skill_path.parent / Path(rel_posix)
            self.assertTrue(dst.is_file(), f"Missing canonical synced asset: {rel_posix}")
            self.assertEqual(compute_sha256(dst), compute_sha256(src))
        updated_m = json.loads(manifest_file.read_text(encoding="utf-8"))
        self.assertEqual(updated_m["skill_sha256"], compute_sha256(local_skill_path).lower())

        # Same-second modification collision backup check across repeated syncs
        class _FixedSameSecondDatetime(datetime.datetime):
            @classmethod
            def now(cls, tz=None):
                if tz is None:
                    return cls(2026, 12, 7, 23, 59, 59)
                return datetime.datetime(2026, 12, 7, 23, 59, 59, tzinfo=tz)

        ref_readme = self.skill_dir / "references" / "README.md"
        with (
            patch.dict(os.environ, {"LOCALAPPDATA": str(self.local_app), "USERPROFILE": str(self.user_profile)}),
            patch.object(update_from_github, "GLOBAL_SKILL_PATH", target_skill_path),
            patch.object(update_from_github, "LOCAL_SKILL_PATH", local_skill_path),
            patch("disk_investigator.lifecycle.get_target_directories", return_value=(self.install_dir, self.bin_dir, self.skill_dir, self.skill_ref_dir)),
            patch("disk_investigator.lifecycle.safety.datetime.datetime", _FixedSameSecondDatetime),
        ):
            ref_readme.write_text("# First user edit", encoding="utf-8")
            self.assertTrue(update_from_github.sync_antigravity_skill())
            ref_readme.write_text("# Second user edit", encoding="utf-8")
            self.assertTrue(update_from_github.sync_antigravity_skill())

        self.assertTrue((self.skill_ref_dir / "README.md.user-backup-20261207_235959").exists())
        self.assertTrue((self.skill_ref_dir / "README.md.user-backup-20261207_235959_1").exists())

        # update_via_git MUST return non-zero if sync_antigravity_skill fails
        def _fake_ok_cmd(cmd, **kwargs):
            if cmd[:2] == ["git", "rev-parse"]:
                return subprocess.CompletedProcess(cmd, 0, stdout="true\n", stderr="")
            if cmd[:2] == ["git", "remote"]:
                return subprocess.CompletedProcess(cmd, 0, stdout="https://github.com/codevcn/disk-investigator.git\n", stderr="")
            if cmd[:2] == ["git", "tag"]:
                return subprocess.CompletedProcess(cmd, 0, stdout="v3.0.0\n", stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with (
            patch.object(update_from_github, "run_cmd", side_effect=_fake_ok_cmd),
            patch.object(update_from_github, "run_tests", return_value=True),
            patch.object(update_from_github, "rebuild_executables", return_value=True),
            patch.object(update_from_github, "sync_antigravity_skill", return_value=False),
        ):
            rc = update_from_github.update_via_git(PKG_VERSION)
            self.assertEqual(rc, 1)

    def test_r3_a09_a10_interrupted_transaction_phases_and_migration_status(self):
        """R3-A09/A10: Stuck or corrupted transaction journals fail closed until --repair resolves recoverable phases."""
        payload_dir = self._build_payload_dir()

        for phase in ("snapshotting", "applying", "manifest_committed", "post_commit_cleanup"):
            with self.subTest(phase=phase):
                self._clean_sandbox()
                seeded = self._seed_legacy_install(from_version="2.6.0")
                target_exe = self.bin_dir / PRIMARY_EXE_NAME
                orig_bytes = b"STABLE_PRE_CRASH_BYTES"
                target_exe.write_bytes(orig_bytes)

                tx = TransactionJournal(self.install_dir, tx_id=f"tx_{phase}", trusted_roots=[self.install_dir, self.skill_dir])
                tx.initialize()
                bak = tx.backups_dir / "bin" / f"{PRIMARY_EXE_NAME}.rollback"
                bak.parent.mkdir(parents=True, exist_ok=True)
                bak.write_bytes(orig_bytes)
                corrupt_bytes = b"CORRUPTED_PARTIAL_WRITE"
                corrupt_sha = hashlib.sha256(corrupt_bytes).hexdigest().lower()
                tx.record_snapshot(
                    target_exe,
                    bak,
                    had_item=True,
                    orig_sha256=compute_sha256(bak).lower(),
                    target_sha256=corrupt_sha if phase in ("applying", "manifest_committed") else None,
                )
                if phase != "snapshotting":
                    tx.advance_phase("applying")
                    if phase in ("applying", "manifest_committed"):
                        if phase == "manifest_committed":
                            tx.advance_phase("manifest_committed")
                        target_exe.write_bytes(corrupt_bytes)
                    elif phase == "post_commit_cleanup":
                        tx.advance_phase("verified_committed")
                        tx.advance_phase("post_commit_cleanup")

                # Normal install MUST fail closed without discarding unresolved tx
                self.assertFalse(self._run_patched_install(payload_dir))
                self.assertEqual(len(find_unresolved_transactions(self.install_dir)), 1)

                # Explicit --repair recovers cleanly and completes install
                receipt_rec = self.root / f"receipt_rep_{phase}.json"
                self.assertTrue(self._run_patched_install(payload_dir, repair=True, update_result=receipt_rec))
                self.assertEqual(find_unresolved_transactions(self.install_dir), [])
                self.assertEqual(json.loads(receipt_rec.read_text(encoding="utf-8"))["migration_status"], "completed")
                self.assertIsNone(load_legacy_ownership_snapshot(self.install_dir))
                self.assertFalse(seeded["legacy_exe"].exists())

        # Corrupted journal.json MUST keep recovery directory untouched even with --repair (Fail-Closed)
        self._clean_sandbox()
        corrupt_tx = self.install_dir / "lifecycle" / "transactions" / "tx_corrupt"
        (corrupt_tx / "backups").mkdir(parents=True, exist_ok=True)
        (corrupt_tx / "backups" / "important.rollback").write_bytes(b"KEEP_ME")
        (corrupt_tx / "journal.json").write_text("{broken json", encoding="utf-8")
        self.assertFalse(self._run_patched_install(payload_dir, repair=True))
        self.assertTrue((corrupt_tx / "backups" / "important.rollback").exists())

    def test_s1_reg01_repair_preserves_usable_legacy_when_subsequent_v3_install_fails(self):
        """REG01 (B01): --repair recovers interrupted migration -> subsequent v3 install fails -> legacy EXE/skill/manifest stay usable."""
        payload_dir = self._build_payload_dir()
        seeded = self._seed_legacy_install(from_version="2.6.0")
        target_exe = self.bin_dir / PRIMARY_EXE_NAME
        manifest_file = seeded["manifest"]
        orig_manifest_bytes = manifest_file.read_bytes()
        orig_manifest_sha = hashlib.sha256(orig_manifest_bytes).hexdigest().lower()

        # Simulate prior interrupted migration (applying phase) that already overwrote manifest and wrote corrupt v3 EXE
        tx = TransactionJournal(self.install_dir, tx_id="tx_interrupted_v2_to_v3", trusted_roots=[self.install_dir, self.skill_dir])
        tx.initialize()
        bak_mf = tx.backups_dir / "root" / "install_manifest.json.rollback"
        bak_mf.parent.mkdir(parents=True, exist_ok=True)
        bak_mf.write_bytes(orig_manifest_bytes)
        new_mf_text = json.dumps({"app_name": APP_NAME, "version": "3.0.0"})
        new_mf_sha = hashlib.sha256(new_mf_text.encode("utf-8")).hexdigest().lower()
        tx.record_snapshot(manifest_file, bak_mf, had_item=True, orig_sha256=orig_manifest_sha, target_sha256=new_mf_sha)
        tx.record_snapshot(
            target_exe,
            tx.backups_dir / "bin" / f"{PRIMARY_EXE_NAME}.rollback",
            had_item=False,
            target_sha256=compute_sha256(payload_dir / PRIMARY_EXE_NAME).lower(),
        )
        tx.advance_phase("applying")
        target_exe.write_bytes((payload_dir / PRIMARY_EXE_NAME).read_bytes())
        manifest_file.write_text(new_mf_text, encoding="utf-8")

        # Run --repair where the subsequent new v3 smoke test FAILS: must recover v2.6.0 AND preserve it without legacy cleanup
        receipt_fail = self.root / "reg01_fail_receipt.json"
        with (
            patch.dict(os.environ, {"LOCALAPPDATA": str(self.local_app), "USERPROFILE": str(self.user_profile)}),
            patch("installer.get_target_directories", return_value=(self.install_dir, self.bin_dir, self.skill_dir, self.skill_ref_dir)),
            patch("installer.get_resource_path", side_effect=lambda n: payload_dir / n),
            patch("installer.add_bin_to_user_path", return_value=(True, True)),
            patch("installer.remove_bin_from_user_path", return_value=True),
            patch("installer.run_smoke_test", return_value=False),
            patch("installer.check_process_state", return_value=ProcessState.NOT_RUNNING),
        ):
            ok_fail = installer.install(silent=True, repair=True, update_result=receipt_fail)

        self.assertFalse(ok_fail)
        self.assertTrue(seeded["legacy_exe"].exists(), "Runnable legacy EXE MUST remain intact after failed --repair upgrade")
        self.assertEqual(seeded["legacy_exe"].read_bytes(), b"LEGACY_2.6.0")
        self.assertTrue(seeded["legacy_skill"].exists(), "Legacy SKILL.md MUST NOT be cleaned prematurely")
        self.assertEqual(json.loads(manifest_file.read_text(encoding="utf-8"))["version"], "2.6.0")
        self.assertFalse(target_exe.exists(), "Failing v3 binary MUST be rolled back cleanly")
        self.assertIsNotNone(load_legacy_ownership_snapshot(self.install_dir))

        # Subsequent --repair where v3 smoke test succeeds completes upgrade & cleans verified legacy ONLY after verified_committed
        receipt_ok = self.root / "reg01_ok_receipt.json"
        self.assertTrue(self._run_patched_install(payload_dir, repair=True, update_result=receipt_ok))
        self.assertTrue(target_exe.exists())
        self.assertFalse(seeded["legacy_exe"].exists())
        self.assertFalse(seeded["legacy_skill"].exists())
        self.assertIsNone(load_legacy_ownership_snapshot(self.install_dir))

    def test_s1_reg02_reg03_reg09_reg10_reg11_reg12_strict_journal_and_backup_boundaries(self):
        """REG02, REG03, REG09, REG10, REG11, REG12 (B02/B05): Rejects out-of-root/unlisted targets, bad bak_rel, tail invalid items, duplicates, & unknown files."""
        self.install_dir.mkdir(parents=True, exist_ok=True)
        (self.install_dir / "plans").mkdir(parents=True, exist_ok=True)
        self.skill_dir.mkdir(parents=True, exist_ok=True)
        outside_dir = self.root / "outside_sibling_root"
        outside_dir.mkdir(parents=True, exist_ok=True)
        outside_target = outside_dir / "sibling_user_file.txt"
        outside_target.write_bytes(b"KEEP_OUTSIDE_SIBLING")
        outside_backup = outside_dir / "outside.rollback"
        outside_backup.write_bytes(b"KEEP_OUTSIDE_BACKUP")
        plan_file = self.install_dir / "plans" / "important-plan.json"
        plan_file.write_bytes(b"KEEP_USER_PLAN")
        custom_skill_note = self.skill_dir / "user_notes.md"
        custom_skill_note.write_bytes(b"KEEP_CUSTOM_NOTE")

        def _write_raw_tx(tx_id: str, payload: object, raw_text: str | None = None, rogue_file: str | None = None) -> Path:
            tx_d = self.install_dir / "lifecycle" / "transactions" / tx_id
            (tx_d / "backups").mkdir(parents=True, exist_ok=True)
            if rogue_file:
                (tx_d / "backups" / rogue_file).write_bytes(b"KEEP_ROGUE")
            j_f = tx_d / "journal.json"
            j_f.write_text(raw_text if raw_text is not None else json.dumps(payload, indent=2), encoding="utf-8")
            return tx_d

        # REG02: Exact parent reproducer - had_item=False targeting outside sibling file
        tx_reg02 = _write_raw_tx(
            "tx_reg02",
            {
                "schema_version": 1,
                "tx_id": "tx_reg02",
                "owner_pid": os.getpid(),
                "phase": "applying",
                "items": [
                    {
                        "dst": str(outside_target),
                        "bak_rel": "backups/sibling.rollback",
                        "had_item": False,
                        "orig_sha256": None,
                        "restored": False,
                    }
                ],
            },
        )
        ok02, errs02, _ = recover_interrupted_transaction(tx_reg02, self.install_dir, [self.install_dir, self.skill_dir])
        self.assertFalse(ok02)
        self.assertTrue(errs02)
        self.assertEqual(outside_target.read_bytes(), b"KEEP_OUTSIDE_SIBLING")
        shutil.rmtree(tx_reg02)

        # REG03: Unknown destination strictly INSIDE trusted roots (plans/important-plan.json & skill user_notes.md)
        for idx, interior_victim in enumerate((plan_file, custom_skill_note)):
            tx_reg03 = _write_raw_tx(
                f"tx_reg03_{idx}",
                {
                    "schema_version": 1,
                    "tx_id": f"tx_reg03_{idx}",
                    "owner_pid": os.getpid(),
                    "phase": "applying",
                    "items": [
                        {
                            "dst": str(interior_victim),
                            "bak_rel": "backups/interior.rollback",
                            "had_item": False,
                            "orig_sha256": None,
                            "restored": False,
                        }
                    ],
                },
            )
            ok03, _, _ = recover_interrupted_transaction(tx_reg03, self.install_dir, [self.install_dir, self.skill_dir])
            self.assertFalse(ok03)
            shutil.rmtree(tx_reg03)
        self.assertEqual(plan_file.read_bytes(), b"KEEP_USER_PLAN")
        self.assertEqual(custom_skill_note.read_bytes(), b"KEEP_CUSTOM_NOTE")

        # REG09: Absolute / traversal bak_rel & untracked file inside snapshotting branch
        valid_dst = self.bin_dir / PRIMARY_EXE_NAME
        self.bin_dir.mkdir(parents=True, exist_ok=True)
        valid_dst.write_bytes(b"ORIG_KEEP")
        for label, bak_val, rogue in (
            ("abs", str(outside_backup), None),
            ("trav", "../../../outside_sibling_root/outside.rollback", None),
            ("rogue", "backups/item.rollback", "rogue.rollback"),
        ):
            tx_reg09 = _write_raw_tx(
                f"tx_reg09_{label}",
                {
                    "schema_version": 1,
                    "tx_id": f"tx_reg09_{label}",
                    "owner_pid": os.getpid(),
                    "phase": "snapshotting",
                    "items": [
                        {
                            "dst": str(valid_dst),
                            "bak_rel": bak_val,
                            "had_item": True,
                            "orig_sha256": compute_sha256(valid_dst).lower(),
                            "restored": False,
                        }
                    ],
                },
                rogue_file=rogue,
            )
            ok09, _, _ = recover_interrupted_transaction(tx_reg09, self.install_dir, [self.install_dir, self.skill_dir])
            self.assertFalse(ok09)
            self.assertEqual(outside_backup.read_bytes(), b"KEEP_OUTSIDE_BACKUP")
            if rogue:
                self.assertTrue((tx_reg09 / "backups" / rogue).exists())
            shutil.rmtree(tx_reg09)

        # REG10: Out-of-root backup in finalize_commit() & prune_finalized_transactions()
        tx_fin = TransactionJournal(self.install_dir, tx_id="tx_reg10_fin", trusted_roots=[self.install_dir, self.skill_dir])
        tx_fin.initialize()
        tx_fin.data["items"] = [
            {
                "dst": str(valid_dst),
                "bak_rel": str(outside_backup),
                "had_item": False,
                "orig_sha256": None,
                "restored": False,
            }
        ]
        tx_fin.flush()
        with self.assertRaises(ValueError):
            tx_fin.finalize_commit()
        self.assertEqual(outside_backup.read_bytes(), b"KEEP_OUTSIDE_BACKUP")
        self.assertNotEqual(json.loads(tx_fin.journal_file.read_text(encoding="utf-8"))["phase"], "committed")
        # Committed journal with invalid bak_rel must NOT advance via advance_phase and must NOT be pruned
        with self.assertRaises(ValueError):
            tx_fin.advance_phase("committed")
        tx_fin.data["phase"] = "committed"
        tx_fin.flush()
        prune_finalized_transactions(self.install_dir, trusted_roots=[self.install_dir, self.skill_dir])
        self.assertTrue(tx_fin.tx_dir.exists())
        shutil.rmtree(tx_fin.tx_dir)

        # REG11: Valid items #1-#2 untouched when invalid record sits at END of items list, plus duplicate JSON keys & bool schema_version
        readme_p = self.install_dir / "README.md"
        readme_p.write_bytes(b"MODIFIED_README")
        tx_reg11 = TransactionJournal(self.install_dir, tx_id="tx_reg11_tail", trusted_roots=[self.install_dir, self.skill_dir])
        tx_reg11.initialize()
        bak_rm = tx_reg11.backups_dir / "root" / "README.md.rollback"
        bak_rm.parent.mkdir(parents=True, exist_ok=True)
        bak_rm.write_bytes(b"ORIG_README")
        tx_reg11.record_snapshot(readme_p, bak_rm, had_item=True, orig_sha256=hashlib.sha256(b"ORIG_README").hexdigest())
        tx_reg11.data["items"].append({
            "dst": str(outside_target),
            "bak_rel": "backups/bad_tail.rollback",
            "had_item": False,
            "orig_sha256": None,
            "restored": False,
        })
        tx_reg11.advance_phase("applying")
        ok11, _, _ = recover_interrupted_transaction(tx_reg11.tx_dir, self.install_dir, [self.install_dir, self.skill_dir])
        self.assertFalse(ok11)
        self.assertEqual(readme_p.read_bytes(), b"MODIFIED_README", "Item #0 MUST remain unmutated when last item fails upfront validation")
        self.assertEqual(outside_target.read_bytes(), b"KEEP_OUTSIDE_SIBLING")
        self.assertEqual(json.loads(tx_reg11.journal_file.read_text(encoding="utf-8"))["phase"], "applying")
        shutil.rmtree(tx_reg11.tx_dir)

        # Duplicate JSON keys rejected
        tx_dup_json = _write_raw_tx(
            "tx_reg11_dupkeys",
            {},
            raw_text='{"schema_version": 1, "tx_id": "tx_reg11_dupkeys", "owner_pid": 100, "phase": "applying", "phase": "committed", "items": []}',
        )
        ok_dup, _, _ = recover_interrupted_transaction(tx_dup_json, self.install_dir, [self.install_dir, self.skill_dir])
        self.assertFalse(ok_dup)
        shutil.rmtree(tx_dup_json)

        # REG12: Duplicate destination and duplicate backup records rejected upfront
        tx_reg12 = _write_raw_tx(
            "tx_reg12_dups",
            {
                "schema_version": 1,
                "tx_id": "tx_reg12_dups",
                "owner_pid": os.getpid(),
                "phase": "applying",
                "items": [
                    {
                        "dst": str(readme_p),
                        "bak_rel": "backups/r1.rollback",
                        "had_item": False,
                        "orig_sha256": None,
                        "restored": False,
                    },
                    {
                        "dst": str(readme_p).upper() if sys.platform == "win32" else str(self.install_dir / "." / "README.md"),
                        "bak_rel": "backups/r2.rollback",
                        "had_item": False,
                        "orig_sha256": None,
                        "restored": False,
                    },
                ],
            },
        )
        ok12, _, _ = recover_interrupted_transaction(tx_reg12, self.install_dir, [self.install_dir, self.skill_dir])
        self.assertFalse(ok12)
        shutil.rmtree(tx_reg12)

    def test_s1_reg04_to_reg08_reg13_verified_staging_restore_and_interruption_idempotency(self):
        """REG04-REG08 & REG13 (B03/B04/D03-D05): Pre-replace backup check, staging copy, KeyboardInterrupt idempotency, user mod preservation."""
        self.bin_dir.mkdir(parents=True, exist_ok=True)
        self.install_dir.mkdir(parents=True, exist_ok=True)
        target_exe = self.bin_dir / PRIMARY_EXE_NAME
        readme_p = self.install_dir / "README.md"

        # REG04: Exact parent reproducer - backup hash mismatch checked BEFORE replacement
        target_exe.write_bytes(b"new")
        tx04 = TransactionJournal(self.install_dir, tx_id="tx_reg04", trusted_roots=[self.install_dir, self.skill_dir])
        tx04.initialize()
        bak04 = tx04.backups_dir / "bin" / f"{PRIMARY_EXE_NAME}.rollback"
        bak04.parent.mkdir(parents=True, exist_ok=True)
        bak04.write_bytes(b"bad-backup")
        tx04.record_snapshot(
            target_exe,
            bak04,
            had_item=True,
            orig_sha256=hashlib.sha256(b"original").hexdigest(),
            target_sha256=hashlib.sha256(b"new").hexdigest(),
        )
        tx04.advance_phase("applying")

        ok04, errs04, pres04 = recover_interrupted_transaction(tx04.tx_dir, self.install_dir, [self.install_dir, self.skill_dir])
        self.assertFalse(ok04)
        self.assertIn("mismatch", ";".join(errs04).lower())
        self.assertEqual(target_exe.read_bytes(), b"new", "Destination MUST NOT be overwritten with invalid backup bytes")
        self.assertTrue(bak04.exists())
        self.assertEqual(bak04.read_bytes(), b"bad-backup")
        self.assertEqual(pres04[0]["backup_present"], "true")
        shutil.rmtree(tx04.tx_dir)

        # REG05 + REG06: Failed replacement preserves backup; KeyboardInterrupt AFTER os.replace before flush reconciles idempotently
        orig_bytes = b"ORIGINAL_VERIFIED_EXE_BYTES"
        orig_sha = hashlib.sha256(orig_bytes).hexdigest().lower()
        target_exe.write_bytes(b"CORRUPT_V3_PARTIAL")
        tx06 = TransactionJournal(self.install_dir, tx_id="tx_reg06", trusted_roots=[self.install_dir, self.skill_dir])
        tx06.initialize()
        bak06 = tx06.backups_dir / "bin" / f"{PRIMARY_EXE_NAME}.rollback"
        bak06.parent.mkdir(parents=True, exist_ok=True)
        bak06.write_bytes(orig_bytes)
        tx06.record_snapshot(
            target_exe,
            bak06,
            had_item=True,
            orig_sha256=orig_sha,
            target_sha256=hashlib.sha256(b"CORRUPT_V3_PARTIAL").hexdigest().lower(),
        )
        tx06.advance_phase("applying")

        # Failed replacement (REG05)
        def fail_perm(_src: str, _dst: str) -> None:
            raise PermissionError("Locked destination")

        ok05, _, pres05 = recover_interrupted_transaction(tx06.tx_dir, self.install_dir, [self.install_dir, self.skill_dir], replace_fn=fail_perm)
        self.assertFalse(ok05)
        self.assertEqual(bak06.read_bytes(), orig_bytes, "Original backup MUST remain untouched when replace fails")
        self.assertEqual(pres05[0]["backup_present"], "true")

        # KeyboardInterrupt immediately AFTER real os.replace BEFORE flush (REG06 exact reproducer!)
        real_replace = os.replace

        def interrupt_after_replace(src: str, dst: str) -> None:
            real_replace(src, dst)
            raise KeyboardInterrupt("Simulated crash right after os.replace")

        with self.assertRaises(KeyboardInterrupt):
            recover_interrupted_transaction(tx06.tx_dir, self.install_dir, [self.install_dir, self.skill_dir], replace_fn=interrupt_after_replace)

        self.assertEqual(target_exe.read_bytes(), orig_bytes)
        self.assertTrue(bak06.exists(), "Original backup MUST still exist because replace used a staging copy")
        self.assertFalse(json.loads(tx06.journal_file.read_text(encoding="utf-8"))["items"][0]["restored"])

        # Re-run --repair recovery -> must reconcile hash match, persist restored=True, retire bak06, and succeed idempotently!
        ok06, errs06, pres06 = recover_interrupted_transaction(tx06.tx_dir, self.install_dir, [self.install_dir, self.skill_dir])
        self.assertTrue(ok06, f"Unexpected failure on REG06 recovery: {errs06}")
        self.assertEqual(pres06, [])
        self.assertFalse(tx06.tx_dir.exists(), "Pruned cleanly after reconciled rollback")
        self.assertEqual(target_exe.read_bytes(), orig_bytes)

        # REG07: Interrupted AFTER flush (restored=True), BEFORE backup retirement + D05 post-restore user edit protection
        target_exe.write_bytes(b"USER_EDITED_AFTER_RESTORE")
        tx07 = TransactionJournal(self.install_dir, tx_id="tx_reg07", trusted_roots=[self.install_dir, self.skill_dir])
        tx07.initialize()
        bak07 = tx07.backups_dir / "bin" / f"{PRIMARY_EXE_NAME}.rollback"
        bak07.parent.mkdir(parents=True, exist_ok=True)
        bak07.write_bytes(orig_bytes)
        tx07.record_snapshot(target_exe, bak07, had_item=True, orig_sha256=orig_sha)
        tx07.data["items"][0]["restored"] = True
        tx07.advance_phase("rolling_back")

        ok07, _, _ = recover_interrupted_transaction(tx07.tx_dir, self.install_dir, [self.install_dir, self.skill_dir])
        self.assertTrue(ok07)
        self.assertEqual(target_exe.read_bytes(), b"USER_EDITED_AFTER_RESTORE", "Post-restore user edit MUST NEVER be overwritten")
        self.assertFalse(bak07.exists())

        # REG08: Multi-item partial interruption then idempotent completion
        target_exe.write_bytes(b"CORRUPT_EXE")
        readme_p.write_bytes(b"CORRUPT_README")
        tx08 = TransactionJournal(self.install_dir, tx_id="tx_reg08", trusted_roots=[self.install_dir, self.skill_dir])
        tx08.initialize()
        bak08_exe = tx08.backups_dir / "bin" / f"{PRIMARY_EXE_NAME}.rollback"
        bak08_exe.parent.mkdir(parents=True, exist_ok=True)
        bak08_exe.write_bytes(orig_bytes)
        bak08_rm = tx08.backups_dir / "root" / "README.md.rollback"
        bak08_rm.parent.mkdir(parents=True, exist_ok=True)
        bak08_rm.write_bytes(b"ORIG_README_08")
        tx08.record_snapshot(
            target_exe,
            bak08_exe,
            had_item=True,
            orig_sha256=orig_sha,
            target_sha256=hashlib.sha256(b"CORRUPT_EXE").hexdigest().lower(),
        )
        tx08.record_snapshot(
            readme_p,
            bak08_rm,
            had_item=True,
            orig_sha256=hashlib.sha256(b"ORIG_README_08").hexdigest(),
            target_sha256=hashlib.sha256(b"CORRUPT_README").hexdigest().lower(),
        )
        tx08.advance_phase("applying")

        def fail_only_readme(src: str, dst: str) -> None:
            if dst == os.fspath(readme_p):
                raise PermissionError("Locked readme")
            real_replace(src, dst)

        ok08_a, _, _ = recover_interrupted_transaction(tx08.tx_dir, self.install_dir, [self.install_dir, self.skill_dir], replace_fn=fail_only_readme)
        self.assertFalse(ok08_a)
        self.assertEqual(target_exe.read_bytes(), orig_bytes)
        j08 = json.loads(tx08.journal_file.read_text(encoding="utf-8"))
        self.assertTrue(j08["items"][0]["restored"], "Completed item #0 MUST be persisted immediately")
        self.assertFalse(j08["items"][1]["restored"])
        self.assertTrue(bak08_rm.exists())

        ok08_b, _, _ = recover_interrupted_transaction(tx08.tx_dir, self.install_dir, [self.install_dir, self.skill_dir])
        self.assertTrue(ok08_b)
        self.assertEqual(readme_p.read_bytes(), b"ORIG_README_08")

        # REG13 (D05): had_item=False destination modified unexpectedly by user after interruption MUST be preserved
        readme_p.write_bytes(b"USER_CUSTOM_README_CREATED_POST_CRASH")
        tx13 = TransactionJournal(self.install_dir, tx_id="tx_reg13", trusted_roots=[self.install_dir, self.skill_dir])
        tx13.initialize()
        tx13.record_snapshot(
            readme_p,
            tx13.backups_dir / "root" / "README.md.rollback",
            had_item=False,
            target_sha256=hashlib.sha256(b"EXPECTED_INSTALLER_README").hexdigest(),
        )
        tx13.advance_phase("applying")
        ok13, errs13, _ = recover_interrupted_transaction(tx13.tx_dir, self.install_dir, [self.install_dir, self.skill_dir])
        self.assertFalse(ok13)
        self.assertIn("unexpected", ";".join(errs13).lower())
        self.assertEqual(readme_p.read_bytes(), b"USER_CUSTOM_README_CREATED_POST_CRASH")
        # Matching exact expected transaction-created content IS safely rolled back
        readme_p.write_bytes(b"EXPECTED_INSTALLER_README")
        ok13_clean, _, _ = recover_interrupted_transaction(tx13.tx_dir, self.install_dir, [self.install_dir, self.skill_dir])
        self.assertTrue(ok13_clean)
        self.assertFalse(readme_p.exists())

    def test_s1_reg14_reg15_strict_skill_ownership_reproducer_and_asset_backups(self):
        """REG14 & REG15 (B06/D07): Invalid manifest reproducer never suppresses backups; modified README/bundle assets preserved."""
        payload_dir = self._build_payload_dir()
        self.skill_dir.mkdir(parents=True, exist_ok=True)
        (self.skill_dir / "references").mkdir(parents=True, exist_ok=True)
        (self.skill_dir / "agents").mkdir(parents=True, exist_ok=True)
        (self.skill_dir / "adapters" / "claude-code").mkdir(parents=True, exist_ok=True)

        # REG14: Exact parent review reproducer
        dst_skill = self.skill_dir / "SKILL.md"
        dst_skill.write_bytes(b"custom")
        src_skill_tmp = self.root / "incoming_skill.md"
        src_skill_tmp.write_bytes(b"new")
        invalid_manifest = {
            "app_name": APP_NAME,
            "version": "bad",
            "skill_sha256": hashlib.sha256(b"custom").hexdigest(),
        }
        self.assertFalse(
            validate_skill_manifest_record(invalid_manifest, self.skill_dir, CANONICAL_SKILL_MANAGED_REL_FILES, require_legacy_2x=False)[0]
        )
        res14 = deploy_canonical_skill_package(
            target_skill_dir=self.skill_dir,
            src_readme=payload_dir / "README.md",
            src_skill_file=src_skill_tmp,
            src_skill_bundle_dir=payload_dir / "skills" / "disk-investigator",
            prev_manifest=invalid_manifest,
            require_full_bundle=True,
            ts_str="20261208_010101",
        )
        self.assertTrue(res14["success"])
        self.assertIsNotNone(res14["skill_backup"])
        self.assertTrue(res14["backups_created"])
        self.assertEqual(Path(res14["skill_backup"]).read_bytes(), b"custom")
        self.assertEqual(dst_skill.read_bytes(), b"new")

        # REG15: Customized references/README.md + agents/openai.yaml backed up under invalid manifest; identical bytes skip backup
        ref_readme = self.skill_dir / "references" / "README.md"
        openai_yaml = self.skill_dir / "agents" / "openai.yaml"
        ref_readme.write_bytes(b"CUSTOM_REF_DOCS")
        openai_yaml.write_bytes(b"CUSTOM_OPENAI_YAML")
        res15 = deploy_canonical_skill_package(
            target_skill_dir=self.skill_dir,
            src_readme=payload_dir / "README.md",
            src_skill_file=payload_dir / "skills" / "disk-investigator" / "SKILL.md",
            src_skill_bundle_dir=payload_dir / "skills" / "disk-investigator",
            prev_manifest=invalid_manifest,
            require_full_bundle=True,
            ts_str="20261208_010202",
        )
        self.assertTrue(res15["success"])
        self.assertEqual((self.skill_dir / "references" / "README.md.user-backup-20261208_010202").read_bytes(), b"CUSTOM_REF_DOCS")
        self.assertEqual((self.skill_dir / "agents" / "openai.yaml.user-backup-20261208_010202").read_bytes(), b"CUSTOM_OPENAI_YAML")

        # Byte-identical second deploy with valid manifest produces zero redundant backups (D07)
        valid_v3_manifest = {
            "app_name": APP_NAME,
            "version": "3.0.0",
            "skill_file": str(dst_skill),
            "skill_sha256": res15["skill_sha256"],
            "installed_skill_assets": res15["installed_skill_assets"],
        }
        res15_idem = deploy_canonical_skill_package(
            target_skill_dir=self.skill_dir,
            src_readme=payload_dir / "README.md",
            src_skill_file=payload_dir / "skills" / "disk-investigator" / "SKILL.md",
            src_skill_bundle_dir=payload_dir / "skills" / "disk-investigator",
            prev_manifest=valid_v3_manifest,
            require_full_bundle=True,
            ts_str="20261208_010303",
        )
        self.assertTrue(res15_idem["success"])
        self.assertEqual(res15_idem["backups_created"], [])

    def test_s1_reg18_to_reg21_os_guarded_lease_races_and_windows_multiprocess_contention(self):
        """REG18-REG21 (B07/D08-D12): Aged malformed/UNKNOWN refusal, guarded race reclamation, crash release, & multi-process Windows contention."""
        updates_dir = self.install_dir / "updates"
        updates_dir.mkdir(parents=True, exist_ok=True)
        lock_file = updates_dir / "update.lock"
        stale_ts = time.time() - 7200

        # REG18: Aged malformed / UNKNOWN / bool owner_pid / empty update_id refused across all entrypoints
        payload_dir = self._build_payload_dir()
        for label, content in (
            ("aged_malformed", b"{corrupt-aged"),
            ("aged_bool_pid", json.dumps({"update_id": "u1", "owner_pid": True, "phase": "staging", "time": stale_ts}).encode("utf-8")),
            ("aged_empty_uid", json.dumps({"update_id": "", "owner_pid": 99999999, "phase": "staging", "time": stale_ts}).encode("utf-8")),
            ("aged_unknown", json.dumps({"update_id": "u2", "owner_pid": 54321, "phase": "staging", "time": stale_ts}).encode("utf-8")),
        ):
            with self.subTest(lock_case=label):
                lock_file.write_bytes(content)
                os.utime(str(lock_file), (stale_ts, stale_ts))
                probe = (lambda _pid: "UNKNOWN") if label == "aged_unknown" else (lambda _pid: "EXITED")
                lease, _ = acquire_lifecycle_lease(lock_file, phase="manual_install", pid_checker=probe)
                self.assertIsNone(lease)
                self.assertEqual(lock_file.read_bytes(), content, "Foreign lock bytes MUST remain untouched")
                eng = UpdateEngine(UpdateCacheManager(base_dir=updates_dir, repo=GITHUB_REPO))
                with patch("disk_investigator.updates.update_engine.check_pid_state", return_value=(installer.PidWaitState.UNKNOWN if label == "aged_unknown" else installer.PidWaitState.EXITED)):
                    self.assertFalse(eng.acquire_update_lock())
                    self.assertEqual(lock_file.read_bytes(), content)
                with patch.dict(os.environ, {"LOCALAPPDATA": str(self.local_app), "USERPROFILE": str(self.user_profile)}):
                    with patch("installer.check_pid_state", return_value=(installer.PidWaitState.UNKNOWN if label == "aged_unknown" else installer.PidWaitState.EXITED)):
                        self.assertFalse(self._run_patched_install(payload_dir))
                        self.assertEqual(lock_file.read_bytes(), content)
        lock_file.unlink(missing_ok=True)

        # REG20 / REG21: Historical PID-only EXITED reclaim, handoff PID-only refusal, & transfer/release ownership refusal
        lock_file.write_text(json.dumps({"owner_pid": 999999, "phase": "staging", "time": stale_ts}), encoding="utf-8")
        self.assertIsNone(adopt_handoff_lease(lock_file, expected_version=PKG_VERSION)[0], "PID-only record cannot authorize handoff")
        reclaimed_lease, rec_err = acquire_lifecycle_lease(lock_file, phase="staging", pid_checker=lambda _p: "EXITED")
        self.assertIsNotNone(reclaimed_lease, f"Confirmed EXITED PID-only lock must reclaim cleanly: {rec_err}")
        ok_xfer_bad, _ = transfer_lifecycle_lease(lock_file, expected_update_id="wrong-uid", installer_pid=os.getpid(), target_version=PKG_VERSION)
        self.assertFalse(ok_xfer_bad)
        self.assertFalse(strict_release_update_lock(lock_file, expected_update_id="wrong-uid", expected_owner_pid=os.getpid()))
        self.assertTrue(release_lifecycle_lease(reclaimed_lease))

        # REG19 (a): Deterministic in-process multi-thread serialization on EXITED lock reclamation (contender 2 sees winner PID RUNNING)
        dead_pid = 88888888
        lock_file.write_text(json.dumps({"update_id": "dead-old", "owner_pid": dead_pid, "phase": "staging", "time": stale_ts}), encoding="utf-8")
        entered_hook = threading.Event()
        allow_continue = threading.Event()
        results: list[tuple[str, bool, str | None]] = []

        def live_or_dead_probe(pid: int) -> str:
            return "EXITED" if pid == dead_pid else "RUNNING"

        def worker_a() -> None:
            def hook(stage: str) -> None:
                if stage == "before_reclaim_recheck":
                    entered_hook.set()
                    allow_continue.wait(timeout=3.0)
            l_a, err_a = acquire_lifecycle_lease(lock_file, phase="manual_install", update_id="tx-A", pid_checker=live_or_dead_probe, _race_hook=hook)
            results.append(("A", l_a is not None, err_a))
            if l_a is not None:
                time.sleep(0.15)
                release_lifecycle_lease(l_a)

        def worker_b() -> None:
            entered_hook.wait(timeout=3.0)
            l_b, err_b = acquire_lifecycle_lease(lock_file, phase="manual_install", update_id="tx-B", pid_checker=live_or_dead_probe)
            results.append(("B", l_b is not None, err_b))
            if l_b is not None:
                release_lifecycle_lease(l_b)

        ta = threading.Thread(target=worker_a)
        tb = threading.Thread(target=worker_b)
        ta.start()
        tb.start()
        entered_hook.wait(timeout=3.0)
        time.sleep(0.05)  # Give worker_b time to block inside acquire_os_lease_guard
        allow_continue.set()
        ta.join(timeout=5.0)
        tb.join(timeout=5.0)
        res_map = {name: ok for name, ok, _ in results}
        self.assertTrue(res_map["A"])
        self.assertFalse(res_map["B"], "Contender B serialized behind A MUST observe A's active lease and fail closed without unlinking A")

        # REG19 (b): Real Windows multi-process simultaneous contention test + crash abandonment recovery (D12)
        lock_file.write_text(json.dumps({"update_id": "dead-mp", "owner_pid": 99999999, "phase": "staging", "time": stale_ts}), encoding="utf-8")
        child_code = (
            "import json, pathlib, sys, time; "
            f"sys.path.insert(0, {repr(str(self.repo_root))}); "
            "from disk_investigator.lifecycle.safety import acquire_lifecycle_lease, release_lifecycle_lease; "
            "lf = pathlib.Path(sys.argv[1]); uid = sys.argv[2]; "
            "lease, err = acquire_lifecycle_lease(lf, phase='manual_install', update_id=uid); "
            "print(json.dumps({'ok': lease is not None, 'err': err, 'uid': uid}), flush=True); "
            "time.sleep(0.35 if lease is not None else 0.0); "
            "release_lifecycle_lease(lease) if lease is not None else None"
        )
        procs = [
            subprocess.Popen(
                [sys.executable, "-c", child_code, str(lock_file), f"mp-tx-{i}"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
            )
            for i in range(4)
        ]
        child_outcomes = []
        for p in procs:
            out, _err = p.communicate(timeout=15)
            self.assertEqual(p.returncode, 0, f"Contender exited non-zero: {_err}")
            child_outcomes.append(json.loads(out.strip().splitlines()[-1]))
        winners = [o for o in child_outcomes if o["ok"]]
        self.assertEqual(len(winners), 1, f"Exactly one concurrent process should hold/reclaim update.lock at once; got {child_outcomes}")
        self.assertFalse(lock_file.exists(), "Single winning process must cleanly release its own lock on exit")

        # Crash while holding OS-backed guard -> next process MUST acquire cleanly without orphan guard deadlock
        crash_script = (
            "import os, pathlib, sys, time; "
            f"sys.path.insert(0, {repr(str(self.repo_root))}); "
            "from disk_investigator.lifecycle.safety import acquire_os_lease_guard; "
            "lf = pathlib.Path(sys.argv[1]); "
            "cm = acquire_os_lease_guard(lf); cm.__enter__(); "
            "print('LOCKED', flush=True); time.sleep(0.05); os._exit(99)"
        )
        cproc = subprocess.Popen(
            [sys.executable, "-c", crash_script, str(lock_file)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )
        _cout, _cerr = cproc.communicate(timeout=10)
        lease_after_crash, err_after_crash = acquire_lifecycle_lease(lock_file, phase="manual_install", update_id="post-crash")
        self.assertIsNotNone(lease_after_crash, f"Guard must recover automatically after holder crash: {err_after_crash}")
        self.assertTrue(release_lifecycle_lease(lease_after_crash))

    def test_s1_reg22_build_provenance_helper_binds_inputs_and_detects_tampering(self):
        """REG22 (B08/D13-D14): build_provenance_helper binds per-EXE inputs/embedded resources and detects mismatch."""
        from unittest.mock import MagicMock

        src_sample = self.root / "sample_src.py"
        src_sample.write_text("print('hi')\n", encoding="utf-8")
        fake_exe = self.root / "fake-setup.exe"
        fake_exe.write_bytes(b"FAKE_MZ")
        bi_payload = b'{"version": "3.0.0", "release_tag": "v3.0.0", "timestamp": "2026-12-08T00:00:00Z"}'
        bi_sha = hashlib.sha256(bi_payload).hexdigest()

        fake_reader = MagicMock()
        fake_reader.toc = {"build_info.json": (0, 0, 0, 0, b"x"), "SKILL.md": (0, 0, 0, 0, b"x")}
        fake_reader.extract.side_effect = lambda k: bi_payload if k == "build_info.json" else b"SKILL_BYTES"

        with patch("PyInstaller.archive.readers.CArchiveReader", return_value=fake_reader):
            extracted = build_provenance_helper.verify_and_extract_embedded_payloads(
                fake_exe,
                {"build_info.json": bi_sha, "SKILL.md": hashlib.sha256(b"SKILL_BYTES").hexdigest()},
            )
            self.assertEqual(len(extracted), 2)
            with self.assertRaises(AssertionError):
                build_provenance_helper.verify_and_extract_embedded_payloads(
                    fake_exe,
                    {"build_info.json": "0" * 64},
                )

            # A05 + A15: record_exe_build_provenance uses exclusive staging file & emits build_inputs_digest
            prov_repo = self.root / "prov_repo"
            prov_repo.mkdir(parents=True, exist_ok=True)
            (prov_repo / "installer.py").write_text("# mock build input\n", encoding="utf-8")
            existing_prov_tmp = prov_repo / "build_provenance.tmp"
            existing_prov_tmp.write_bytes(b"KEEP_PROV_TMP")
            rec_out = build_provenance_helper.record_exe_build_provenance(
                repo_root=prov_repo,
                target="setup",
                version="3.0.0",
                exe_path=fake_exe,
                build_cmd=[sys.executable, "-m", "PyInstaller"],
                work_dir=prov_repo / "build",
                dist_dir=prov_repo / "dist",
                pyinstaller_version="6.0",
                source_input_paths=[prov_repo / "installer.py"],
                expected_embedded_hashes={"build_info.json": bi_sha, "SKILL.md": hashlib.sha256(b"SKILL_BYTES").hexdigest()},
                build_info_record={"path": "build_info.json", "sha256": bi_sha},
            )
            self.assertEqual(existing_prov_tmp.read_bytes(), b"KEEP_PROV_TMP")
            self.assertTrue((prov_repo / "build_provenance.json").is_file())
            self.assertIn("build_inputs_digest", rec_out)
            self.assertEqual(rec_out["build_inputs_count"], 1)

    def test_s1_r2_b01_had_item_true_preserves_user_edit_and_missing_target_sha(self):
        """S1-R2 B01 / A01-A02: D05 user-edit preservation when had_item=True."""
        self.bin_dir.mkdir(parents=True, exist_ok=True)
        target_exe = self.bin_dir / PRIMARY_EXE_NAME
        orig_bytes = b"original"
        new_bytes = b"new payload"
        user_edit_bytes = b"user edit after crash"
        orig_sha = hashlib.sha256(orig_bytes).hexdigest().lower()
        new_sha = hashlib.sha256(new_bytes).hexdigest().lower()

        # 1. Exact B01 reproducer: had_item=True + target_sha256 set, dst modified unexpectedly by user
        target_exe.write_bytes(user_edit_bytes)
        tx_b01 = TransactionJournal(self.install_dir, tx_id="tx_r2_b01_conflict", trusted_roots=[self.install_dir, self.skill_dir])
        tx_b01.initialize()
        bak = tx_b01.backups_dir / "bin" / f"{PRIMARY_EXE_NAME}.rollback"
        bak.parent.mkdir(parents=True, exist_ok=True)
        bak.write_bytes(orig_bytes)
        tx_b01.record_snapshot(target_exe, bak, had_item=True, orig_sha256=orig_sha, target_sha256=new_sha)
        tx_b01.advance_phase("applying")

        ok, errs, pres = recover_interrupted_transaction(tx_b01.tx_dir, self.install_dir, [self.install_dir, self.skill_dir])
        self.assertFalse(ok)
        self.assertIn("conflict", ";".join(errs).lower())
        self.assertEqual(target_exe.read_bytes(), user_edit_bytes, "Post-crash user edit with had_item=True MUST be preserved")
        self.assertTrue(bak.is_file())
        self.assertEqual(bak.read_bytes(), orig_bytes)
        self.assertEqual(pres[0]["backup_present"], "true")
        self.assertEqual(pres[0]["had_item"], "true")
        self.assertEqual(json.loads(tx_b01.journal_file.read_text(encoding="utf-8"))["phase"], "rollback_partial_failed")
        shutil.rmtree(tx_b01.tx_dir)

        # 2. had_item=True missing target_sha256 when dst != orig_sha256 MUST fail closed
        target_exe.write_bytes(new_bytes)
        tx_no_tsha = TransactionJournal(self.install_dir, tx_id="tx_r2_b01_nots", trusted_roots=[self.install_dir, self.skill_dir])
        tx_no_tsha.initialize()
        bak2 = tx_no_tsha.backups_dir / "bin" / f"{PRIMARY_EXE_NAME}.rollback"
        bak2.parent.mkdir(parents=True, exist_ok=True)
        bak2.write_bytes(orig_bytes)
        tx_no_tsha.record_snapshot(target_exe, bak2, had_item=True, orig_sha256=orig_sha, target_sha256=None)
        tx_no_tsha.advance_phase("applying")
        ok_nt, _errs_nt, pres_nt = recover_interrupted_transaction(tx_no_tsha.tx_dir, self.install_dir, [self.install_dir, self.skill_dir])
        self.assertFalse(ok_nt)
        self.assertEqual(target_exe.read_bytes(), new_bytes)
        self.assertEqual(pres_nt[0]["backup_present"], "true")
        shutil.rmtree(tx_no_tsha.tx_dir)

        # 3. Matching target_sha256 restores cleanly to original bytes
        tx_ok = TransactionJournal(self.install_dir, tx_id="tx_r2_b01_match", trusted_roots=[self.install_dir, self.skill_dir])
        tx_ok.initialize()
        bak3 = tx_ok.backups_dir / "bin" / f"{PRIMARY_EXE_NAME}.rollback"
        bak3.parent.mkdir(parents=True, exist_ok=True)
        bak3.write_bytes(orig_bytes)
        tx_ok.record_snapshot(target_exe, bak3, had_item=True, orig_sha256=orig_sha, target_sha256=new_sha)
        tx_ok.advance_phase("applying")
        ok_m, errs_m, _ = recover_interrupted_transaction(tx_ok.tx_dir, self.install_dir, [self.install_dir, self.skill_dir])
        self.assertTrue(ok_m, errs_m)
        self.assertEqual(target_exe.read_bytes(), orig_bytes)

        # 4. Missing dst when had_item=True restores cleanly from verified backup
        target_exe.unlink()
        tx_miss = TransactionJournal(self.install_dir, tx_id="tx_r2_b01_missing_dst", trusted_roots=[self.install_dir, self.skill_dir])
        tx_miss.initialize()
        bak4 = tx_miss.backups_dir / "bin" / f"{PRIMARY_EXE_NAME}.rollback"
        bak4.parent.mkdir(parents=True, exist_ok=True)
        bak4.write_bytes(orig_bytes)
        tx_miss.record_snapshot(target_exe, bak4, had_item=True, orig_sha256=orig_sha, target_sha256=new_sha)
        tx_miss.advance_phase("applying")
        ok_ms, errs_ms, _ = recover_interrupted_transaction(tx_miss.tx_dir, self.install_dir, [self.install_dir, self.skill_dir])
        self.assertTrue(ok_ms, errs_ms)
        self.assertEqual(target_exe.read_bytes(), orig_bytes)

    def test_s1_r2_b02_staging_rel_anti_aliasing_and_item_ownership(self):
        """S1-R2 B02 / A03-A04: Reject unprefixed, cross-item, duplicate, and phase-invalid staging_rel."""
        self.bin_dir.mkdir(parents=True, exist_ok=True)
        self.install_dir.mkdir(parents=True, exist_ok=True)
        exe_p = self.bin_dir / PRIMARY_EXE_NAME
        rm_p = self.install_dir / "README.md"
        exe_p.write_bytes(b"NEW_EXE")
        rm_p.write_bytes(b"ORIG_README_KEEP")

        # resolve_tx_backup_path strictly separates primary vs staging namespaces
        dummy_tx = self.install_dir / "lifecycle" / "transactions" / "tx_res_sep"
        dummy_bak = dummy_tx / "backups"
        with self.assertRaises(ValueError):
            resolve_tx_backup_path(dummy_tx, dummy_bak, "backups/bin/unprefixed.rollback", allow_staging_prefix=True)
        with self.assertRaises(ValueError):
            resolve_tx_backup_path(dummy_tx, dummy_bak, "backups/bin/staging_0123456789ab_exe.rollback", allow_staging_prefix=False)
        self.assertEqual(
            resolve_tx_backup_path(dummy_tx, dummy_bak, "backups/bin/staging_0123456789ab_exe.rollback", allow_staging_prefix=True).name,
            "staging_0123456789ab_exe.rollback",
        )

        # Cross-item staging_rel aliasing item #1's bak_rel (and unprefixed staging_rel) rejected BEFORE mutating item #0!
        tx_dir = self.install_dir / "lifecycle" / "transactions" / "tx_b02_alias"
        (tx_dir / "backups" / "bin").mkdir(parents=True, exist_ok=True)
        (tx_dir / "backups" / "root").mkdir(parents=True, exist_ok=True)
        bak_exe = tx_dir / "backups" / "bin" / f"{PRIMARY_EXE_NAME}.rollback"
        bak_rm = tx_dir / "backups" / "root" / "README.md.rollback"
        bak_exe.write_bytes(b"ORIG_EXE")
        bak_rm.write_bytes(b"KEEP_README_BACKUP")

        cases = [
            ("alias_other_bak", "backups/root/README.md.rollback", "rolling_back"),
            ("wrong_item_suffix", "backups/root/staging_abcdef012345_README.md.rollback", "rolling_back"),
            ("bad_phase_snapshotting", f"backups/bin/staging_abcdef012345_{PRIMARY_EXE_NAME}.rollback", "snapshotting"),
            ("bad_phase_committed", f"backups/bin/staging_abcdef012345_{PRIMARY_EXE_NAME}.rollback", "committed"),
        ]
        for label, bad_stage_rel, ph in cases:
            with self.subTest(case=label):
                payload = {
                    "schema_version": 1,
                    "tx_id": "tx_b02_alias",
                    "owner_pid": os.getpid(),
                    "phase": ph,
                    "items": [
                        {
                            "dst": str(exe_p),
                            "bak_rel": f"backups/bin/{PRIMARY_EXE_NAME}.rollback",
                            "staging_rel": bad_stage_rel,
                            "had_item": True,
                            "orig_sha256": hashlib.sha256(b"ORIG_EXE").hexdigest(),
                            "target_sha256": hashlib.sha256(b"NEW_EXE").hexdigest(),
                            "restored": False,
                        },
                        {
                            "dst": str(rm_p),
                            "bak_rel": "backups/root/README.md.rollback",
                            "had_item": True,
                            "orig_sha256": hashlib.sha256(b"ORIG_README_KEEP").hexdigest(),
                            "target_sha256": hashlib.sha256(b"ORIG_README_KEEP").hexdigest(),
                            "restored": False,
                        },
                    ],
                }
                (tx_dir / "journal.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
                if ph == "committed":
                    self.assertTrue(validate_transaction_journal_data(payload, tx_dir, self.install_dir, [self.install_dir, self.skill_dir]))
                    prune_finalized_transactions(self.install_dir, [self.install_dir, self.skill_dir])
                    self.assertTrue(bak_rm.exists(), "Corrupt staging_rel committed journal must never be pruned")
                else:
                    ok_rec, errs_rec, _ = recover_interrupted_transaction(tx_dir, self.install_dir, [self.install_dir, self.skill_dir])
                    self.assertFalse(ok_rec, f"Case {label} should fail upfront validation")
                    self.assertTrue(errs_rec)
                    self.assertEqual(exe_p.read_bytes(), b"NEW_EXE", "Validation error must leave item #0 unmutated")
                    self.assertEqual(bak_rm.read_bytes(), b"KEEP_README_BACKUP")
        shutil.rmtree(tx_dir)

    def test_s1_r2_b03_preexisting_user_tmp_files_preserved_across_all_writes(self):
        """S1-R2 B03 / A05-A06: Pre-existing regular .tmp files never overwritten or treated as blockers."""
        payload_dir = self._build_payload_dir()
        sentinels = {
            self.bin_dir / f"{PRIMARY_EXE_NAME}.tmp": b"KEEP_EXE_TMP",
            self.install_dir / "README.md.tmp": b"KEEP_ROOT_README_TMP",
            self.install_dir / "install_manifest.tmp": b"KEEP_MANIFEST_TMP",
            self.install_dir / "uninstall.cmd.tmp": b"KEEP_UNINST_CMD_TMP",
            self.install_dir / "lifecycle" / "disk-investigator-setup.exe.tmp": b"KEEP_SETUP_TMP",
            self.install_dir / "lifecycle" / "disk-investigator-uninstall.exe.tmp": b"KEEP_UNINST_TMP",
            self.skill_dir / "SKILL.md.tmp": b"KEEP_SKILL_TMP",
            self.skill_dir / "references" / "README.md.tmp": b"KEEP_REF_README_TMP",
        }
        for rel_posix in lifecycle_common.SKILL_BUNDLE_REL_FILES:
            asset_p = self.skill_dir / Path(rel_posix)
            sentinels[asset_p.with_name(f"{asset_p.name}.tmp")] = f"KEEP_ASSET_{rel_posix}".encode("utf-8")

        for p, content in sentinels.items():
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(content)

        receipt = self.root / "r2_b03_receipt.json"
        existing_receipt_tmp = receipt.with_suffix(f".tmp_{os.getpid()}")
        existing_receipt_tmp.write_bytes(b"KEEP_RECEIPT_TMP")

        self.assertTrue(self._run_patched_install(payload_dir, update_result=receipt))
        self.assertTrue(receipt.is_file())
        self.assertEqual(existing_receipt_tmp.read_bytes(), b"KEEP_RECEIPT_TMP")
        for p, expected in sentinels.items():
            self.assertTrue(p.is_file(), f"Missing preserved user file: {p}")
            self.assertEqual(p.read_bytes(), expected, f"Overwrote pre-existing .tmp file: {p}")

        # Explicit existing tmp_path MUST fail closed without modifying target or existing tmp file
        ex_tmp = self.install_dir / "explicit_existing.tmp"
        ex_tmp.write_bytes(b"NO_CLOBBER")
        with self.assertRaises(FileExistsError):
            atomic_write_text(self.install_dir / "target_new.txt", "abc", trusted_root=self.install_dir, tmp_path=ex_tmp)
        self.assertEqual(ex_tmp.read_bytes(), b"NO_CLOBBER")

    def test_s1_r2_a07_a08_snapshot_ordering_and_journal_flush_interruptions(self):
        """S1-R2 B04 / A07-A08: Interruption before/during snapshot & journal flush never strands unreferenced files."""
        payload_dir = self._build_payload_dir()

        # 1. Crash during initialize() flush before journal.json exists (valid .txstage + empty backups/)
        self._clean_sandbox()
        self.bin_dir.mkdir(parents=True, exist_ok=True)
        (self.bin_dir / PRIMARY_EXE_NAME).write_bytes(b"ORIG_PRE_INIT")
        tx_init = TransactionJournal(self.install_dir, tx_id="tx_crash_init", trusted_roots=[self.install_dir, self.skill_dir])
        tx_init.backups_dir.mkdir(parents=True, exist_ok=True)
        (tx_init.tx_dir / f".journal.json.txstage.{os.getpid()}.0123456789.tmp").write_text("{\"partial\": ", encoding="utf-8")
        unresolved_init = find_unresolved_transactions(self.install_dir, [self.install_dir, self.skill_dir])
        self.assertEqual(len(unresolved_init), 1)
        self.assertEqual(unresolved_init[0][1]["phase"], "initializing_stage_interrupted")
        self.assertFalse(self._run_patched_install(payload_dir))
        self.assertTrue(self._run_patched_install(payload_dir, repair=True))

        # 2. capture_snapshot declares bak_rel BEFORE copying bytes -> interruption during copy keeps bak_rel declared
        self._clean_sandbox()
        self.bin_dir.mkdir(parents=True, exist_ok=True)
        dst_exe = self.bin_dir / PRIMARY_EXE_NAME
        dst_exe.write_bytes(b"ORIG_PRE_SNAP")
        tx_snap = TransactionJournal(self.install_dir, tx_id="tx_snap_crash", trusted_roots=[self.install_dir, self.skill_dir])
        tx_snap.initialize()
        bak_exe = tx_snap.backups_dir / "bin" / f"{PRIMARY_EXE_NAME}.rollback"
        with patch("disk_investigator.lifecycle.safety._copy_file_durable_exclusive", side_effect=KeyboardInterrupt("Crash during backup write")):
            with self.assertRaises(KeyboardInterrupt):
                tx_snap.capture_snapshot(dst_exe, bak_exe, target_sha256=hashlib.sha256(b"NEW").hexdigest())
        self.assertFalse(bak_exe.exists())
        j_after_snap = json.loads(tx_snap.journal_file.read_text(encoding="utf-8"))
        self.assertEqual(j_after_snap["phase"], "snapshotting")
        self.assertEqual(j_after_snap["items"][0]["bak_rel"], f"backups/bin/{PRIMARY_EXE_NAME}.rollback")

        # Partial backup bytes written mid-copy for declared bak_rel also recover cleanly under --repair
        bak_exe.parent.mkdir(parents=True, exist_ok=True)
        bak_exe.write_bytes(b"HALF_COPIED_BACKUP_BYTES")
        self.assertFalse(self._run_patched_install(payload_dir))
        self.assertTrue(self._run_patched_install(payload_dir, repair=True))
        self.assertEqual(find_unresolved_transactions(self.install_dir, [self.install_dir, self.skill_dir]), [])

        # 3. Crash during subsequent flush() leaving valid .journal.json.txstage.* recovers on --repair; unknown .tmp fails closed
        self._clean_sandbox()
        self.bin_dir.mkdir(parents=True, exist_ok=True)
        dst_exe.write_bytes(b"ORIG_BEFORE_STAGE")
        tx_fl = TransactionJournal(self.install_dir, tx_id="tx_flush_stage", trusted_roots=[self.install_dir, self.skill_dir])
        tx_fl.initialize()
        tx_fl.capture_snapshot(dst_exe, tx_fl.backups_dir / "bin" / f"{PRIMARY_EXE_NAME}.rollback", target_sha256=hashlib.sha256(b"NEW").hexdigest())
        stage_leftover = tx_fl.tx_dir / f".journal.json.txstage.{os.getpid()}.abcdef0123.tmp"
        stage_leftover.write_text("{truncated_stage", encoding="utf-8")
        self.assertFalse(self._run_patched_install(payload_dir))
        self.assertTrue(self._run_patched_install(payload_dir, repair=True))
        self.assertFalse(stage_leftover.exists())

        tx_rogue = TransactionJournal(self.install_dir, tx_id="tx_rogue_tmp", trusted_roots=[self.install_dir, self.skill_dir])
        tx_rogue.initialize()
        (tx_rogue.tx_dir / "rogue.tmp").write_bytes(b"UNEXPECTED")
        self.assertFalse(self._run_patched_install(payload_dir, repair=True))
        shutil.rmtree(tx_rogue.tx_dir)

    def test_s1_r2_a09_a10_a14_phase_boundaries_sync_post_commit_and_strict_v3_version(self):
        """S1-R2 B05/B06 / A09-A10, A14: Phase gates in finalize_commit, post-commit sync non-rollback, strict v3/bool schema."""
        # A09: finalize_commit refuses unverified phases
        for bad_phase in ("initializing", "snapshotting", "applying", "manifest_committed", "rolling_back", "rollback_partial_failed", "rolled_back"):
            tx_p = TransactionJournal(self.install_dir, tx_id=f"tx_fin_refuse_{bad_phase}", trusted_roots=[self.install_dir, self.skill_dir])
            tx_p.initialize()
            tx_p.data["phase"] = bad_phase
            tx_p.flush()
            with self.assertRaises(ValueError):
                tx_p.finalize_commit()
            shutil.rmtree(tx_p.tx_dir)

        # A09: validate_transaction_journal_data rejects restored=True in forward/init phases
        self.bin_dir.mkdir(parents=True, exist_ok=True)
        exe_p = self.bin_dir / PRIMARY_EXE_NAME
        for fwd_phase in ("initializing", "snapshotting", "applying", "manifest_committed", "verified_committed", "post_commit_cleanup"):
            errs_r = validate_transaction_journal_data(
                {
                    "schema_version": 1,
                    "tx_id": "tx_bad_restored",
                    "owner_pid": os.getpid(),
                    "phase": fwd_phase,
                    "items": [
                        {
                            "dst": str(exe_p),
                            "bak_rel": f"backups/bin/{PRIMARY_EXE_NAME}.rollback",
                            "had_item": False,
                            "orig_sha256": None,
                            "restored": True,
                        }
                    ],
                },
                self.install_dir / "lifecycle" / "transactions" / "tx_bad_restored",
                self.install_dir,
                [self.install_dir, self.skill_dir],
                check_unknown_files=False,
            )
            self.assertTrue(errs_r, f"Phase {fwd_phase} must reject restored=True")

        # A14: strict bool schema_version rejection and future major 4.0.0 rejection in sync_antigravity_skill
        target_skill_path = self.skill_dir / "SKILL.md"
        local_skill_path = self.repo_root / "skills" / "disk-investigator" / "SKILL.md"
        bool_manifest = {
            "app_name": APP_NAME,
            "schema_version": True,
            "version": "3.0.0",
            "skill_file": str(target_skill_path),
            "skill_sha256": compute_sha256(local_skill_path),
        }
        self.assertFalse(validate_skill_manifest_record(bool_manifest, self.skill_dir, CANONICAL_SKILL_MANAGED_REL_FILES)[0])

        self._clean_sandbox()
        payload_dir = self._build_payload_dir()
        self.assertTrue(self._run_patched_install(payload_dir))
        manifest_file = self.install_dir / "install_manifest.json"
        for bad_ver in ("4.0.0", "2.6.0"):
            mf = json.loads(manifest_file.read_text(encoding="utf-8"))
            mf["version"] = bad_ver
            manifest_file.write_text(json.dumps(mf), encoding="utf-8")
            with (
                patch.dict(os.environ, {"LOCALAPPDATA": str(self.local_app), "USERPROFILE": str(self.user_profile)}),
                patch.object(update_from_github, "GLOBAL_SKILL_PATH", target_skill_path),
                patch.object(update_from_github, "LOCAL_SKILL_PATH", local_skill_path),
                patch("disk_investigator.lifecycle.get_target_directories", return_value=(self.install_dir, self.bin_dir, self.skill_dir, self.skill_ref_dir)),
            ):
                self.assertFalse(update_from_github.sync_antigravity_skill())

        # A10: sync_antigravity_skill failure in post_commit_cleanup/finalize_commit MUST NOT rollback verified skill
        self._clean_sandbox()
        self.assertTrue(self._run_patched_install(payload_dir))
        self.legacy_skill_dir.mkdir(parents=True, exist_ok=True)
        (self.legacy_skill_dir / "SKILL.md").write_bytes(b"LEGACY_SKILL")
        from disk_investigator.lifecycle import save_legacy_ownership_snapshot
        save_legacy_ownership_snapshot(self.install_dir, {"app_name": APP_NAME, "version": "2.6.0"})
        target_skill_path.write_text("# Edited before sync", encoding="utf-8")

        with (
            patch.dict(os.environ, {"LOCALAPPDATA": str(self.local_app), "USERPROFILE": str(self.user_profile)}),
            patch.object(update_from_github, "GLOBAL_SKILL_PATH", target_skill_path),
            patch.object(update_from_github, "LOCAL_SKILL_PATH", local_skill_path),
            patch("disk_investigator.lifecycle.get_target_directories", return_value=(self.install_dir, self.bin_dir, self.skill_dir, self.skill_ref_dir)),
            patch("disk_investigator.lifecycle.cleanup_legacy_skill_directory", side_effect=RuntimeError("Post-commit cleanup fault")),
            patch.object(TransactionJournal, "restore_all") as mock_restore,
        ):
            self.assertFalse(update_from_github.sync_antigravity_skill())
            mock_restore.assert_not_called()

        self.assertEqual(compute_sha256(target_skill_path), compute_sha256(local_skill_path), "Committed v3 skill must stay deployed")
        unresolved_post = find_unresolved_transactions(self.install_dir, [self.install_dir, self.skill_dir])
        self.assertEqual(len(unresolved_post), 1)
        self.assertEqual(unresolved_post[0][1]["phase"], "post_commit_cleanup")
        # --repair finalizes cleanly
        self.assertTrue(self._run_patched_install(payload_dir, repair=True))

    def test_s1_r2_a12_a13_win32_lockfileex_guard_artifact_and_crash_release(self):
        """S1-R2 A13: OS guard uses persistent per-installation updates/lifecycle.guard file lock on Windows."""
        updates_dir = self.install_dir / "updates"
        lock_file = updates_dir / "update.lock"
        guard_file = updates_dir / "lifecycle.guard"
        with acquire_os_lease_guard(lock_file):
            self.assertTrue(guard_file.is_file(), "Persistent lifecycle.guard file MUST be used on Windows too")
        self.assertTrue(guard_file.is_file(), "lifecycle.guard MUST remain persistent across normal guard releases")


if __name__ == "__main__":
    unittest.main()
