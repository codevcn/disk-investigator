"""
`UPGRADE-V300-S1` / `UPGRADE-V300-S2` Targeted Transactional State-Machine, Terminal
Journal/Directory Retirement, Staging-Retirement, Boundary Reconciliation,
Exclusive-Namespace, and Real Windows Handle-Lock Invariant Tests (`V300-S1-R2-A01..A09`
& `V300-S1-FINAL-A02..A06` / `S2-T01..S2-T20`).
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import installer
import update_from_github
from disk_investigator.lifecycle import (
    ALLOWED_TX_PHASE_TRANSITIONS,
    APP_NAME,
    CANONICAL_SKILL_MANAGED_REL_FILES,
    PRIMARY_EXE_NAME,
    TERMINAL_TX_PHASES,
    TX_RECOVERABLE_FORWARD_PHASES,
    VALID_TX_PHASES,
    ProcessState,
    TransactionJournal,
    UninstallEngine,
    UninstallStatus,
    common as lifecycle_common,
    compute_sha256,
    find_unresolved_transactions,
    prune_finalized_transactions,
    recover_interrupted_transaction,
    safety as lifecycle_safety,
    validate_transaction_journal_data,
)


class TestV30TransactionInvariants(unittest.TestCase):
    """Comprehensive regression coverage for S1-R2 A01..A09 and S2 terminal retirement S2-T01..S2-T20."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.local_app = self.root / "LocalAppData"
        self.user_profile = self.root / "UserProfile"
        self.install_dir = self.local_app / "DiskInvestigator"
        self.bin_dir = self.install_dir / "bin"
        self.skill_dir = self.user_profile / ".gemini" / "config" / "skills" / "disk-investigator"
        self.skill_ref_dir = self.skill_dir / "references"
        self.repo_root = Path(__file__).resolve().parents[2]
        self.repo_skill_dir = self.repo_root / "skills" / "disk-investigator"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _clean_sandbox(self) -> None:
        for d in (self.install_dir, self.skill_dir, self.local_app / "DiskInvestigator", self.user_profile / ".gemini"):
            if d.exists():
                shutil.rmtree(d)

    def _build_payload_dir(self) -> Path:
        payload = self.root / f"payload_{len(list(self.root.glob('payload_*')))}"
        payload.mkdir(parents=True, exist_ok=True)
        (payload / PRIMARY_EXE_NAME).write_bytes(b"V3_CANDIDATE_EXE_BYTES")
        (payload / "disk-investigator-setup.exe").write_bytes(b"V3_SETUP_BYTES")
        (payload / "disk-investigator-uninstall.exe").write_bytes(b"V3_UNINST_BYTES")
        shutil.copy2(self.repo_root / "README.md", payload / "README.md")
        shutil.copytree(self.repo_skill_dir, payload / "skills" / "disk-investigator", dirs_exist_ok=True)
        shutil.copy2(payload / "skills" / "disk-investigator" / "SKILL.md", payload / "SKILL.md")
        return payload

    def _make_resource_lookup(self, payload_dir: Path):
        def _lookup(rel: str) -> Path:
            return payload_dir / Path(rel)
        return _lookup

    def _run_patched_install(self, payload_dir: Path, *, repair: bool = False, update_result: Path | None = None) -> bool:
        with (
            patch.dict(
                os.environ,
                {
                    "LOCALAPPDATA": str(self.local_app),
                    "USERPROFILE": str(self.user_profile),
                    "DISK_INVESTIGATOR_SKIP_PATH_UPDATE": "1",
                },
            ),
            patch("installer.get_target_directories", return_value=(self.install_dir, self.bin_dir, self.skill_dir, self.skill_ref_dir)),
            patch("installer.get_resource_path", side_effect=self._make_resource_lookup(payload_dir)),
            patch("installer.check_process_states", return_value=(None, ProcessState.NOT_RUNNING)),
            patch("installer.run_smoke_test", return_value=True),
        ):
            return installer.install(silent=True, repair=repair, update_result=update_result)

    # ------------------------------------------------------------------
    # A01 & A02: Authoritative State-Transition Table & Verified-Commit Non-Rollback
    # ------------------------------------------------------------------

    def test_r3_a01_a02_verified_commit_and_terminal_rollback_refusal(self):
        """A01/A02 (B01): Exact B01 reproducer — verified_committed, post_commit_cleanup, and terminal phases NEVER roll back."""
        self.install_dir.mkdir(parents=True, exist_ok=True)
        self.bin_dir.mkdir(parents=True, exist_ok=True)
        readme = self.install_dir / "README.md"

        # 1. Exhaustive direct checks on ALLOWED_TX_PHASE_TRANSITIONS (no rollback edge from verified/terminal phases)
        for non_rb_phase in ("initializing", "verified_committed", "post_commit_cleanup", "committed", "rolled_back"):
            targets = ALLOWED_TX_PHASE_TRANSITIONS[non_rb_phase]
            self.assertNotIn("rolling_back", targets)
            self.assertNotIn("rollback_partial_failed", targets)
        self.assertEqual(ALLOWED_TX_PHASE_TRANSITIONS["committed"], set())
        self.assertEqual(ALLOWED_TX_PHASE_TRANSITIONS["rolled_back"], set())

        # 2. Exact independent B01 reproducer across verified_committed, post_commit_cleanup, committed, rolled_back, snapshot_abort
        for protected_phase in ("verified_committed", "post_commit_cleanup", "committed"):
            with self.subTest(phase=protected_phase):
                self._clean_sandbox()
                self.install_dir.mkdir(parents=True, exist_ok=True)
                readme.write_bytes(b"old")
                orig_sha = hashlib.sha256(b"old").hexdigest().lower()

                tx = TransactionJournal(self.install_dir, tx_id=f"tx_{protected_phase}", trusted_roots=[self.install_dir, self.skill_dir])
                tx.initialize()
                bak = tx.backups_dir / "root" / "README.md.rollback"
                tx.capture_snapshot(readme, bak, target_sha256=hashlib.sha256(b"new").hexdigest().lower())

                readme.write_bytes(b"new")
                tx.advance_phase("applying")
                tx.advance_phase("verified_committed")
                if protected_phase in ("post_commit_cleanup", "committed"):
                    tx.advance_phase("post_commit_cleanup")
                if protected_phase == "committed":
                    tx.advance_phase("committed")

                # Prohibited advance_phase() transitions MUST raise ValueError
                for bad_next in ("initializing", "snapshotting", "applying", "manifest_committed", "rolling_back", "rollback_partial_failed", "rolled_back"):
                    with self.assertRaises(ValueError, msg=f"{protected_phase} -> {bad_next} must be prohibited"):
                        tx.advance_phase(bad_next)
                if protected_phase != "committed":
                    with self.assertRaises(ValueError):
                        tx.advance_phase("rolling_back")

                # restore_all() MUST refuse before mutating journal or filesystem
                ok, errs, pres = tx.restore_all(replace_fn=os.replace)
                self.assertFalse(ok)
                self.assertEqual(pres, [])
                self.assertTrue(errs and "refusing rollback" in errs[0].lower())
                self.assertEqual(readme.read_bytes(), b"new", "Committed destination bytes must stay intact")
                self.assertEqual(bak.read_bytes(), b"old", "Backup bytes must remain preserved")
                self.assertEqual(json.loads(tx.journal_file.read_text(encoding="utf-8"))["phase"], protected_phase)

        # 3. Also confirm snapshot_abort and rolled_back refuse restore_all() and direct prohibited advance_phase()
        self._clean_sandbox()
        self.install_dir.mkdir(parents=True, exist_ok=True)
        readme.write_bytes(b"old")
        tx_sa = TransactionJournal(self.install_dir, tx_id="tx_sa", trusted_roots=[self.install_dir, self.skill_dir])
        tx_sa.initialize()
        tx_sa.capture_snapshot(readme, tx_sa.backups_dir / "root" / "README.md.rollback")
        tx_sa.advance_phase("snapshot_abort")
        ok_sa, _, _ = tx_sa.restore_all()
        self.assertFalse(ok_sa)
        ok_rep_sa, errs_sa, _ = recover_interrupted_transaction(tx_sa.tx_dir, self.install_dir, [self.install_dir, self.skill_dir])
        self.assertTrue(ok_rep_sa, errs_sa)
        self.assertEqual(readme.read_bytes(), b"old")

        # 4. Legal rolled_back rejects restore_all() and prohibited advance_phase()
        self._clean_sandbox()
        self.install_dir.mkdir(parents=True, exist_ok=True)
        readme.write_bytes(b"old")
        tx_rb = TransactionJournal(self.install_dir, tx_id="tx_rb_done", trusted_roots=[self.install_dir, self.skill_dir])
        tx_rb.initialize()
        tx_rb.capture_snapshot(readme, tx_rb.backups_dir / "root" / "README.md.rollback", target_sha256=hashlib.sha256(b"new").hexdigest())
        tx_rb.advance_phase("applying")
        readme.write_bytes(b"new")
        ok_r, errs_r, _ = tx_rb.restore_all()
        self.assertTrue(ok_r, errs_r)
        self.assertEqual(readme.read_bytes(), b"old")
        self.assertFalse(tx_rb.restore_all()[0])
        with self.assertRaises(ValueError):
            tx_rb.advance_phase("committed")

    # ------------------------------------------------------------------
    # A03: Commit Persistence Boundary Reconciliation (installer.py & sync_antigravity_skill)
    # ------------------------------------------------------------------

    def test_r3_a03_commit_persistence_boundary_installer_and_sync(self):
        """A03 (B01): Reconcile persisted journal on disk before deciding rollback in installer and sync_antigravity_skill."""
        payload_dir = self._build_payload_dir()

        # --- INSTALLER CASE 1: Fault immediately BEFORE durable commit persistence ---
        self._clean_sandbox()
        self.bin_dir.mkdir(parents=True, exist_ok=True)
        target_exe = self.bin_dir / PRIMARY_EXE_NAME
        target_exe.write_bytes(b"OLD_PRE_INSTALL_EXE")
        orig_atomic_write = lifecycle_safety.atomic_write_text

        def fail_before_verified_commit_write(dest_path, text, **kwargs):
            if dest_path.name == "journal.json" and '"verified_committed"' in text:
                raise OSError("Simulated write error BEFORE replacing journal.json")
            return orig_atomic_write(dest_path, text, **kwargs)

        rc_pre = self.root / "rc_a03_pre.json"
        with (
            patch.dict(os.environ, {"LOCALAPPDATA": str(self.local_app), "USERPROFILE": str(self.user_profile), "DISK_INVESTIGATOR_SKIP_PATH_UPDATE": "1"}),
            patch("installer.get_target_directories", return_value=(self.install_dir, self.bin_dir, self.skill_dir, self.skill_ref_dir)),
            patch("installer.get_resource_path", side_effect=self._make_resource_lookup(payload_dir)),
            patch("installer.check_process_states", return_value=(None, ProcessState.NOT_RUNNING)),
            patch("installer.run_smoke_test", return_value=True),
            patch("disk_investigator.lifecycle.safety.atomic_write_text", side_effect=fail_before_verified_commit_write),
        ):
            self.assertFalse(installer.install(silent=True, update_result=rc_pre))

        rec_pre = json.loads(rc_pre.read_text(encoding="utf-8"))
        self.assertTrue(rec_pre["rollback_attempted"])
        self.assertTrue(rec_pre["rollback_succeeded"])
        self.assertEqual(target_exe.read_bytes(), b"OLD_PRE_INSTALL_EXE", "Rollback MUST remain legal when disk journal stays manifest_committed")

        # --- INSTALLER CASE 2: Fault immediately AFTER durable replacement of journal.json with verified_committed ---
        self._clean_sandbox()
        self.bin_dir.mkdir(parents=True, exist_ok=True)
        target_exe.write_bytes(b"OLD_PRE_INSTALL_EXE")

        def fail_after_verified_commit_replace(dest_path, text, **kwargs):
            orig_atomic_write(dest_path, text, **kwargs)
            if dest_path.name == "journal.json" and '"verified_committed"' in text:
                raise OSError("Simulated post-replace sync failure AFTER verified_committed reached disk")

        rc_post = self.root / "rc_a03_post.json"
        with (
            patch.dict(os.environ, {"LOCALAPPDATA": str(self.local_app), "USERPROFILE": str(self.user_profile), "DISK_INVESTIGATOR_SKIP_PATH_UPDATE": "1"}),
            patch("installer.get_target_directories", return_value=(self.install_dir, self.bin_dir, self.skill_dir, self.skill_ref_dir)),
            patch("installer.get_resource_path", side_effect=self._make_resource_lookup(payload_dir)),
            patch("installer.check_process_states", return_value=(None, ProcessState.NOT_RUNNING)),
            patch("installer.run_smoke_test", return_value=True),
            patch("disk_investigator.lifecycle.safety.atomic_write_text", side_effect=fail_after_verified_commit_replace),
            patch.object(TransactionJournal, "restore_all") as mock_restore,
        ):
            self.assertFalse(installer.install(silent=True, update_result=rc_post))
            mock_restore.assert_not_called()

        rec_post = json.loads(rc_post.read_text(encoding="utf-8"))
        self.assertFalse(rec_post["rollback_attempted"])
        self.assertEqual(rec_post["migration_status"], "verified_committed_pending_cleanup")
        self.assertEqual(target_exe.read_bytes(), b"V3_CANDIDATE_EXE_BYTES", "Verified committed install MUST NOT roll back")
        unres = find_unresolved_transactions(self.install_dir, [self.install_dir, self.skill_dir])
        self.assertEqual(len(unres), 1)
        self.assertEqual(unres[0][1]["phase"], "verified_committed")
        self.assertTrue(self._run_patched_install(payload_dir, repair=True))
        self.assertEqual(find_unresolved_transactions(self.install_dir, [self.install_dir, self.skill_dir]), [])

        # --- INSTALLER CASE 3: Ambiguous persisted boundary (leftover verified_committed .txstage alongside manifest_committed) ---
        self._clean_sandbox()
        self.bin_dir.mkdir(parents=True, exist_ok=True)
        target_exe.write_bytes(b"OLD_PRE_INSTALL_EXE")

        def fail_leaving_ambiguous_stage(dest_path, text, **kwargs):
            if dest_path.name == "journal.json" and '"verified_committed"' in text:
                stage_amb = dest_path.with_name(f".journal.json.txstage.{os.getpid()}.1122334455.tmp")
                stage_amb.write_text(text, encoding="utf-8")
                raise OSError("Interrupted leaving forward .txstage behind")
            return orig_atomic_write(dest_path, text, **kwargs)

        rc_amb = self.root / "rc_a03_amb.json"
        with (
            patch.dict(os.environ, {"LOCALAPPDATA": str(self.local_app), "USERPROFILE": str(self.user_profile), "DISK_INVESTIGATOR_SKIP_PATH_UPDATE": "1"}),
            patch("installer.get_target_directories", return_value=(self.install_dir, self.bin_dir, self.skill_dir, self.skill_ref_dir)),
            patch("installer.get_resource_path", side_effect=self._make_resource_lookup(payload_dir)),
            patch("installer.check_process_states", return_value=(None, ProcessState.NOT_RUNNING)),
            patch("installer.run_smoke_test", return_value=True),
            patch("disk_investigator.lifecycle.safety.atomic_write_text", side_effect=fail_leaving_ambiguous_stage),
            patch.object(TransactionJournal, "restore_all") as mock_restore_amb,
        ):
            self.assertFalse(installer.install(silent=True, update_result=rc_amb))
            mock_restore_amb.assert_not_called()

        rec_amb = json.loads(rc_amb.read_text(encoding="utf-8"))
        self.assertFalse(rec_amb["rollback_attempted"])
        self.assertEqual(rec_amb["migration_status"], "uncertain_commit_state")
        self.assertTrue(rec_amb.get("preserved_recovery_files"))
        self.assertEqual(target_exe.read_bytes(), b"V3_CANDIDATE_EXE_BYTES", "Ambiguous boundary MUST preserve recovery and refuse blind rollback")

        # --- INSTALLER CASE 4: Fault BEFORE returning to caller during post_commit_cleanup ---
        self._clean_sandbox()
        self.bin_dir.mkdir(parents=True, exist_ok=True)
        target_exe.write_bytes(b"OLD_PRE_INSTALL_EXE")

        def fail_before_return(dest_path, text, **kwargs):
            if dest_path.name == "journal.json" and '"post_commit_cleanup"' in text:
                raise OSError("Simulated post_commit_cleanup persistence fault before caller return")
            return orig_atomic_write(dest_path, text, **kwargs)

        rc_ret = self.root / "rc_a03_ret.json"
        with (
            patch.dict(os.environ, {"LOCALAPPDATA": str(self.local_app), "USERPROFILE": str(self.user_profile), "DISK_INVESTIGATOR_SKIP_PATH_UPDATE": "1"}),
            patch("installer.get_target_directories", return_value=(self.install_dir, self.bin_dir, self.skill_dir, self.skill_ref_dir)),
            patch("installer.get_resource_path", side_effect=self._make_resource_lookup(payload_dir)),
            patch("installer.check_process_states", return_value=(None, ProcessState.NOT_RUNNING)),
            patch("installer.run_smoke_test", return_value=True),
            patch("disk_investigator.lifecycle.safety.atomic_write_text", side_effect=fail_before_return),
            patch.object(TransactionJournal, "restore_all") as mock_restore_ret,
        ):
            self.assertFalse(installer.install(silent=True, update_result=rc_ret))
            mock_restore_ret.assert_not_called()

        rec_ret = json.loads(rc_ret.read_text(encoding="utf-8"))
        self.assertFalse(rec_ret["rollback_attempted"])
        self.assertEqual(rec_ret["migration_status"], "post_commit_cleanup_failed")
        self.assertEqual(target_exe.read_bytes(), b"V3_CANDIDATE_EXE_BYTES")

        # --- SYNC_ANTIGRAVITY_SKILL: Pre-replace vs Post-replace commit boundary ---
        self._clean_sandbox()
        self.assertTrue(self._run_patched_install(payload_dir))
        target_skill_path = self.skill_dir / "SKILL.md"
        local_skill_path = self.repo_skill_dir / "SKILL.md"

        # Pre-replace failure during verified_committed write -> rolls back user edit cleanly
        target_skill_path.write_text("# User Before Sync PreFail", encoding="utf-8")
        sync_res_pre: dict = {}
        with (
            patch.dict(os.environ, {"LOCALAPPDATA": str(self.local_app), "USERPROFILE": str(self.user_profile)}),
            patch.object(update_from_github, "GLOBAL_SKILL_PATH", target_skill_path),
            patch.object(update_from_github, "LOCAL_SKILL_PATH", local_skill_path),
            patch("disk_investigator.lifecycle.get_target_directories", return_value=(self.install_dir, self.bin_dir, self.skill_dir, self.skill_ref_dir)),
            patch("disk_investigator.lifecycle.safety.atomic_write_text", side_effect=fail_before_verified_commit_write),
        ):
            self.assertFalse(update_from_github.sync_antigravity_skill(result_out=sync_res_pre))
        self.assertTrue(sync_res_pre["rollback_attempted"])
        self.assertTrue(sync_res_pre["rollback_succeeded"])
        self.assertEqual(target_skill_path.read_text(encoding="utf-8"), "# User Before Sync PreFail")

        # Post-replace failure right after journal.json becomes verified_committed -> MUST NOT roll back!
        sync_res_post: dict = {}
        with (
            patch.dict(os.environ, {"LOCALAPPDATA": str(self.local_app), "USERPROFILE": str(self.user_profile)}),
            patch.object(update_from_github, "GLOBAL_SKILL_PATH", target_skill_path),
            patch.object(update_from_github, "LOCAL_SKILL_PATH", local_skill_path),
            patch("disk_investigator.lifecycle.get_target_directories", return_value=(self.install_dir, self.bin_dir, self.skill_dir, self.skill_ref_dir)),
            patch("disk_investigator.lifecycle.safety.atomic_write_text", side_effect=fail_after_verified_commit_replace),
            patch.object(TransactionJournal, "restore_all") as mock_sync_restore,
        ):
            self.assertFalse(update_from_github.sync_antigravity_skill(result_out=sync_res_post))
            mock_sync_restore.assert_not_called()
        self.assertFalse(sync_res_post["rollback_attempted"])
        self.assertTrue(sync_res_post["verified_installed"])
        self.assertEqual(compute_sha256(target_skill_path), compute_sha256(local_skill_path))
        self.assertTrue(self._run_patched_install(payload_dir, repair=True))

    # ------------------------------------------------------------------
    # A04, A05 & A06: Terminal Cleanup Failure Accounting, Discovery & Idempotent Retry
    # ------------------------------------------------------------------

    def test_r3_a04_a05_a06_terminal_cleanup_failure_discovery_and_retry(self):
        """A04/A05/A06 (B02): Exact B02 PermissionError reproducer on primary backup and stage unlink."""
        self.install_dir.mkdir(parents=True, exist_ok=True)
        readme = self.install_dir / "README.md"
        readme.write_bytes(b"old")

        tx = TransactionJournal(self.install_dir, tx_id="tx_b02_term_bak", trusted_roots=[self.install_dir, self.skill_dir])
        tx.initialize()
        bak = tx.backups_dir / "root" / "README.md.rollback"
        tx.capture_snapshot(readme, bak, target_sha256=hashlib.sha256(b"new").hexdigest().lower())
        readme.write_bytes(b"new")
        tx.advance_phase("applying")
        tx.advance_phase("verified_committed")

        orig_unlink = Path.unlink

        def deny_primary_bak_unlink(path_self: Path, missing_ok: bool = False):
            if path_self.resolve(strict=False) == bak.resolve(strict=False):
                raise PermissionError("Simulated lock on primary backup during finalize_commit")
            return orig_unlink(path_self, missing_ok=missing_ok)

        # 1. Exact B02 reproducer: inject PermissionError ONLY on bak unlink during finalize_commit()
        with patch.object(Path, "unlink", new=deny_primary_bak_unlink):
            fin_res = tx.finalize_commit()

        self.assertTrue(fin_res["committed"])
        self.assertFalse(fin_res["cleanup_complete"])
        self.assertTrue(fin_res["cleanup_pending"])
        self.assertIn(os.fspath(bak), fin_res["remaining_cleanup_files"])
        self.assertIn(os.fspath(tx.journal_file), fin_res["remaining_cleanup_files"])
        self.assertIn(os.fspath(tx.tx_dir), fin_res["remaining_cleanup_files"])
        self.assertTrue(fin_res["warnings"])
        self.assertEqual(readme.read_bytes(), b"new", "Committed destination MUST stay unchanged")
        self.assertEqual(bak.read_bytes(), b"old", "Backup bytes MUST stay intact on unlink PermissionError")
        self.assertEqual(json.loads(tx.journal_file.read_text(encoding="utf-8"))["phase"], "committed")

        # 2. Discovery MUST see terminal transaction with leftover primary backup; prune MUST keep it; uninstall/install MUST block
        unres = find_unresolved_transactions(self.install_dir, [self.install_dir, self.skill_dir])
        self.assertEqual(len(unres), 1)
        self.assertEqual(unres[0][1]["phase"], "terminal_cleanup_pending")
        self.assertEqual(unres[0][1]["terminal_phase"], "committed")

        prune_finalized_transactions(self.install_dir, [self.install_dir, self.skill_dir])
        self.assertTrue(bak.is_file(), "prune_finalized_transactions MUST NOT delete pending backups")

        self.bin_dir.mkdir(parents=True, exist_ok=True)
        with (
            patch.dict(os.environ, {"LOCALAPPDATA": str(self.local_app), "USERPROFILE": str(self.user_profile), "DISK_INVESTIGATOR_SKIP_PATH_UPDATE": "1"}),
            patch("disk_investigator.lifecycle.uninstall_core.check_process_states", return_value=(None, ProcessState.NOT_RUNNING)),
            patch("disk_investigator.lifecycle.uninstall_core.remove_bin_from_user_path") as mock_rm_path,
        ):
            u_res = UninstallEngine.execute(purge_data=False, silent=True, install_dir_override=self.install_dir, bin_dir_override=self.bin_dir)
            self.assertEqual(u_res.status, UninstallStatus.BLOCKED)
            mock_rm_path.assert_not_called()

        # Retrying recovery while lock still held reports honest failure (NOT fake True)
        with patch.object(Path, "unlink", new=deny_primary_bak_unlink):
            ok_still, errs_still, pres_still = recover_interrupted_transaction(tx.tx_dir, self.install_dir, [self.install_dir, self.skill_dir])
        self.assertFalse(ok_still)
        self.assertTrue(errs_still)
        self.assertTrue(pres_still)
        self.assertEqual(bak.read_bytes(), b"old")

        # 3. Clear PermissionError and retry -> backup retired, tx pruned, destination untouched!
        ok_fixed, errs_fixed, pres_fixed = recover_interrupted_transaction(tx.tx_dir, self.install_dir, [self.install_dir, self.skill_dir])
        self.assertTrue(ok_fixed, errs_fixed)
        self.assertEqual(pres_fixed, [])
        self.assertFalse(bak.exists())
        self.assertFalse(tx.tx_dir.exists())
        self.assertEqual(find_unresolved_transactions(self.install_dir, [self.install_dir, self.skill_dir]), [])
        self.assertEqual(readme.read_bytes(), b"new")

        # 4. Repeat with terminal .txstage retirement failure during finalize_commit()
        tx2 = TransactionJournal(self.install_dir, tx_id="tx_b02_term_stage", trusted_roots=[self.install_dir, self.skill_dir])
        tx2.initialize()
        tx2.capture_snapshot(readme, tx2.backups_dir / "root" / "README.md.rollback", target_sha256=hashlib.sha256(b"new2").hexdigest())
        readme.write_bytes(b"new2")
        tx2.advance_phase("applying")
        tx2.advance_phase("verified_committed")
        stage_f = tx2.tx_dir / f".journal.json.txstage.{os.getpid()}.0011223344.tmp"
        stage_f.write_text("{\"stale\": true}", encoding="utf-8")

        def deny_stage_unlink(path_self: Path, missing_ok: bool = False):
            if ".txstage." in path_self.name:
                raise PermissionError("Locked journal stage file")
            return orig_unlink(path_self, missing_ok=missing_ok)

        with patch.object(Path, "unlink", new=deny_stage_unlink):
            fin2 = tx2.finalize_commit()
        self.assertTrue(fin2["committed"])
        self.assertTrue(fin2["cleanup_pending"])
        self.assertIn(os.fspath(stage_f), fin2["remaining_cleanup_files"])
        unres2 = find_unresolved_transactions(self.install_dir, [self.install_dir, self.skill_dir])
        self.assertEqual(len(unres2), 1)
        self.assertEqual(unres2[0][1]["phase"], "terminal_stage_interrupted")
        ok2_fixed, errs2_fixed, _ = recover_interrupted_transaction(tx2.tx_dir, self.install_dir, [self.install_dir, self.skill_dir])
        self.assertTrue(ok2_fixed, errs2_fixed)
        self.assertFalse(tx2.tx_dir.exists())

        # 5. Installer receipt and sync_antigravity_skill structured output distinguish cleanup_pending=True without rollback
        self._clean_sandbox()
        payload_dir = self._build_payload_dir()
        receipt_cp = self.root / "rc_cleanup_pending.json"

        def deny_all_bak_unlinks(path_self: Path, missing_ok: bool = False):
            if path_self.name.endswith(".rollback"):
                raise PermissionError("Simulated locked backup during install finalize_commit")
            return orig_unlink(path_self, missing_ok=missing_ok)

        with (
            patch.dict(os.environ, {"LOCALAPPDATA": str(self.local_app), "USERPROFILE": str(self.user_profile), "DISK_INVESTIGATOR_SKIP_PATH_UPDATE": "1"}),
            patch("installer.get_target_directories", return_value=(self.install_dir, self.bin_dir, self.skill_dir, self.skill_ref_dir)),
            patch("installer.get_resource_path", side_effect=self._make_resource_lookup(payload_dir)),
            patch("installer.check_process_states", return_value=(None, ProcessState.NOT_RUNNING)),
            patch("installer.run_smoke_test", return_value=True),
            patch.object(Path, "unlink", new=deny_all_bak_unlinks),
            patch.object(TransactionJournal, "restore_all") as mock_inst_restore,
        ):
            # Seed prior target so at least one non-empty backup file exists on disk
            self.install_dir.mkdir(parents=True, exist_ok=True)
            (self.install_dir / "README.md").write_bytes(b"PRIOR_README")
            self.assertTrue(installer.install(silent=True, update_result=receipt_cp))
            mock_inst_restore.assert_not_called()

        rec_cp = json.loads(receipt_cp.read_text(encoding="utf-8"))
        self.assertEqual(rec_cp["status"], "success")
        self.assertEqual(rec_cp["migration_status"], "completed_with_cleanup_pending")
        self.assertFalse(rec_cp["cleanup_complete"])
        self.assertTrue(rec_cp["cleanup_pending"])
        self.assertTrue(rec_cp.get("remaining_cleanup_files"))
        self.assertTrue(self._run_patched_install(payload_dir, repair=True))

        # Now test sync_antigravity_skill cleanup_pending structured outcome
        target_skill_path = self.skill_dir / "SKILL.md"
        local_skill_path = self.repo_skill_dir / "SKILL.md"
        sync_cp: dict = {}
        with (
            patch.dict(os.environ, {"LOCALAPPDATA": str(self.local_app), "USERPROFILE": str(self.user_profile)}),
            patch.object(update_from_github, "GLOBAL_SKILL_PATH", target_skill_path),
            patch.object(update_from_github, "LOCAL_SKILL_PATH", local_skill_path),
            patch("disk_investigator.lifecycle.get_target_directories", return_value=(self.install_dir, self.bin_dir, self.skill_dir, self.skill_ref_dir)),
            patch.object(Path, "unlink", new=deny_all_bak_unlinks),
            patch.object(TransactionJournal, "restore_all") as mock_sync_restore,
        ):
            self.assertTrue(update_from_github.sync_antigravity_skill(result_out=sync_cp))
            mock_sync_restore.assert_not_called()
        self.assertTrue(sync_cp["verified_installed"])
        self.assertTrue(sync_cp["committed"])
        self.assertFalse(sync_cp["cleanup_complete"])
        self.assertTrue(sync_cp["cleanup_pending"])
        self.assertTrue(sync_cp["remaining_cleanup_files"])
        self.assertTrue(self._run_patched_install(payload_dir, repair=True))

    # ------------------------------------------------------------------
    # A07: Phase-Specific Item & Artifact Consistency Validation
    # ------------------------------------------------------------------

    def test_r3_a07_phase_specific_item_and_artifact_validation(self):
        """A07 (B03): Strict per-phase restored/rollback_mode/staging_rel/snapshot_state validation; corrupt terminal fails closed."""
        self.bin_dir.mkdir(parents=True, exist_ok=True)
        exe_p = self.bin_dir / PRIMARY_EXE_NAME
        orig_sha = hashlib.sha256(b"orig").hexdigest().lower()

        def _check(phase: str, *, restored: bool = False, rollback_mode: str | None = None, staging_rel: str | None = None) -> list[str]:
            tx_dir = self.install_dir / "lifecycle" / "transactions" / "tx_val"
            j = {
                "schema_version": 1,
                "tx_id": "tx_val",
                "owner_pid": os.getpid(),
                "phase": phase,
                "items": [
                    {
                        "dst": str(exe_p),
                        "bak_rel": f"backups/bin/{PRIMARY_EXE_NAME}.rollback",
                        "had_item": True,
                        "orig_sha256": orig_sha,
                        "restored": restored,
                    }
                ],
            }
            if rollback_mode is not None:
                j["rollback_mode"] = rollback_mode
            if staging_rel is not None:
                j["items"][0]["staging_rel"] = staging_rel
            return validate_transaction_journal_data(
                j, tx_dir, self.install_dir, [self.install_dir, self.skill_dir], check_unknown_files=False
            )

        self.assertTrue(_check("committed", restored=True), "committed MUST reject restored=True")
        self.assertTrue(_check("rolled_back", restored=False), "rolled_back without snapshot_abort MUST reject restored=False")
        self.assertFalse(_check("rolled_back", restored=False, rollback_mode="snapshot_abort"))
        self.assertTrue(_check("rolled_back", restored=True, rollback_mode="snapshot_abort"))
        self.assertTrue(_check("snapshot_abort", restored=True, rollback_mode="snapshot_abort"))
        self.assertTrue(_check("snapshot_abort", restored=False, rollback_mode=None))
        self.assertTrue(_check("committed", restored=False, rollback_mode="snapshot_abort"))
        self.assertTrue(_check("applying", restored=False, rollback_mode="snapshot_abort"))
        stage_sample = f"backups/bin/staging_0123456789ab_{PRIMARY_EXE_NAME}.rollback"
        self.assertTrue(_check("applying", restored=False, staging_rel=stage_sample))
        self.assertTrue(_check("manifest_committed", restored=False, staging_rel=stage_sample))
        self.assertTrue(_check("rolled_back", restored=True, staging_rel=stage_sample))
        self.assertFalse(_check("rolling_back", restored=True, staging_rel=stage_sample))

        # Corrupt-but-parseable 'committed' journal with restored=True MUST be surfaced as corrupt_schema and NOT pruned
        bad_dir = self.install_dir / "lifecycle" / "transactions" / "tx_bad_terminal"
        (bad_dir / "backups" / "bin").mkdir(parents=True, exist_ok=True)
        (bad_dir / "journal.json").write_text(json.dumps({
            "schema_version": 1,
            "tx_id": "tx_bad_terminal",
            "owner_pid": os.getpid(),
            "phase": "committed",
            "items": [{"dst": str(exe_p), "bak_rel": f"backups/bin/{PRIMARY_EXE_NAME}.rollback", "had_item": True, "orig_sha256": orig_sha, "restored": True}],
        }), encoding="utf-8")
        unres = find_unresolved_transactions(self.install_dir, [self.install_dir, self.skill_dir])
        self.assertEqual(len(unres), 1)
        self.assertTrue(unres[0][1]["phase"].startswith("corrupt_schema:"))
        prune_finalized_transactions(self.install_dir, [self.install_dir, self.skill_dir])
        self.assertTrue(bad_dir.exists())

    # ------------------------------------------------------------------
    # A08: Closing Staging-Retirement Interruption Window & Cross-Volume Recovery
    # ------------------------------------------------------------------

    def test_r3_a08_staging_retirement_interruption_window_and_cross_volume(self):
        """A08 (B03): staging_rel persists until staging file unlink succeeds; post-restore user edits preserved."""
        self.bin_dir.mkdir(parents=True, exist_ok=True)
        target_exe = self.bin_dir / PRIMARY_EXE_NAME
        orig_bytes = b"ORIGINAL_EXE_EXDEV"
        new_bytes = b"NEW_EXE_PARTIAL"
        orig_sha = hashlib.sha256(orig_bytes).hexdigest().lower()
        new_sha = hashlib.sha256(new_bytes).hexdigest().lower()

        target_exe.write_bytes(orig_bytes)
        tx = TransactionJournal(self.install_dir, tx_id="tx_a08_exdev", trusted_roots=[self.install_dir, self.skill_dir])
        tx.initialize()
        bak = tx.backups_dir / "bin" / f"{PRIMARY_EXE_NAME}.rollback"
        tx.capture_snapshot(target_exe, bak, target_sha256=new_sha)
        target_exe.write_bytes(new_bytes)
        tx.advance_phase("applying")

        real_replace = os.replace

        def exdev_replace(src: str, dst: str):
            if Path(src).parent != Path(dst).parent:
                raise OSError(errno.EXDEV, "Cross-device link")
            return real_replace(src, dst)

        # 1. Simulate crash IMMEDIATELY AFTER Step 7 flush(restored=True) before Step 8 unlinks cross-volume stage file!
        orig_flush = TransactionJournal.flush
        interrupted_once = {"done": False}

        def crash_right_after_restored_flush(tx_self: TransactionJournal):
            orig_flush(tx_self)
            if not interrupted_once["done"] and any(it.get("restored") for it in tx_self.data.get("items", [])):
                interrupted_once["done"] = True
                raise KeyboardInterrupt("Simulated crash after restored=True flush, BEFORE stage unlink")

        with patch.object(TransactionJournal, "flush", new=crash_right_after_restored_flush):
            with self.assertRaises(KeyboardInterrupt):
                tx.restore_all(replace_fn=exdev_replace)

        # Cross-volume leftover stage file MUST STILL exist AND staging_rel MUST STILL track it in journal.json!
        j_mid = json.loads(tx.journal_file.read_text(encoding="utf-8"))
        self.assertTrue(j_mid["items"][0]["restored"])
        self.assertIsNotNone(j_mid["items"][0].get("staging_rel"))
        stage_file_mid = tx.tx_dir / j_mid["items"][0]["staging_rel"]
        self.assertTrue(stage_file_mid.is_file(), "Cross-volume staging file still present")
        self.assertTrue(bak.is_file(), "Primary backup still present")
        self.assertEqual(
            validate_transaction_journal_data(j_mid, tx.tx_dir, self.install_dir, [self.install_dir, self.skill_dir], check_unknown_files=True),
            [],
            "Tracked leftover staging file MUST pass journal validation after interruption",
        )

        # 2. User edits restored dst_item while stage + bak remain -> next failure retiring stage keeps staging_rel tracked and preserves edit
        target_exe.write_bytes(b"USER_EDITED_AFTER_EXDEV_RESTORE")
        orig_unlink = Path.unlink

        def deny_stage_file(path_self: Path, missing_ok: bool = False):
            if "staging_" in path_self.name:
                raise PermissionError("Locked staging file")
            return orig_unlink(path_self, missing_ok=missing_ok)

        with patch.object(Path, "unlink", new=deny_stage_file):
            ok_st_fail, errs_st, pres_st = recover_interrupted_transaction(tx.tx_dir, self.install_dir, [self.install_dir, self.skill_dir])
        self.assertFalse(ok_st_fail)
        self.assertTrue(errs_st and pres_st)
        self.assertEqual(target_exe.read_bytes(), b"USER_EDITED_AFTER_EXDEV_RESTORE")
        j_st_fail = json.loads(tx.journal_file.read_text(encoding="utf-8"))
        self.assertEqual(j_st_fail["items"][0].get("staging_rel"), j_mid["items"][0]["staging_rel"])
        self.assertEqual(j_st_fail["phase"], "rollback_partial_failed")
        self.assertTrue(bak.is_file())

        # 3. Allow stage unlink, deny bak unlink -> stage_item retired and staging_rel popped, bak preserved cleanly
        def deny_bak_only(path_self: Path, missing_ok: bool = False):
            if path_self.resolve(strict=False) == bak.resolve(strict=False):
                raise PermissionError("Locked primary backup")
            return orig_unlink(path_self, missing_ok=missing_ok)

        with patch.object(Path, "unlink", new=deny_bak_only):
            ok_bk_fail, _, _ = recover_interrupted_transaction(tx.tx_dir, self.install_dir, [self.install_dir, self.skill_dir])
        self.assertFalse(ok_bk_fail)
        self.assertFalse(stage_file_mid.exists())
        j_bk_fail = json.loads(tx.journal_file.read_text(encoding="utf-8"))
        self.assertNotIn("staging_rel", j_bk_fail["items"][0])
        self.assertEqual(target_exe.read_bytes(), b"USER_EDITED_AFTER_EXDEV_RESTORE")

        # 4. Clear fault -> recovery finishes cleanly preserving post-restore user edit
        ok_final, errs_final, _ = recover_interrupted_transaction(tx.tx_dir, self.install_dir, [self.install_dir, self.skill_dir])
        self.assertTrue(ok_final, errs_final)
        self.assertFalse(tx.tx_dir.exists())
        self.assertEqual(target_exe.read_bytes(), b"USER_EDITED_AFTER_EXDEV_RESTORE")

    # ------------------------------------------------------------------
    # A09: Explicit Exclusive Transaction Namespace & Backup-Collision Protection
    # ------------------------------------------------------------------

    def test_r3_a09_exclusive_namespace_and_backup_collision_protection(self):
        """A09 (B03): initialize() never reuses existing tx_dir; pre-existing or raced backup collision preserves sentinel bytes."""
        self.bin_dir.mkdir(parents=True, exist_ok=True)
        target_exe = self.bin_dir / PRIMARY_EXE_NAME
        target_exe.write_bytes(b"CURRENT_EXE")

        # 1. Pre-existing transaction directory with sentinel content MUST fail initialize() without overwriting
        existing_tx_dir = self.install_dir / "lifecycle" / "transactions" / "tx_existing_ns"
        (existing_tx_dir / "backups" / "bin").mkdir(parents=True, exist_ok=True)
        sentinel_unknown = existing_tx_dir / "backups" / "bin" / "sentinel.rollback"
        sentinel_unknown.write_bytes(b"SENTINEL_NAMESPACE_BYTES")

        tx_dup = TransactionJournal(self.install_dir, tx_id="tx_existing_ns", trusted_roots=[self.install_dir, self.skill_dir])
        with self.assertRaises(FileExistsError):
            tx_dup.initialize()
        self.assertEqual(sentinel_unknown.read_bytes(), b"SENTINEL_NAMESPACE_BYTES")
        self.assertFalse((existing_tx_dir / "journal.json").exists())
        shutil.rmtree(existing_tx_dir)

        # 2. Pre-existing file at bak_item BEFORE capture_snapshot() MUST reject before claiming bak_rel; repair preserves it
        tx_pre_col = TransactionJournal(self.install_dir, tx_id="tx_pre_bak_col", trusted_roots=[self.install_dir, self.skill_dir])
        tx_pre_col.initialize()
        pre_bak = tx_pre_col.backups_dir / "bin" / f"{PRIMARY_EXE_NAME}.rollback"
        pre_bak.parent.mkdir(parents=True, exist_ok=True)
        pre_bak.write_bytes(b"PRE_EXISTING_SENTINEL_DO_NOT_DELETE")

        with self.assertRaises(FileExistsError):
            tx_pre_col.capture_snapshot(target_exe, pre_bak, target_sha256=hashlib.sha256(b"NEW").hexdigest())
        self.assertEqual(pre_bak.read_bytes(), b"PRE_EXISTING_SENTINEL_DO_NOT_DELETE")
        self.assertEqual(json.loads(tx_pre_col.journal_file.read_text(encoding="utf-8"))["items"], [])
        ok_p, _, _ = recover_interrupted_transaction(tx_pre_col.tx_dir, self.install_dir, [self.install_dir, self.skill_dir])
        self.assertFalse(ok_p, "Unreferenced sentinel backup must fail repair cleanly instead of deleting unknown artifact")
        self.assertEqual(pre_bak.read_bytes(), b"PRE_EXISTING_SENTINEL_DO_NOT_DELETE")
        shutil.rmtree(tx_pre_col.tx_dir)

        # 3. Race collision AFTER pending_copy flush, BEFORE exclusive backup open -> marks collision_aborted & preserves sentinel across repair
        tx_race = TransactionJournal(self.install_dir, tx_id="tx_race_col", trusted_roots=[self.install_dir, self.skill_dir])
        tx_race.initialize()
        race_bak = tx_race.backups_dir / "bin" / f"{PRIMARY_EXE_NAME}.rollback"
        orig_copy_excl = lifecycle_safety._copy_file_durable_exclusive

        def inject_collision_file_then_call(src: Path, dst: Path):
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(b"RACED_SENTINEL_BYTES")
            return orig_copy_excl(src, dst)

        with patch("disk_investigator.lifecycle.safety._copy_file_durable_exclusive", side_effect=inject_collision_file_then_call):
            with self.assertRaises(FileExistsError):
                tx_race.capture_snapshot(target_exe, race_bak, target_sha256=hashlib.sha256(b"NEW").hexdigest())

        self.assertEqual(race_bak.read_bytes(), b"RACED_SENTINEL_BYTES")
        j_race = json.loads(tx_race.journal_file.read_text(encoding="utf-8"))
        self.assertEqual(j_race["items"][0]["snapshot_state"], "collision_aborted")
        with self.assertRaises(ValueError):
            tx_race.advance_phase("applying")
        ok_race, _, _ = recover_interrupted_transaction(tx_race.tx_dir, self.install_dir, [self.install_dir, self.skill_dir])
        self.assertFalse(ok_race)
        self.assertEqual(race_bak.read_bytes(), b"RACED_SENTINEL_BYTES", "Subsequent --repair MUST NOT delete collision sentinel")
        prune_finalized_transactions(self.install_dir, [self.install_dir, self.skill_dir])
        self.assertEqual(race_bak.read_bytes(), b"RACED_SENTINEL_BYTES")
        shutil.rmtree(tx_race.tx_dir)

        # 4. Separate validated recovery path load_for_recovery() works on valid existing tx without calling initialize()
        tx_ok = TransactionJournal(self.install_dir, tx_id="tx_valid_load", trusted_roots=[self.install_dir, self.skill_dir])
        tx_ok.initialize()
        ok_bak = tx_ok.backups_dir / "bin" / f"{PRIMARY_EXE_NAME}.rollback"
        tx_ok.capture_snapshot(target_exe, ok_bak, target_sha256=hashlib.sha256(b"NEW").hexdigest())
        loaded = TransactionJournal.load_for_recovery(tx_ok.tx_dir, self.install_dir, [self.install_dir, self.skill_dir])
        self.assertEqual(loaded.data["items"][0]["snapshot_state"], "verified")
        with self.assertRaises(ValueError):
            loaded.record_snapshot(target_exe, ok_bak, had_item=True, orig_sha256=compute_sha256(target_exe).lower())

    # ------------------------------------------------------------------
    # UPGRADE-V300-S2 (`S2-ALIGN-A01..A06`): S2-T01..S2-T20 Retirement Matrix
    # ------------------------------------------------------------------

    def _prepare_terminal_tx(
        self,
        tx_id: str,
        *,
        terminal_phase: str = "committed",
        orig_bytes: bytes = b"old_bytes",
        new_bytes: bytes = b"new_bytes",
        keep_backup: bool = False,
    ):
        self.install_dir.mkdir(parents=True, exist_ok=True)
        readme = self.install_dir / "README.md"
        readme.write_bytes(orig_bytes)
        tx = TransactionJournal(self.install_dir, tx_id=tx_id, trusted_roots=[self.install_dir, self.skill_dir])
        tx.initialize()
        bak = tx.backups_dir / "root" / "README.md.rollback"
        tx.capture_snapshot(readme, bak, target_sha256=hashlib.sha256(new_bytes).hexdigest().lower())
        if terminal_phase == "committed":
            readme.write_bytes(new_bytes)
            tx.advance_phase("applying")
            tx.advance_phase("verified_committed")
            tx.advance_phase("committed")
        else:
            tx.advance_phase("snapshot_abort", rollback_mode="snapshot_abort")
            tx.advance_phase("rolled_back", rollback_mode="snapshot_abort")
        if not keep_backup:
            bak.unlink(missing_ok=True)
        return tx, readme, bak

    def test_s2_t01_to_t05_terminal_retirement_fault_matrix(self):
        """S2-T01..S2-T05: journal unlink, backups dir rmdir, tx_dir rmdir, marker unlink, optional tx_root rmdir."""
        orig_unlink = Path.unlink
        orig_rmdir = Path.rmdir

        for term_ph in ("committed", "rolled_back"):
            expected_bytes = b"new_bytes" if term_ph == "committed" else b"old_bytes"

            # S2-T01: journal.json unlink denied -> journal & matching marker preserved, cleanup_pending=True, retry cleans all
            with self.subTest(case="S2-T01", phase=term_ph):
                self._clean_sandbox()
                tx1, rm1, _ = self._prepare_terminal_tx(f"tx_t01_{term_ph}", terminal_phase=term_ph)

                def deny_j_unlink(p: Path, missing_ok: bool = False):
                    if p.resolve(strict=False) == tx1.journal_file.resolve(strict=False):
                        raise PermissionError("Locked terminal journal.json")
                    return orig_unlink(p, missing_ok=missing_ok)

                with patch.object(Path, "unlink", new=deny_j_unlink):
                    res1 = tx1.complete_terminal_cleanup()
                self.assertEqual(res1["committed"], term_ph == "committed")
                self.assertFalse(res1["cleanup_complete"])
                self.assertTrue(res1["cleanup_pending"])
                self.assertIn(os.fspath(tx1.journal_file), res1["remaining_cleanup_files"])
                self.assertTrue(tx1.journal_file.exists())
                self.assertEqual(rm1.read_bytes(), expected_bytes)

                marker1 = tx1.tx_root / f".tx_retire.{tx1.tx_id}.json"
                self.assertTrue(marker1.is_file(), "Valid marker should be retained for resumable journal+marker retry")
                unres1 = find_unresolved_transactions(self.install_dir, [self.install_dir, self.skill_dir])
                self.assertEqual(len(unres1), 1)
                self.assertEqual(unres1[0][1]["phase"], "terminal_cleanup_pending")
                self.assertEqual(unres1[0][1]["terminal_phase"], term_ph)

                with patch.object(Path, "unlink", new=deny_j_unlink):
                    ok_locked, errs_locked, pres_locked = recover_interrupted_transaction(
                        tx1.tx_dir, self.install_dir, [self.install_dir, self.skill_dir]
                    )
                self.assertFalse(ok_locked)
                self.assertTrue(errs_locked)
                self.assertTrue(pres_locked)

                ok_clear, errs_clear, pres_clear = recover_interrupted_transaction(
                    tx1.tx_dir, self.install_dir, [self.install_dir, self.skill_dir]
                )
                self.assertTrue(ok_clear, errs_clear)
                self.assertEqual(pres_clear, [])
                self.assertFalse(tx1.tx_dir.exists())
                self.assertFalse(marker1.exists())
                self.assertEqual(rm1.read_bytes(), expected_bytes)

            # S2-T02: Empty backups/ dir removal denied -> journal preserved, NO retirement marker published
            with self.subTest(case="S2-T02", phase=term_ph):
                self._clean_sandbox()
                tx2, rm2, _ = self._prepare_terminal_tx(f"tx_t02_{term_ph}", terminal_phase=term_ph)

                def deny_backups_rmdir(p: Path):
                    if p.resolve(strict=False) == tx2.backups_dir.resolve(strict=False):
                        raise PermissionError("Locked empty backups directory")
                    return orig_rmdir(p)

                with patch.object(Path, "rmdir", new=deny_backups_rmdir):
                    res2 = tx2.complete_terminal_cleanup()
                self.assertFalse(res2["cleanup_complete"])
                self.assertTrue(res2["cleanup_pending"])
                self.assertTrue(tx2.journal_file.exists())
                marker2 = tx2.tx_root / f".tx_retire.{tx2.tx_id}.json"
                self.assertFalse(marker2.exists(), "NO retirement marker may be published while backups/ fails removal")
                unres2 = find_unresolved_transactions(self.install_dir, [self.install_dir, self.skill_dir])
                self.assertEqual(len(unres2), 1)
                self.assertEqual(unres2[0][1]["phase"], "terminal_cleanup_pending")

                ok2, errs2, _ = recover_interrupted_transaction(tx2.tx_dir, self.install_dir, [self.install_dir, self.skill_dir])
                self.assertTrue(ok2, errs2)
                self.assertFalse(tx2.tx_dir.exists())
                self.assertEqual(rm2.read_bytes(), expected_bytes)

            # S2-T03: tx_dir.rmdir() denied -> journal unlinked, valid marker retained, empty dir recoverable on retry
            with self.subTest(case="S2-T03", phase=term_ph):
                self._clean_sandbox()
                tx3, rm3, _ = self._prepare_terminal_tx(f"tx_t03_{term_ph}", terminal_phase=term_ph)

                def deny_tx_rmdir(p: Path):
                    if p.resolve(strict=False) == tx3.tx_dir.resolve(strict=False):
                        raise PermissionError("Locked transaction directory")
                    return orig_rmdir(p)

                with patch.object(Path, "rmdir", new=deny_tx_rmdir):
                    res3 = tx3.complete_terminal_cleanup()
                self.assertFalse(res3["cleanup_complete"])
                self.assertTrue(res3["cleanup_pending"])
                self.assertIn(os.fspath(tx3.tx_dir), res3["remaining_cleanup_files"])
                self.assertFalse(tx3.journal_file.exists())
                self.assertEqual(list(tx3.tx_dir.iterdir()), [])
                marker3 = tx3.tx_root / f".tx_retire.{tx3.tx_id}.json"
                self.assertTrue(marker3.is_file())
                unres3 = find_unresolved_transactions(self.install_dir, [self.install_dir, self.skill_dir])
                self.assertEqual(len(unres3), 1)
                self.assertEqual(unres3[0][1]["phase"], "terminal_cleanup_pending")

                with patch.object(Path, "rmdir", new=deny_tx_rmdir):
                    ok3_still, _, _ = recover_interrupted_transaction(tx3.tx_dir, self.install_dir, [self.install_dir, self.skill_dir])
                self.assertFalse(ok3_still)
                ok3, errs3, _ = recover_interrupted_transaction(tx3.tx_dir, self.install_dir, [self.install_dir, self.skill_dir])
                self.assertTrue(ok3, errs3)
                self.assertFalse(tx3.tx_dir.exists())
                self.assertFalse(marker3.exists())
                self.assertEqual(rm3.read_bytes(), expected_bytes)

            # S2-T04: Marker unlink denied after tx_dir removal -> marker-only state discoverable & retryable
            with self.subTest(case="S2-T04", phase=term_ph):
                self._clean_sandbox()
                tx4, rm4, _ = self._prepare_terminal_tx(f"tx_t04_{term_ph}", terminal_phase=term_ph)
                marker4 = tx4.tx_root / f".tx_retire.{tx4.tx_id}.json"

                def deny_marker_unlink(p: Path, missing_ok: bool = False):
                    if p.resolve(strict=False) == marker4.resolve(strict=False):
                        raise PermissionError("Locked retirement marker")
                    return orig_unlink(p, missing_ok=missing_ok)

                with patch.object(Path, "unlink", new=deny_marker_unlink):
                    res4 = tx4.complete_terminal_cleanup()
                self.assertFalse(res4["cleanup_complete"])
                self.assertTrue(res4["cleanup_pending"])
                self.assertIn(os.fspath(marker4), res4["remaining_cleanup_files"])
                self.assertFalse(tx4.tx_dir.exists())
                self.assertTrue(marker4.is_file())
                unres4 = find_unresolved_transactions(self.install_dir, [self.install_dir, self.skill_dir])
                self.assertEqual(len(unres4), 1)
                self.assertTrue(unres4[0][1].get("marker_only"))
                ok4, errs4, _ = recover_interrupted_transaction(marker4, self.install_dir, [self.install_dir, self.skill_dir])
                self.assertTrue(ok4, errs4)
                self.assertFalse(marker4.exists())
                self.assertEqual(rm4.read_bytes(), expected_bytes)

            # S2-T05: Optional empty tx_root.rmdir() denied -> tx retired cleanly + non-fatal warning
            with self.subTest(case="S2-T05", phase=term_ph):
                self._clean_sandbox()
                tx5, _, _ = self._prepare_terminal_tx(f"tx_t05_{term_ph}", terminal_phase=term_ph)

                def deny_root_rmdir(p: Path):
                    if p.resolve(strict=False) == tx5.tx_root.resolve(strict=False):
                        raise PermissionError("Explorer holds transactions root")
                    return orig_rmdir(p)

                with patch.object(Path, "rmdir", new=deny_root_rmdir):
                    res5 = tx5.complete_terminal_cleanup()
                self.assertTrue(res5["cleanup_complete"], res5)
                self.assertFalse(res5["cleanup_pending"])
                self.assertFalse(tx5.tx_dir.exists())
                self.assertTrue(tx5.tx_root.exists())
                self.assertTrue(res5.get("root_dir_warning"))
                self.assertEqual(find_unresolved_transactions(self.install_dir, [self.install_dir, self.skill_dir]), [])

    def test_s2_t06_to_t14_interruption_mismatch_collision_and_negative_controls(self):
        """S2-T06..S2-T14: interrupted marker publish, crash resume points, mismatches, non-empty marker dir, case collision."""
        self.install_dir.mkdir(parents=True, exist_ok=True)
        readme = self.install_dir / "README.md"

        # S2-T06: Corrupt partial marker left during publication -> journal intact, fails closed
        tx6, _, _ = self._prepare_terminal_tx("tx_t06")
        shutil.rmtree(tx6.backups_dir)
        marker6 = tx6.tx_root / ".tx_retire.tx_t06.json"
        orig_open = os.open

        def fail_mid_marker_open(path_str, flags, mode=0o777):
            if Path(path_str).name == marker6.name:
                marker6.write_text('{"schema_version": 1, "trunc', encoding="utf-8")
                raise OSError("Simulated interruption mid-marker write")
            return orig_open(path_str, flags, mode)

        with patch("disk_investigator.lifecycle.safety.os.open", side_effect=fail_mid_marker_open):
            res6 = tx6.complete_terminal_cleanup()
        self.assertFalse(res6["cleanup_complete"])
        self.assertTrue(res6["cleanup_pending"])
        self.assertTrue(tx6.journal_file.exists(), "Journal must remain untouched when marker write fails")
        unres6 = find_unresolved_transactions(self.install_dir, [self.install_dir, self.skill_dir])
        self.assertEqual(len(unres6), 1)
        self.assertTrue(unres6[0][1]["phase"].startswith("corrupt_retire_marker:"))

        # S2-T07: Interruption AFTER valid marker publication, BEFORE journal unlink -> deduplicated resume
        self._clean_sandbox()
        tx7, _, _ = self._prepare_terminal_tx("tx_t07")
        shutil.rmtree(tx7.backups_dir)
        marker7 = tx7.tx_root / ".tx_retire.tx_t07.json"
        j7_sha = hashlib.sha256(tx7.journal_file.read_bytes()).hexdigest().lower()
        marker7.write_text(json.dumps({"schema_version": 1, "tx_id": "tx_t07", "terminal_phase": "committed", "journal_sha256": j7_sha}), encoding="utf-8")
        unres7 = find_unresolved_transactions(self.install_dir, [self.install_dir, self.skill_dir])
        self.assertEqual(len(unres7), 1, "Matching journal and marker MUST deduplicate to 1 entry")
        ok7, errs7, _ = recover_interrupted_transaction(tx7.tx_dir, self.install_dir, [self.install_dir, self.skill_dir])
        self.assertTrue(ok7, errs7)
        self.assertFalse(tx7.tx_dir.exists())
        self.assertFalse(marker7.exists())

        # S2-T08 & S2-T09: Crash after journal unlink (empty tx_dir) and crash after tx_dir removal (marker-only)
        self._clean_sandbox()
        tx8, _, _ = self._prepare_terminal_tx("tx_t08")
        shutil.rmtree(tx8.backups_dir)
        marker8 = tx8.tx_root / ".tx_retire.tx_t08.json"
        j8_sha = hashlib.sha256(tx8.journal_file.read_bytes()).hexdigest().lower()
        marker8.write_text(json.dumps({"schema_version": 1, "tx_id": "tx_t08", "terminal_phase": "committed", "journal_sha256": j8_sha}), encoding="utf-8")
        tx8.journal_file.unlink()
        ok8, errs8, _ = recover_interrupted_transaction(tx8.tx_dir, self.install_dir, [self.install_dir, self.skill_dir])
        self.assertTrue(ok8, errs8)
        self.assertFalse(tx8.tx_dir.exists())
        self.assertFalse(marker8.exists())

        marker9 = tx8.tx_root / ".tx_retire.tx_t09.json"
        marker9.parent.mkdir(parents=True, exist_ok=True)
        marker9.write_text(json.dumps({"schema_version": 1, "tx_id": "tx_t09", "terminal_phase": "rolled_back", "journal_sha256": "a" * 64}), encoding="utf-8")
        self.assertEqual(len(find_unresolved_transactions(self.install_dir, [self.install_dir, self.skill_dir])), 1)
        ok9, errs9, _ = recover_interrupted_transaction(tx8.tx_root / "tx_t09", self.install_dir, [self.install_dir, self.skill_dir])
        self.assertTrue(ok9, errs9)
        self.assertFalse(marker9.exists())

        # S2-T10: Marker hash, phase, or tx_id mismatch -> blocks BOTH recover & complete_terminal_cleanup with full byte preservation
        for bad_label, mut in (
            ("hash", {"journal_sha256": "0" * 64}),
            ("phase", {"terminal_phase": "rolled_back"}),
            ("tx_id", {"tx_id": "tx_other"}),
        ):
            with self.subTest(case="S2-T10", field=bad_label):
                self._clean_sandbox()
                tx10, rm10, bak10 = self._prepare_terminal_tx("tx_t10", keep_backup=True)
                stage10 = tx10.tx_dir / f".journal.json.txstage.{os.getpid()}.0123456789.tmp"
                stage10.write_text('{"stage": 10}', encoding="utf-8")
                bak10_bytes = bak10.read_bytes()
                stage10_bytes = stage10.read_bytes()
                j10_bytes = tx10.journal_file.read_bytes()
                real_sha = hashlib.sha256(j10_bytes).hexdigest().lower()
                pay = {"schema_version": 1, "tx_id": "tx_t10", "terminal_phase": "committed", "journal_sha256": real_sha}
                pay.update(mut)
                m10 = tx10.tx_root / ".tx_retire.tx_t10.json"
                m10.write_text(json.dumps(pay), encoding="utf-8")
                m10_bytes = m10.read_bytes()

                unres10 = find_unresolved_transactions(self.install_dir, [self.install_dir, self.skill_dir])
                self.assertTrue(unres10 and unres10[0][1]["phase"].startswith("corrupt_retire_marker:"))

                # Direct complete_terminal_cleanup() MUST refuse BEFORE deleting backup or stage file
                res10 = tx10.complete_terminal_cleanup()
                self.assertFalse(res10["cleanup_complete"])
                self.assertTrue(res10["cleanup_pending"])
                self.assertIn(os.fspath(bak10), res10["remaining_cleanup_files"])
                self.assertIn(os.fspath(stage10), res10["remaining_cleanup_files"])
                self.assertIn(os.fspath(tx10.journal_file), res10["remaining_cleanup_files"])
                self.assertIn(os.fspath(m10), res10["remaining_cleanup_files"])
                self.assertIn(os.fspath(tx10.tx_dir), res10["remaining_cleanup_files"])

                ok10, _, _ = recover_interrupted_transaction(tx10.tx_dir, self.install_dir, [self.install_dir, self.skill_dir])
                self.assertFalse(ok10)
                self.assertEqual(bak10.read_bytes(), bak10_bytes)
                self.assertEqual(stage10.read_bytes(), stage10_bytes)
                self.assertEqual(tx10.journal_file.read_bytes(), j10_bytes)
                self.assertEqual(m10.read_bytes(), m10_bytes)
                self.assertEqual(rm10.read_bytes(), b"new_bytes")

        # S2-T11: Arbitrary empty folder without marker or journal -> preserved and blocked
        self._clean_sandbox()
        arb_dir = self.install_dir / "lifecycle" / "transactions" / "tx_arbitrary_empty"
        arb_dir.mkdir(parents=True, exist_ok=True)
        unres11 = find_unresolved_transactions(self.install_dir, [self.install_dir, self.skill_dir])
        self.assertEqual(unres11[0][1]["phase"], "missing_or_unsafe_journal")
        prune_finalized_transactions(self.install_dir, [self.install_dir, self.skill_dir])
        ok11, _, _ = recover_interrupted_transaction(arb_dir, self.install_dir, [self.install_dir, self.skill_dir])
        self.assertFalse(ok11)
        self.assertTrue(arb_dir.is_dir(), "Arbitrary empty directory without marker MUST stay preserved")

        # S2-T12: Marker-backed dir without journal MUST NOT remove unknown file OR newly reappeared backups/ hierarchy
        for extra_label in ("unknown_file", "reappeared_backups_dir"):
            with self.subTest(case="S2-T12", extra=extra_label):
                self._clean_sandbox()
                tx_root = self.install_dir / "lifecycle" / "transactions"
                d12 = tx_root / "tx_t12"
                d12.mkdir(parents=True, exist_ok=True)
                if extra_label == "unknown_file":
                    (d12 / "keep_me.txt").write_bytes(b"KEEP_UNKNOWN")
                else:
                    (d12 / "backups" / "bin").mkdir(parents=True, exist_ok=True)
                m12 = tx_root / ".tx_retire.tx_t12.json"
                m12.write_text(json.dumps({"schema_version": 1, "tx_id": "tx_t12", "terminal_phase": "committed", "journal_sha256": "b" * 64}), encoding="utf-8")
                unres12 = find_unresolved_transactions(self.install_dir, [self.install_dir, self.skill_dir])
                self.assertEqual(unres12[0][1]["phase"], "missing_or_unsafe_journal")
                prune_finalized_transactions(self.install_dir, [self.install_dir, self.skill_dir])
                ok12, _, _ = recover_interrupted_transaction(d12, self.install_dir, [self.install_dir, self.skill_dir])
                self.assertFalse(ok12)
                self.assertTrue(d12.exists(), "Non-literally-empty marker dir MUST be preserved")

        # S2-T13: Corrupt JSON, duplicate keys, wrong schema_version, bad name, and reparse marker -> block cleanly
        tx_root = self.install_dir / "lifecycle" / "transactions"
        for lbl, mk_name, mk_text in (
            ("dup_keys", ".tx_retire.tx_bad.json", '{"schema_version":1,"schema_version":1,"tx_id":"tx_bad","terminal_phase":"committed","journal_sha256":"' + ("c" * 64) + '"}'),
            ("bool_ver", ".tx_retire.tx_bad.json", json.dumps({"schema_version": True, "tx_id": "tx_bad", "terminal_phase": "committed", "journal_sha256": "c" * 64})),
            ("extra_key", ".tx_retire.tx_bad.json", json.dumps({"schema_version": 1, "tx_id": "tx_bad", "terminal_phase": "committed", "journal_sha256": "c" * 64, "extra": 1})),
            ("bad_name", ".tx_retire.CON.json", json.dumps({"schema_version": 1, "tx_id": "CON", "terminal_phase": "committed", "journal_sha256": "c" * 64})),
        ):
            with self.subTest(case="S2-T13", variant=lbl):
                self._clean_sandbox()
                tx_root.mkdir(parents=True, exist_ok=True)
                mk_p = tx_root / mk_name
                mk_p.write_text(mk_text, encoding="utf-8")
                unres13 = find_unresolved_transactions(self.install_dir, [self.install_dir, self.skill_dir])
                self.assertTrue(unres13 and unres13[0][1]["phase"].startswith("corrupt_retire_marker:"))
                ok13, _, _ = recover_interrupted_transaction(mk_p, self.install_dir, [self.install_dir, self.skill_dir])
                self.assertFalse(ok13)
                self.assertTrue(mk_p.exists())

        self._clean_sandbox()
        tx_root.mkdir(parents=True, exist_ok=True)
        rep_mk = tx_root / ".tx_retire.tx_rep.json"
        rep_mk.write_text(json.dumps({"schema_version": 1, "tx_id": "tx_rep", "terminal_phase": "committed", "journal_sha256": "d" * 64}), encoding="utf-8")
        with patch("disk_investigator.lifecycle.safety.is_reparse_or_symlink", side_effect=lambda p: p.name == rep_mk.name), \
             patch("disk_investigator.lifecycle.safety.inspect_path_safety", side_effect=lambda p: (False, "reparse_point") if p.name == rep_mk.name else (True, "ok" if os.path.lexists(str(p)) else "missing")):
            unres_rep = find_unresolved_transactions(self.install_dir, [self.install_dir, self.skill_dir])
            self.assertEqual(unres_rep[0][1]["phase"], "unsafe_reparse")
            ok_rep, _, _ = recover_interrupted_transaction(rep_mk, self.install_dir, [self.install_dir, self.skill_dir])
            self.assertFalse(ok_rep)
            self.assertTrue(rep_mk.exists())

        # S2-T14: Namespace reservation with existing marker & case collision rejects initialize()
        self._clean_sandbox()
        tx_root.mkdir(parents=True, exist_ok=True)
        (tx_root / ".tx_retire.TX_Alpha.json").write_text(
            json.dumps({"schema_version": 1, "tx_id": "TX_Alpha", "terminal_phase": "committed", "journal_sha256": "e" * 64}),
            encoding="utf-8",
        )
        for collide_id in ("TX_Alpha", "tx_alpha"):
            with self.assertRaises(FileExistsError):
                TransactionJournal(self.install_dir, tx_id=collide_id, trusted_roots=[self.install_dir, self.skill_dir]).initialize()

    def test_s2_t15_to_t20_isolation_access_errors_callers_purge_and_idempotence(self):
        """S2-T15..S2-T20: independent tx accounting, lstat/iterdir access errors, caller & purge interactions, idempotence."""
        orig_unlink = Path.unlink
        orig_rmdir = Path.rmdir

        # S2-T15: Independent per-transaction accounting alongside failing sibling tx
        self._clean_sandbox()
        tx_ok, _, _ = self._prepare_terminal_tx("tx_t15_ok")
        tx_lock, _, _ = self._prepare_terminal_tx("tx_t15_locked")
        # Make tx_t15_locked non-empty/locked on journal while tx_t15_ok succeeds independently
        def deny_second_j(p: Path, missing_ok: bool = False):
            if p.resolve(strict=False) == tx_lock.journal_file.resolve(strict=False):
                raise PermissionError("Locked sibling journal")
            return orig_unlink(p, missing_ok=missing_ok)

        with patch.object(Path, "unlink", new=deny_second_j):
            res_ok = tx_ok.complete_terminal_cleanup()
        self.assertTrue(res_ok["cleanup_complete"], res_ok)
        self.assertFalse(tx_ok.tx_dir.exists())
        self.assertTrue(tx_lock.tx_dir.exists())
        with patch.object(Path, "unlink", new=deny_second_j):
            p_res = prune_finalized_transactions(self.install_dir, [self.install_dir, self.skill_dir])
        self.assertFalse(p_res["per_tx"]["tx_t15_locked"]["retired"])
        self.assertEqual(len(find_unresolved_transactions(self.install_dir, [self.install_dir, self.skill_dir])), 1)

        # S2-T16: Metadata access error & _retire_journal_stage_files error must never be treated as absent/clean
        self._clean_sandbox()
        tx16, _, _ = self._prepare_terminal_tx("tx_t16")
        with patch("disk_investigator.lifecycle.safety._collect_tx_dir_state", return_value=([], [], "Access denied enumerating dir")):
            rem_st, errs_st = tx16._retire_journal_stage_files()
            self.assertEqual(rem_st, [])
            self.assertTrue(errs_st)
            res16_err = tx16.complete_terminal_cleanup()
            self.assertFalse(res16_err["cleanup_complete"])
            self.assertTrue(res16_err["cleanup_pending"])
        orig_lstat = os.lstat

        def deny_tx_lstat(path_in, *args, **kwargs):
            if Path(path_in).name == "tx_t16":
                raise PermissionError("lstat denied on tx_t16")
            return orig_lstat(path_in, *args, **kwargs)

        with patch("disk_investigator.lifecycle.safety.os.lstat", side_effect=deny_tx_lstat):
            unres16 = find_unresolved_transactions(self.install_dir, [self.install_dir, self.skill_dir])
            self.assertEqual(unres16[0][1]["phase"], "unsafe_reparse")

        # S2-T17: Installer, --repair, sync_antigravity_skill, and UninstallEngine preflight + rollback-pending accounting
        self._clean_sandbox()
        payload_dir = self._build_payload_dir()
        self.assertTrue(self._run_patched_install(payload_dir))
        tx_blk, _, _ = self._prepare_terminal_tx("tx_t17_blk")
        shutil.rmtree(tx_blk.backups_dir)
        tx_blk_sha = hashlib.sha256(tx_blk.journal_file.read_bytes()).hexdigest().lower()
        tx_blk.journal_file.unlink()
        (tx_blk.tx_root / ".tx_retire.tx_t17_blk.json").write_text(
            json.dumps({"schema_version": 1, "tx_id": "tx_t17_blk", "terminal_phase": "committed", "journal_sha256": tx_blk_sha}),
            encoding="utf-8",
        )

        def deny_t17_rmdir(p: Path):
            if p.resolve(strict=False) == tx_blk.tx_dir.resolve(strict=False):
                raise PermissionError("Locked empty tx_dir blocks preflight")
            return orig_rmdir(p)

        with patch.object(Path, "rmdir", new=deny_t17_rmdir):
            self.assertFalse(self._run_patched_install(payload_dir))
            self.assertFalse(self._run_patched_install(payload_dir, repair=True))
            with patch.dict(os.environ, {"LOCALAPPDATA": str(self.local_app), "USERPROFILE": str(self.user_profile), "DISK_INVESTIGATOR_SKIP_PATH_UPDATE": "1"}), \
                 patch.object(update_from_github, "GLOBAL_SKILL_PATH", self.skill_dir / "SKILL.md"), \
                 patch.object(update_from_github, "LOCAL_SKILL_PATH", self.repo_skill_dir / "SKILL.md"), \
                 patch("disk_investigator.lifecycle.get_target_directories", return_value=(self.install_dir, self.bin_dir, self.skill_dir, self.skill_ref_dir)):
                self.assertFalse(update_from_github.sync_antigravity_skill())
            for purge_flag in (False, True):
                with patch.dict(os.environ, {"LOCALAPPDATA": str(self.local_app), "USERPROFILE": str(self.user_profile), "DISK_INVESTIGATOR_SKIP_PATH_UPDATE": "1"}), \
                     patch("disk_investigator.lifecycle.uninstall_core.check_process_states", return_value=(None, ProcessState.NOT_RUNNING)), \
                     patch("disk_investigator.lifecycle.uninstall_core.remove_bin_from_user_path") as mock_rm_path:
                    u_blk = UninstallEngine.execute(purge_data=purge_flag, silent=True, install_dir_override=self.install_dir, bin_dir_override=self.bin_dir)
                    self.assertEqual(u_blk.status, UninstallStatus.BLOCKED, f"Expected BLOCKED for purge_data={purge_flag}")
                    mock_rm_path.assert_not_called()

        # Unlock -> post-repair succeeds cleanly!
        self.assertTrue(self._run_patched_install(payload_dir, repair=True))
        self.assertEqual(find_unresolved_transactions(self.install_dir, [self.install_dir, self.skill_dir]), [])

        # Rollback cleanup-pending reporting: installer fails smoke test AND journal.json unlink fails during restore_all()
        self._clean_sandbox()
        rc_rb_pend = self.root / "rc_rb_pend.json"

        def deny_any_journal_unlink(p: Path, missing_ok: bool = False):
            if p.name == "journal.json":
                raise PermissionError("Locked journal.json during rollback terminal cleanup")
            return orig_unlink(p, missing_ok=missing_ok)

        with patch.dict(os.environ, {"LOCALAPPDATA": str(self.local_app), "USERPROFILE": str(self.user_profile), "DISK_INVESTIGATOR_SKIP_PATH_UPDATE": "1"}), \
             patch("installer.get_target_directories", return_value=(self.install_dir, self.bin_dir, self.skill_dir, self.skill_ref_dir)), \
             patch("installer.get_resource_path", side_effect=self._make_resource_lookup(payload_dir)), \
             patch("installer.check_process_states", return_value=(None, ProcessState.NOT_RUNNING)), \
             patch("installer.run_smoke_test", return_value=False), \
             patch.object(Path, "unlink", new=deny_any_journal_unlink):
            self.assertFalse(installer.install(silent=True, update_result=rc_rb_pend))

        rec_rbp = json.loads(rc_rb_pend.read_text(encoding="utf-8"))
        self.assertTrue(rec_rbp["rollback_attempted"])
        self.assertTrue(rec_rbp["rollback_succeeded"], "Destination restore succeeded; cleanup pending must NOT misreport rollback failure")
        self.assertTrue(rec_rbp["cleanup_pending"])
        self.assertEqual(rec_rbp["migration_status"], "rolled_back_cleanup_pending")

        # S2-T18: UninstallEngine late purge_data=True unresolved check populates result.errors (never false SUCCESS)
        self._clean_sandbox()
        self.assertTrue(self._run_patched_install(payload_dir))
        tx_late, _, _ = self._prepare_terminal_tx("tx_t18_late")
        call_seq = {"n": 0}
        orig_find_u = find_unresolved_transactions

        def late_unresolved_hook(inst_d, trusted_roots=None):
            call_seq["n"] += 1
            if call_seq["n"] == 1:
                return []
            return orig_find_u(inst_d, trusted_roots=trusted_roots)

        with patch.dict(os.environ, {"LOCALAPPDATA": str(self.local_app), "USERPROFILE": str(self.user_profile), "DISK_INVESTIGATOR_SKIP_PATH_UPDATE": "1"}), \
             patch("disk_investigator.lifecycle.uninstall_core.check_process_states", return_value=(None, ProcessState.NOT_RUNNING)), \
             patch("disk_investigator.lifecycle.uninstall_core.remove_bin_from_user_path", return_value=True), \
             patch("disk_investigator.lifecycle.uninstall_core.prune_finalized_transactions", return_value={"pruned_tx_ids": [], "per_tx": {}, "remaining_files": [], "warnings": [], "errors": [], "root_dir_warning": None}), \
             patch("disk_investigator.lifecycle.uninstall_core.find_unresolved_transactions", side_effect=late_unresolved_hook):
            u_late = UninstallEngine.execute(purge_data=True, silent=True, install_dir_override=self.install_dir, bin_dir_override=self.bin_dir)
        self.assertIn(u_late.status, (UninstallStatus.PARTIAL, UninstallStatus.FAILED))
        self.assertTrue(u_late.errors)
        self.assertTrue(tx_late.tx_dir.exists(), "Late purge_data unresolved tx MUST remain preserved")

        # S2-T19: Repeated recovery after successful retirement is idempotent with zero namespace recreation
        self._clean_sandbox()
        tx19, _, _ = self._prepare_terminal_tx("tx_t19")
        tx_dir19 = tx19.tx_dir
        ok19_a, e19_a, _ = recover_interrupted_transaction(tx_dir19, self.install_dir, [self.install_dir, self.skill_dir])
        self.assertTrue(ok19_a, e19_a)
        self.assertFalse(tx_dir19.exists())
        ok19_b, e19_b, p19_b = recover_interrupted_transaction(tx_dir19, self.install_dir, [self.install_dir, self.skill_dir])
        self.assertTrue(ok19_b, e19_b)
        self.assertEqual(p19_b, [])
        self.assertFalse(tx_dir19.exists(), "Repeated recovery must NOT recreate retired namespace")

        # S2-T20: Valid marker alongside non-terminal journal -> blocks without rollback or retirement
        self._clean_sandbox()
        self.install_dir.mkdir(parents=True, exist_ok=True)
        rm20 = self.install_dir / "README.md"
        rm20.write_bytes(b"orig20")
        tx20 = TransactionJournal(self.install_dir, tx_id="tx_t20", trusted_roots=[self.install_dir, self.skill_dir])
        tx20.initialize()
        tx20.capture_snapshot(rm20, tx20.backups_dir / "root" / "README.md.rollback", target_sha256=hashlib.sha256(b"new20").hexdigest())
        rm20.write_bytes(b"new20")
        tx20.advance_phase("applying")
        j20_sha = hashlib.sha256(tx20.journal_file.read_bytes()).hexdigest().lower()
        m20 = tx20.tx_root / ".tx_retire.tx_t20.json"
        m20.write_text(json.dumps({"schema_version": 1, "tx_id": "tx_t20", "terminal_phase": "committed", "journal_sha256": j20_sha}), encoding="utf-8")
        unres20 = find_unresolved_transactions(self.install_dir, [self.install_dir, self.skill_dir])
        self.assertTrue(unres20[0][1]["phase"].startswith("corrupt_retire_marker:"))
        ok20, _, _ = recover_interrupted_transaction(tx20.tx_dir, self.install_dir, [self.install_dir, self.skill_dir])
        self.assertFalse(ok20)
        self.assertEqual(rm20.read_bytes(), b"new20", "Non-terminal journal + marker must NOT roll back or retire")

    @unittest.skipUnless(sys.platform == "win32", "Native Win32 handle locking applies to Windows")
    def test_s2_real_windows_os_handle_locks_on_journal_and_tx_dir(self):
        """Real Windows 11 OS handle locks (CreateFileW without FILE_SHARE_DELETE) on journal.json and empty tx_dir."""
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        GENERIC_READ = 0x80000000
        FILE_SHARE_RW = 0x00000001 | 0x00000002  # Deliberately omit FILE_SHARE_DELETE (0x4)
        OPEN_EXISTING = 3
        FILE_ATTRIBUTE_NORMAL = 0x00000080
        FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
        INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

        def open_no_delete_handle(path: Path, is_dir: bool = False):
            flags = FILE_FLAG_BACKUP_SEMANTICS if is_dir else FILE_ATTRIBUTE_NORMAL
            h = kernel32.CreateFileW(
                os.fspath(path),
                GENERIC_READ,
                FILE_SHARE_RW,
                None,
                OPEN_EXISTING,
                flags,
                None,
            )
            if h == INVALID_HANDLE_VALUE or not h:
                raise OSError(f"CreateFileW failed for {path}: winerr={ctypes.get_last_error()}")
            return h

        # 1. Real Windows OS file lock on terminal journal.json during finalize_commit()
        self._clean_sandbox()
        self.install_dir.mkdir(parents=True, exist_ok=True)
        rm_f = self.install_dir / "README.md"
        rm_f.write_bytes(b"WIN_ORIG")
        tx_wf = TransactionJournal(self.install_dir, tx_id="tx_win_file_lock", trusted_roots=[self.install_dir, self.skill_dir])
        tx_wf.initialize()
        tx_wf.capture_snapshot(rm_f, tx_wf.backups_dir / "root" / "README.md.rollback", target_sha256=hashlib.sha256(b"WIN_NEW").hexdigest())
        rm_f.write_bytes(b"WIN_NEW")
        tx_wf.advance_phase("applying")
        tx_wf.advance_phase("verified_committed")
        tx_wf.advance_phase("committed")
        # Retire backup first so journal.json is reached, then lock journal.json with real Win32 handle
        (tx_wf.backups_dir / "root" / "README.md.rollback").unlink()

        h_file = open_no_delete_handle(tx_wf.journal_file, is_dir=False)
        try:
            res_wf = tx_wf.complete_terminal_cleanup()
        finally:
            kernel32.CloseHandle(h_file)

        self.assertTrue(res_wf["committed"])
        self.assertFalse(res_wf["cleanup_complete"])
        self.assertTrue(res_wf["cleanup_pending"])
        self.assertTrue(tx_wf.journal_file.exists())
        self.assertEqual(rm_f.read_bytes(), b"WIN_NEW")
        # Handle released -> retry finishes cleanly
        ok_wf_rec, errs_wf_rec, _ = recover_interrupted_transaction(tx_wf.tx_dir, self.install_dir, [self.install_dir, self.skill_dir])
        self.assertTrue(ok_wf_rec, errs_wf_rec)
        self.assertFalse(tx_wf.tx_dir.exists())

        # 2. Real Windows OS directory handle lock on empty tx_dir (after journal unlinked)
        self._clean_sandbox()
        self.install_dir.mkdir(parents=True, exist_ok=True)
        rm_d = self.install_dir / "README.md"
        rm_d.write_bytes(b"WIN_DIR_ORIG")
        tx_wd = TransactionJournal(self.install_dir, tx_id="tx_win_dir_lock", trusted_roots=[self.install_dir, self.skill_dir])
        tx_wd.initialize()
        tx_wd.capture_snapshot(rm_d, tx_wd.backups_dir / "root" / "README.md.rollback", target_sha256=hashlib.sha256(b"WIN_DIR_NEW").hexdigest())
        rm_d.write_bytes(b"WIN_DIR_NEW")
        tx_wd.advance_phase("applying")
        tx_wd.advance_phase("verified_committed")
        tx_wd.advance_phase("committed")
        (tx_wd.backups_dir / "root" / "README.md.rollback").unlink()

        h_dir = open_no_delete_handle(tx_wd.tx_dir, is_dir=True)
        try:
            res_wd = tx_wd.complete_terminal_cleanup()
            self.assertFalse(res_wd["cleanup_complete"], "Real Win32 open dir handle must prevent fake cleanup_complete")
            self.assertTrue(res_wd["cleanup_pending"])
            self.assertFalse(tx_wd.journal_file.exists())
            self.assertTrue(tx_wd.tx_dir.is_dir())
            marker_wd = tx_wd.tx_root / f".tx_retire.{tx_wd.tx_id}.json"
            self.assertTrue(marker_wd.is_file())
            unres_wd = find_unresolved_transactions(self.install_dir, [self.install_dir, self.skill_dir])
            self.assertEqual(len(unres_wd), 1)
            self.assertEqual(unres_wd[0][1]["phase"], "terminal_cleanup_pending")
        finally:
            kernel32.CloseHandle(h_dir)

        # Handle released -> retry cleans tx_dir & marker cleanly!
        ok_wd_rec, errs_wd_rec, _ = recover_interrupted_transaction(tx_wd.tx_dir, self.install_dir, [self.install_dir, self.skill_dir])
        self.assertTrue(ok_wd_rec, errs_wd_rec)
        self.assertFalse(tx_wd.tx_dir.exists())
        self.assertFalse((tx_wd.tx_root / f".tx_retire.{tx_wd.tx_id}.json").exists())
        self.assertEqual(rm_d.read_bytes(), b"WIN_DIR_NEW")

    def _enable_case_sensitive_dir(self, target_dir: Path) -> bool:
        target_dir.mkdir(parents=True, exist_ok=True)
        if sys.platform != "win32":
            return True
        res = subprocess.run(
            ["fsutil", "file", "setCaseSensitiveInfo", os.fspath(target_dir), "enable"],
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            return False
        probe_u = target_dir / "_ProbeCase"
        probe_l = target_dir / "_probecase"
        try:
            probe_u.mkdir()
            if probe_l.exists():
                probe_u.rmdir()
                return False
            probe_l.mkdir()
            both = probe_u.is_dir() and probe_l.is_dir()
            probe_u.rmdir()
            probe_l.rmdir()
            return both
        except Exception:
            for p in (probe_u, probe_l):
                if p.exists():
                    try:
                        p.rmdir()
                    except Exception:
                        pass
            return False

    def test_s2_r2_a05_b01_to_b05_counterexamples_and_aggregate_parity(self):
        """V300-S2-R1-A05: Reproduces and verifies preservation across B01..B05 counterexamples."""
        roots = [self.install_dir, self.skill_dir]

        # B02: Uppercase marker prefix / suffix & canonical-name aliases never vanish from discovery or pruning
        for mk_name, target_arg in (
            (".TX_RETIRE.tx_test.json", ".TX_RETIRE.tx_test.json"),
            (".TX_RETIRE.tx_test.json", "tx_test"),
            (".tx_retire.tx_test.JSON", ".tx_retire.tx_test.JSON"),
        ):
            with self.subTest(case="B02_noncanonical_marker", name=mk_name, target=target_arg):
                self._clean_sandbox()
                tx_root = self.install_dir / "lifecycle" / "transactions"
                tx_root.mkdir(parents=True, exist_ok=True)
                mk_p = tx_root / mk_name
                mk_p.write_text(
                    json.dumps({"schema_version": 1, "tx_id": "tx_test", "terminal_phase": "committed", "journal_sha256": "a" * 64}),
                    encoding="utf-8",
                )
                mk_bytes = mk_p.read_bytes()

                unres = find_unresolved_transactions(self.install_dir, roots)
                self.assertEqual(len(unres), 1, f"Noncanonical marker {mk_name} must NEVER disappear")
                self.assertTrue(unres[0][1]["phase"].startswith("corrupt_retire_marker:noncanonical_marker_name:"))

                p_res = prune_finalized_transactions(self.install_dir, roots)
                self.assertEqual(p_res["pruned_tx_ids"], [])
                self.assertFalse(p_res["per_tx"]["tx_test"]["retired"])
                self.assertIn(os.fspath(mk_p), p_res["remaining_files"])
                self.assertTrue(p_res["errors"])
                self.assertTrue(p_res["warnings"])

                ok_r, errs_r, pres_r = recover_interrupted_transaction(tx_root / target_arg, self.install_dir, roots)
                self.assertFalse(ok_r)
                self.assertTrue(errs_r)
                self.assertTrue(pres_r)
                self.assertEqual(mk_p.read_bytes(), mk_bytes)

                with self.assertRaises(FileExistsError):
                    TransactionJournal(self.install_dir, tx_id="tx_test", trusted_roots=roots).initialize()
                with self.assertRaises(FileExistsError):
                    TransactionJournal(self.install_dir, tx_id="TX_TEST", trusted_roots=roots).initialize()

        # B03: Persisted case collisions (Z dir + .tx_retire.z.json, double dirs, double markers) block entire group
        self._clean_sandbox()
        tx_root = self.install_dir / "lifecycle" / "transactions"
        cs_enabled = self._enable_case_sensitive_dir(tx_root)
        if cs_enabled:
            collision_specs = (
                ("dir_and_marker_diff_case", [("dir", "Z"), ("marker", ".tx_retire.z.json", "z")], "z"),
                ("two_dirs_diff_case", [("dir", "txCaseA"), ("dir", "TXCASEA")], "txCaseA"),
                ("two_markers_diff_case", [("marker", ".tx_retire.txCaseB.json", "txCaseB"), ("marker", ".tx_retire.TXCASEB.json", "TXCASEB")], "TXCASEB"),
                ("noncanon_prefix_with_dir", [("dir", "txAlias"), ("marker", ".TX_RETIRE.txAlias.json", "txAlias")], "txAlias"),
            )
            for lbl, items, direct_target in collision_specs:
                with self.subTest(case="B03_real_case_sensitive", scenario=lbl):
                    if tx_root.exists():
                        shutil.rmtree(tx_root)
                    self._enable_case_sensitive_dir(tx_root)
                    created_paths: list[Path] = []
                    for spec in items:
                        if spec[0] == "dir":
                            dp = tx_root / spec[1]
                            dp.mkdir()
                            created_paths.append(dp)
                        else:
                            mp = tx_root / spec[1]
                            mp.write_text(
                                json.dumps({"schema_version": 1, "tx_id": spec[2], "terminal_phase": "committed", "journal_sha256": "b" * 64}),
                                encoding="utf-8",
                            )
                            created_paths.append(mp)

                    unres_c = find_unresolved_transactions(self.install_dir, roots)
                    self.assertEqual(len(unres_c), 1)
                    self.assertTrue(
                        unres_c[0][1]["phase"].startswith("corrupt_schema:case_collision:")
                        or unres_c[0][1]["phase"].startswith("corrupt_retire_marker:noncanonical_marker_name:")
                    )

                    prune_c = prune_finalized_transactions(self.install_dir, roots)
                    self.assertEqual(prune_c["pruned_tx_ids"], [])
                    self.assertTrue(prune_c["errors"])
                    for cp in created_paths:
                        self.assertIn(os.fspath(cp), prune_c["remaining_files"])
                        self.assertTrue(cp.exists(), f"Colliding artifact {cp} MUST stay preserved")

                    for probe_t in (direct_target, direct_target.upper(), direct_target.lower()):
                        ok_d, errs_d, _ = recover_interrupted_transaction(tx_root / probe_t, self.install_dir, roots)
                        self.assertFalse(ok_d)
                        self.assertTrue(errs_d)
                        for cp in created_paths:
                            self.assertTrue(cp.exists())
        else:
            # Deterministic Path.iterdir fallback for FS environments lacking case-sensitive support
            self._clean_sandbox()
            tx_root.mkdir(parents=True, exist_ok=True)
            z_dir = tx_root / "Z"
            z_dir.mkdir()
            fake_mk = tx_root / ".tx_retire.z.json"
            with patch.object(Path, "iterdir", return_value=[z_dir, fake_mk]), \
                 patch("disk_investigator.lifecycle.safety.inspect_path_safety", return_value=(True, "ok")):
                prune_fb = prune_finalized_transactions(self.install_dir, roots)
                self.assertEqual(prune_fb["pruned_tx_ids"], [])
                self.assertIn(os.fspath(z_dir), prune_fb["remaining_files"])
                self.assertIn(os.fspath(fake_mk), prune_fb["remaining_files"])
                self.assertTrue(prune_fb["errors"])

        # B04: Whitespace-padded & uppercase marker journal_sha256 rejected & preserved
        for bad_digest in (" " + ("a" * 64) + " ", ("a" * 64) + "\n", "\t" + ("a" * 64), "A" * 64):
            with self.subTest(case="B04_noncanonical_digest", digest=repr(bad_digest)):
                self._clean_sandbox()
                tx_root = self.install_dir / "lifecycle" / "transactions"
                tx_root.mkdir(parents=True, exist_ok=True)
                mk_ws = tx_root / ".tx_retire.tx_ws.json"
                mk_ws.write_text(
                    json.dumps({"schema_version": 1, "tx_id": "tx_ws", "terminal_phase": "committed", "journal_sha256": bad_digest}),
                    encoding="utf-8",
                )
                ws_bytes = mk_ws.read_bytes()
                unres_ws = find_unresolved_transactions(self.install_dir, roots)
                self.assertEqual(len(unres_ws), 1)
                self.assertTrue(unres_ws[0][1]["phase"].startswith("corrupt_retire_marker:"))

                p_ws = prune_finalized_transactions(self.install_dir, roots)
                self.assertEqual(p_ws["pruned_tx_ids"], [])
                self.assertFalse(p_ws["per_tx"]["tx_ws"]["retired"])
                self.assertIn(os.fspath(mk_ws), p_ws["remaining_files"])
                self.assertTrue(p_ws["errors"])

                ok_ws, _, _ = recover_interrupted_transaction(mk_ws, self.install_dir, roots)
                self.assertFalse(ok_ws)
                self.assertEqual(mk_ws.read_bytes(), ws_bytes)

        # B05: Aggregate pruning outcomes match per_tx outcomes for untargeted mixed tx_root
        self._clean_sandbox()
        tx_clean, _, _ = self._prepare_terminal_tx("tx_b05_clean")
        shutil.rmtree(tx_clean.backups_dir)

        tx_root = self.install_dir / "lifecycle" / "transactions"
        mk_bad = tx_root / ".tx_retire.tx_b05_bad.json"
        mk_bad.write_text('{"schema_version": 1, "bad": true}', encoding="utf-8")

        tx_pend, _, bak_pend = self._prepare_terminal_tx("tx_b05_pend", keep_backup=True)
        stg_pend = tx_pend.tx_dir / f".journal.json.txstage.{os.getpid()}.aabbccddee.tmp"
        stg_pend.write_text('{"stale": true}', encoding="utf-8")

        p_mix = prune_finalized_transactions(self.install_dir, roots)
        self.assertEqual(p_mix["pruned_tx_ids"], ["tx_b05_clean"])
        self.assertTrue(p_mix["per_tx"]["tx_b05_clean"]["retired"])
        self.assertFalse(p_mix["per_tx"]["tx_b05_bad"]["retired"])
        self.assertFalse(p_mix["per_tx"]["tx_b05_pend"]["retired"])
        for req_p in (mk_bad, bak_pend, stg_pend, tx_pend.journal_file, tx_pend.tx_dir):
            self.assertIn(os.fspath(req_p), p_mix["remaining_files"])
        self.assertTrue(len(p_mix["errors"]) >= 2)
        self.assertTrue(len(p_mix["warnings"]) >= 2)

        # Targeted prune must isolate strictly to tx_b05_bad
        p_tgt = prune_finalized_transactions(self.install_dir, roots, target_tx_id="tx_b05_bad")
        self.assertEqual(list(p_tgt["per_tx"].keys()), ["tx_b05_bad"])
        self.assertEqual(p_tgt["remaining_files"], [os.fspath(mk_bad)])

    def test_s2_r2_a06_complete_caller_integration_matrix(self):
        """V300-S2-R1-A06: Marker-only preflight across all callers, normal/sync retry after unlock, & skill rollback accounting."""
        orig_unlink = Path.unlink
        payload_dir = self._build_payload_dir()

        # 1. Marker-only preflight locked across install, install --repair, sync_antigravity_skill, uninstall(purge=False/True)
        self._clean_sandbox()
        self.assertTrue(self._run_patched_install(payload_dir))
        tx_mk, _, _ = self._prepare_terminal_tx("tx_a06_marker_only")
        shutil.rmtree(tx_mk.backups_dir)
        tx_mk_sha = hashlib.sha256(tx_mk.journal_file.read_bytes()).hexdigest().lower()
        tx_mk.journal_file.unlink()
        tx_mk.tx_dir.rmdir()
        mk_only = tx_mk.tx_root / ".tx_retire.tx_a06_marker_only.json"
        mk_only.write_text(
            json.dumps({"schema_version": 1, "tx_id": "tx_a06_marker_only", "terminal_phase": "committed", "journal_sha256": tx_mk_sha}),
            encoding="utf-8",
        )

        def deny_mk_only_unlink(p: Path, missing_ok: bool = False):
            if p.resolve(strict=False) == mk_only.resolve(strict=False):
                raise PermissionError("Locked marker-only retirement residue")
            return orig_unlink(p, missing_ok=missing_ok)

        with patch.object(Path, "unlink", new=deny_mk_only_unlink):
            self.assertFalse(self._run_patched_install(payload_dir, repair=False))
            self.assertFalse(self._run_patched_install(payload_dir, repair=True))
            with patch.dict(os.environ, {"LOCALAPPDATA": str(self.local_app), "USERPROFILE": str(self.user_profile), "DISK_INVESTIGATOR_SKIP_PATH_UPDATE": "1"}), \
                 patch.object(update_from_github, "GLOBAL_SKILL_PATH", self.skill_dir / "SKILL.md"), \
                 patch.object(update_from_github, "LOCAL_SKILL_PATH", self.repo_skill_dir / "SKILL.md"), \
                 patch("disk_investigator.lifecycle.get_target_directories", return_value=(self.install_dir, self.bin_dir, self.skill_dir, self.skill_ref_dir)):
                self.assertFalse(update_from_github.sync_antigravity_skill())
            for purge_flag in (False, True):
                with patch.dict(os.environ, {"LOCALAPPDATA": str(self.local_app), "USERPROFILE": str(self.user_profile), "DISK_INVESTIGATOR_SKIP_PATH_UPDATE": "1"}), \
                     patch("disk_investigator.lifecycle.uninstall_core.check_process_states", return_value=(None, ProcessState.NOT_RUNNING)), \
                     patch("disk_investigator.lifecycle.uninstall_core.remove_bin_from_user_path") as mock_rm:
                    u_res = UninstallEngine.execute(purge_data=purge_flag, silent=True, install_dir_override=self.install_dir, bin_dir_override=self.bin_dir)
                    self.assertEqual(u_res.status, UninstallStatus.BLOCKED)
                    mock_rm.assert_not_called()
        self.assertTrue(mk_only.is_file())

        # Unlock -> normal install (repair=False) succeeds and clears marker-only residue!
        self.assertTrue(self._run_patched_install(payload_dir, repair=False))
        self.assertFalse(mk_only.exists())
        self.assertEqual(find_unresolved_transactions(self.install_dir, [self.install_dir, self.skill_dir]), [])

        # Repeat transient marker-only preflight lock -> unlock -> sync_antigravity_skill() succeeds cleanly!
        mk_sync = tx_mk.tx_root / ".tx_retire.tx_a06_sync_mk.json"
        tx_mk.tx_root.mkdir(parents=True, exist_ok=True)
        mk_sync.write_text(
            json.dumps({"schema_version": 1, "tx_id": "tx_a06_sync_mk", "terminal_phase": "committed", "journal_sha256": tx_mk_sha}),
            encoding="utf-8",
        )
        with patch.dict(os.environ, {"LOCALAPPDATA": str(self.local_app), "USERPROFILE": str(self.user_profile)}), \
             patch.object(update_from_github, "GLOBAL_SKILL_PATH", self.skill_dir / "SKILL.md"), \
             patch.object(update_from_github, "LOCAL_SKILL_PATH", self.repo_skill_dir / "SKILL.md"), \
             patch("disk_investigator.lifecycle.get_target_directories", return_value=(self.install_dir, self.bin_dir, self.skill_dir, self.skill_ref_dir)):
            sync_ok_res: dict = {}
            self.assertTrue(update_from_github.sync_antigravity_skill(result_out=sync_ok_res))
            self.assertTrue(sync_ok_res["verified_installed"])
            self.assertTrue(sync_ok_res["committed"])
            self.assertTrue(sync_ok_res["cleanup_complete"])
        self.assertFalse(mk_sync.exists())

        # 2. sync_antigravity_skill() rollback cleanup-pending reporting when journal.json unlink fails
        orig_skill_bytes = (self.skill_dir / "SKILL.md").read_bytes()

        def deny_journal_unlink_only(p: Path, missing_ok: bool = False):
            if p.name == "journal.json":
                raise PermissionError("Locked journal during sync_antigravity_skill rollback")
            return orig_unlink(p, missing_ok=missing_ok)

        sync_rb_out: dict = {}
        with patch.dict(os.environ, {"LOCALAPPDATA": str(self.local_app), "USERPROFILE": str(self.user_profile)}), \
             patch.object(update_from_github, "GLOBAL_SKILL_PATH", self.skill_dir / "SKILL.md"), \
             patch.object(update_from_github, "LOCAL_SKILL_PATH", self.repo_skill_dir / "SKILL.md"), \
             patch("disk_investigator.lifecycle.get_target_directories", return_value=(self.install_dir, self.bin_dir, self.skill_dir, self.skill_ref_dir)), \
             patch("disk_investigator.lifecycle.write_manifest", side_effect=OSError("Simulated manifest flush failure")), \
             patch.object(Path, "unlink", new=deny_journal_unlink_only):
            self.assertFalse(update_from_github.sync_antigravity_skill(result_out=sync_rb_out))

        self.assertFalse(sync_rb_out["verified_installed"])
        self.assertFalse(sync_rb_out["committed"])
        self.assertTrue(sync_rb_out["rollback_attempted"])
        self.assertTrue(sync_rb_out["rollback_succeeded"])
        self.assertFalse(sync_rb_out["cleanup_complete"])
        self.assertTrue(sync_rb_out["cleanup_pending"])
        self.assertTrue(sync_rb_out["remaining_cleanup_files"])
        self.assertEqual((self.skill_dir / "SKILL.md").read_bytes(), orig_skill_bytes)
        # Clear lock and recover via repair -> clean state
        self.assertTrue(self._run_patched_install(payload_dir, repair=True))
        self.assertEqual(find_unresolved_transactions(self.install_dir, [self.install_dir, self.skill_dir]), [])

    def _prepare_terminal_tx_with_phase(
        self,
        tx_id: str,
        *,
        phase: str = "committed",
        keep_backup: bool = False,
    ) -> tuple[TransactionJournal, Path, Path]:
        """Creates a validated persisted terminal transaction in either 'committed' or 'rolled_back' phase."""
        roots = [self.install_dir, self.skill_dir]
        rm_f = self.install_dir / "README.md"
        if not rm_f.exists():
            rm_f.parent.mkdir(parents=True, exist_ok=True)
            rm_f.write_bytes(b"ORIG_README_CONTENT\n")
        else:
            rm_f.write_bytes(b"ORIG_README_CONTENT\n")

        tx = TransactionJournal(self.install_dir, tx_id=tx_id, trusted_roots=roots)
        tx.initialize()
        bak = tx.backups_dir / "root" / "README.md.rollback"
        target_bytes = b"NEW_README_CONTENT\n"
        tx.capture_snapshot(rm_f, bak, target_sha256=hashlib.sha256(target_bytes).hexdigest())
        rm_f.write_bytes(target_bytes)
        tx.advance_phase("applying")
        if phase == "committed":
            tx.advance_phase("verified_committed")
            tx.advance_phase("committed")
            if not keep_backup and bak.exists():
                bak.unlink()
        elif phase == "rolled_back":
            orig_bytes = bak.read_bytes()
            with patch.object(
                tx,
                "complete_terminal_cleanup",
                return_value={
                    "committed": False,
                    "cleanup_complete": False,
                    "cleanup_pending": True,
                    "remaining_cleanup_files": [os.fspath(tx.journal_file), os.fspath(tx.tx_dir)],
                    "warnings": ["Paused right after rolled_back transition"],
                    "root_dir_warning": None,
                },
            ):
                ok_rb, _, _ = tx.restore_all()
                self.assertFalse(ok_rb)
            self.assertEqual(tx.data.get("phase"), "rolled_back")
            self.assertEqual(rm_f.read_bytes(), b"ORIG_README_CONTENT\n")
            if keep_backup:
                bak.parent.mkdir(parents=True, exist_ok=True)
                bak.write_bytes(orig_bytes)
        else:
            raise ValueError(f"Unsupported test terminal phase: {phase}")
        return tx, rm_f, bak

    def test_s2_r3_a04_b01_to_b03_regressions_and_direct_prune_matrix(self):
        """V300-S2-R2-A04: Regressions for R2-B01 (regular-file collision), R2-B02 (marker+residue invariant), R2-B03 (direct prune accounting)."""
        roots = [self.install_dir, self.skill_dir]
        orig_unlink = Path.unlink
        orig_rmdir = Path.rmdir

        # ------------------------------------------------------------------
        # 1. V300-S2-R2-B01: Regular file 'Z' + '.tx_retire.z.json' (and 3-way w/ dir)
        # ------------------------------------------------------------------
        self._clean_sandbox()
        tx_root = self.install_dir / "lifecycle" / "transactions"
        cs_enabled = self._enable_case_sensitive_dir(tx_root)
        z_scenarios = [("same_case_file_and_marker", "z_file", "z_file", False)]
        if cs_enabled:
            z_scenarios.extend([
                ("diff_case_file_Z_and_marker_z", "Z", "z", False),
                ("three_way_file_Z_dir_z_marker_z", "Z", "z", True),
            ])
        for lbl, file_name, mk_id, with_dir in z_scenarios:
            with self.subTest(case="R2_B01_nondir_collision", scenario=lbl):
                if tx_root.exists():
                    shutil.rmtree(tx_root)
                if cs_enabled:
                    self._enable_case_sensitive_dir(tx_root)
                else:
                    tx_root.mkdir(parents=True, exist_ok=True)
                reg_p = tx_root / file_name
                reg_bytes = f"PRESERVED_REGULAR_FILE_{file_name}\n".encode("utf-8")
                reg_p.write_bytes(reg_bytes)
                created = [reg_p]
                if with_dir:
                    d_p = tx_root / mk_id
                    d_p.mkdir()
                    created.append(d_p)
                mk_p = tx_root / f".tx_retire.{mk_id}.json"
                mk_bytes = (
                    json.dumps(
                        {"schema_version": 1, "tx_id": mk_id, "terminal_phase": "committed", "journal_sha256": "c" * 64}
                    )
                    + "\n"
                ).encode("utf-8")
                mk_p.write_bytes(mk_bytes)
                created.append(mk_p)

                unres = find_unresolved_transactions(self.install_dir, roots)
                self.assertEqual(len(unres), 1, f"Ambiguous non-dir namespace must collapse to 1 blocked entry: {unres}")
                if file_name != mk_id:
                    self.assertTrue(unres[0][1]["phase"].startswith("corrupt_schema:case_collision:"))
                else:
                    self.assertEqual(unres[0][1]["phase"], "unexpected_file")

                # Untargeted + targeted pruning across both cases must fail-closed & keep ALL paths
                for target_arg in (None, mk_id, file_name):
                    p_res = prune_finalized_transactions(self.install_dir, roots, target_tx_id=target_arg)
                    self.assertEqual(p_res["pruned_tx_ids"], [])
                    self.assertTrue(p_res["errors"])
                    self.assertTrue(p_res["warnings"])
                    self.assertEqual(len(p_res["per_tx"]), 1)
                    per_entry = next(iter(p_res["per_tx"].values()))
                    self.assertFalse(per_entry["retired"])
                    for cp in created:
                        self.assertIn(os.fspath(cp), per_entry["remaining_files"])
                        self.assertIn(os.fspath(cp), p_res["remaining_files"])
                    self.assertEqual(reg_p.read_bytes(), reg_bytes)
                    self.assertEqual(mk_p.read_bytes(), mk_bytes)

                # Direct recovery on every alias must refuse & preserve bytes
                for probe in dict.fromkeys((mk_id, file_name, f".tx_retire.{mk_id}.json")):
                    ok_r, errs_r, pres_r = recover_interrupted_transaction(tx_root / probe, self.install_dir, roots)
                    self.assertFalse(ok_r)
                    self.assertTrue(errs_r)
                    self.assertTrue(pres_r)
                    self.assertEqual(reg_p.read_bytes(), reg_bytes)
                    self.assertEqual(mk_p.read_bytes(), mk_bytes)

                # Namespace reservation must reject both cases
                for new_id in dict.fromkeys((mk_id, file_name)):
                    with self.assertRaises(FileExistsError):
                        TransactionJournal(self.install_dir, tx_id=new_id, trusted_roots=roots).initialize()
                self.assertEqual(reg_p.read_bytes(), reg_bytes)
                self.assertEqual(mk_p.read_bytes(), mk_bytes)

        # ------------------------------------------------------------------
        # 2. V300-S2-R2-B02: Valid matching marker + persisted journal alongside backups/stages/empty backups/
        # ------------------------------------------------------------------
        for term_phase in ("committed", "rolled_back"):
            for anomaly in ("declared_backup", "journal_stage", "empty_backups_dir"):
                with self.subTest(case="R2_B02_marker_invariant", phase=term_phase, anomaly=anomaly):
                    self._clean_sandbox()
                    tx_id = f"tx_b02_{term_phase}_{anomaly}"
                    tx, _, bak = self._prepare_terminal_tx_with_phase(
                        tx_id,
                        phase=term_phase,
                        keep_backup=(anomaly == "declared_backup"),
                    )
                    expected_preserved = [tx.journal_file, tx.tx_dir]
                    extra_file: Path | None = None
                    if anomaly == "declared_backup":
                        self.assertTrue(bak.is_file())
                        extra_file = bak
                        expected_preserved.extend([bak, tx.backups_dir])
                    elif anomaly == "journal_stage":
                        shutil.rmtree(tx.backups_dir)
                        extra_file = tx.tx_dir / f".journal.json.txstage.{os.getpid()}.aabbccddee.tmp"
                        extra_file.write_bytes(b'{"stale":true}\n')
                        expected_preserved.append(extra_file)
                    elif anomaly == "empty_backups_dir":
                        self.assertTrue(tx.backups_dir.is_dir())
                        self.assertEqual(list(bak.parent.iterdir()), [])
                        expected_preserved.append(tx.backups_dir)

                    j_bytes = tx.journal_file.read_bytes()
                    j_sha = hashlib.sha256(j_bytes).hexdigest().lower()
                    mk_b02 = tx.tx_root / f".tx_retire.{tx_id}.json"
                    mk_b02.write_text(
                        json.dumps({"schema_version": 1, "tx_id": tx_id, "terminal_phase": term_phase, "journal_sha256": j_sha}) + "\n",
                        encoding="utf-8",
                    )
                    mk_bytes = mk_b02.read_bytes()
                    extra_bytes = extra_file.read_bytes() if extra_file is not None else None
                    expected_preserved.append(mk_b02)

                    unres_b02 = find_unresolved_transactions(self.install_dir, roots)
                    self.assertEqual(len(unres_b02), 1)
                    self.assertTrue(unres_b02[0][1]["phase"].startswith("corrupt_retire_marker:invariant_violation:"))

                    loaded_tx = TransactionJournal.load_for_recovery(tx.tx_dir, self.install_dir, roots)
                    tc_res = loaded_tx.complete_terminal_cleanup()
                    self.assertFalse(tc_res["cleanup_complete"])
                    self.assertTrue(tc_res["cleanup_pending"])
                    self.assertTrue(tc_res["warnings"])
                    for req_p in expected_preserved:
                        self.assertIn(os.fspath(req_p), tc_res["remaining_cleanup_files"])

                    for t_arg in (None, tx_id):
                        pr_b02 = prune_finalized_transactions(self.install_dir, roots, target_tx_id=t_arg)
                        self.assertEqual(pr_b02["pruned_tx_ids"], [])
                        self.assertFalse(pr_b02["per_tx"][tx_id]["retired"])
                        for req_p in expected_preserved:
                            self.assertIn(os.fspath(req_p), pr_b02["per_tx"][tx_id]["remaining_files"])
                            self.assertIn(os.fspath(req_p), pr_b02["remaining_files"])

                    ok_b02, errs_b02, pres_b02 = recover_interrupted_transaction(tx.tx_dir, self.install_dir, roots)
                    self.assertFalse(ok_b02)
                    self.assertTrue(errs_b02)
                    self.assertTrue(pres_b02)

                    self.assertEqual(tx.journal_file.read_bytes(), j_bytes)
                    self.assertEqual(mk_b02.read_bytes(), mk_bytes)
                    if extra_file is not None and extra_bytes is not None:
                        self.assertEqual(extra_file.read_bytes(), extra_bytes)
                    if anomaly == "empty_backups_dir":
                        self.assertTrue((tx.backups_dir / "root").is_dir())

        # ------------------------------------------------------------------
        # 3. V300-S2-R2-B03: Direct prune_finalized_transactions() accounting under PermissionError
        # ------------------------------------------------------------------
        for term_phase in ("committed", "rolled_back"):
            for fail_mode in ("journal_unlink", "tx_dir_rmdir", "backups_sub_rmdir", "backups_root_rmdir", "marker_only_unlink"):
                with self.subTest(case="R2_B03_direct_prune_accounting", phase=term_phase, mode=fail_mode):
                    self._clean_sandbox()
                    tx_id = f"tx_b03_{term_phase}_{fail_mode}"
                    tx, _, bak = self._prepare_terminal_tx_with_phase(tx_id, phase=term_phase, keep_backup=False)
                    mk_p = tx.tx_root / f".tx_retire.{tx_id}.json"

                    if fail_mode == "journal_unlink":
                        shutil.rmtree(tx.backups_dir)

                        def deny_j_unlink(p: Path, missing_ok: bool = False):
                            if p.resolve(strict=False) == tx.journal_file.resolve(strict=False):
                                raise PermissionError("Simulated journal.json PermissionError")
                            return orig_unlink(p, missing_ok=missing_ok)

                        with patch.object(Path, "unlink", new=deny_j_unlink):
                            res = prune_finalized_transactions(self.install_dir, roots)
                        expected_set = {os.fspath(tx.journal_file), os.fspath(mk_p), os.fspath(tx.tx_dir)}
                        self.assertTrue(mk_p.is_file())
                        self.assertTrue(tx.journal_file.is_file())
                        self.assertTrue(tx.tx_dir.is_dir())

                    elif fail_mode == "tx_dir_rmdir":
                        shutil.rmtree(tx.backups_dir)

                        def deny_txdir_rmdir(p: Path):
                            if p.resolve(strict=False) == tx.tx_dir.resolve(strict=False):
                                raise PermissionError("Simulated tx_dir PermissionError")
                            return orig_rmdir(p)

                        with patch.object(Path, "rmdir", new=deny_txdir_rmdir):
                            res = prune_finalized_transactions(self.install_dir, roots)
                        expected_set = {os.fspath(mk_p), os.fspath(tx.tx_dir)}
                        self.assertFalse(tx.journal_file.exists())
                        self.assertTrue(mk_p.is_file())
                        self.assertTrue(tx.tx_dir.is_dir())

                    elif fail_mode == "backups_sub_rmdir":
                        sub_root = tx.backups_dir / "root"
                        self.assertTrue(sub_root.is_dir())

                        def deny_sub_rmdir(p: Path):
                            if p.resolve(strict=False) == sub_root.resolve(strict=False):
                                raise PermissionError("Simulated backups/root rmdir PermissionError")
                            return orig_rmdir(p)

                        with patch.object(Path, "rmdir", new=deny_sub_rmdir):
                            res = prune_finalized_transactions(self.install_dir, roots)
                        expected_set = {os.fspath(sub_root), os.fspath(tx.backups_dir), os.fspath(tx.journal_file), os.fspath(tx.tx_dir)}
                        self.assertFalse(mk_p.exists())
                        self.assertTrue(sub_root.is_dir())
                        self.assertTrue(tx.journal_file.is_file())

                    elif fail_mode == "backups_root_rmdir":
                        sub_root = tx.backups_dir / "root"

                        def deny_broot_rmdir(p: Path):
                            if p.resolve(strict=False) == tx.backups_dir.resolve(strict=False):
                                raise PermissionError("Simulated backups/ rmdir PermissionError")
                            return orig_rmdir(p)

                        with patch.object(Path, "rmdir", new=deny_broot_rmdir):
                            res = prune_finalized_transactions(self.install_dir, roots)
                        expected_set = {os.fspath(tx.backups_dir), os.fspath(tx.journal_file), os.fspath(tx.tx_dir)}
                        self.assertFalse(mk_p.exists())
                        self.assertFalse(sub_root.exists())
                        self.assertTrue(tx.backups_dir.is_dir())
                        self.assertTrue(tx.journal_file.is_file())

                    elif fail_mode == "marker_only_unlink":
                        j_sha = hashlib.sha256(tx.journal_file.read_bytes()).hexdigest().lower()
                        shutil.rmtree(tx.backups_dir)
                        tx.journal_file.unlink()
                        tx.tx_dir.rmdir()
                        mk_p.write_text(
                            json.dumps({"schema_version": 1, "tx_id": tx_id, "terminal_phase": term_phase, "journal_sha256": j_sha}) + "\n",
                            encoding="utf-8",
                        )

                        def deny_mk_unlink(p: Path, missing_ok: bool = False):
                            if p.resolve(strict=False) == mk_p.resolve(strict=False):
                                raise PermissionError("Simulated marker-only PermissionError")
                            return orig_unlink(p, missing_ok=missing_ok)

                        with patch.object(Path, "unlink", new=deny_mk_unlink):
                            res = prune_finalized_transactions(self.install_dir, roots)
                        expected_set = {os.fspath(mk_p)}
                        self.assertTrue(mk_p.is_file())
                        self.assertFalse(tx.tx_dir.exists())

                    self.assertEqual(res["pruned_tx_ids"], [])
                    self.assertFalse(res["per_tx"][tx_id]["retired"])
                    self.assertEqual(set(res["per_tx"][tx_id]["remaining_files"]), expected_set)
                    self.assertEqual(set(res["remaining_files"]), expected_set)
                    self.assertTrue(res["errors"])
                    self.assertTrue(res["warnings"])

                    # Unlocked retry + root_dir_warning separation: root rmdir PermissionError stays non-fatal
                    def deny_txroot_rmdir(p: Path):
                        if p.resolve(strict=False) == tx.tx_root.resolve(strict=False):
                            raise PermissionError("Simulated tx_root optional rmdir PermissionError")
                        return orig_rmdir(p)

                    with patch.object(Path, "rmdir", new=deny_txroot_rmdir):
                        retry_res = prune_finalized_transactions(self.install_dir, roots)
                    self.assertEqual(retry_res["pruned_tx_ids"], [tx_id])
                    self.assertTrue(retry_res["per_tx"][tx_id]["retired"])
                    self.assertEqual(retry_res["remaining_files"], [])
                    self.assertEqual(retry_res["errors"], [])
                    self.assertTrue(retry_res["root_dir_warning"])
                    self.assertEqual(find_unresolved_transactions(self.install_dir, roots), [])

    def test_s3_a04_final_b01_to_b03_accounting_case_alias_and_enotdir_parity(self):
        """V300-S2-FINAL-A02..A05: Complete blocked/nested-backup accounting, case-alias fail-closed recovery/prune, and POSIX ENOTDIR parity."""
        import errno
        import disk_investigator.lifecycle.safety as safety_mod

        roots = [self.install_dir, self.skill_dir]

        # ------------------------------------------------------------------
        # 1. FINAL-B01: Corrupt marker + terminal journal + nested backups/root/bak across all callers,
        #    plus markerless nested backup hierarchy & unreadable/unsafe subdir boundary preservation
        # ------------------------------------------------------------------
        for term_phase in ("committed", "rolled_back"):
            with self.subTest(case="FINAL_B01_accounting", phase=term_phase):
                self._clean_sandbox()
                tx_id = f"tx_final_b01_{term_phase}"
                tx, _, bak = self._prepare_terminal_tx_with_phase(tx_id, phase=term_phase, keep_backup=True)
                mk_bad = tx.tx_root / f".tx_retire.{tx_id}.json"
                mk_bad.write_text("{corrupt_json", encoding="utf-8")
                mk_bad_bytes = mk_bad.read_bytes()
                j_bytes = tx.journal_file.read_bytes()
                bak_bytes = bak.read_bytes()

                req_with_mk = {
                    os.fspath(p)
                    for p in (mk_bad, tx.tx_dir, tx.journal_file, tx.backups_dir, bak.parent, bak)
                }

                # Discovery -> 1 blocked entry
                unres = find_unresolved_transactions(self.install_dir, roots)
                self.assertEqual(len(unres), 1)
                self.assertTrue(unres[0][1]["phase"].startswith("corrupt_retire_marker:"))

                # Untargeted + targeted prune -> all 6 required paths in per_tx and aggregate
                for tgt in (None, tx_id):
                    pr = prune_finalized_transactions(self.install_dir, roots, target_tx_id=tgt)
                    self.assertEqual(pr["pruned_tx_ids"], [])
                    self.assertFalse(pr["per_tx"][tx_id]["retired"])
                    self.assertTrue(req_with_mk.issubset(set(pr["per_tx"][tx_id]["remaining_files"])))
                    self.assertTrue(req_with_mk.issubset(set(pr["remaining_files"])))

                # Direct recovery -> all 6 paths in preserved
                ok_rec, errs_rec, pres_rec = recover_interrupted_transaction(tx.tx_dir, self.install_dir, roots)
                self.assertFalse(ok_rec)
                self.assertTrue(errs_rec)
                self.assertTrue(req_with_mk.issubset({x["backup"] for x in pres_rec}))

                # complete_terminal_cleanup -> all 6 paths in remaining_cleanup_files
                loaded = TransactionJournal.load_for_recovery(tx.tx_dir, self.install_dir, roots)
                tc = loaded.complete_terminal_cleanup()
                self.assertFalse(tc["cleanup_complete"])
                self.assertTrue(tc["cleanup_pending"])
                self.assertTrue(req_with_mk.issubset(set(tc["remaining_cleanup_files"])))

                # Remove corrupt marker -> untargeted prune must include backups/ AND nested backups/root/ AND bak
                mk_bad.unlink()
                req_no_mk = {
                    os.fspath(p)
                    for p in (tx.tx_dir, tx.journal_file, tx.backups_dir, bak.parent, bak)
                }
                pr2 = prune_finalized_transactions(self.install_dir, roots)
                self.assertEqual(pr2["pruned_tx_ids"], [])
                self.assertFalse(pr2["per_tx"][tx_id]["retired"])
                self.assertTrue(req_no_mk.issubset(set(pr2["per_tx"][tx_id]["remaining_files"])))
                self.assertTrue(req_no_mk.issubset(set(pr2["remaining_files"])))

                # Verify zero corruption to persisted artifacts
                self.assertEqual(tx.journal_file.read_bytes(), j_bytes)
                self.assertEqual(bak.read_bytes(), bak_bytes)

                # Invalid journal in complete_terminal_cleanup must NEVER dereference external declared paths
                outside_probe = self.install_dir.parent / "outside_sentinel.txt"
                outside_probe.write_bytes(b"OUTSIDE_SENTINEL\n")
                try:
                    loaded.data["items"][0]["bak_rel"] = "../outside_sentinel.txt"
                    tc_bad = loaded.complete_terminal_cleanup()
                    self.assertFalse(tc_bad["cleanup_complete"])
                    self.assertNotIn(os.fspath(outside_probe), tc_bad["remaining_cleanup_files"])
                    self.assertEqual(outside_probe.read_bytes(), b"OUTSIDE_SENTINEL\n")
                finally:
                    if outside_probe.exists():
                        outside_probe.unlink()

        # Boundary preservation: unsafe subdir inside backups/ recorded WITHOUT traversing inside it
        self._clean_sandbox()
        tx_bnd, _, bak_bnd = self._prepare_terminal_tx_with_phase("tx_final_bnd", phase="committed", keep_backup=False)
        reparse_sub = tx_bnd.backups_dir / "root"
        orig_safety_fn = safety_mod.inspect_path_safety

        def _fake_reparse_sub(p: Path):
            if p.resolve(strict=False) == reparse_sub.resolve(strict=False):
                return False, "reparse_point"
            return orig_safety_fn(p)

        with patch.object(safety_mod, "inspect_path_safety", side_effect=_fake_reparse_sub):
            pr_bnd = prune_finalized_transactions(self.install_dir, roots)
        self.assertEqual(pr_bnd["pruned_tx_ids"], [])
        self.assertIn(os.fspath(reparse_sub), pr_bnd["remaining_files"])
        self.assertIn(os.fspath(tx_bnd.backups_dir), pr_bnd["remaining_files"])
        self.assertIn(os.fspath(tx_bnd.journal_file), pr_bnd["remaining_files"])
        self.assertIn(os.fspath(tx_bnd.tx_dir), pr_bnd["remaining_files"])

        # ------------------------------------------------------------------
        # 2. FINAL-B02: Canonical case-alias fail-closed recovery & targeted prune
        # ------------------------------------------------------------------
        self._clean_sandbox()
        tx_root = self.install_dir / "lifecycle" / "transactions"
        cs_enabled = self._enable_case_sensitive_dir(tx_root)
        self.assertTrue(cs_enabled, "Expected case-sensitive FS support (NTFS Win11 or Linux ext4)")

        mk_upper = tx_root / ".tx_retire.Z.json"
        mk_upper.write_text(
            json.dumps({"schema_version": 1, "tx_id": "Z", "terminal_phase": "committed", "journal_sha256": "a" * 64}) + "\n",
            encoding="utf-8",
        )
        mk_upper_bytes = mk_upper.read_bytes()

        # Lowercase aliases MUST NOT return idempotent success or retire upper-case Z
        for alias_target in (tx_root / "z", tx_root / ".tx_retire.z.json"):
            ok_mm, errs_mm, pres_mm = recover_interrupted_transaction(alias_target, self.install_dir, roots)
            self.assertFalse(ok_mm, f"Case-mismatched recovery for {alias_target.name} MUST fail closed")
            self.assertTrue(errs_mm)
            self.assertIn(os.fspath(mk_upper), [x["backup"] for x in pres_mm])
            self.assertEqual(mk_upper.read_bytes(), mk_upper_bytes)

        pr_mm = prune_finalized_transactions(self.install_dir, roots, target_tx_id="z")
        self.assertEqual(pr_mm["pruned_tx_ids"], [])
        self.assertIn("Z", pr_mm["per_tx"])
        self.assertFalse(pr_mm["per_tx"]["Z"]["retired"])
        self.assertIn(os.fspath(mk_upper), pr_mm["remaining_files"])
        self.assertEqual(mk_upper.read_bytes(), mk_upper_bytes)

        # Exact-case recovery retires cleanly when unlocked
        ok_exact, errs_exact, pres_exact = recover_interrupted_transaction(tx_root / ".tx_retire.Z.json", self.install_dir, roots)
        self.assertTrue(ok_exact, errs_exact)
        self.assertEqual(errs_exact, [])
        self.assertEqual(pres_exact, [])
        self.assertFalse(mk_upper.exists())

        # Symlinked/reparse lifecycle ancestor when tx_root is missing must block & record offending ancestor
        self._clean_sandbox()
        with patch.object(safety_mod, "find_reparse_in_chain", return_value=self.install_dir / "lifecycle"):
            ok_lc, errs_lc, pres_lc = recover_interrupted_transaction(tx_root / "missing_tx", self.install_dir, roots)
        self.assertFalse(ok_lc)
        self.assertTrue(errs_lc)
        self.assertEqual([x["backup"] for x in pres_lc], [os.fspath(self.install_dir / "lifecycle")])

        # ------------------------------------------------------------------
        # 3. FINAL-B03: Exclusive reservation FileExistsError on regular file & ENOTDIR control
        # ------------------------------------------------------------------
        self._clean_sandbox()
        self._enable_case_sensitive_dir(tx_root)
        for existing_name, probe_ids in (("z_reg_only", ("z_reg_only", "Z_REG_ONLY")), ("Z_CASE_REG", ("z_case_reg", "Z_CASE_REG"))):
            reg_entry = tx_root / existing_name
            reg_bytes = f"REGULAR_BYTES_{existing_name}\n".encode("utf-8")
            reg_entry.write_bytes(reg_bytes)
            orig_lstat = os.lstat

            def _enotdir_under_reg(p, _orig=orig_lstat, _reg=reg_entry):
                p_obj = Path(os.fspath(p))
                if os.path.normcase(os.fspath(p_obj)) != os.path.normcase(os.fspath(_reg)):
                    try:
                        p_obj.relative_to(_reg)
                    except ValueError:
                        pass
                    else:
                        raise OSError(errno.ENOTDIR, "Not a directory", os.fspath(p_obj))
                return _orig(p)

            with patch.object(os, "lstat", side_effect=_enotdir_under_reg):
                for pid in probe_ids:
                    with self.assertRaises(FileExistsError):
                        TransactionJournal(self.install_dir, tx_id=pid, trusted_roots=roots).initialize()
            self.assertEqual(reg_entry.read_bytes(), reg_bytes)

        # ------------------------------------------------------------------
        # 4. V300-S3-R1-A04: Direct recovery symlink/marker parity, root-deny & ancestor boundary
        # ------------------------------------------------------------------
        self._clean_sandbox()
        tx_root.mkdir(parents=True, exist_ok=True)
        outside_dir = self.install_dir.parent / "s3_r1_outside_target"
        outside_dir.mkdir(parents=True, exist_ok=True)
        outside_sent = outside_dir / "sentinel.txt"
        outside_sent.write_bytes(b"EXTERNAL_SENTINEL_UNTOUCHED\n")
        tx_sym = tx_root / "tx_sym_r1"
        try:
            os.symlink(os.fspath(outside_dir), os.fspath(tx_sym), target_is_directory=True)
        except OSError:
            if sys.platform == "win32":
                subprocess.run(
                    ["cmd", "/c", "mklink", "/J", os.fspath(tx_sym), os.fspath(outside_dir)],
                    check=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
            else:
                raise
        mk_sym = tx_root / ".tx_retire.tx_sym_r1.json"
        mk_sym.write_text(
            json.dumps({"schema_version": 1, "tx_id": "tx_sym_r1", "terminal_phase": "committed", "journal_sha256": "c" * 64}) + "\n",
            encoding="utf-8",
        )
        mk_sym_bytes = mk_sym.read_bytes()
        expected_sym_pair = {os.fspath(tx_sym), os.fspath(mk_sym)}
        try:
            pr_sym = prune_finalized_transactions(self.install_dir, roots, target_tx_id="tx_sym_r1")
            self.assertEqual(pr_sym["pruned_tx_ids"], [])
            self.assertFalse(pr_sym["per_tx"]["tx_sym_r1"]["retired"])
            self.assertEqual(set(pr_sym["remaining_files"]), expected_sym_pair)

            ok_dir_rec, errs_dir_rec, pres_dir_rec = recover_interrupted_transaction(tx_sym, self.install_dir, roots)
            ok_mk_rec, errs_mk_rec, pres_mk_rec = recover_interrupted_transaction(mk_sym, self.install_dir, roots)
            self.assertFalse(ok_dir_rec)
            self.assertFalse(ok_mk_rec)
            self.assertTrue(errs_dir_rec)
            self.assertTrue(errs_mk_rec)
            self.assertEqual({x["backup"] for x in pres_dir_rec}, expected_sym_pair)
            self.assertEqual({x["backup"] for x in pres_mk_rec}, expected_sym_pair)
            self.assertNotIn(os.fspath(outside_sent), {x["backup"] for x in pres_dir_rec})
            self.assertEqual(mk_sym.read_bytes(), mk_sym_bytes)
            self.assertEqual(outside_sent.read_bytes(), b"EXTERNAL_SENTINEL_UNTOUCHED\n")
        finally:
            if os.path.lexists(os.fspath(tx_sym)):
                try:
                    tx_sym.rmdir()
                except OSError:
                    tx_sym.unlink(missing_ok=True)
            shutil.rmtree(outside_dir, ignore_errors=True)

        # Transaction-root iterdir PermissionError preserves exact inaccessible tx_root boundary
        self._clean_sandbox()
        tx_perm_dir = tx_root / "tx_perm_r1"
        tx_perm_dir.mkdir(parents=True, exist_ok=True)
        mk_perm = tx_root / ".tx_retire.tx_perm_r1.json"
        mk_perm.write_text(
            json.dumps({"schema_version": 1, "tx_id": "tx_perm_r1", "terminal_phase": "committed", "journal_sha256": "d" * 64}) + "\n",
            encoding="utf-8",
        )
        mk_perm_bytes = mk_perm.read_bytes()
        orig_iterdir = Path.iterdir

        def _deny_tx_root_iterdir(self_p: Path):
            if os.path.normcase(os.path.abspath(os.fspath(self_p))) == os.path.normcase(os.path.abspath(os.fspath(tx_root))):
                raise PermissionError("root deny")
            return orig_iterdir(self_p)

        with patch.object(Path, "iterdir", new=_deny_tx_root_iterdir):
            pr_perm = prune_finalized_transactions(self.install_dir, roots, target_tx_id="tx_perm_r1")
            ok_perm, errs_perm, pres_perm = recover_interrupted_transaction(tx_perm_dir, self.install_dir, roots)
        self.assertFalse(ok_perm)
        self.assertTrue(errs_perm)
        self.assertEqual(pr_perm["remaining_files"], [os.fspath(tx_root)])
        self.assertEqual([x["backup"] for x in pres_perm], [os.fspath(tx_root)])
        self.assertEqual(mk_perm.read_bytes(), mk_perm_bytes)
        self.assertTrue(tx_perm_dir.is_dir())

        # Out-of-scope target MUST NOT enumerate or populate preservation records; unsupported phase MUST preserve
        out_of_scope = self.install_dir / "outside_target"
        ok_oos, errs_oos, pres_oos = recover_interrupted_transaction(out_of_scope, self.install_dir, roots)
        self.assertFalse(ok_oos)
        self.assertTrue(errs_oos)
        self.assertEqual(pres_oos, [])

        # Unsafe real lifecycle symlink boundary (and post-load TOCTOU failure) reports exact boundary
        self._clean_sandbox()
        self.install_dir.mkdir(parents=True, exist_ok=True)
        lc_ext = self.install_dir.parent / "s3_r1_lc_outside"
        lc_ext.mkdir(parents=True, exist_ok=True)
        lc_dir = self.install_dir / "lifecycle"
        try:
            try:
                os.symlink(os.fspath(lc_ext), os.fspath(lc_dir), target_is_directory=True)
            except OSError:
                if sys.platform == "win32":
                    subprocess.run(
                        ["cmd", "/c", "mklink", "/J", os.fspath(lc_dir), os.fspath(lc_ext)],
                        check=True,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                    )
                else:
                    raise
            pr_lc_real = prune_finalized_transactions(self.install_dir, roots)
            ok_lc_real, errs_lc_real, pres_lc_real = recover_interrupted_transaction(
                tx_root / "tx_under_sym_lc", self.install_dir, roots
            )
            self.assertFalse(ok_lc_real)
            self.assertTrue(errs_lc_real)
            self.assertEqual(pr_lc_real["remaining_files"], [os.fspath(lc_dir)])
            self.assertEqual([x["backup"] for x in pres_lc_real], [os.fspath(lc_dir)])
        finally:
            if os.path.lexists(os.fspath(lc_dir)):
                try:
                    lc_dir.rmdir()
                except OSError:
                    lc_dir.unlink(missing_ok=True)
            shutil.rmtree(lc_ext, ignore_errors=True)

        # In-scope post-classification / unsupported-phase recovery still preserves existing artifacts
        self._clean_sandbox()
        tx_unsup = TransactionJournal(self.install_dir, tx_id="tx_unsup_r1", trusted_roots=roots)
        tx_unsup.initialize()
        with patch.object(TransactionJournal, "load_for_recovery", side_effect=RuntimeError("Injected post-classify failure")):
            ok_pce, errs_pce, pres_pce = recover_interrupted_transaction(tx_unsup.tx_dir, self.install_dir, roots)
        self.assertFalse(ok_pce)
        self.assertTrue(errs_pce)
        self.assertTrue({os.fspath(tx_unsup.tx_dir), os.fspath(tx_unsup.journal_file)}.issubset({x["backup"] for x in pres_pce}))


if __name__ == "__main__":
    unittest.main()
