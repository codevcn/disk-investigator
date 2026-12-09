"""
Tests for W08 (Portable Multi-Agent Skill package & User-Preserving Lifecycle Sync).
"""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import installer
from disk_investigator import __version__ as PKG_VERSION
from disk_investigator.lifecycle import UninstallEngine, common as lifecycle_common, load_manifest


class TestV26PortableSkillLifecycle(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.repo_root = Path(__file__).resolve().parents[2]
        self.skill_src = self.repo_root / "skills" / "disk-investigator"

    def tearDown(self):
        self.tmp.cleanup()

    def test_portable_skill_package_structure_and_guardrails(self):
        canonical_md = (self.skill_src / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("disk-investigator.exe", canonical_md)
        self.assertIn("Python 3.12+ (only when running from source)", canonical_md)
        self.assertIn("execute-plan", canonical_md)
        self.assertIn("NEVER** attempt to click, drive, dismiss, spoof, or automate", canonical_md)
        self.assertIn("INVESTIGATION_ONLY", canonical_md)

        openai_yaml = (self.skill_src / "agents" / "openai.yaml").read_text(encoding="utf-8")
        self.assertIn("allow_implicit_invocation: false", openai_yaml)

        claude_md = (self.skill_src / "adapters" / "claude-code" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("disable-model-invocation: true", claude_md)

        for rel in lifecycle_common.SKILL_BUNDLE_REL_FILES:
            p = self.skill_src / Path(rel)
            self.assertTrue(p.is_file(), f"Missing portable skill asset: {p}")

    def test_installer_and_uninstaller_preserve_user_edited_skill_assets(self):
        payload_dir = self.root / "payload"
        payload_dir.mkdir(parents=True)
        (payload_dir / "disk-investigator.exe").write_bytes(b"FAKE_EXE_PAYLOAD_V300")
        shutil.copy2(self.repo_root / "README.md", payload_dir / "README.md")
        shutil.copytree(self.skill_src, payload_dir / "skills" / "disk-investigator")
        shutil.copy2(self.skill_src / "SKILL.md", payload_dir / "SKILL.md")

        install_dir = self.root / "install" / "DiskInvestigator"
        bin_dir = install_dir / "bin"
        skill_dir = self.root / "userprofile" / ".gemini" / "config" / "skills" / "disk-investigator"
        skill_ref_dir = skill_dir / "references"

        def fake_get_res(name: str) -> Path:
            cand = payload_dir / name
            return cand

        # Pre-create user-modified file in references/safety-policy.md before install
        (skill_dir / "references").mkdir(parents=True, exist_ok=True)
        custom_policy = skill_dir / "references" / "safety-policy.md"
        custom_policy.write_text("# My local team override", encoding="utf-8")

        with (
            patch("installer.get_target_directories", return_value=(install_dir, bin_dir, skill_dir, skill_ref_dir)),
            patch("installer.get_resource_path", side_effect=fake_get_res),
            patch("installer.add_bin_to_user_path", return_value=(True, True)),
            patch("installer.run_smoke_test", return_value=True),
            patch("installer.get_installer_version", return_value="3.0.0"),
        ):
            ok = installer.install()
        self.assertTrue(ok)

        # User modification was backed up cleanly, and all tracked assets deployed
        backups = list((skill_dir / "references").glob("safety-policy.md.user-backup-*"))
        self.assertTrue(backups, "Expected user-backup for modified safety-policy.md")
        manifest = load_manifest(install_dir)
        self.assertIsNotNone(manifest)
        self.assertIn("installed_skill_assets", manifest)
        for rel in lifecycle_common.SKILL_BUNDLE_REL_FILES:
            self.assertIn(rel, manifest["installed_skill_assets"])
            self.assertTrue((skill_dir / Path(rel)).is_file())

        # Modify one deployed tracked asset (workflow.md) and add a custom user note before uninstall
        (skill_dir / "references" / "workflow.md").write_text("# User customized workflow", encoding="utf-8")
        custom_user_note = skill_dir / "my-notes.md"
        custom_user_note.write_text("personal notes", encoding="utf-8")

        with (
            patch(
                "disk_investigator.lifecycle.uninstall_core.remove_bin_from_user_path",
                return_value=True,
            ),
            patch(
                "disk_investigator.lifecycle.uninstall_core.check_process_state",
                return_value=lifecycle_common.ProcessState.NOT_RUNNING,
            ),
        ):
            res = UninstallEngine.execute(
                purge_data=False,
                silent=True,
                install_dir_override=install_dir,
                bin_dir_override=bin_dir,
                skill_dir_override=skill_dir,
            )

        self.assertEqual(res.status.name, "SUCCESS")
        # Modified workflow.md, user custom note, and backups MUST survive uninstall!
        self.assertTrue((skill_dir / "references" / "workflow.md").exists())
        self.assertTrue(custom_user_note.exists())
        self.assertTrue(backups[0].exists())
        # Unmodified tracked assets MUST be removed!
        self.assertFalse((skill_dir / "agents" / "openai.yaml").exists())
        self.assertFalse((skill_dir / "adapters" / "claude-code" / "SKILL.md").exists())
        self.assertFalse((skill_dir / "references" / "cli-contract.md").exists())

    def test_v26_version_consistency_across_package_and_docs(self):
        self.assertEqual(PKG_VERSION, "3.0.0")
        self.assertEqual(lifecycle_common.APP_DISPLAY_NAME, "Disk Investigator")
        self.assertEqual(lifecycle_common.GITHUB_REPO, "codevcn/disk-investigator")
        self.assertFalse((self.repo_root / "skills" / "disk-cleanup").exists())

        skill_md = (self.skill_src / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn(f'version: "{PKG_VERSION}"', skill_md)

        changelog = (self.repo_root / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn(f"## [{PKG_VERSION}]", changelog)

        readme = (self.repo_root / "README.md").read_text(encoding="utf-8")
        self.assertIn(f"version-{PKG_VERSION}", readme)

        proj_state = (self.repo_root / "PROJECT_STATE.md").read_text(encoding="utf-8")
        self.assertIn(PKG_VERSION, proj_state)

        for doc_rel in (
            "SECURITY.md",
            "docs/technical-debt.md",
            "docs/security/threat-model.md",
            "docs/security/approval-protocol.md",
            "docs/security/filesystem-safety.md",
            "docs/rules/rule-authoring-guide.md",
            "docs/compatibility/agent-support.md",
        ):
            self.assertTrue((self.repo_root / doc_rel).is_file(), f"Missing doc: {doc_rel}")

    def test_multi_agent_skill_sync_conditional_preserve_rollback_and_uninstall(self):
        """
        Issue 1A: installer syncs Antigravity always, and conditionally syncs Codex CLI
        (.codex/skills/disk-investigator) and Claude Code (.claude/skills/disk-investigator)
        only when their host config directories exist, with standalone Claude links, backup
        preservation, rollback, and fail-closed uninstall.
        """
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            install_dir = root / "LocalAppData" / "DiskInvestigator"
            bin_dir = install_dir / "bin"
            user_home = root / "UserProfile"
            skill_dir = user_home / ".gemini" / "config" / "skills" / "disk-investigator"
            skill_ref_dir = skill_dir / "references"

            payload = root / "payload"
            payload.mkdir(parents=True, exist_ok=True)
            mock_exe = payload / "disk-investigator.exe"
            mock_exe.write_bytes(b"MOCK_EXE_V3")
            bundle_dst = payload / "skills" / "disk-investigator"
            shutil.copytree(self.skill_src, bundle_dst)
            shutil.copy2(self.skill_src / "SKILL.md", payload / "SKILL.md")
            shutil.copy2(self.repo_root / "README.md", payload / "README.md")

            def fake_resource(name: str) -> Path:
                return payload / Path(name)

            # Case 1: .codex and .claude absent -> only Antigravity is deployed
            with (
                patch("installer.get_resource_path", side_effect=fake_resource),
                patch("installer.get_target_directories", return_value=(install_dir, bin_dir, skill_dir, skill_ref_dir)),
                patch("installer.add_bin_to_user_path", return_value=(True, True)),
                patch("installer.run_smoke_test", return_value=True),
                patch("installer.check_process_states", return_value={k: lifecycle_common.ProcessState.NOT_RUNNING for k in lifecycle_common.PROCESS_GUARD_EXE_NAMES}),
            ):
                self.assertTrue(installer.install(silent=True))

            self.assertTrue((skill_dir / "SKILL.md").is_file())
            self.assertFalse((user_home / ".codex").exists())
            self.assertFalse((user_home / ".claude").exists())
            mf1 = json.loads((install_dir / "install_manifest.json").read_text(encoding="utf-8"))
            self.assertNotIn("secondary_skills", mf1)

            # Case 2: .codex and .claude exist -> conditional auto-sync + standalone Claude SKILL.md
            codex_home = user_home / ".codex"
            claude_home = user_home / ".claude"
            codex_home.mkdir(parents=True, exist_ok=True)
            claude_home.mkdir(parents=True, exist_ok=True)
            # Keep an unrelated custom skill file to verify isolation
            (codex_home / "config.toml").write_text("model = 'gpt-5'\n", encoding="utf-8")

            with (
                patch("installer.get_resource_path", side_effect=fake_resource),
                patch("installer.get_target_directories", return_value=(install_dir, bin_dir, skill_dir, skill_ref_dir)),
                patch("installer.add_bin_to_user_path", return_value=(True, False)),
                patch("installer.run_smoke_test", return_value=True),
                patch("installer.check_process_states", return_value={k: lifecycle_common.ProcessState.NOT_RUNNING for k in lifecycle_common.PROCESS_GUARD_EXE_NAMES}),
            ):
                self.assertTrue(installer.install(silent=True))

            codex_skill = codex_home / "skills" / "disk-investigator"
            claude_skill = claude_home / "skills" / "disk-investigator"
            self.assertTrue((codex_skill / "SKILL.md").is_file())
            self.assertTrue((codex_skill / "agents" / "openai.yaml").is_file())
            self.assertTrue((codex_skill / "references" / "cli-contract.md").is_file())
            self.assertTrue((claude_skill / "SKILL.md").is_file())
            self.assertTrue((claude_skill / "references" / "cli-contract.md").is_file())
            claude_text = (claude_skill / "SKILL.md").read_text(encoding="utf-8")
            self.assertIn("disable-model-invocation: true", claude_text)
            self.assertIn("references/cli-contract.md", claude_text)
            self.assertNotIn("../../references/", claude_text)

            mf2 = json.loads((install_dir / "install_manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(set(mf2["secondary_skills"].keys()), {"codex", "claude_code"})

            # Case 3: User customizes Codex SKILL.md -> rollback on smoke failure restores customization
            (codex_skill / "SKILL.md").write_text("# My custom Codex instructions", encoding="utf-8")
            with (
                patch("installer.get_resource_path", side_effect=fake_resource),
                patch("installer.get_target_directories", return_value=(install_dir, bin_dir, skill_dir, skill_ref_dir)),
                patch("installer.add_bin_to_user_path", return_value=(True, False)),
                patch("installer.run_smoke_test", return_value=False),
                patch("installer.check_process_states", return_value={k: lifecycle_common.ProcessState.NOT_RUNNING for k in lifecycle_common.PROCESS_GUARD_EXE_NAMES}),
            ):
                self.assertFalse(installer.install(silent=True))
            self.assertEqual(
                (codex_skill / "SKILL.md").read_text(encoding="utf-8"),
                "# My custom Codex instructions",
            )

            # Case 4: Upgrade succeeds -> preserves user backup; Uninstall preserves modified Codex & deletes unmodified Claude
            with (
                patch("installer.get_resource_path", side_effect=fake_resource),
                patch("installer.get_target_directories", return_value=(install_dir, bin_dir, skill_dir, skill_ref_dir)),
                patch("installer.add_bin_to_user_path", return_value=(True, False)),
                patch("installer.run_smoke_test", return_value=True),
                patch("installer.check_process_states", return_value={k: lifecycle_common.ProcessState.NOT_RUNNING for k in lifecycle_common.PROCESS_GUARD_EXE_NAMES}),
            ):
                self.assertTrue(installer.install(silent=True))

            codex_backups = list(codex_skill.glob("SKILL.md.user-backup-*"))
            self.assertGreaterEqual(len(codex_backups), 1)
            self.assertTrue(
                all(bk.read_text(encoding="utf-8") == "# My custom Codex instructions" for bk in codex_backups)
            )

            # Modify Claude references/workflow.md before uninstall -> must be preserved; unmodified SKILL.md removed
            (claude_skill / "references" / "workflow.md").write_text("# Modified workflow", encoding="utf-8")
            with (
                patch("disk_investigator.lifecycle.uninstall_core.remove_bin_from_user_path", return_value=True),
                patch("disk_investigator.lifecycle.uninstall_core.check_process_states", return_value={k: lifecycle_common.ProcessState.NOT_RUNNING for k in lifecycle_common.PROCESS_GUARD_EXE_NAMES}),
                patch("disk_investigator.lifecycle.uninstall_core.check_process_state", return_value=lifecycle_common.ProcessState.NOT_RUNNING),
            ):
                res = UninstallEngine.execute(
                    purge_data=False,
                    silent=True,
                    install_dir_override=install_dir,
                    bin_dir_override=bin_dir,
                    skill_dir_override=skill_dir,
                )
            self.assertEqual(res.status.name, "SUCCESS")
            self.assertFalse((codex_skill / "SKILL.md").exists())
            self.assertTrue(codex_backups[0].exists())
            self.assertTrue((codex_home / "config.toml").exists())
            self.assertFalse((claude_skill / "SKILL.md").exists())
            self.assertTrue((claude_skill / "references" / "workflow.md").exists())


if __name__ == "__main__":
    unittest.main()
