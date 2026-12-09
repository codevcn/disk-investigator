"""
disk_investigator.tests.test_packaged_e2e
Packaged End-to-End Self-Update and Atomic Rollback Verification.
Covers true multi-process lifecycle handoff against local HTTP release fixture.
"""

from __future__ import annotations

import hashlib
import http.server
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

from disk_investigator import __version__ as CURRENT_VERSION

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
SETUP_EXE = ROOT_DIR / "disk-investigator-setup.exe"
UNINSTALL_EXE = ROOT_DIR / "disk-investigator-uninstall.exe"
CLI_DIR = ROOT_DIR / "disk-investigator"
CLI_EXE = CLI_DIR / "disk-investigator.exe"


class MockReleaseHandler(http.server.BaseHTTPRequestHandler):
    """Hermetic local HTTP handler simulating GitHub Releases API and asset CDN."""
    server_ref: MockReleaseServer

    def log_message(self, format, *args):
        # Suppress standard logging to keep test output clean
        pass

    def do_GET(self):
        if self.path == "/repos/codevcn/disk-investigator/releases/latest":
            data = {
                "tag_name": f"v{self.server_ref.target_version}",
                "name": f"v{self.server_ref.target_version}",
                "html_url": f"http://127.0.0.1:{self.server_ref.port}/releases/tag/v{self.server_ref.target_version}",
                "published_at": "2026-11-05T00:00:00Z",
                "assets": [
                    {
                        "name": "disk-investigator-setup.exe",
                        "browser_download_url": f"http://127.0.0.1:{self.server_ref.port}/downloads/disk-investigator-setup.exe",
                        "size": len(self.server_ref.setup_bytes),
                        "content_type": "application/octet-stream",
                    },
                    {
                        "name": "SHA256SUMS.txt",
                        "browser_download_url": f"http://127.0.0.1:{self.server_ref.port}/downloads/SHA256SUMS.txt",
                        "size": len(self.server_ref.manifest_bytes),
                        "content_type": "text/plain",
                    },
                ],
            }
            body = json.dumps(data, indent=2).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        elif self.path == "/downloads/disk-investigator-setup.exe":
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(self.server_ref.setup_bytes)))
            self.end_headers()
            self.wfile.write(self.server_ref.setup_bytes)

        elif self.path == "/downloads/SHA256SUMS.txt":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(self.server_ref.manifest_bytes)))
            self.end_headers()
            self.wfile.write(self.server_ref.manifest_bytes)

        else:
            self.send_response(404)
            self.end_headers()


class MockReleaseServer:
    def __init__(self, target_version: str, setup_bytes: bytes):
        self.target_version = target_version
        self.setup_bytes = setup_bytes
        self.sha256 = hashlib.sha256(setup_bytes).hexdigest()
        self.manifest_bytes = f"{self.sha256}  disk-investigator-setup.exe\n".encode("utf-8")
        self.port = 0
        self.server: Optional[http.server.ThreadingHTTPServer] = None
        self.thread: Optional[threading.Thread] = None

    def start(self):
        handler_cls = type("HandlerWithRef", (MockReleaseHandler,), {"server_ref": self})
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def stop(self):
        if self.server:
            self.server.shutdown()
            self.server.server_close()
            self.server = None


class TestPackagedSelfUpdateE2E(unittest.TestCase):
    def setUp(self):
        # Avoid placing simulated UserProfile inside C:\Windows\Temp (protected OS root in ArtifactPolicyEngine)
        temp_base: str | None = None
        default_tmp = Path(tempfile.gettempdir()).resolve()
        win_dir = Path(os.environ.get("WINDIR", r"C:\Windows")).resolve()
        try:
            default_tmp.relative_to(win_dir)
            in_windir = True
        except ValueError:
            in_windir = False
        if in_windir:
            user_local_tmp = Path(os.environ.get("USERPROFILE") or Path.home()) / "AppData" / "Local" / "Temp"
            if user_local_tmp.is_dir():
                temp_base = str(user_local_tmp)
        self.temp_dir = tempfile.TemporaryDirectory(dir=temp_base)
        self.isolated_root = Path(self.temp_dir.name)
        self.localappdata = self.isolated_root / "LocalAppData"
        self.userprofile = self.isolated_root / "UserProfile"
        self.install_dir = self.localappdata / "DiskInvestigator"
        self.bin_dir = self.install_dir / "bin"
        self.skill_dir = self.userprofile / ".gemini" / "config" / "skills" / "disk-investigator"

        self.bin_dir.mkdir(parents=True, exist_ok=True)
        self.skill_dir.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _read_user_path() -> str | None:
        if sys.platform != "win32":
            return None
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Environment", 0, winreg.KEY_READ) as key:
                val, _ = winreg.QueryValueEx(key, "Path")
                return str(val)
        except FileNotFoundError:
            return ""
        except Exception:
            return None

    def tearDown(self):
        # Defense-in-depth: clean isolated bin_dir from HKCU\Environment\Path if ever leaked
        if sys.platform == "win32":
            try:
                user_path = self._read_user_path() or ""
                bin_norm = str(self.bin_dir.resolve()).lower().rstrip("\\")
                if any(p.strip().lower().rstrip("\\") == bin_norm for p in user_path.split(";") if p.strip()):
                    from disk_investigator.lifecycle.common import remove_bin_from_user_path
                    old_skip = os.environ.pop("DISK_INVESTIGATOR_SKIP_PATH_UPDATE", None)
                    try:
                        remove_bin_from_user_path(self.bin_dir)
                    finally:
                        if old_skip is not None:
                            os.environ["DISK_INVESTIGATOR_SKIP_PATH_UPDATE"] = old_skip
            except Exception:
                pass

        # Give Windows kernel grace period to release process handles on downloaded binaries
        time.sleep(1.5)
        try:
            self.temp_dir.cleanup()
        except Exception:
            time.sleep(2.0)
            try:
                self.temp_dir.cleanup()
            except Exception:
                pass

    @unittest.skipUnless(SETUP_EXE.exists() and CLI_EXE.exists(), "Requires compiled disk-investigator-setup.exe and disk-investigator.exe in workspace root")
    def test_packaged_self_update_success_e2e(self):
        """
        UPDATE-FINAL-23 / Gate 29: True Packaged E2E Self-Update.
        Legacy installed v2.6.0 (disk_investigator.exe + disk-cleanup skill + user backup) ->
        packaged CLI_EXE 'update --yes' -> downloads real packaged setup from local HTTP server ->
        verifies SHA256 -> verifies setup version -> spawns installer with --wait-for-pid ->
        transactional migration -> verifies disk-investigator.exe, cleanup of legacy exe &
        unmodified legacy skill files, and strict preservation of user backups.
        """
        target_version = CURRENT_VERSION

        # 1. Simulate existing installed state of legacy v2.6.0
        legacy_bin = self.bin_dir / "disk_investigator.exe"
        legacy_bin.write_bytes(b"OLD_PACKAGED_BINARY_V260")
        target_bin = self.bin_dir / "disk-investigator.exe"

        legacy_skill_dir = self.userprofile / ".gemini" / "config" / "skills" / "disk-cleanup"
        legacy_skill_dir.mkdir(parents=True, exist_ok=True)
        legacy_skill = legacy_skill_dir / "SKILL.md"
        legacy_skill.write_text("# Legacy Skill v2.6.0", encoding="utf-8")
        legacy_backup = legacy_skill_dir / "SKILL.md.user-backup-20261206_000649"
        legacy_backup.write_text("# Preserved user backup", encoding="utf-8")

        target_skill = self.skill_dir / "SKILL.md"

        target_manifest = self.install_dir / "install_manifest.json"
        manifest_data = {
            "app_name": "DiskInvestigator",
            "version": "2.6.0",
            "installed_at": "2026-12-06T00:00:00Z",
            "bin_file": str(legacy_bin),
            "bin_sha256": hashlib.sha256(legacy_bin.read_bytes()).hexdigest(),
            "skill_file": str(legacy_skill),
            "skill_sha256": hashlib.sha256(legacy_skill.read_bytes()).hexdigest(),
        }
        target_manifest.write_text(json.dumps(manifest_data, indent=2), encoding="utf-8")

        # 2. Start local HTTP release fixture serving the real compiled setup binary
        setup_bytes = SETUP_EXE.read_bytes()
        server = MockReleaseServer(target_version=target_version, setup_bytes=setup_bytes)
        server.start()

        try:
            user_path_before = self._read_user_path()

            # 3. Execute packaged 'disk-investigator.exe update --yes' in isolated environment simulating v2.6.0
            env = os.environ.copy()
            env["LOCALAPPDATA"] = str(self.localappdata)
            env["USERPROFILE"] = str(self.userprofile)
            env["DISK_INVESTIGATOR_API_BASE_URL"] = f"http://127.0.0.1:{server.port}"
            env["DISK_INVESTIGATOR_CURRENT_VERSION_OVERRIDE"] = "2.6.0"
            env["DISK_INVESTIGATOR_NO_UPDATE_CHECK"] = "1"
            env["DISK_INVESTIGATOR_SKIP_PATH_UPDATE"] = "1"

            cmd = [str(CLI_EXE), "update", "--yes"]
            proc = subprocess.run(
                cmd,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, f"Update command failed: {proc.stderr}\n{proc.stdout}")
            self.assertIn('"state": "handoff_started"', proc.stdout.lower())

            # 4. Wait for detached installer to complete transactional replacement
            receipt_file = self.localappdata / "DiskInvestigator" / "updates" / "last_update_result.json"
            deadline = time.time() + 90.0
            receipt = None
            while time.time() < deadline:
                if receipt_file.exists():
                    try:
                        data = json.loads(receipt_file.read_text(encoding="utf-8"))
                        if data.get("status") in ("success", "failed"):
                            receipt = data
                            break
                    except Exception:
                        pass
                time.sleep(0.5)

            self.assertIsNotNone(receipt, "Installer did not write update receipt within 90s")
            self.assertEqual(receipt["status"], "success", f"Installer reported failure: {receipt}")
            self.assertEqual(receipt["from_version"], "2.6.0")
            self.assertEqual(receipt["to_version"], target_version)

            # 5. Verify installed files, manifest, lock cleanup, and legacy migration
            updated_manifest = json.loads(target_manifest.read_text(encoding="utf-8"))
            self.assertEqual(updated_manifest["version"], target_version)
            self.assertEqual(updated_manifest["bin_file"], str(target_bin))
            self.assertEqual(updated_manifest["bin_packaging_mode"], "onedir")
            self.assertIsInstance(updated_manifest.get("bin_runtime_files"), dict)
            self.assertGreater(len(updated_manifest["bin_runtime_files"]), 0)
            self.assertTrue((self.bin_dir / "_internal").is_dir())
            self.assertEqual(updated_manifest["skill_file"], str(target_skill))
            self.assertTrue(target_skill.exists())
            self.assertFalse(legacy_bin.exists(), "Legacy disk_investigator.exe must be removed after commit")
            self.assertFalse(legacy_skill.exists(), "Unmodified legacy disk-cleanup SKILL.md must be cleaned")
            self.assertTrue(legacy_backup.exists(), "User backup in disk-cleanup MUST be preserved")

            lock_file = self.localappdata / "DiskInvestigator" / "updates" / "update.lock"
            self.assertFalse(lock_file.exists(), "update.lock must be deleted after installer finishes")

            # 6. Verify newly installed --onedir binary executable runs and reports new version
            self.assertTrue(target_bin.exists())
            self.assertEqual(hashlib.sha256(target_bin.read_bytes()).hexdigest(), hashlib.sha256(CLI_EXE.read_bytes()).hexdigest())
            ver_proc = subprocess.run(
                [str(target_bin), "--version"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
            )
            self.assertEqual(ver_proc.returncode, 0)
            self.assertIn(target_version, ver_proc.stdout)
            doc_proc = subprocess.run(
                [str(target_bin), "doctor"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
            )
            self.assertEqual(doc_proc.returncode, 0)
            self.assertIn("RESTRICTED_PREVIEW", doc_proc.stdout)

            # 7. Verify host HKCU\Environment\Path was never mutated by isolated E2E test
            self.assertEqual(
                self._read_user_path(),
                user_path_before,
                "Isolated E2E test must not mutate host HKCU User PATH",
            )

        finally:
            server.stop()

    @unittest.skipUnless(SETUP_EXE.exists() and CLI_EXE.exists(), "Requires compiled disk-investigator-setup.exe and disk-investigator.exe in workspace root")
    def test_packaged_self_update_rollback_on_failure_e2e(self):
        """
        UPDATE-FINAL-23 / Gate 30: True Packaged Rollback E2E.
        When installer encounters an induced failure (e.g. failing target write or permission),
        it must cleanly abort, execute transactional rollback, preserve prior version v2.3.2,
        write receipt with status='failed' and rollback_attempted=True, and release update.lock.
        """
        target_version = CURRENT_VERSION

        # 1. Existing installed state of v2.3.2
        target_bin = self.bin_dir / "disk-investigator.exe"
        target_bin.write_bytes(b"ORIGINAL_WORKING_V232_BINARY")

        target_skill = self.skill_dir / "SKILL.md"
        target_skill.write_text("# Original Working Skill v2.3.2", encoding="utf-8")

        target_manifest = self.install_dir / "install_manifest.json"
        manifest_data = {
            "app_name": "Disk Investigator",
            "version": "2.3.2",
            "bin_file": str(target_bin),
            "skill_file": str(target_skill),
        }
        target_manifest.write_text(json.dumps(manifest_data, indent=2), encoding="utf-8")

        # 2. Lock target binary by opening in exclusive mode to induce installer failure
        # When installer attempts to replace locked target_bin, it fails and triggers rollback!
        locked_handle = open(str(target_bin), "r+b")

        # 3. Serve real setup binary
        setup_bytes = SETUP_EXE.read_bytes()
        server = MockReleaseServer(target_version=target_version, setup_bytes=setup_bytes)
        server.start()

        try:
            user_path_before = self._read_user_path()

            env = os.environ.copy()
            env["LOCALAPPDATA"] = str(self.localappdata)
            env["USERPROFILE"] = str(self.userprofile)
            env["DISK_INVESTIGATOR_API_BASE_URL"] = f"http://127.0.0.1:{server.port}"
            env["DISK_INVESTIGATOR_CURRENT_VERSION_OVERRIDE"] = "2.3.2"
            env["DISK_INVESTIGATOR_NO_UPDATE_CHECK"] = "1"
            env["DISK_INVESTIGATOR_SKIP_PATH_UPDATE"] = "1"

            cmd = [str(CLI_EXE), "update", "--yes"]
            proc = subprocess.run(
                cmd,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
            )

            # 4. Wait for installer receipt
            receipt_file = self.localappdata / "DiskInvestigator" / "updates" / "last_update_result.json"
            deadline = time.time() + 90.0
            receipt = None
            while time.time() < deadline:
                if receipt_file.exists():
                    try:
                        data = json.loads(receipt_file.read_text(encoding="utf-8"))
                        if data.get("status") in ("success", "failed"):
                            receipt = data
                            break
                    except Exception:
                        pass
                time.sleep(0.5)

            # Close lock handle so we can inspect file
            locked_handle.close()

            self.assertIsNotNone(receipt, "Installer did not write receipt on failure")
            self.assertEqual(receipt["status"], "failed", f"Expected failed receipt, got: {receipt}")
            self.assertTrue(receipt["rollback_attempted"] or receipt.get("error_message"))

            # 5. Verify rollback preserved original version 2.3.2
            preserved_manifest = json.loads(target_manifest.read_text(encoding="utf-8"))
            self.assertEqual(preserved_manifest["version"], "2.3.2")
            self.assertEqual(target_bin.read_bytes(), b"ORIGINAL_WORKING_V232_BINARY")
            self.assertFalse((self.bin_dir / "_internal").exists(), "Rollback of --onefile upgrade must leave zero _internal residue")

            # 6. Verify update.lock was released by installer finally block
            lock_file = self.localappdata / "DiskInvestigator" / "updates" / "update.lock"
            self.assertFalse(lock_file.exists(), "update.lock must be released on failure")

            # 7. Verify host HKCU\Environment\Path was never mutated
            self.assertEqual(
                self._read_user_path(),
                user_path_before,
                "Isolated rollback E2E test must not mutate host HKCU User PATH",
            )

        finally:
            try:
                locked_handle.close()
            except Exception:
                pass
            server.stop()

    @staticmethod
    def _python_stripped_path(orig_path: str) -> str:
        """Removes host Python directories from PATH to test standalone EXE isolation."""
        py_dirs = {
            str(Path(sys.executable).resolve().parent).lower(),
            str(Path(sys.prefix).resolve()).lower(),
            str(Path(sys.exec_prefix).resolve()).lower(),
        }
        kept = []
        for entry in orig_path.split(os.pathsep):
            cleaned = entry.strip().strip('"')
            if not cleaned:
                continue
            low = cleaned.lower().rstrip("\\/")
            if any(low == pd or low.startswith(pd + "\\") for pd in py_dirs):
                continue
            kept.append(cleaned)
        return os.pathsep.join(kept)

    @unittest.skipUnless(
        CLI_EXE.exists() and SETUP_EXE.exists() and UNINSTALL_EXE.exists(),
        "Requires all 3 compiled EXEs in workspace root",
    )
    def test_packaged_exes_clean_path_bundled_rules_and_tkinter_wm_close(self):
        """
        W10 / C31 Level A: Executes all 3 compiled EXEs from an external temp working
        directory with host Python directories stripped from PATH, verifies bundled rules
        (Firefox cleanable vs Gradle/places.sqlite protected), Schema v3 plan generation,
        and verifies compiled Tkinter approval GUI rejects piped stdin + WM_CLOSE.
        """
        import ctypes
        from ctypes import wintypes
        from disk_investigator.cleanup.approval_gui import DIALOG_TITLE

        ext_cwd = self.isolated_root / "external_cwd"
        ext_cwd.mkdir(parents=True, exist_ok=True)
        local_app = self.userprofile / "AppData" / "Local"
        roaming_app = self.userprofile / "AppData" / "Roaming"
        temp_app = local_app / "Temp"
        prog_data = self.isolated_root / "ProgramData"
        prog_files = self.isolated_root / "ProgramFiles"
        for d in (local_app, roaming_app, temp_app, prog_data, prog_files):
            d.mkdir(parents=True, exist_ok=True)

        # Synthetic Firefox cache (cleanable) vs places.sqlite (BLOCK) & Gradle cache (INVESTIGATION_ONLY)
        ff_cache = local_app / "Mozilla" / "Firefox" / "Profiles" / "e2e.default" / "cache2"
        ff_cache.mkdir(parents=True, exist_ok=True)
        (ff_cache / "entry.bin").write_bytes(b"CACHE" * 256)
        # Stale temp file (> 72h old, zero process_guard) for deterministic restricted recycle check
        stale_tmp = temp_app / "e2e_stale_preview.log"
        stale_tmp.write_bytes(b"STALE_TEMP" * 128)
        old_ts = time.time() - (72 * 3600)
        os.utime(stale_tmp, (old_ts, old_ts))
        ff_places = roaming_app / "Mozilla" / "Firefox" / "Profiles" / "e2e.default" / "places.sqlite"
        ff_places.parent.mkdir(parents=True, exist_ok=True)
        ff_places.write_bytes(b"SQLITE_HISTORY" * 64)
        gradle_cache = self.userprofile / ".gradle" / "caches" / "modules-2"
        gradle_cache.mkdir(parents=True, exist_ok=True)
        (gradle_cache / "dep.jar").write_bytes(b"JAR" * 256)

        env = os.environ.copy()
        env["PATH"] = self._python_stripped_path(env.get("PATH", ""))
        env["USERPROFILE"] = str(self.userprofile)
        env["LOCALAPPDATA"] = str(local_app)
        env["APPDATA"] = str(roaming_app)
        env["PROGRAMDATA"] = str(prog_data)
        env["PROGRAMFILES"] = str(prog_files)
        env["TEMP"] = str(temp_app)
        env["TMP"] = str(temp_app)
        env["DISK_INVESTIGATOR_NO_UPDATE_CHECK"] = "1"
        env["DISK_INVESTIGATOR_SKIP_PATH_UPDATE"] = "1"

        # 1. All 3 EXEs --version / --help checks under clean CWD & Python-free PATH
        for exe, expect in (
            (CLI_EXE, CURRENT_VERSION),
            (SETUP_EXE, CURRENT_VERSION),
            (UNINSTALL_EXE, CURRENT_VERSION),
        ):
            p_ver = subprocess.run(
                [str(exe), "--version"],
                cwd=str(ext_cwd),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
            )
            self.assertEqual(p_ver.returncode, 0, f"{exe.name} --version failed: {p_ver.stderr}")
            self.assertIn(expect, p_ver.stdout + p_ver.stderr)

        p_doc = subprocess.run(
            [str(CLI_EXE), "doctor"],
            cwd=str(ext_cwd),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
        self.assertEqual(p_doc.returncode, 0, f"doctor failed: {p_doc.stderr}")
        doc_payload = json.loads(p_doc.stdout).get("doctor", {})
        self.assertEqual(doc_payload.get("restricted_preview", {}).get("mode"), "RESTRICTED_PREVIEW")
        self.assertFalse(doc_payload.get("restricted_preview", {}).get("destructive_recycle_enabled", True))

        # 2. Bundled declarative rules discovery & investigation inside packaged EXE
        p_inv = subprocess.run(
            [str(CLI_EXE), "--compact", "investigate", str(self.userprofile)],
            cwd=str(ext_cwd),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
        )
        self.assertEqual(p_inv.returncode, 0, f"investigate failed: {p_inv.stderr}")
        inv_payload = json.loads(p_inv.stdout).get("investigation", {})
        caps_det = inv_payload.get("capabilities_detected", [])
        self.assertIn("browser.firefox", caps_det)
        self.assertIn("developer.gradle", caps_det)

        # 3. Schema v3 cleanup-plan excludes Gradle & places.sqlite, includes Firefox cache2
        p_plan = subprocess.run(
            [str(CLI_EXE), "--compact", "cleanup-plan", str(self.userprofile)],
            cwd=str(ext_cwd),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
        )
        self.assertEqual(p_plan.returncode, 0, f"cleanup-plan failed: {p_plan.stderr}")
        plan_json = json.loads(p_plan.stdout).get("plan", {})
        self.assertEqual(plan_json.get("schema_version"), 3)
        planned_paths = [i["path"].lower() for i in plan_json.get("items", [])]
        self.assertTrue(any(p.endswith("\\cache2") for p in planned_paths), f"Planned: {planned_paths}")
        self.assertFalse(any("gradle" in p for p in planned_paths))
        self.assertFalse(any("places.sqlite" in p for p in planned_paths))
        plan_id = plan_json["plan_id"]
        cache_item_id = str(next(i["item_id"] for i in plan_json["items"] if i["path"].lower().endswith("\\cache2")))
        temp_item_id = str(next(i["item_id"] for i in plan_json["items"] if i["path"].lower().endswith("e2e_stale_preview.log")))

        # 4. Dry-run (default when --apply omitted) succeeds without touching files
        p_dry = subprocess.run(
            [str(CLI_EXE), "--compact", "execute-plan", plan_id, "--items", cache_item_id],
            cwd=str(ext_cwd),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
        self.assertEqual(p_dry.returncode, 0, f"dry-run failed: {p_dry.stderr}")
        self.assertTrue((ff_cache / "entry.bin").exists())

        # 4b. Packaged CLI error contract (missing plan -> 'failed', exit 1; mixed dry-run -> 'partial', exit 3)
        p_miss = subprocess.run(
            [str(CLI_EXE), "--compact", "execute-plan", "plan_00000000", "--items", "1"],
            cwd=str(ext_cwd), env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15,
        )
        self.assertEqual(p_miss.returncode, 1)
        self.assertEqual(json.loads(p_miss.stdout).get("status"), "failed")

        p_mix = subprocess.run(
            [str(CLI_EXE), "--compact", "execute-plan", plan_id, "--items", f"{cache_item_id},999"],
            cwd=str(ext_cwd), env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15,
        )
        self.assertEqual(p_mix.returncode, 3)
        self.assertEqual(json.loads(p_mix.stdout).get("status"), "partial")

        # 5. Live Tkinter approval GUI in packaged EXE denies piped stdin + WM_CLOSE
        proc = subprocess.Popen(
            [str(CLI_EXE), "execute-plan", plan_id, "--items", cache_item_id, "--apply"],
            cwd=str(ext_cwd),
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            assert proc.stdin is not None
            proc.stdin.write(b"YES\ny\n")
            proc.stdin.flush()
            proc.stdin.close()

            user32 = ctypes.windll.user32
            kernel32 = ctypes.windll.kernel32
            TH32CS_SNAPPROCESS = 0x00000002

            class PROCESSENTRY32W(ctypes.Structure):
                _fields_ = [
                    ("dwSize", wintypes.DWORD),
                    ("cntUsage", wintypes.DWORD),
                    ("th32ProcessID", wintypes.DWORD),
                    ("th32DefaultHeapID", ctypes.c_size_t),
                    ("th32ModuleID", wintypes.DWORD),
                    ("cntThreads", wintypes.DWORD),
                    ("th32ParentProcessID", wintypes.DWORD),
                    ("pcPriClassBase", ctypes.c_long),
                    ("dwFlags", wintypes.DWORD),
                    ("szExeFile", wintypes.WCHAR * 260),
                ]

            def _process_tree_pids(root_pid: int) -> set[int]:
                pids = {root_pid}
                snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
                if snap == ctypes.c_void_p(-1).value:
                    return pids
                try:
                    edges: list[tuple[int, int]] = []
                    pe = PROCESSENTRY32W()
                    pe.dwSize = ctypes.sizeof(PROCESSENTRY32W)
                    if kernel32.Process32FirstW(snap, ctypes.byref(pe)):
                        while True:
                            edges.append((int(pe.th32ProcessID), int(pe.th32ParentProcessID)))
                            if not kernel32.Process32NextW(snap, ctypes.byref(pe)):
                                break
                    changed = True
                    while changed:
                        changed = False
                        for c_pid, p_pid in edges:
                            if p_pid in pids and c_pid not in pids:
                                pids.add(c_pid)
                                changed = True
                finally:
                    kernel32.CloseHandle(snap)
                return pids

            closed = False
            enum_cb_t = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

            def _find_and_close(hwnd, _lp):
                nonlocal closed
                pid_val = wintypes.DWORD(0)
                user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid_val))
                if pid_val.value not in active_pids:
                    return True
                if not user32.IsWindowVisible(hwnd):
                    return True
                buf = ctypes.create_unicode_buffer(256)
                user32.GetWindowTextW(hwnd, buf, 256)
                if DIALOG_TITLE in buf.value:
                    user32.PostMessageW(hwnd, 0x0010, 0, 0)  # WM_CLOSE
                    closed = True
                    return False
                return True

            cb = enum_cb_t(_find_and_close)
            deadline = time.time() + 15.0
            active_pids = {proc.pid}
            while time.time() < deadline and proc.poll() is None and not closed:
                active_pids = _process_tree_pids(proc.pid)
                user32.EnumWindows(cb, 0)
                time.sleep(0.1)

            self.assertTrue(closed, "Packaged CLI EXE did not display native Tkinter approval window")
            stdout_b, stderr_b = proc.communicate(timeout=15)
            self.assertEqual(proc.returncode, 2, f"Expected exit code 2 for CANCELLED, got {proc.returncode}")
            self.assertTrue((ff_cache / "entry.bin").exists())
            out_txt = stdout_b.decode("utf-8", errors="replace")
            payload = json.loads(out_txt)
            self.assertEqual(payload.get("status"), "cancelled")
            self.assertEqual(payload.get("execution", {}).get("overall_status"), "CANCELLED")
            self.assertEqual(payload.get("execution", {}).get("succeeded_count"), 0)
        finally:
            if proc.poll() is None:
                try:
                    subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], capture_output=True, timeout=5)
                except Exception:
                    proc.kill()
                try:
                    proc.wait(timeout=5)
                except Exception:
                    pass

        # 6. Approving in native Tkinter dialog triggers restricted preview recycle refusal (C31 / ACR-01 §1.1)
        proc_app = subprocess.Popen(
            [str(CLI_EXE), "--compact", "execute-plan", plan_id, "--items", temp_item_id, "--apply"],
            cwd=str(ext_cwd),
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            assert proc_app.stdin is not None
            proc_app.stdin.close()
            approved_triggered = False

            def _find_and_approve(hwnd, _lp):
                nonlocal approved_triggered
                pid_val = wintypes.DWORD(0)
                user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid_val))
                if pid_val.value not in active_pids_app or not user32.IsWindowVisible(hwnd):
                    return True
                buf = ctypes.create_unicode_buffer(256)
                user32.GetWindowTextW(hwnd, buf, 256)
                if DIALOG_TITLE in buf.value:
                    WM_ACTIVATE = 0x0006
                    WM_SETFOCUS = 0x0007
                    WM_KEYDOWN = 0x0100
                    WM_KEYUP = 0x0101
                    VK_TAB = 0x09
                    VK_RETURN = 0x0D
                    top_child = user32.GetWindow(hwnd, 5) or hwnd
                    user32.SendMessageW(hwnd, WM_ACTIVATE, 1, 0)
                    user32.SendMessageW(top_child, WM_SETFOCUS, 0, 0)
                    time.sleep(0.05)
                    user32.PostMessageW(top_child, WM_KEYDOWN, VK_TAB, 0)
                    user32.PostMessageW(top_child, WM_KEYUP, VK_TAB, 0)
                    time.sleep(0.05)
                    user32.PostMessageW(top_child, WM_KEYDOWN, VK_RETURN, 0)
                    user32.PostMessageW(top_child, WM_KEYUP, VK_RETURN, 0)
                    approved_triggered = True
                    return False
                return True

            cb_app = enum_cb_t(_find_and_approve)
            deadline_app = time.time() + 15.0
            active_pids_app = {proc_app.pid}
            while time.time() < deadline_app and proc_app.poll() is None and not approved_triggered:
                active_pids_app = _process_tree_pids(proc_app.pid)
                user32.EnumWindows(cb_app, 0)
                time.sleep(0.1)

            self.assertTrue(approved_triggered, "Packaged CLI EXE did not display GUI for approval enforcement check")
            out_app_b, err_app_b = proc_app.communicate(timeout=15)
            self.assertEqual(proc_app.returncode, 1, f"Expected exit code 1 (failed), got {proc_app.returncode}: {err_app_b}")
            app_payload = json.loads(out_app_b.decode("utf-8", errors="replace"))
            self.assertEqual(app_payload.get("status"), "failed")
            exec_obj = app_payload.get("execution", {})
            self.assertEqual(exec_obj.get("overall_status"), "FAILED")
            self.assertEqual(exec_obj.get("recycle_bin_bytes"), 0)
            self.assertEqual(exec_obj.get("failed_items", [{}])[0].get("status"), "RECYCLE_BACKEND_PENDING_NATIVE_VERIFICATION")
            self.assertTrue(stale_tmp.exists(), "Restricted preview must leave recycle target intact")
        finally:
            if proc_app.poll() is None:
                try:
                    subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc_app.pid)], capture_output=True, timeout=5)
                except Exception:
                    proc_app.kill()
                try:
                    proc_app.wait(timeout=5)
                except Exception:
                    pass

        # 7. Verify compiled EXEs PyInstaller PKG + PYZ archives + onedir _internal rules & exclude all test-only providers (A09 / C07)
        import io
        import zipfile
        from PyInstaller.archive.readers import CArchiveReader
        reader = CArchiveReader(str(CLI_EXE))
        toc_names = set(reader.toc.keys())
        self.assertIn("PYZ-00.pyz", toc_names)
        pyz = reader.open_embedded_archive("PYZ-00.pyz")
        toc_names.update(pyz.toc.keys())
        self.assertIn("disk_investigator.cleanup.approval_gui", toc_names)
        self.assertIn("disk_investigator.platform.windows.recycle_bin", toc_names)
        cli_internal_rules = CLI_DIR / "_internal" / "disk_investigator" / "rules"
        self.assertTrue(
            cli_internal_rules.is_dir() and any(p.name.lower().endswith("schema.json") for p in cli_internal_rules.iterdir()),
            f"Missing rules schema JSON inside onedir _internal: {cli_internal_rules}",
        )
        for forbidden_mod in ("test_action_framework", "test_v26_security", "test_v30_migration_lifecycle", "test_destructive_e2e", "unittest", "_testautoapproveprovider"):
            self.assertFalse(
                any(forbidden_mod in name.lower() for name in toc_names),
                f"Forbidden test artifact '{forbidden_mod}' found inside release EXE archive",
            )

        # Verify embedded --onedir runtime archive & skill metadata inside disk-investigator-setup.exe
        setup_reader = CArchiveReader(str(SETUP_EXE))
        setup_toc = set(setup_reader.toc.keys())
        self.assertIn("disk-investigator-runtime.zip", setup_toc)
        embedded_rt_zip = setup_reader.extract("disk-investigator-runtime.zip")
        with zipfile.ZipFile(io.BytesIO(embedded_rt_zip), mode="r") as rt_zf:
            rt_names = set(rt_zf.namelist())
            self.assertIn("disk-investigator.exe", rt_names)
            self.assertEqual(
                hashlib.sha256(rt_zf.read("disk-investigator.exe")).hexdigest(),
                hashlib.sha256(CLI_EXE.read_bytes()).hexdigest(),
                "Embedded disk-investigator.exe inside setup runtime archive must match onedir CLI EXE SHA-256",
            )
            self.assertTrue(
                any(n.startswith("_internal/") and n.lower().endswith("schema.json") for n in rt_names),
                "Embedded runtime archive must contain _internal rules schema",
            )
        self.assertTrue(any("skills/disk-investigator/skill.md" in n.replace("\\", "/").lower() for n in setup_toc))
        self.assertFalse(any("disk-cleanup" in n.lower() for n in setup_toc))
        self.assertFalse(any("disk_investigator.exe" in n.lower() for n in setup_toc))

        uninst_reader = CArchiveReader(str(UNINSTALL_EXE))
        uninst_toc = set(uninst_reader.toc.keys())
        self.assertIn("SKILL.md", uninst_toc)
        uninst_skill_bytes = uninst_reader.extract("SKILL.md").decode("utf-8", errors="replace")
        self.assertIn("name: disk-investigator", uninst_skill_bytes)
        self.assertIn(f'version: "{CURRENT_VERSION}"', uninst_skill_bytes)

        # 8. Verify build_provenance.json binds per-EXE outputs and embedded build_info.json hashes (B08/D13-D14)
        prov_path = ROOT_DIR / "build_provenance.json"
        if prov_path.is_file():
            prov = json.loads(prov_path.read_text(encoding="utf-8"))
            targets = prov.get("targets", {})
            self.assertEqual(set(["cli", "setup", "uninstaller"]).issubset(targets.keys()), True)
            self.assertEqual(targets["cli"]["packaging_mode"], "onedir")
            self.assertEqual(targets["cli"]["final_output"]["sha256"], hashlib.sha256(CLI_EXE.read_bytes()).hexdigest())
            self.assertEqual(targets["setup"]["final_output"]["sha256"], hashlib.sha256(SETUP_EXE.read_bytes()).hexdigest())
            self.assertEqual(targets["uninstaller"]["final_output"]["sha256"], hashlib.sha256(UNINSTALL_EXE.read_bytes()).hexdigest())

            setup_bi_actual = hashlib.sha256(setup_reader.extract("build_info.json")).hexdigest()
            setup_bi_prov = targets["setup"]["generated_intermediate_inputs"][0]["sha256"]
            self.assertEqual(setup_bi_actual, setup_bi_prov, "Setup embedded build_info.json MUST match setup provenance")

            uninst_bi_actual = hashlib.sha256(uninst_reader.extract("build_info.json")).hexdigest()
            uninst_bi_prov = targets["uninstaller"]["generated_intermediate_inputs"][0]["sha256"]
            self.assertEqual(uninst_bi_actual, uninst_bi_prov, "Uninstaller embedded build_info.json MUST match uninstaller provenance")


if __name__ == "__main__":
    unittest.main()
