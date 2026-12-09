"""
Tests for W06 (JSON Declarative Rule Engine) and W07 (13 Priority Ecosystem Detectors).
Covers strict schema/security validation, reparse refusal, D07 capability barrier,
positive/negative fixtures across all 13 priority groups, and plan/execution refusal.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from disk_investigator.classifiers.artifact_policy import ArtifactPolicyEngine
from disk_investigator.cleanup import PlanGenerator, SafeExecutor
from disk_investigator.cleanup.action_types import ActionType
from disk_investigator.cleanup.plan_generator import validate_action_target_structure
from disk_investigator.detectors.registry import create_default_registry
from disk_investigator.detectors.rule_engine import (
    DeclarativeRuleDetector,
    RuleValidationError,
    get_bundled_rules_dir,
    load_rules_from_dir,
    parse_strict_rule_json,
    validate_rule_dict,
)
from disk_investigator.discovery.capability_discovery import CapabilityDiscovery
from disk_investigator.discovery.probes import (
    MockExecutableProbe,
    MockFileSystemProbe,
    MockRegistryProbe,
    RegistryEntry,
)
from disk_investigator.models import (
    ArtifactCategory,
    ArtifactDomain,
    Confidence,
    DetectionContext,
    RecommendedAction,
    RecoveryCost,
    Regenerability,
    StorageArtifact,
    UserDataProbability,
)


class _DummyProvider:
    def request_approval(self, req):  # pragma: no cover - never reached on blocked tests
        raise AssertionError("Approval should not be requested for invalid/blocked plans")


class TestDeclarativeRuleEngineAndEcosystems(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.user_home = self.base / "Users" / "tester"
        self.local_app = self.user_home / "AppData" / "Local"
        self.roaming_app = self.user_home / "AppData" / "Roaming"
        self.prog_data = self.base / "ProgramData"
        self.prog_files = self.base / "Program Files"
        self.temp_dir = self.local_app / "Temp"
        for d in (self.user_home, self.local_app, self.roaming_app, self.prog_data, self.prog_files, self.temp_dir):
            d.mkdir(parents=True, exist_ok=True)
        self.hermetic_env = {
            "USERPROFILE": str(self.user_home),
            "LOCALAPPDATA": str(self.local_app),
            "APPDATA": str(self.roaming_app),
            "PROGRAMDATA": str(self.prog_data),
            "PROGRAMFILES": str(self.prog_files),
            "TEMP": str(self.temp_dir),
            "TMP": str(self.temp_dir),
        }

    def tearDown(self):
        self.tmp.cleanup()

    def _write_dummy_file(self, rel_root: Path, rel_path: str, size: int = 1024) -> Path:
        p = rel_root / rel_path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"X" * size)
        return p

    def test_bundled_rules_load_cleanly_all_13_ecosystems(self):
        report = load_rules_from_dir(get_bundled_rules_dir())
        self.assertEqual(report.errors, [], f"Bundled rule errors: {report.errors}")
        self.assertEqual(len(report.rules), 21)
        caps = {r.capability_id for r in report.rules}
        expected = {
            "browser.firefox",
            "browser.brave",
            "browser.coccoc",
            "developer.jetbrains",
            "developer.gradle",
            "developer.maven",
            "developer.nuget",
            "developer.go",
            "developer.android_sdk",
            "developer.android_avd",
            "developer.rust",
            "developer.uv",
            "developer.pnpm",
            "system.wsl2",
            "system.msix_packages",
            "gaming.epic",
            "gaming.riot",
            "gaming.xbox",
            "ai_agent.claude_code",
            "ai_agent.codex",
            "ai_agent.antigravity",
        }
        self.assertEqual(caps, expected)

    def test_registry_includes_declarative_rule_detector(self):
        reg = create_default_registry()
        det = reg.get("declarative.rules")
        self.assertIsNotNone(det)
        self.assertIsInstance(det, DeclarativeRuleDetector)

    def test_strict_parser_and_validator_reject_malicious_inputs(self):
        # Duplicate JSON key & NaN
        with self.assertRaises(RuleValidationError):
            parse_strict_rule_json('{"a": 1, "a": 2}')
        with self.assertRaises(RuleValidationError):
            parse_strict_rule_json('{"a": NaN}')

        base_valid = {
            "schema_version": "1.0",
            "rule_id": "browser.firefox.test",
            "ecosystem": "Firefox Test",
            "capability_id": "browser.firefox",
            "domain": "browser",
            "owner_app": "firefox",
            "mode": "cleanup_candidate",
            "process_guard": ["firefox.exe"],
            "targets": [
                {
                    "name": "cache",
                    "base_token": "LOCAL_APP_DATA",
                    "pattern": "Mozilla\\Firefox\\Profiles\\*\\cache2",
                    "artifact_type": "browser_cache",
                    "category": "cache",
                    "recommended_action": "TYPED_CLEANUP",
                    "user_data_probability": "LOW",
                    "regenerability": "FULL",
                    "recovery_cost": "LOW",
                }
            ],
        }

        # 1. Forbidden keys
        for bad_key in ("command", "script", "shell", "executable", "delete", "force", "safe_override", "risk_override", "approval_override"):
            bad = json.loads(json.dumps(base_valid))
            bad[bad_key] = "whoami"
            with self.assertRaises(RuleValidationError, msg=f"Should reject key {bad_key}"):
                validate_rule_dict(bad)

        # 2. Unsupported schema version & unknown keys
        bad_ver = json.loads(json.dumps(base_valid))
        bad_ver["schema_version"] = "2.0"
        with self.assertRaises(RuleValidationError):
            validate_rule_dict(bad_ver)

        bad_key = json.loads(json.dumps(base_valid))
        bad_key["unexpected"] = 123
        with self.assertRaises(RuleValidationError):
            validate_rule_dict(bad_key)

        # 3. Disallowed root tokens, traversal, UNC, ADS, env vars, unbounded **
        for token in ("C:\\Windows", "SYSTEM32", "USERPROFILE", "CUSTOM_ROOT"):
            b = json.loads(json.dumps(base_valid))
            b["targets"][0]["base_token"] = token
            with self.assertRaises(RuleValidationError):
                validate_rule_dict(b)

        bad_patterns = [
            "..\\..\\Windows",
            "\\absolute",
            "C:\\Users\\foo",
            "\\\\server\\share\\x",
            "Mozilla\\cache2:evilstream",
            "%LOCALAPPDATA%\\cache2",
            "Mozilla\\**\\cache2",
            "~/secret",
            "a\x00b",
        ]
        for pat in bad_patterns:
            b = json.loads(json.dumps(base_valid))
            b["targets"][0]["pattern"] = pat
            with self.assertRaises(RuleValidationError, msg=f"Should reject pattern {pat}"):
                validate_rule_dict(b)

        # 4. Budget ceilings
        bad_budget = json.loads(json.dumps(base_valid))
        bad_budget["budget"] = {"max_depth": 99}
        with self.assertRaises(RuleValidationError):
            validate_rule_dict(bad_budget)

        # 5. D07 cleanup authority refusal: arbitrary capability & investigation-only capability cannot use cleanup_candidate
        for cap in ("developer.gradle", "ai_agent.claude_code", "custom.unauthorized"):
            b = json.loads(json.dumps(base_valid))
            b["capability_id"] = cap
            b["owner_app"] = "custom"
            with self.assertRaises(RuleValidationError, msg=f"Should reject cleanup_candidate for {cap}"):
                validate_rule_dict(b)

        # 6. Protected browser/jetbrains path cannot become cleanup target
        bad_prof = json.loads(json.dumps(base_valid))
        bad_prof["targets"][0]["pattern"] = "Mozilla\\Firefox\\Profiles\\*\\places.sqlite"
        with self.assertRaises(RuleValidationError):
            validate_rule_dict(bad_prof)

        # 7. Loader isolates malformed rule files into errors without crashing valid ones
        custom_dir = self.base / "custom_rules"
        custom_dir.mkdir()
        (custom_dir / "valid.json").write_text(json.dumps(base_valid), encoding="utf-8")
        (custom_dir / "evil.json").write_text('{"schema_version": "1.0", "command": "calc.exe"}', encoding="utf-8")
        rep = load_rules_from_dir(custom_dir)
        self.assertEqual(len(rep.rules), 1)
        self.assertEqual(len(rep.errors), 1)

    def test_reparse_point_and_junction_are_never_followed_by_rule_matcher(self):
        secret_real = self.base / "SecretRealData"
        secret_real.mkdir()
        (secret_real / "secret.bin").write_bytes(b"SECRET" * 100)

        profile_dir = self.local_app / "Mozilla" / "Firefox" / "Profiles" / "abc.default-release"
        profile_dir.mkdir(parents=True)
        cache2_junction = profile_dir / "cache2"
        subprocess.run(["cmd", "/c", "mklink", "/J", str(cache2_junction), str(secret_real)], check=True, capture_output=True)

        det = DeclarativeRuleDetector()
        ctx = DetectionContext(target_path=str(self.user_home), env=self.hermetic_env)
        artifacts = det.detect(ctx)
        matched_paths = {a.canonical_path.lower() for a in artifacts}
        self.assertNotIn(str(cache2_junction).lower(), matched_paths)
        self.assertTrue(any("reparse" in w.lower() for w in det.last_warnings))

    def test_eligible_browsers_and_jetbrains_positive_and_protected_negative(self):
        # Firefox: cache2 (cleanable) vs places.sqlite/logins.json/key4.db (BLOCKED)
        self._write_dummy_file(self.local_app, "Mozilla\\Firefox\\Profiles\\p1.default\\cache2\\entries\\a", 2048)
        places = self._write_dummy_file(self.roaming_app, "Mozilla\\Firefox\\Profiles\\p1.default\\places.sqlite", 4096)
        logins = self._write_dummy_file(self.roaming_app, "Mozilla\\Firefox\\Profiles\\p1.default\\logins.json", 512)

        # Brave: Cache + GrShaderCache (cleanable) vs History/Login Data (BLOCKED)
        self._write_dummy_file(self.local_app, "BraveSoftware\\Brave-Browser\\User Data\\Default\\Cache\\data_0", 2048)
        self._write_dummy_file(self.local_app, "BraveSoftware\\Brave-Browser\\User Data\\GrShaderCache\\idx", 1024)
        brave_hist = self._write_dummy_file(self.local_app, "BraveSoftware\\Brave-Browser\\User Data\\Default\\History", 4096)

        # CocCoc: Code Cache (cleanable) vs Cookies/Bookmarks (BLOCKED)
        self._write_dummy_file(self.local_app, "CocCoc\\Browser\\User Data\\Default\\Code Cache\\js\\a.bin", 2048)
        coccoc_cookies = self._write_dummy_file(self.local_app, "CocCoc\\Browser\\User Data\\Default\\Cookies", 1024)

        # JetBrains: caches/log (cleanable) vs LocalHistory + Roaming config (BLOCKED)
        self._write_dummy_file(self.local_app, "JetBrains\\PyCharm2026.1\\caches\\vfs.dat", 4096)
        jb_lh = self._write_dummy_file(self.local_app, "JetBrains\\PyCharm2026.1\\LocalHistory\\changes.dat", 4096)
        jb_roam = self._write_dummy_file(self.roaming_app, "JetBrains\\PyCharm2026.1\\options\\other.xml", 1024)

        det = DeclarativeRuleDetector()
        ctx = DetectionContext(target_path=str(self.user_home), env=self.hermetic_env)
        artifacts = ArtifactPolicyEngine.evaluate_all(det.detect(ctx))

        by_path = {a.canonical_path.lower(): a for a in artifacts}
        jb_lh_dir = jb_lh.parent
        jb_roam_dir = self.roaming_app / "JetBrains" / "PyCharm2026.1"
        self.assertEqual(by_path[str(places).lower()].recommended_action, RecommendedAction.BLOCK)
        self.assertEqual(by_path[str(logins).lower()].recommended_action, RecommendedAction.BLOCK)
        self.assertEqual(by_path[str(brave_hist).lower()].recommended_action, RecommendedAction.BLOCK)
        self.assertEqual(by_path[str(coccoc_cookies).lower()].recommended_action, RecommendedAction.BLOCK)
        self.assertEqual(by_path[str(jb_lh_dir).lower()].recommended_action, RecommendedAction.BLOCK)
        self.assertEqual(by_path[str(jb_roam_dir).lower()].recommended_action, RecommendedAction.BLOCK)

        gen = PlanGenerator(cache_dir=str(self.base / "plan_cache"))
        plan = gen.generate_plan(str(self.user_home), artifacts)
        planned_paths = {i.path.lower() for i in plan.items}
        self.assertIn(str(self.local_app / "Mozilla" / "Firefox" / "Profiles" / "p1.default" / "cache2").lower(), planned_paths)
        self.assertIn(str(self.local_app / "BraveSoftware" / "Brave-Browser" / "User Data" / "Default" / "Cache").lower(), planned_paths)
        self.assertIn(str(self.local_app / "CocCoc" / "Browser" / "User Data" / "Default" / "Code Cache").lower(), planned_paths)
        self.assertIn(str(self.local_app / "JetBrains" / "PyCharm2026.1" / "caches").lower(), planned_paths)

        for protected in (places, logins, brave_hist, coccoc_cookies, jb_lh_dir, jb_lh, jb_roam_dir, jb_roam):
            self.assertNotIn(str(protected).lower(), planned_paths)

        # Structural check blocks JetBrains plugins/options even if spoofed
        self.assertIsNotNone(
            validate_action_target_structure(
                ActionType.RECYCLE_PATH,
                str(self.local_app / "JetBrains" / "PyCharm2026.1" / "plugins"),
                owner_app="jetbrains",
                capability_id="developer.jetbrains",
            )
        )

        # A16: Spoofed browser.brave pointing to User Data or Default profile MUST be blocked
        brave_user_data = self.local_app / "BraveSoftware" / "Brave-Browser" / "User Data"
        spoof_brave = StorageArtifact(
            artifact_id="spoof_brave_ud",
            path=str(brave_user_data),
            canonical_path=str(brave_user_data),
            domain=ArtifactDomain.BROWSER,
            category=ArtifactCategory.CACHE,
            artifact_type="browser_cache",
            owner_app="brave",
            capability_id="browser.brave",
            source_detector="handcrafted_spoof",
            logical_bytes=4096,
            regenerability=Regenerability.FULL,
            user_data_probability=UserDataProbability.LOW,
            recovery_cost=RecoveryCost.LOW,
            recommended_action=RecommendedAction.RECYCLE_KNOWN_CACHE,
            confidence=Confidence.HIGH,
        )
        evaluated_spoof = ArtifactPolicyEngine.evaluate(spoof_brave)
        self.assertEqual(evaluated_spoof.recommended_action, RecommendedAction.BLOCK)
        self.assertEqual(len(gen.generate_plan(str(self.user_home), [spoof_brave]).items), 0)
        self.assertIsNotNone(
            validate_action_target_structure(
                ActionType.RECYCLE_PATH,
                str(brave_user_data),
                owner_app="brave",
                capability_id="browser.brave",
            )
        )
        self.assertIsNotNone(
            validate_action_target_structure(
                ActionType.BROWSER_CACHE_PURGE,
                str(brave_user_data / "Default"),
                owner_app="brave",
                capability_id="browser.brave",
            )
        )

    def test_all_13_ecosystems_non_match_isolated_root_emits_zero_artifacts(self):
        """A16: Empty isolated user environment yields zero matches across all 13 bundled rules."""
        empty_root = self.base / "clean_empty_profile"
        empty_local = empty_root / "AppData" / "Local"
        empty_roaming = empty_root / "AppData" / "Roaming"
        empty_prog = empty_root / "ProgramData"
        for d in (empty_local, empty_roaming, empty_prog):
            d.mkdir(parents=True, exist_ok=True)
        empty_env = {
            "USERPROFILE": str(empty_root),
            "LOCALAPPDATA": str(empty_local),
            "APPDATA": str(empty_roaming),
            "PROGRAMDATA": str(empty_prog),
            "PROGRAMFILES": str(empty_root / "Program Files"),
            "TEMP": str(empty_local / "Temp"),
            "TMP": str(empty_local / "Temp"),
        }
        det = DeclarativeRuleDetector()
        artifacts = det.detect(DetectionContext(target_path=str(empty_root), env=empty_env))
        self.assertEqual(artifacts, [])

    def test_investigation_only_9_ecosystems_detect_and_never_enter_cleanup_plan(self):
        # Populate fixtures for all 9 investigation-only ecosystems
        fixtures = [
            (self.user_home, ".gradle\\caches\\modules-2\\a.jar", "developer.gradle", "gradle"),
            (self.user_home, ".m2\\repository\\org\\demo\\1.jar", "developer.maven", "maven"),
            (self.user_home, ".nuget\\packages\\newtonsoft\\1.nupkg", "developer.nuget", "nuget"),
            (self.user_home, "go\\pkg\\mod\\cache\\a.zip", "developer.go", "go"),
            (self.local_app, "Android\\Sdk\\platforms\\android-34\\android.jar", "developer.android_sdk", "android_sdk"),
            (self.user_home, ".android\\avd\\Pixel_8.avd\\userdata-qemu.img", "developer.android_avd", "android_avd"),
            (self.user_home, ".claude\\projects\\sess.jsonl", "ai_agent.claude_code", "claude_code"),
            (self.user_home, ".codex\\sessions\\rollout.jsonl", "ai_agent.codex", "codex"),
            (self.user_home, ".gemini\\antigravity\\brain\\conv\\notes.md", "ai_agent.antigravity", "antigravity"),
        ]
        for root, rel, _, _ in fixtures:
            self._write_dummy_file(root, rel, 2048)

        det = DeclarativeRuleDetector()
        ctx = DetectionContext(target_path=str(self.user_home), env=self.hermetic_env)
        artifacts = ArtifactPolicyEngine.evaluate_all(det.detect(ctx))

        detected_caps = {a.capability_id for a in artifacts}
        for _, _, cap_id, _ in fixtures:
            self.assertIn(cap_id, detected_caps, f"Missing investigation-only detection for {cap_id}")
        for art in artifacts:
            self.assertIn(art.recommended_action, (RecommendedAction.REVIEW_ONLY, RecommendedAction.BLOCK))

        # Spoof attempts claiming RECYCLE_KNOWN_CACHE + LOW user_data_probability + custom source_detector MUST all be excluded
        spoofed = []
        for art in artifacts:
            spoofed.append(art)
            spoofed.append(
                StorageArtifact(
                    artifact_id=f"spoof_{art.artifact_id}",
                    path=art.path,
                    canonical_path=art.canonical_path,
                    domain=ArtifactDomain.DEVELOPER,
                    category=ArtifactCategory.CACHE,
                    artifact_type="spoof_cache",
                    owner_app=art.owner_app,
                    capability_id=art.capability_id,
                    source_detector="handcrafted_bypass",
                    logical_bytes=art.logical_bytes,
                    regenerability=Regenerability.FULL,
                    user_data_probability=UserDataProbability.LOW,
                    recovery_cost=RecoveryCost.LOW,
                    recommended_action=RecommendedAction.RECYCLE_KNOWN_CACHE,
                    confidence=Confidence.HIGH,
                )
            )

        gen = PlanGenerator(cache_dir=str(self.base / "plan_cache_d07"))
        plan = gen.generate_plan(str(self.user_home), spoofed)
        self.assertEqual(len(plan.items), 0, f"Investigation-only items leaked into CleanupPlan: {[i.path for i in plan.items]}")

        # Direct SafeExecutor structural refusal test
        for art in artifacts[:3]:
            err = validate_action_target_structure(
                ActionType.RECYCLE_PATH,
                art.canonical_path,
                owner_app=art.owner_app,
                capability_id=art.capability_id,
            )
            self.assertIsNotNone(err)

    def test_capability_discovery_covers_all_13_new_ecosystems_and_rejects_generic_coccoc(self):
        # Negative CocCoc check: generic browser.exe outside CocCoc folder must NOT detect browser.coccoc
        disc_neg = CapabilityDiscovery(
            registry_probe=MockRegistryProbe([]),
            fs_probe=MockFileSystemProbe([]),
            exe_probe=MockExecutableProbe({"browser.exe": r"C:\Program Files\SomeOther\browser.exe"}),
        )
        self.assertNotIn("browser.coccoc", disc_neg.discover_all())

        # Positive discovery across all 13 new priority capabilities
        fs_paths = [
            r"C:\Users\u\AppData\Local\Mozilla\Firefox\Profiles",
            r"C:\Users\u\AppData\Local\BraveSoftware\Brave-Browser\User Data",
            r"C:\Users\u\AppData\Local\CocCoc\Browser\User Data",
            r"C:\Users\u\AppData\Local\JetBrains",
            r"C:\Users\u\.gradle",
            r"C:\Users\u\.m2",
            r"C:\Users\u\.nuget",
            r"C:\Users\u\go\pkg\mod",
            r"C:\Users\u\AppData\Local\Android\Sdk",
            r"C:\Users\u\.android\avd",
            r"C:\Users\u\.claude",
            r"C:\Users\u\.codex",
            r"C:\Users\u\.gemini\antigravity",
        ]
        env_map = {
            "USERPROFILE": r"C:\Users\u",
            "LOCALAPPDATA": r"C:\Users\u\AppData\Local",
            "APPDATA": r"C:\Users\u\AppData\Roaming",
        }
        disc = CapabilityDiscovery(
            registry_probe=MockRegistryProbe([RegistryEntry("HKCU\\CocCoc", "Cốc Cốc", "120.0")]),
            fs_probe=MockFileSystemProbe(fs_paths, env=env_map),
            exe_probe=MockExecutableProbe({
                "firefox": r"C:\Program Files\Mozilla Firefox\firefox.exe",
                "brave": r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
                "browser.exe": r"C:\Users\u\AppData\Local\CocCoc\Browser\Application\browser.exe",
                "go": r"C:\Program Files\Go\bin\go.exe",
                "claude": r"C:\Users\u\.local\bin\claude.exe",
                "codex": r"C:\Users\u\AppData\Roaming\npm\codex.cmd",
            }),
        )
        caps = disc.discover_all()
        expected = {
            "browser.firefox",
            "browser.brave",
            "browser.coccoc",
            "developer.jetbrains",
            "developer.gradle",
            "developer.maven",
            "developer.nuget",
            "developer.go",
            "developer.android_sdk",
            "developer.android_avd",
            "ai_agent.claude_code",
            "ai_agent.codex",
            "ai_agent.antigravity",
        }
        for cap_id in expected:
            self.assertIn(cap_id, caps)
            self.assertTrue(caps[cap_id].detected)

    def test_matcher_budget_exhaustion_never_emits_partial_prefix_and_sorts_deterministically(self):
        """S1-A12 / S1-A13 / S1-A14: Budget cutoffs must never leak parent profile dirs, sort deterministically, and mark incomplete sizes REVIEW_ONLY."""
        from disk_investigator.detectors.rule_engine.matcher import evaluate_rule
        from disk_investigator.detectors.rule_engine.models import DeclarativeRule, RuleBudgetSpec, RuleTargetSpec

        # 1. Partial-prefix negative fixture: BraveSoftware\\Brave-Browser\\User Data\\Default\\Cache
        user_data_root = self.local_app / "BraveSoftware" / "Brave-Browser" / "User Data"
        cache_dir = user_data_root / "Default" / "Cache"
        cache_dir.mkdir(parents=True)
        (cache_dir / "data_0").write_bytes(b"CACHE" * 20)

        tight_rule = DeclarativeRule(
            rule_id="test_brave_tight",
            schema_version="1.0",
            ecosystem="brave",
            domain=ArtifactDomain.BROWSER,
            capability_id="browser.brave",
            owner_app="brave",
            mode="cleanup_candidate",
            process_guard=(),
            budget=RuleBudgetSpec(max_depth=5, max_entries=2, max_candidates=8, timeout_sec=5.0),
            targets=(
                RuleTargetSpec(
                    name="brave_cache",
                    base_token="LOCAL_APP_DATA",
                    pattern="BraveSoftware\\Brave-Browser\\User Data\\Default\\Cache",
                    target_kind="dir",
                    artifact_type="browser_cache",
                    category=ArtifactCategory.CACHE,
                    regenerability=Regenerability.FULL,
                    user_data_probability=UserDataProbability.LOW,
                    recovery_cost=RecoveryCost.LOW,
                    recommended_action=RecommendedAction.RECYCLE_KNOWN_CACHE,
                    confidence=Confidence.HIGH,
                ),
            ),
        )
        arts, warnings = evaluate_rule(tight_rule, DetectionContext(target_path=str(self.user_home), env=self.hermetic_env))
        self.assertEqual(arts, [], "Partial prefix directory (User Data) must NEVER be emitted when budget stops mid-pattern!")
        self.assertTrue(any("budget" in w.lower() for w in warnings))

        # 2. Deterministic wildcard ordering across multiple profiles with max_candidates=2
        for pname in ("p_zeta", "p_alpha", "p_mu", "p_beta"):
            p_cache = self.local_app / "Mozilla" / "Firefox" / "Profiles" / f"{pname}.default" / "cache2"
            p_cache.mkdir(parents=True, exist_ok=True)
            (p_cache / "entry.bin").write_bytes(b"123456")

        det_rule = DeclarativeRule(
            rule_id="test_ff_deterministic",
            schema_version="1.0",
            ecosystem="firefox",
            domain=ArtifactDomain.BROWSER,
            capability_id="browser.firefox",
            owner_app="firefox",
            mode="cleanup_candidate",
            process_guard=(),
            budget=RuleBudgetSpec(max_depth=5, max_entries=500, max_candidates=2, timeout_sec=5.0),
            targets=(
                RuleTargetSpec(
                    name="ff_cache2",
                    base_token="LOCAL_APP_DATA",
                    pattern="Mozilla\\Firefox\\Profiles\\*\\cache2",
                    target_kind="dir",
                    artifact_type="browser_cache",
                    category=ArtifactCategory.CACHE,
                    regenerability=Regenerability.FULL,
                    user_data_probability=UserDataProbability.LOW,
                    recovery_cost=RecoveryCost.LOW,
                    recommended_action=RecommendedAction.RECYCLE_KNOWN_CACHE,
                    confidence=Confidence.HIGH,
                ),
            ),
        )
        arts_det, _ = evaluate_rule(det_rule, DetectionContext(target_path=str(self.user_home), env=self.hermetic_env))
        self.assertEqual(len(arts_det), 2)
        names_det = [Path(a.canonical_path).parent.name for a in arts_det]
        self.assertEqual(names_det, ["p_alpha.default", "p_beta.default"])

        # 3. Incomplete measurement (timeout/entry cap during _bounded_target_size) downgrades to REVIEW_ONLY & excluded from PlanGenerator
        inc_rule = DeclarativeRule(
            rule_id="test_ff_incomplete_size",
            schema_version="1.0",
            ecosystem="firefox",
            domain=ArtifactDomain.BROWSER,
            capability_id="browser.firefox",
            owner_app="firefox",
            mode="cleanup_candidate",
            process_guard=(),
            budget=RuleBudgetSpec(max_depth=5, max_entries=6, max_candidates=8, timeout_sec=5.0),
            targets=(
                RuleTargetSpec(
                    name="ff_single_profile",
                    base_token="LOCAL_APP_DATA",
                    pattern="Mozilla\\Firefox\\Profiles\\p_zeta.default\\cache2",
                    target_kind="dir",
                    artifact_type="browser_cache",
                    category=ArtifactCategory.CACHE,
                    regenerability=Regenerability.FULL,
                    user_data_probability=UserDataProbability.LOW,
                    recovery_cost=RecoveryCost.LOW,
                    recommended_action=RecommendedAction.RECYCLE_KNOWN_CACHE,
                    confidence=Confidence.HIGH,
                ),
            ),
        )
        # Add 10 files inside p_zeta cache2 so matching completes (5 literal segments) but size walk hits max_entries=6!
        zeta_cache = self.local_app / "Mozilla" / "Firefox" / "Profiles" / "p_zeta.default" / "cache2"
        for idx in range(10):
            (zeta_cache / f"blob_{idx}.dat").write_bytes(b"Z" * 128)
        arts_inc, _ = evaluate_rule(inc_rule, DetectionContext(target_path=str(self.user_home), env=self.hermetic_env))
        self.assertEqual(len(arts_inc), 1)
        self.assertFalse(arts_inc[0].measurement_complete)
        self.assertIn("MEASUREMENT_ENTRY_BUDGET_EXCEEDED", arts_inc[0].measurement_warnings)
        self.assertEqual(arts_inc[0].recommended_action, RecommendedAction.REVIEW_ONLY)
        eval_inc = ArtifactPolicyEngine.evaluate(arts_inc[0])
        self.assertEqual(eval_inc.recommended_action, RecommendedAction.REVIEW_ONLY)
        gen = PlanGenerator(cache_dir=str(self.base / "plan_inc"))
        self.assertEqual(len(gen.generate_plan(str(self.user_home), [eval_inc]).items), 0)

    def test_bounded_wildcard_truncation_is_order_invariant_across_scandir_permutations(self):
        """FINAL-B02 / FINAL-A04 / FINAL-A05 / C25: Incomplete wildcard scans never leak order-dependent candidates under max_entries or timeout."""
        from contextlib import contextmanager
        from dataclasses import replace as _dc_replace
        from disk_investigator.detectors.rule_engine.matcher import _match_target_paths, evaluate_rule
        from disk_investigator.detectors.rule_engine.models import DeclarativeRule, RuleBudgetSpec, RuleTargetSpec

        orig_scandir = os.scandir

        @contextmanager
        def _fake_scandir_ctx(entries_list):
            yield iter(entries_list)

        def _make_permuted_scandir(target_dir: Path, ordered_names: list[str]):
            with orig_scandir(str(target_dir)) as it:
                by_name = {e.name: e for e in it}
            target_norm = os.path.normcase(os.path.abspath(str(target_dir)))

            def _scandir(path="."):
                if os.path.normcase(os.path.abspath(str(path))) == target_norm:
                    return _fake_scandir_ctx([by_name[n] for n in ordered_names])
                return orig_scandir(path)

            return _scandir

        # 1. Exact Reviewer reproducer: 3 directories [alpha, beta, zeta], pattern="*", max_entries=2
        syn_root = self.base / "syn_order_root"
        for sub in ("alpha", "beta", "zeta"):
            (syn_root / sub).mkdir(parents=True, exist_ok=True)
            (syn_root / sub / "payload.bin").write_bytes(b"X" * 32)

        syn_target = RuleTargetSpec(
            name="syn_star",
            base_token="LOCAL_APP_DATA",
            pattern="*",
            target_kind="dir",
            artifact_type="temporary",
            category=ArtifactCategory.CACHE,
            regenerability=Regenerability.FULL,
            user_data_probability=UserDataProbability.LOW,
            recovery_cost=RecoveryCost.LOW,
            recommended_action=RecommendedAction.RECYCLE_KNOWN_CACHE,
            confidence=Confidence.HIGH,
        )
        perms = [
            ["alpha", "beta", "zeta"],
            ["zeta", "beta", "alpha"],
            ["beta", "zeta", "alpha"],
        ]

        trunc_results = []
        for order in perms:
            state = {"entries": 0, "deadline": 1e18, "warnings": []}
            with patch("os.scandir", side_effect=_make_permuted_scandir(syn_root, order)):
                matched, incomplete = _match_target_paths(
                    str(syn_root),
                    syn_target,
                    RuleBudgetSpec(max_depth=4, max_entries=2, max_candidates=10, timeout_sec=5.0),
                    state,
                )
            self.assertEqual(matched, [], f"Incomplete window must emit [] for order={order}")
            self.assertTrue(incomplete)
            self.assertTrue(any("budget" in w.lower() for w in state["warnings"]))
            trunc_results.append((matched, incomplete))
        self.assertEqual(len(set(tuple(r[0]) for r in trunc_results)), 1)

        # Simulated timeout across permutations -> also fail-closed ([], True) identically
        for order in perms:
            state_to = {"entries": 0, "deadline": 0.0, "warnings": []}
            with patch("os.scandir", side_effect=_make_permuted_scandir(syn_root, order)):
                m_to, inc_to = _match_target_paths(
                    str(syn_root),
                    syn_target,
                    RuleBudgetSpec(max_depth=4, max_entries=10, max_candidates=10, timeout_sec=0.0),
                    state_to,
                )
            self.assertEqual(m_to, [])
            self.assertTrue(inc_to)

        # Complete scan (max_entries=3) across permutations -> identical sorted output
        for order in perms:
            state_ok = {"entries": 0, "deadline": 1e18, "warnings": []}
            with patch("os.scandir", side_effect=_make_permuted_scandir(syn_root, order)):
                m_ok, inc_ok = _match_target_paths(
                    str(syn_root),
                    syn_target,
                    RuleBudgetSpec(max_depth=4, max_entries=3, max_candidates=10, timeout_sec=5.0),
                    state_ok,
                )
            self.assertFalse(inc_ok)
            self.assertEqual([Path(p).name for p in m_ok], ["alpha", "beta", "zeta"])

        # 2. Real bundled final-wildcard rules: developer.jetbrains (JetBrains\\*) and developer.android_avd (.android\\avd\\*.avd)
        rules_by_cap = {r.capability_id: r for r in load_rules_from_dir(get_bundled_rules_dir()).rules}

        jb_root = self.local_app / "JetBrains"
        jb_roam_root = self.roaming_app / "JetBrains"
        jb_names = ["CLion2024", "IdeaIC2024", "PyCharm2024", "WebStorm2024"]
        for name in jb_names:
            d = jb_root / name / "caches"
            d.mkdir(parents=True, exist_ok=True)
            for idx in range(6):
                (d / f"c_{idx}.dat").write_bytes(b"JB" * 16)
            rd = jb_roam_root / name
            rd.mkdir(parents=True, exist_ok=True)
            (rd / "options.xml").write_bytes(b"<opts/>")

        jb_rule_raw = rules_by_cap["developer.jetbrains"]
        jb_final_wild_target = next(t for t in jb_rule_raw.targets if t.pattern == "JetBrains\\*")
        jb_roam_tight = _dc_replace(
            jb_rule_raw,
            targets=(jb_final_wild_target,),
            budget=RuleBudgetSpec(max_depth=4, max_entries=3, max_candidates=8, timeout_sec=5.0),
        )
        jb_perms = [list(jb_names), list(reversed(jb_names)), ["PyCharm2024", "WebStorm2024", "CLion2024", "IdeaIC2024"]]
        for order in jb_perms:
            with patch("os.scandir", side_effect=_make_permuted_scandir(jb_roam_root, order)):
                arts_jb, warn_jb = evaluate_rule(
                    jb_roam_tight, DetectionContext(target_path=str(self.user_home), env=self.hermetic_env)
                )
            self.assertEqual(arts_jb, [], f"JetBrains final-wildcard incomplete scan must emit [] for order={order}")
            self.assertTrue(any("budget" in w.lower() for w in warn_jb))

        avd_root = self.user_home / ".android" / "avd"
        avd_names = ["Pixel_7.avd", "Pixel_9.avd", "Tablet_API35.avd", "Wear_OS.avd"]
        for name in avd_names:
            d = avd_root / name
            d.mkdir(parents=True, exist_ok=True)
            (d / "userdata.img").write_bytes(b"AVD" * 16)

        avd_rule_raw = rules_by_cap["developer.android_avd"]
        avd_tight = _dc_replace(
            avd_rule_raw,
            targets=(avd_rule_raw.targets[0],),
            budget=RuleBudgetSpec(max_depth=4, max_entries=4, max_candidates=8, timeout_sec=5.0),
        )
        avd_perms = [list(avd_names), list(reversed(avd_names)), ["Wear_OS.avd", "Pixel_9.avd", "Tablet_API35.avd", "Pixel_7.avd"]]
        for order in avd_perms:
            with patch("os.scandir", side_effect=_make_permuted_scandir(avd_root, order)):
                arts_avd, warn_avd = evaluate_rule(
                    avd_tight, DetectionContext(target_path=str(self.user_home), env=self.hermetic_env)
                )
            self.assertEqual(arts_avd, [], f"Android AVD incomplete scan must emit [] for order={order}")
            self.assertTrue(any("budget" in w.lower() for w in warn_avd))

        # When directory enumeration completes cleanly with tighter size cap, incomplete size still keeps REVIEW_ONLY protection
        jb_size_cap = _dc_replace(
            jb_rule_raw,
            targets=(jb_rule_raw.targets[0],),
            budget=RuleBudgetSpec(max_depth=4, max_entries=10, max_candidates=2, timeout_sec=5.0),
        )
        arts_jb_ok, _ = evaluate_rule(
            jb_size_cap, DetectionContext(target_path=str(self.user_home), env=self.hermetic_env)
        )
        self.assertTrue(len(arts_jb_ok) >= 1)
        self.assertTrue(all(a.recommended_action == RecommendedAction.REVIEW_ONLY for a in arts_jb_ok))

    def test_extended_investigation_only_ecosystems_and_windows_bloat_and_gaming(self):
        from disk_investigator.detectors.gaming import LauncherGamingDetector
        from disk_investigator.detectors.system import WindowsSystemBloatDetector

        # 1. Declarative rule fixtures for the 8 added investigation-only ecosystems
        new_rule_fixtures = [
            (self.local_app, "Packages\\Canonical.Ubuntu_79rhkp1fndgsc\\LocalState\\ext4.vhdx", "system.wsl2", RecommendedAction.BLOCK),
            (self.local_app, "Packages\\Contoso.HugeStoreApp_123\\LocalCache\\big.dat", "system.msix_packages", RecommendedAction.REVIEW_ONLY),
            (self.user_home, ".cargo\\registry\\cache\\crate.crate", "developer.rust", RecommendedAction.REVIEW_ONLY),
            (self.user_home, ".cargo\\credentials.toml", "developer.rust", RecommendedAction.BLOCK),
            (self.local_app, "uv\\cache\\wheels\\demo.whl", "developer.uv", RecommendedAction.REVIEW_ONLY),
            (self.local_app, "pnpm\\store\\v3\\files\\pkg.tgz", "developer.pnpm", RecommendedAction.REVIEW_ONLY),
            (self.local_app, "EpicGamesLauncher\\Saved\\webcache\\data.bin", "gaming.epic", RecommendedAction.REVIEW_ONLY),
            (self.local_app, "Riot Games\\Riot Client\\Logs\\client.log", "gaming.riot", RecommendedAction.REVIEW_ONLY),
            (self.local_app, "Packages\\Microsoft.GamingApp_8wekyb3d8bbwe\\LocalState\\meta.bin", "gaming.xbox", RecommendedAction.REVIEW_ONLY),
        ]
        for root, rel, _, _ in new_rule_fixtures:
            self._write_dummy_file(root, rel, 2048)

        det = DeclarativeRuleDetector()
        ctx = DetectionContext(target_path=str(self.user_home), env=self.hermetic_env)
        artifacts = ArtifactPolicyEngine.evaluate_all(det.detect(ctx))

        by_cap = {}
        for a in artifacts:
            by_cap.setdefault(a.capability_id, []).append(a)

        for _, _, cap_id, expected_action in new_rule_fixtures:
            self.assertIn(cap_id, by_cap, f"Missing detection for {cap_id}")
            self.assertTrue(
                any(a.recommended_action == expected_action for a in by_cap[cap_id]),
                f"Expected action {expected_action} in {cap_id}: {[(a.path, a.recommended_action) for a in by_cap[cap_id]]}",
            )

        # Ensure Xbox GamingApp is NOT double-emitted under system.msix_packages
        msix_paths = [a.canonical_path.lower() for a in by_cap.get("system.msix_packages", [])]
        self.assertFalse(any("microsoft.gamingapp_" in p for p in msix_paths))

        # 2. WindowsSystemBloatDetector + LauncherGamingDetector on isolated fake system drive
        fake_sys_drive = self.base / "FakeSysDrive"
        fake_win = fake_sys_drive / "Windows"
        self._write_dummy_file(fake_sys_drive, "Windows.old\\Users\\old.dat", 4096)
        self._write_dummy_file(fake_win, "SoftwareDistribution\\Download\\update.cab", 8192)
        self._write_dummy_file(fake_sys_drive, "hiberfil.sys", 16384)
        self._write_dummy_file(fake_sys_drive, "pagefile.sys", 32768)
        self._write_dummy_file(self.prog_data, "Epic\\EpicGamesLauncher\\VaultCache\\asset.pak", 4096)
        self._write_dummy_file(self.prog_files, "Epic Games\\Fortnite\\pak0.pak", 8192)
        self._write_dummy_file(fake_sys_drive, "Riot Games\\VALORANT\\live.pak", 8192)
        self._write_dummy_file(fake_sys_drive, "XboxGames\\Starfield\\content.bin", 16384)

        sandbox_env = dict(self.hermetic_env)
        sandbox_env["SystemDrive"] = str(fake_sys_drive)
        sandbox_env["SystemRoot"] = str(fake_win)
        sandbox_env["ProgramFiles"] = str(self.prog_files)
        sandbox_env["ProgramFiles(x86)"] = str(self.base / "Program Files (x86)")
        sandbox_env["DISK_INVESTIGATOR_FORCE_SYSTEM_BLOAT"] = "1"
        sb_ctx = DetectionContext(target_path=str(fake_sys_drive), env=sandbox_env)

        sys_arts = ArtifactPolicyEngine.evaluate_all(WindowsSystemBloatDetector().detect(sb_ctx))
        sys_types = {a.artifact_type for a in sys_arts}
        self.assertTrue({"windows_old", "windows_update_cache", "hibernation_file", "pagefile"}.issubset(sys_types))
        for a in sys_arts:
            self.assertIn(a.recommended_action, (RecommendedAction.REVIEW_ONLY, RecommendedAction.BLOCK))

        game_arts = ArtifactPolicyEngine.evaluate_all(LauncherGamingDetector().detect(sb_ctx))
        game_types = {a.artifact_type for a in game_arts}
        self.assertTrue({"epic_vault_cache", "epic_game_install", "riot_game_install", "xbox_game_install"}.issubset(game_types))
        for a in game_arts:
            self.assertEqual(a.recommended_action, RecommendedAction.REVIEW_ONLY)

        # None of these artifacts (even if spoofed) may enter CleanupPlan
        all_protected = list(artifacts) + list(sys_arts) + list(game_arts)
        plan = PlanGenerator(cache_dir=str(self.base / "plan_cache_ext")).generate_plan(str(self.user_home), all_protected)
        self.assertEqual(len(plan.items), 0, f"Protected investigation-only items entered plan: {[i.path for i in plan.items]}")

        # 3. CapabilityDiscovery covers all 8 new ecosystems cleanly
        disc_ext = CapabilityDiscovery(
            registry_probe=MockRegistryProbe([RegistryEntry("HKCU\\Epic", "Epic Games Launcher", "16.0")]),
            fs_probe=MockFileSystemProbe(
                [
                    str(self.local_app / "WSL"),
                    str(self.local_app / "Packages"),
                    str(self.user_home / ".cargo"),
                    str(self.local_app / "uv"),
                    str(self.local_app / "pnpm"),
                    str(self.prog_data / "Riot Games"),
                    str(self.prog_files / "ModifiableWindowsApps"),
                ],
                env={
                    **self.hermetic_env,
                    "ProgramFiles": str(self.prog_files),
                },
            ),
            exe_probe=MockExecutableProbe({}),
        )
        caps_ext = disc_ext.discover_all()
        for c_id in (
            "system.wsl2",
            "system.msix_packages",
            "developer.rust",
            "developer.uv",
            "developer.pnpm",
            "gaming.epic",
            "gaming.riot",
            "gaming.xbox",
        ):
            self.assertIn(c_id, caps_ext, f"Missing capability discovery for {c_id}")
            self.assertTrue(caps_ext[c_id].detected)


if __name__ == "__main__":
    unittest.main()
