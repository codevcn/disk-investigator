"""
Unit tests for ScanService and DrilldownService.
"""

import os
import tempfile
import unittest
from disk_investigator.services import ScanService, DrilldownService
from disk_investigator.models import BackendKind


class TestServices(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.base_path = self.temp_dir.name

        self.cache_dir = os.path.join(self.base_path, ".cache")
        self.service = ScanService(cache_dir=self.cache_dir)
        self.drill_service = DrilldownService(self.service)

        # Create sample folder hierarchy
        self.hotspot = os.path.join(self.base_path, "hotspot")
        os.makedirs(self.hotspot)
        with open(os.path.join(self.hotspot, "heavy.bin"), "wb") as f:
            f.write(b"0" * (1024 * 100))  # 100 KB

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_scan_and_snapshot_lifecycle(self):
        snapshot = self.service.scan_path(self.base_path, depth=2)
        self.assertTrue(snapshot.snapshot_id.startswith("snap_"))
        self.assertGreater(snapshot.summary["total_bytes"], 0)

        # Verify snapshot was saved
        loaded = self.service.load_snapshot(snapshot.snapshot_id)
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded.snapshot_id, snapshot.snapshot_id)

    def test_drilldown_service(self):
        root_snap = self.service.scan_path(self.base_path, depth=1)
        drill_res = self.drill_service.drilldown(
            target_path=self.hotspot,
            depth=2,
            parent_snapshot_id=root_snap.snapshot_id,
        )
        self.assertEqual(drill_res["parent_snapshot_id"], root_snap.snapshot_id)
        self.assertTrue(drill_res["snapshot_id"].startswith("snap_"))
        self.assertGreaterEqual(len(drill_res["dominant_consumers"]), 1)

    def test_investigation_summary_top_and_domain_filters_and_cli(self):
        import io
        import json
        from contextlib import redirect_stdout
        from disk_investigator import cli
        from disk_investigator.models import (
            ArtifactCategory,
            ArtifactDomain,
            Capability,
            Confidence,
            Evidence,
            RecommendedAction,
            RecoveryCost,
            Regenerability,
            StorageArtifact,
            UserDataProbability,
        )
        from disk_investigator.services.investigation_service import InvestigationResult

        arts = []
        for idx, (dom, sz, act) in enumerate(
            [
                (ArtifactDomain.SYSTEM, 5_000_000_000, RecommendedAction.BLOCK),
                (ArtifactDomain.DEVELOPER, 800_000_000, RecommendedAction.REVIEW_ONLY),
                (ArtifactDomain.DEVELOPER, 120_000_000, RecommendedAction.TYPED_CLEANUP),
                (ArtifactDomain.GAMING, 20_000_000_000, RecommendedAction.REVIEW_ONLY),
                (ArtifactDomain.BROWSER, 45_000_000, RecommendedAction.RECYCLE_KNOWN_CACHE),
            ]
        ):
            ev_list = [
                Evidence(
                    kind="verbose_trace",
                    source="test",
                    value=f"C:\\dummy\\{idx}",
                    message="Detailed forensic line " + ("X" * 350),
                )
                for _ in range(4)
            ]
            arts.append(
                StorageArtifact(
                    artifact_id=f"art_{idx}",
                    path=f"C:\\dummy\\item_{idx}",
                    canonical_path=f"C:\\dummy\\item_{idx}",
                    domain=dom,
                    category=ArtifactCategory.CACHE,
                    artifact_type="test_art",
                    owner_app="test_app",
                    capability_id="developer.gradle",
                    source_detector="test.det",
                    logical_bytes=sz,
                    allocated_bytes=sz,
                    regenerability=Regenerability.FULL,
                    user_data_probability=UserDataProbability.LOW,
                    recovery_cost=RecoveryCost.LOW,
                    recommended_action=act,
                    confidence=Confidence.HIGH,
                    evidence=ev_list,
                )
            )

        caps = {
            "developer.gradle": Capability(
                capability_id="developer.gradle",
                detected=True,
                confidence=Confidence.HIGH,
                version="8.5",
                data_roots=[r"C:\Users\t\.gradle"],
                evidence=[Evidence("probe", "fs", r"C:\Users\t\.gradle", "Large probe log " + ("Y" * 400))],
            )
        }
        res = InvestigationResult(
            target_path="C:\\dummy",
            capabilities=caps,
            artifacts=arts,
            total_detected_bytes=sum(a.logical_bytes for a in arts),
            net_logical_bytes=sum(a.logical_bytes for a in arts),
            by_domain={"system": 5_000_000_000, "developer": 920_000_000, "gaming": 20_000_000_000, "browser": 45_000_000},
            by_action={"BLOCK": 5_000_000_000, "REVIEW_ONLY": 20_800_000_000, "TYPED_CLEANUP": 120_000_000, "RECYCLE_KNOWN_CACHE": 45_000_000},
            by_category={"cache": 25_965_000_000},
            detector_runs=[{"detector_id": f"det_{i}", "status": "complete", "artifacts": 1} for i in range(20)],
            detector_errors=[],
        )

        full_json = json.dumps(res.to_dict())
        sum_dict = res.to_dict(summary=True, top_n=2)
        sum_json = json.dumps(sum_dict)

        self.assertLess(len(sum_json), len(full_json) * 0.4)
        self.assertTrue(sum_dict["summary_mode"])
        self.assertTrue(sum_dict["truncated"])
        self.assertEqual(sum_dict["returned_artifacts_count"], 2)
        self.assertEqual(sum_dict["total_artifacts_count"], 5)
        self.assertNotIn("detector_runs", sum_dict)
        self.assertEqual(sum_dict["detectors_run_count"], 20)
        # Sorted descending: Gaming 20GB first, System 5GB second
        self.assertEqual(sum_dict["artifacts"][0]["logical_bytes"], 20_000_000_000)
        self.assertEqual(sum_dict["artifacts"][1]["logical_bytes"], 5_000_000_000)
        self.assertNotIn("evidence", sum_dict["artifacts"][0])

        dom_dict = res.to_dict(summary=True, top_n=10, domains=["developer"])
        self.assertEqual(dom_dict["filtered_domains"], ["developer"])
        self.assertEqual(dom_dict["artifacts_count"], 2)
        self.assertFalse(dom_dict["truncated"])
        self.assertEqual(dom_dict["filtered_detected_bytes"], 920_000_000)

        # CLI argument validation error exit code 1 with valid JSON
        from unittest.mock import patch
        with patch("disk_investigator.cli.notify_if_update_available", return_value=None):
            buf = io.StringIO()
            with redirect_stdout(buf):
                with self.assertRaises(SystemExit) as cm:
                    cli.main(["--compact", "investigate", "--domain", "not_a_domain", self.base_path])
            self.assertEqual(cm.exception.code, 1)
            self.assertEqual(json.loads(buf.getvalue())["status"], "error")

            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                with self.assertRaises(SystemExit) as cm2:
                    cli.main(["--compact", "investigate", "--top", "-3", self.base_path])
            self.assertEqual(cm2.exception.code, 1)
            self.assertEqual(json.loads(buf2.getvalue())["status"], "error")


if __name__ == "__main__":
    unittest.main()
