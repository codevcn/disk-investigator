"""
Read-only Windows OS storage bloat detector (Windows.old, SoftwareDistribution, hiberfil.sys, pagefile.sys, swapfile.sys).
Strictly investigation-only (REVIEW_ONLY / BLOCK); never feeds into destructive CleanupPlan.
"""

from __future__ import annotations

import os
from typing import Dict, List, Optional, Tuple

from ...backends.native_windows import _fast_dir_stats, get_path_size_pair
from ...models import (
    ArtifactCategory,
    ArtifactDomain,
    Confidence,
    DetectionContext,
    Evidence,
    RecommendedAction,
    RecoveryCost,
    Regenerability,
    StorageArtifact,
    UserDataProbability,
    generate_artifact_id,
)
from ...path_policy import canonicalize_path, is_reparse_point
from ..base import BaseDetector


def should_scan_host_system_path(candidate: str, context: DetectionContext) -> bool:
    """
    Allow scanning synthetic paths injected into context.env inside temp sandboxes,
    while skipping unrelated host OS C:\\ paths during isolated Temp-based test runs.
    """
    if context.env.get("DISK_INVESTIGATOR_FORCE_SYSTEM_BLOAT") == "1":
        return True

    target_lower = canonicalize_path(context.target_path).lower() if context.target_path else ""
    temp_markers = ("\\appdata\\local\\temp", "\\windows\\temp", "\\temp\\", "\\tmp\\")
    in_temp_sandbox = any(m in target_lower for m in temp_markers)
    if not in_temp_sandbox:
        return True

    cand_lower = canonicalize_path(candidate).lower()
    if target_lower and (cand_lower == target_lower or cand_lower.startswith(target_lower + "\\")):
        return True
    # Allow explicit test sandbox injections under any Temp dir if candidate itself resides in a temp fixture.
    return any(m in cand_lower for m in temp_markers)


class WindowsSystemBloatDetector(BaseDetector):
    """Detects major Windows system-level space consumers for read-only audit."""

    detector_id = "system.windows_bloat"
    domain = ArtifactDomain.SYSTEM

    def applicable(self, context: DetectionContext) -> bool:
        return True

    def detect(self, context: DetectionContext) -> List[StorageArtifact]:
        artifacts: List[StorageArtifact] = []
        env: Dict[str, str] = context.env or {}

        sys_drive = (env.get("SystemDrive") or os.environ.get("SystemDrive") or "C:").strip()
        if len(sys_drive) == 2 and sys_drive[1] == ":":
            sys_drive_root = sys_drive + "\\"
        else:
            sys_drive_root = sys_drive

        sys_root = (env.get("SystemRoot") or os.environ.get("SystemRoot") or os.path.join(sys_drive_root, "Windows")).strip()

        dir_specs: List[Tuple[str, str, ArtifactCategory, RecommendedAction, Regenerability, RecoveryCost, str]] = [
            (
                os.path.join(sys_drive_root, "Windows.old"),
                "windows_old",
                ArtifactCategory.TEMPORARY,
                RecommendedAction.REVIEW_ONLY,
                Regenerability.NONE,
                RecoveryCost.HIGH,
                "Previous Windows installation backup; reclaim safely via Windows Settings > System > Storage > Temporary files or Disk Cleanup (cleanmgr), never raw delete.",
            ),
            (
                os.path.join(sys_root, "SoftwareDistribution", "Download"),
                "windows_update_cache",
                ArtifactCategory.CACHE,
                RecommendedAction.REVIEW_ONLY,
                Regenerability.FULL,
                RecoveryCost.LOW,
                "Windows Update download cache; reclaim safely via Storage Sense / Disk Cleanup or Windows Update maintenance, never raw delete.",
            ),
        ]

        for raw_path, art_type, cat, action, regen, rec_cost, guidance in dir_specs:
            if not should_scan_host_system_path(raw_path, context):
                continue
            canon = canonicalize_path(raw_path)
            if not os.path.isdir(canon) or is_reparse_point(canon):
                continue
            try:
                log_b, alloc_b, _, clean = _fast_dir_stats(canon)
                mtime = os.path.getmtime(canon)
            except (OSError, PermissionError):
                continue

            owner = "windows_update" if art_type == "windows_update_cache" else "windows_bloat"
            artifacts.append(
                StorageArtifact(
                    artifact_id=generate_artifact_id(canon, art_type, self.detector_id),
                    path=canon,
                    canonical_path=canon,
                    domain=self.domain,
                    category=cat,
                    artifact_type=art_type,
                    owner_app=owner,
                    capability_id="system.windows_bloat",
                    source_detector=self.detector_id,
                    logical_bytes=log_b,
                    allocated_bytes=alloc_b,
                    mtime=mtime,
                    regenerability=regen,
                    user_data_probability=UserDataProbability.HIGH if cat == ArtifactCategory.TEMPORARY else UserDataProbability.LOW,
                    recovery_cost=rec_cost,
                    recommended_action=action,
                    confidence=Confidence.HIGH if clean else Confidence.MEDIUM,
                    measurement_complete=clean,
                    measurement_warnings=[] if clean else ["Directory traversal encountered access-restricted Windows system entries"],
                    evidence=[
                        Evidence(
                            kind="system_bloat_audit",
                            source=self.detector_id,
                            value=canon,
                            message=guidance,
                        )
                    ],
                )
            )

        file_specs: List[Tuple[str, str, str]] = [
            (
                os.path.join(sys_drive_root, "hiberfil.sys"),
                "hibernation_file",
                "Windows hibernation memory image; resize or disable only via elevated 'powercfg /hibernate off'. Strictly protected.",
            ),
            (
                os.path.join(sys_drive_root, "pagefile.sys"),
                "pagefile",
                "Windows virtual memory paging file; manage only via System Properties > Advanced > Performance. Strictly protected.",
            ),
            (
                os.path.join(sys_drive_root, "swapfile.sys"),
                "swapfile",
                "Windows kernel swap backing file for UWP/modern apps. Strictly protected.",
            ),
        ]

        for raw_path, art_type, guidance in file_specs:
            if not should_scan_host_system_path(raw_path, context):
                continue
            canon = canonicalize_path(raw_path)
            if not os.path.isfile(canon) or is_reparse_point(canon):
                continue
            try:
                log_b, alloc_b = get_path_size_pair(canon)
                mtime = os.lstat(canon).st_mtime
            except (OSError, PermissionError):
                continue

            artifacts.append(
                StorageArtifact(
                    artifact_id=generate_artifact_id(canon, art_type, self.detector_id),
                    path=canon,
                    canonical_path=canon,
                    domain=self.domain,
                    category=ArtifactCategory.VIRTUAL_DISK,
                    artifact_type=art_type,
                    owner_app="windows_bloat",
                    capability_id="system.windows_bloat",
                    source_detector=self.detector_id,
                    logical_bytes=log_b,
                    allocated_bytes=alloc_b,
                    mtime=mtime,
                    regenerability=Regenerability.NONE,
                    user_data_probability=UserDataProbability.HIGH,
                    recovery_cost=RecoveryCost.IMPOSSIBLE,
                    recommended_action=RecommendedAction.BLOCK,
                    confidence=Confidence.HIGH,
                    evidence=[
                        Evidence(
                            kind="kernel_system_file",
                            source=self.detector_id,
                            value=canon,
                            message=guidance,
                        )
                    ],
                )
            )

        return artifacts
