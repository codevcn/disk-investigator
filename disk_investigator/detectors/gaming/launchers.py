"""
Read-only gaming launcher detector for Epic Games, Riot Games, and Xbox/Microsoft Store games
located under ProgramData, Program Files, and drive-root libraries.
Strictly investigation-only (REVIEW_ONLY): uninstall/manage games via their respective launchers.
"""

from __future__ import annotations

import os
from typing import Dict, List, Set, Tuple

from ...backends.native_windows import _fast_dir_stats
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
from ..system.windows_bloat import should_scan_host_system_path


class LauncherGamingDetector(BaseDetector):
    """Detects Epic Games, Riot Games, and Xbox Games installs & launcher caches for read-only audit."""

    detector_id = "gaming.launchers"
    domain = ArtifactDomain.GAMING

    def applicable(self, context: DetectionContext) -> bool:
        return True

    def _emit_dir_artifact(
        self,
        path: str,
        art_type: str,
        category: ArtifactCategory,
        owner_app: str,
        capability_id: str,
        guidance: str,
    ) -> StorageArtifact | None:
        canon = canonicalize_path(path)
        if not os.path.isdir(canon) or is_reparse_point(canon):
            return None
        try:
            log_b, alloc_b, _, clean = _fast_dir_stats(canon)
            mtime = os.path.getmtime(canon)
        except (OSError, PermissionError):
            return None

        is_install = category == ArtifactCategory.GAME_INSTALL
        return StorageArtifact(
            artifact_id=generate_artifact_id(canon, art_type, self.detector_id),
            path=canon,
            canonical_path=canon,
            domain=self.domain,
            category=category,
            artifact_type=art_type,
            owner_app=owner_app,
            capability_id=capability_id,
            source_detector=self.detector_id,
            logical_bytes=log_b,
            allocated_bytes=alloc_b,
            mtime=mtime,
            regenerability=Regenerability.NONE if is_install else Regenerability.FULL,
            user_data_probability=UserDataProbability.HIGH if is_install else UserDataProbability.LOW,
            recovery_cost=RecoveryCost.HIGH if is_install else RecoveryCost.LOW,
            recommended_action=RecommendedAction.REVIEW_ONLY,
            confidence=Confidence.HIGH if clean else Confidence.MEDIUM,
            measurement_complete=clean,
            measurement_warnings=[] if clean else ["Incomplete directory scan during launcher audit"],
            evidence=[
                Evidence(
                    kind="gaming_launcher_audit",
                    source=self.detector_id,
                    value=canon,
                    message=guidance,
                )
            ],
        )

    def _scan_immediate_subdirs_or_root(
        self,
        root_dir: str,
        context: DetectionContext,
        seen: Set[str],
        art_type: str,
        owner_app: str,
        capability_id: str,
        guidance: str,
    ) -> List[StorageArtifact]:
        if not should_scan_host_system_path(root_dir, context):
            return []
        canon_root = canonicalize_path(root_dir)
        if not os.path.isdir(canon_root) or is_reparse_point(canon_root):
            return []

        results: List[StorageArtifact] = []
        subdirs: List[str] = []
        try:
            with os.scandir(canon_root) as it:
                for entry in it:
                    if entry.is_dir(follow_symlinks=False) and not is_reparse_point(entry.path):
                        subdirs.append(entry.path)
        except (OSError, PermissionError):
            return []

        subdirs.sort(key=lambda p: p.lower())
        if subdirs:
            for sd in subdirs:
                key = canonicalize_path(sd).lower()
                if key in seen:
                    continue
                seen.add(key)
                art = self._emit_dir_artifact(
                    sd, art_type, ArtifactCategory.GAME_INSTALL, owner_app, capability_id, guidance
                )
                if art:
                    results.append(art)
        else:
            key = canon_root.lower()
            if key not in seen:
                seen.add(key)
                art = self._emit_dir_artifact(
                    canon_root, art_type, ArtifactCategory.GAME_INSTALL, owner_app, capability_id, guidance
                )
                if art:
                    results.append(art)

        return results

    def detect(self, context: DetectionContext) -> List[StorageArtifact]:
        artifacts: List[StorageArtifact] = []
        seen: Set[str] = set()
        env: Dict[str, str] = context.env or {}

        program_data = (env.get("PROGRAMDATA") or os.environ.get("PROGRAMDATA") or "C:\\ProgramData").strip()
        prog_files = (env.get("ProgramFiles") or os.environ.get("ProgramFiles") or "C:\\Program Files").strip()
        prog_files_x86 = (env.get("ProgramFiles(x86)") or os.environ.get("ProgramFiles(x86)") or "C:\\Program Files (x86)").strip()
        sys_drive = (env.get("SystemDrive") or os.environ.get("SystemDrive") or "C:").strip()
        sys_drive_root = sys_drive + "\\" if len(sys_drive) == 2 and sys_drive[1] == ":" else sys_drive

        drive_roots: List[str] = [sys_drive_root]
        if context.target_path:
            tgt_drive, _ = os.path.splitdrive(canonicalize_path(context.target_path))
            if tgt_drive:
                tgt_root = tgt_drive + "\\"
                if tgt_root.lower() not in {d.lower() for d in drive_roots}:
                    drive_roots.append(tgt_root)

        # Single-dir cache specs under ProgramData
        cache_specs: List[Tuple[str, str, ArtifactCategory, str, str, str]] = [
            (
                os.path.join(program_data, "Epic", "EpicGamesLauncher", "VaultCache"),
                "epic_vault_cache",
                ArtifactCategory.GAME_CACHE,
                "epic_games",
                "gaming.epic",
                "Epic Games Launcher Unreal/marketplace VaultCache; inspect before clearing via launcher (investigation-only).",
            ),
            (
                os.path.join(program_data, "Riot Games", "Metadata"),
                "riot_metadata_cache",
                ArtifactCategory.GAME_CACHE,
                "riot_games",
                "gaming.riot",
                "Riot Client patch and launcher metadata cache (investigation-only).",
            ),
        ]

        for raw_p, a_type, cat, owner, cap_id, msg in cache_specs:
            if not should_scan_host_system_path(raw_p, context):
                continue
            key = canonicalize_path(raw_p).lower()
            if key in seen:
                continue
            seen.add(key)
            art = self._emit_dir_artifact(raw_p, a_type, cat, owner, cap_id, msg)
            if art:
                artifacts.append(art)

        # Multi-title game installation roots
        install_roots: List[Tuple[str, str, str, str, str]] = [
            (
                os.path.join(prog_files, "Epic Games"),
                "epic_game_install",
                "epic_games",
                "gaming.epic",
                "Epic Games installation directory; uninstall cleanly via Epic Games Launcher (investigation-only).",
            ),
            (
                os.path.join(prog_files_x86, "Epic Games"),
                "epic_game_install",
                "epic_games",
                "gaming.epic",
                "Epic Games (x86) installation directory; uninstall cleanly via Epic Games Launcher (investigation-only).",
            ),
            (
                os.path.join(prog_files, "ModifiableWindowsApps"),
                "xbox_modifiable_install",
                "xbox_games",
                "gaming.xbox",
                "Xbox / Microsoft Store modifiable PC game files; manage via Xbox App or Windows Settings (investigation-only).",
            ),
        ]

        for dr in drive_roots:
            install_roots.append((
                os.path.join(dr, "Riot Games"),
                "riot_game_install",
                "riot_games",
                "gaming.riot",
                "Riot Games installation directory; uninstall via Riot Client or Windows Settings > Installed apps (investigation-only).",
            ))
            install_roots.append((
                os.path.join(dr, "XboxGames"),
                "xbox_game_install",
                "xbox_games",
                "gaming.xbox",
                "Xbox PC game library directory; uninstall via Xbox App or Windows Settings (investigation-only).",
            ))
            install_roots.append((
                os.path.join(dr, "Epic Games"),
                "epic_game_install",
                "epic_games",
                "gaming.epic",
                "Epic Games library directory; uninstall cleanly via Epic Games Launcher (investigation-only).",
            ))

        for root_p, a_type, owner, cap_id, msg in install_roots:
            artifacts.extend(
                self._scan_immediate_subdirs_or_root(
                    root_p, context, seen, a_type, owner, cap_id, msg
                )
            )

        return artifacts
