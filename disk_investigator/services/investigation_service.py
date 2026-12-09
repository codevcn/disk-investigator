"""
Investigation Service: Orchestrates capability discovery, modular detectors,
and artifact correlation into a unified storage investigation report.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence

from ..classifiers.artifact_policy import ArtifactPolicyEngine
from ..discovery.capability_discovery import CapabilityDiscovery
from ..detectors.registry import DetectorRegistry, create_default_registry
from ..models import Capability, DetectionContext, Evidence, StorageArtifact
from .artifact_correlator import ArtifactCorrelator


def _enum_val(val: Any) -> str:
    return val.value if hasattr(val, "value") else str(val)


def _summarize_artifact(artifact: StorageArtifact) -> Dict[str, Any]:
    """Build a compact, token-efficient summary dict for an artifact."""
    reason = ""
    if artifact.evidence:
        # Surface policy/security guardrails first if present, else first detector reason.
        prioritized = None
        fallback = None
        for ev in artifact.evidence:
            msg = ev.message if isinstance(ev, Evidence) else (ev.get("message", "") if isinstance(ev, dict) else str(ev))
            if not msg:
                continue
            if fallback is None:
                fallback = msg
            if "SECURITY LOCK" in msg or "REVIEW_ONLY" in msg or "Investigation-only" in msg:
                prioritized = msg
                break
        chosen = prioritized or fallback or ""
        reason = chosen[:200] + ("..." if len(chosen) > 200 else "")

    item: Dict[str, Any] = {
        "artifact_id": artifact.artifact_id,
        "path": artifact.path,
        "domain": _enum_val(artifact.domain),
        "category": _enum_val(artifact.category),
        "artifact_type": artifact.artifact_type,
        "owner_app": artifact.owner_app,
        "capability_id": artifact.capability_id,
        "logical_bytes": artifact.logical_bytes,
        "recommended_action": _enum_val(artifact.recommended_action),
        "confidence": _enum_val(artifact.confidence),
        "measurement_complete": bool(artifact.measurement_complete),
    }
    alloc = getattr(artifact, "allocated_bytes", None)
    if alloc is not None:
        item["allocated_bytes"] = alloc
    if reason:
        item["summary_reason"] = reason
    return item


@dataclass
class InvestigationResult:
    """Consolidated result of a disk investigation."""

    target_path: str
    capabilities: Dict[str, Capability]
    artifacts: List[StorageArtifact]
    total_detected_bytes: int
    net_logical_bytes: int
    by_domain: Dict[str, int] = field(default_factory=dict)
    by_action: Dict[str, int] = field(default_factory=dict)
    by_category: Dict[str, int] = field(default_factory=dict)
    detector_runs: List[Dict[str, Any]] = field(default_factory=list)
    detector_errors: List[Dict[str, str]] = field(default_factory=list)
    coverage_status: str = "complete"  # "complete" or "partial"

    DEFAULT_SUMMARY_TOP_N = 15

    def to_dict(
        self,
        summary: bool = False,
        top_n: Optional[int] = None,
        domains: Optional[Sequence[str]] = None,
    ) -> Dict[str, Any]:
        domain_filter = {d.strip().lower() for d in (domains or []) if d and d.strip()}
        if not summary and top_n is None and not domain_filter:
            return {
                "target_path": self.target_path,
                "coverage_status": self.coverage_status,
                "capabilities_detected": {
                    cap_id: cap.to_dict()
                    for cap_id, cap in self.capabilities.items()
                    if cap.detected
                },
                "artifacts_count": len(self.artifacts),
                "artifacts": [a.to_dict() for a in self.artifacts],
                "total_detected_bytes": self.total_detected_bytes,
                "net_logical_bytes": self.net_logical_bytes,
                "by_domain": self.by_domain,
                "by_action": self.by_action,
                "by_category": self.by_category,
                "detector_runs": self.detector_runs,
                "detector_errors": self.detector_errors,
            }

        matching = list(self.artifacts)
        if domain_filter:
            matching = [
                a for a in matching
                if _enum_val(a.domain).lower() in domain_filter
            ]

        # Recompute scope aggregations cleanly when domain-filtered.
        if domain_filter:
            scoped_by_domain: Dict[str, int] = {}
            scoped_by_action: Dict[str, int] = {}
            scoped_by_category: Dict[str, int] = {}
            for a in matching:
                d_val = _enum_val(a.domain)
                act_val = _enum_val(a.recommended_action)
                cat_val = _enum_val(a.category)
                scoped_by_domain[d_val] = scoped_by_domain.get(d_val, 0) + a.logical_bytes
                scoped_by_action[act_val] = scoped_by_action.get(act_val, 0) + a.logical_bytes
                scoped_by_category[cat_val] = scoped_by_category.get(cat_val, 0) + a.logical_bytes
            scoped_detected_bytes = sum(a.logical_bytes for a in matching)
        else:
            scoped_by_domain = self.by_domain
            scoped_by_action = self.by_action
            scoped_by_category = self.by_category
            scoped_detected_bytes = self.total_detected_bytes

        effective_top = top_n if top_n is not None else (self.DEFAULT_SUMMARY_TOP_N if summary else None)
        if summary or effective_top is not None:
            matching.sort(key=lambda a: (-a.logical_bytes, a.canonical_path.lower()))

        matched_count = len(matching)
        if effective_top is not None:
            limited = matching[: max(0, effective_top)]
            truncated = matched_count > max(0, effective_top)
        else:
            limited = matching
            truncated = False

        if summary:
            caps_out: Dict[str, Any] = {
                cap_id: {
                    "version": cap.version,
                    "confidence": _enum_val(cap.confidence),
                }
                for cap_id, cap in self.capabilities.items()
                if cap.detected
            }
            artifacts_out = [_summarize_artifact(a) for a in limited]
        else:
            caps_out = {
                cap_id: cap.to_dict()
                for cap_id, cap in self.capabilities.items()
                if cap.detected
            }
            artifacts_out = [a.to_dict() for a in limited]

        payload: Dict[str, Any] = {
            "target_path": self.target_path,
            "coverage_status": self.coverage_status,
            "summary_mode": bool(summary),
            "capabilities_detected": caps_out,
            "artifacts_count": matched_count,
            "returned_artifacts_count": len(artifacts_out),
            "total_artifacts_count": len(self.artifacts),
            "truncated": truncated,
            "artifacts": artifacts_out,
            "total_detected_bytes": self.total_detected_bytes,
            "net_logical_bytes": self.net_logical_bytes,
            "by_domain": scoped_by_domain,
            "by_action": scoped_by_action,
            "by_category": scoped_by_category,
            "detector_errors": self.detector_errors,
        }
        if domain_filter:
            payload["filtered_domains"] = sorted(domain_filter)
            payload["filtered_detected_bytes"] = scoped_detected_bytes
        if summary:
            payload["detectors_run_count"] = len(self.detector_runs)
        else:
            payload["detector_runs"] = self.detector_runs
        return payload


class InvestigationService:
    """Coordinates the full storage investigation workflow."""

    def __init__(
        self,
        discovery: Optional[CapabilityDiscovery] = None,
        registry: Optional[DetectorRegistry] = None,
    ) -> None:
        self.discovery = discovery or CapabilityDiscovery()
        self.registry = registry or create_default_registry()

    def investigate(
        self,
        target_path: str,
        context: Optional[DetectionContext] = None,
    ) -> InvestigationResult:
        """Run discovery, applicable detectors, and correlate the findings."""
        env = dict(os.environ)

        # 1. Discover capabilities if not provided in context
        if context is None:
            caps = self.discovery.discover_all()
            context = DetectionContext(
                target_path=target_path,
                capabilities=caps,
                env=env,
            )
        elif not context.capabilities:
            context.capabilities = self.discovery.discover_all()

        # 2. Run applicable detectors
        raw_artifacts = self.registry.run_detectors(context)
        detector_runs = list(getattr(self.registry, "last_runs", []))
        detector_errors = list(getattr(self.registry, "last_errors", []))
        coverage_status = "partial" if detector_errors else "complete"

        # 3. Correlate and deduplicate artifacts
        correlated_artifacts = ArtifactCorrelator.correlate(raw_artifacts)

        # 4. Enforce security guardrails and false-positive policy hardening
        hardened_artifacts = ArtifactPolicyEngine.evaluate_all(correlated_artifacts)

        # 5. Calculate aggregated metrics
        total_detected_bytes = sum(a.logical_bytes for a in hardened_artifacts)
        net_logical_bytes = ArtifactCorrelator.calculate_net_bytes(hardened_artifacts)

        by_domain: Dict[str, int] = {}
        by_action: Dict[str, int] = {}
        by_category: Dict[str, int] = {}

        for a in hardened_artifacts:
            d_val = a.domain.value if hasattr(a.domain, "value") else str(a.domain)
            act_val = (
                a.recommended_action.value
                if hasattr(a.recommended_action, "value")
                else str(a.recommended_action)
            )
            cat_val = a.category.value if hasattr(a.category, "value") else str(a.category)

            by_domain[d_val] = by_domain.get(d_val, 0) + a.logical_bytes
            by_action[act_val] = by_action.get(act_val, 0) + a.logical_bytes
            by_category[cat_val] = by_category.get(cat_val, 0) + a.logical_bytes

        return InvestigationResult(
            target_path=target_path,
            capabilities=context.capabilities,
            artifacts=hardened_artifacts,
            total_detected_bytes=total_detected_bytes,
            net_logical_bytes=net_logical_bytes,
            by_domain=by_domain,
            by_action=by_action,
            by_category=by_category,
            detector_runs=detector_runs,
            detector_errors=detector_errors,
            coverage_status=coverage_status,
        )
