# Architecture Specification: General-Purpose Windows AI Storage Investigator

## 1. Architectural Philosophy

The system enforces a strict, layered separation between **Reasoning**, **Ecosystem Discovery**, **Modular Detectors**, **Artifact Correlation**, **Policy Hardening**, and **Typed Action Execution**:

```text
                               +-----------------------------------+
                               |          USER PROMPT              |
                               +-----------------------------------+
                                                 │
                                                 ▼
                               +-----------------------------------+
                               |        GOOGLE ANTIGRAVITY         |
                               |      Skill: /disk-investigator      |
                               +-----------------------------------+
                                                 │
                                                 ▼ (Subprocess CLI)
                      +───────────────────────────────────────────────────────+
                      | Disk Investigator Harness (disk-investigator.exe /   |
                      |                    python -m disk_investigator)       |
                      |                                                       |
                      |   [path_policy.py]       [capabilities.py]            |
                      |   - Windows Junctions    - Host diagnostics           |
                      |   - System Blacklist     - Elevation check (non-admin)|
                      |   - Cloud Sync check                                  |
                      +───────────────────────────────────────────────────────+
                                                 │
                                                 ▼
                      +───────────────────────────────────────────────────────+
                      |       Capability Discovery Engine (probes.py)         |
                      |  Non-invasive probes: Registry, FileSystem, Executable |
                      |  17 Ecosystems: Chrome, Edge, Outlook, Teams,         |
                      |  Premiere, AE, DaVinci, CapCut, OBS, Steam, Docker,   |
                      |  VS Code, Node, Python, Ollama, HuggingFace           |
                      +───────────────────────────────────────────────────────+
                                                 │
                                                 ▼
                      +───────────────────────────────────────────────────────+
                      |       Detector Registry (detectors/registry.py)       |
                      |  Error-isolated execution of modular domain detectors |
                      |  - system/ (user_temp, crash_dump)                    |
                      |  - browser/ (chromium: Chrome, Edge)                  |
                      |  - office/ (outlook, office_cache, teams)             |
                      |  - creator/ (adobe, davinci, capcut)                  |
                      |  - streaming/ (obs)                                   |
                      |  - gaming/ (steam)                                    |
                      |  - developer/ (node, python, build, docker)           |
                      |  - ai_ml/ (ollama, huggingface)                       |
                      |  - general/ (large_files, dicom medical)              |
                      +───────────────────────────────────────────────────────+
                                                 │
                                                 ▼
                      +───────────────────────────────────────────────────────+
                      |         Artifact Correlator (services/)               |
                      |  - Canonical path deduplication                       |
                      |  - Conservative conflict resolution (fail-closed)     |
                      |  - Parent/child containment annotation                |
                      |  - Net non-overlapping byte accounting                |
                      +───────────────────────────────────────────────────────+
                                                 │
                                                 ▼
                      +───────────────────────────────────────────────────────+
                      |   Artifact Policy Engine (classifiers/artifact_policy)|
                      |  - Layer 1: Hard Path Policy (OS system/sync roots)   |
                      |  - Layer 2: Semantic Rules (Footage BLOCK, PST BLOCK, |
                      |             DICOM BLOCK, VHDX BLOCK, AI models REVIEW)|
                      |  - Layer 3: Domain Policy (Low user data probability) |
                      +───────────────────────────────────────────────────────+
                                                 │
                                                 ▼
                      +───────────────────────────────────────────────────────+
                      |              Plan Generator (Schema v3)               |
                      |  - DPAPI-protected HMAC-SHA256 signature & TTL expiry |
                      |  - NTFS FileIdInfo + sha256-stat-tree-v1 snapshots    |
                      |  - Compiled D07 investigation-only barrier            |
                      +───────────────────────────────────────────────────────+
                                                 │
                                                 ▼
                      =========================================================
                      [    NATIVE TKINTER HUMAN APPROVAL GATE (NO BYPASS)     ]
                      =========================================================
                                                 │ (Single-Use Selection Grant)
                                                 ▼
                      +───────────────────────────────────────────────────────+
                      |     Safe Executor & Action Registry (cleanup/)        |
                      |  - Schema version 3 strict parser & expiration check  |
                      |  - Cross-process execution lock + HMAC verification   |
                      |  - Target binding & D07 structural policy validation  |
                      |  - COM PreDeleteItem TOCTOU & NTFS identity check     |
                      |  - Fail-closed tri-state process guard (never kills)  |
                      |  - CLI purges (`npm`/`pip`/`docker`): REVIEW_ONLY     |
                      |  - COM IFileOperation + RestrictedPreview gate      |
                      |  - CLI contract: JSON status + exit codes 0..5      |
                      +───────────────────────────────────────────────────────+
```

---

## 2. Key Component Responsibilities

| Component | Module | Primary Responsibility |
| :--- | :--- | :--- |
| **Domain Contracts** | `models.py` | Universal definitions: `StorageArtifact`, `Capability`, `DetectionContext`, `Evidence`. Strict fail-closed defaults (`Regenerability.NONE`, `UserDataProbability.HIGH`, `RecoveryCost.IMPOSSIBLE`, `RecommendedAction.REVIEW_ONLY`). |
| **Capability Discovery** | `discovery/` | Non-invasive detection of 17 application capabilities across 8 domains via `RegistryProbe`, `FileSystemProbe`, and `ExecutableProbe` protocols. |
| **Detector Registry** | `detectors/registry.py` | Manages extensible `Detector` instances. Enforces fault isolation and fault visibility (complete vs partial coverage reporting). |
| **Modular Detectors** | `detectors/` | Subpackages for `system`, `browser`, `office`, `creator`, `streaming`, `gaming`, `developer`, `ai_ml`, and `general`. |
| **Artifact Correlator** | `services/artifact_correlator.py` | Deduplicates artifacts for the same canonical path, resolves conflicting risk/action attributes conservatively (non-cleanup actions strictly override cleanup), and prevents double-counting nested bytes. |
| **Policy Engine** | `classifiers/artifact_policy.py` | 3-tier security guardrails ensuring user documents, original footage, email archives, medical records, and running app caches are protected from deletion. |
| **Typed Action Framework** | `cleanup/action_registry.py` | Dispatches typed actions (`BROWSER_CACHE_PURGE`, `CREATOR_CACHE_PURGE`, etc.), enforces tri-state process guards (`check_process_state`), and fails closed for `REVIEW_ONLY` CLI purges (`DOCKER_PRUNE_SCOPE_UNVERIFIED` / `CLI_PURGE_SCOPE_UNVERIFIED`). |
| **Plan Generator v3** | `cleanup/plan_generator.py` | Prepares auditable `CleanupPlan` (Schema `v3`, `expires_at` TTL) with DPAPI-keyed HMAC-SHA256 signature, NTFS `FileIdInfo` + `sha256-stat-tree-v1` snapshots, overlapping-item removal, and compiled D07 barrier. |
| **Safe Executor** | `cleanup/safe_executor.py` | Enforces Schema `v3` strict parsing, expiry, concurrency lease, Native Tkinter GUI single-use `ApprovalGrant`, policy/structure validation, tri-state process guard, COM `IFileOperation` + `PreDeleteItem` TOCTOU checks, and `RestrictedPreviewRecycleBackend` (`RECYCLE_BACKEND_PENDING_NATIVE_VERIFICATION`) on public preview builds. |
| **Platform Win32** | `platform/windows/` | DPAPI key storage + owner-only DACL, NTFS identity & `sha256-stat-tree-v1`, fixed-volume/ADS/placeholder checks, pure `ctypes` COM `IFileOperation` Recycle Bin & restore. |
| **Declarative Rules** | `detectors/rule_engine/`, `rules/` | Stdlib JSON schema `v1.0` validator & bounded non-reparse matcher covering 13 priority browser/dev/Android/AI-agent ecosystems. |
| **Portable Skill** | `skills/disk-investigator/` | Multi-agent skill package (`SKILL.md`, `agents/openai.yaml`, `adapters/claude-code/SKILL.md`, `references/*`). |
