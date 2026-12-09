# PROJECT STATE: General-Purpose Windows AI Storage Investigator

## 1. Architecture (V2.2.0 General-Purpose Windows AI Storage Investigator)
- **Role**: AI-native multi-domain storage investigator and optimizer for Windows 11.
- **Core Separation**:
  - **Reasoning Layer**: Google Antigravity Agent Skill (`/disk-investigator` canonical; historical `/disk-cleanup` in `v2.x`) + ChatGPT Web Orchestrator.
  - **Ecosystem Discovery Layer**: `CapabilityDiscovery` with hermetic probe abstraction (`RegistryProbe`, `FileSystemProbe`, `ExecutableProbe`) discovering 17 ecosystem capabilities across 8 domains.
  - **Modular Detector Layer**: `DetectorRegistry` managing extensible `Detector` instances across System, Browser, Office, Creator, Streaming, Gaming, Developer, AI/ML, and Medical DICOM.
  - **Correlation & Aggregation Layer**: `ArtifactCorrelator` performing canonical path deduplication, conservative conflict resolution (fail-closed), parent-child containment detection, and net non-overlapping byte accounting.
  - **Policy & Safety Layer**: `ArtifactPolicyEngine` enforcing 3-tier hierarchical security guardrails:
    - Layer 1: Hard Path Policy (OS System32/WinSxS, Cloud Sync roots, User Profile root protection).
    - Layer 2: Semantic Protection Rules (DICOM medical data [BLOCK], Video footage/recordings [BLOCK], Creative projects [BLOCK], Outlook PST [BLOCK], OST [REVIEW_ONLY], AI models [REVIEW_ONLY], Steam games [REVIEW_ONLY], Stale user docs [REVIEW_ONLY]).
    - Layer 3: Domain Policy (cleanable items require LOW user data probability and TYPED_CLEANUP / RECYCLE).
  - **Execution & Action Framework**:
    - `PlanGenerator`: Generates Schema v2 `CleanupPlan` with HMAC-SHA256 signature, eliminating overlapping items and excluding blocked items.
    - `ActionRegistry`: Typed action handlers (`RECYCLE_PATH`, `NPM_CACHE_CLEAN`, `PIP_CACHE_PURGE`, `DOCKER_BUILDER_PRUNE`, `BROWSER_CACHE_PURGE`, `OFFICE_CACHE_PURGE`, `CREATOR_CACHE_PURGE`, `GAMING_CACHE_PURGE`, `STREAMING_LOGS_PURGE`).
    - Process Running Guard: Actively running applications (Chrome, Edge, OBS, Premiere, Teams) are never terminated; active caches are skipped safely.
    - `SafeExecutor`: Enforces `schema_version == 2`, rejects legacy v1 plans with `LEGACY_PLAN_UNSUPPORTED`, verifies HMAC integrity, conducts pre-flight TOCTOU verification, and moves files to Windows Recycle Bin (`SHFileOperationW`).

## 2. Completed Milestones
- [x] Initial research & comparison of 7 storage tools.
- [x] Phase 0: Freeze baseline & verify 62 legacy tests.
- [x] Phase 1: Universal Domain Contracts (`StorageArtifact`, `Capability`, `DetectionContext`, `Evidence` in `models.py`).
- [x] Phase 2: Capability Discovery (`probes.py`, `capability_discovery.py`, 17 application capabilities).
- [x] Phase 3: Detector Registry & Investigation Service (`base.py`, `registry.py`, `artifact_correlator.py`, `investigation_service.py`).
- [x] Phase 4A: System, Browser & Office Detectors (`user_temp.py`, `crash_dump.py`, `chromium.py`, `outlook.py`, `office_cache.py`, `teams.py`, `dicom.py`).
- [x] Phase 4B: Creator, Streaming & Gaming Detectors (`adobe.py`, `davinci.py`, `capcut.py`, `obs.py`, `steam.py`).
- [x] Phase 4C: Developer & AI/ML Detectors (`node`, `python`, `build`, `docker`, `ollama.py`, `huggingface.py`).
- [x] Phase 5: Policy Engine & False-Positive Hardening (`artifact_policy.py`, 13 mandatory false-positive tests in `test_false_positives.py`).
- [x] Phase 6: Typed Action Framework & Plan Schema v2 (`action_types.py`, `action_registry.py`, `schema_version = 2`, HMAC sealing).
- [x] Phase 7: CLI, Skill & Documentation (`discover-capabilities`, `investigate`, upgraded `cleanup-plan`, updated `SKILL.md`).
- [x] Hardening Review Gates (V22-FINAL-01 to V22-FINAL-13):
  - [x] V22-FINAL-01 & 02: Strict allowlist for executable actions in `PlanGenerator` (`KEEP` & `UNINSTALL_VIA_APP` strictly excluded).
  - [x] V22-FINAL-03: `ArtifactCorrelator` conservative precedence: non-cleanup actions strictly override cleanup.
  - [x] V22-FINAL-04 & 05: `PlanItem` semantic provenance & `action_binding` sealed with HMAC-SHA256 across all execution fields.
  - [x] V22-FINAL-06: Target-binding pre-flight verification across Browser, Office, Creator, Gaming, and Streaming caches.
  - [x] V22-FINAL-07: Tri-state process guards (`RUNNING`, `NOT_RUNNING`, `UNKNOWN`) failing closed on any tasklist error/timeout.
  - [x] V22-FINAL-08: Detector fault visibility exposing `detector_runs`, `detector_errors`, and `coverage_status` in report.
  - [x] V22-FINAL-09: Package version set to `2.2.0`.
  - [x] V22-FINAL-10: Documentation consistency across README, Architecture, Skill, and Project State.
  - [x] V22-FINAL-11: Full Windows GitHub CI passing.
  - [x] V22-FINAL-12: CLI smoke tests verified for all V2.2 commands.
  - [x] V22-FINAL-13: Production release V2.2.0 sign-off.

## 3. Completed Milestones (V2.3.0 Standalone Uninstaller & Unified Lifecycle Engine)
- [x] Shared Core Lifecycle Engine:
  - `disk_investigator/lifecycle/models.py`: `UninstallStatus` (SUCCESS, FAILED, CANCELLED, PARTIAL, BLOCKED) and typed `UninstallResult` with exit code mapping (0, 1, 2, 3, 4).
  - `disk_investigator/lifecycle/common.py`: Shared constants, `RELEASE_ASSETS`, Registry User PATH safe management via winreg, SHA-256 computation, authoritative version discovery.
  - `disk_investigator/lifecycle/uninstall_core.py`: `UninstallEngine` with preflight checks, fail-closed process safety (`ProcessState.UNKNOWN`), manifest scope validation, conservative fallback, unknown file preservation.
- [x] Standalone Executable Uninstaller:
  - `uninstaller.py` & `build_uninstaller.py`: Builds standalone `disk-investigator-uninstall.exe`.
  - Interactive mode with user confirmation prompt and closing pause (`Nhấn Enter để đóng...`).
  - Unattended mode with `--silent`.
  - Data purge mode with `--purge-data` safely preserving unknown user files.
- [x] Unified Lifecycle Integration:
  - `installer.py` refactored to delegate uninstall operations directly to `UninstallEngine`.
  - `uninstall.cmd` updated to eliminate raw recursive destructive fallbacks (`rd /s /q`).
  - `build.cmd` updated to compile all 3 executables (`disk_investigator.exe`, `disk-investigator-setup.exe`, `disk-investigator-uninstall.exe`).
  - `.github/workflows/ci.yml` updated to test and verify all 3 executables.
  - Legacy publish scripts removed per user requirement (custom publish flow to be built later).
  - Full test suite passing 100% green.

## 4. Completed Milestones (V2.4.0 In-App Self-Update & Non-Blocking SWR Engine)
- [x] In-App Self-Update & Staged Lifecycle Handoff:
  - `disk_investigator/updates/`: Dedicated subsystem with typed models, `GitHubReleaseClient`, atomic checksum verification, 24h cache TTL, 7d max-stale boundary, and single-flight `update.lock`.
  - `disk_investigator update --yes`: Downloads release assets, verifies SHA-256 against `SHA256SUMS.txt`, verifies embedded setup version, and hands off to installer with `--wait-for-pid`.
  - Staged Handoff: Running CLI exits cleanly with `HANDOFF_STARTED`, installer waits exact parent PID without killing processes, executes transactional upgrade, and records `last_update_result.json` receipt.
- [x] Non-Blocking Auto-Check & Advisory:
  - Foreground CLI commands (`doctor`, `overview`, `scan`, `investigate`, etc.) are 100% network-free.
  - Stale cache schedules a detached background worker (`_refresh-update-cache`) with atomic `refresh.lock`.
  - Kill-switch via `DISK_INVESTIGATOR_NO_UPDATE_CHECK=1` for complete silence.
  - Clean advisory to `stderr`: removed all emojis, removed false references to `update.cmd` and `python update_from_github.py`.
- [x] Skill & Invariant Updates:
  - `SKILL.md` updated with Update Advisory Invariant: updates are advisory, never interrupt cleanup tasks, run `update --yes` only upon explicit user request.
  - Test suite expanded to 170 tests (170/170 passed, 100% green).

## 5. Completed Milestones (V2.4.1 Hardened In-App Updates, Lock Ownership Transfer & Fail-Closed PID Waiting)
- [x] Lock Ownership Transfer & Lifecycle Handoff:
  - `update.lock` ownership transfers from CLI staging process to `installer.py` PID with metadata JSON.
  - `installer.py` guarantees `release_update_lock()` and `write_update_receipt()` on ALL exit paths (early failures, payload missing, locked binary, smoke test failure, and rollback).
- [x] Fail-Closed Tri-State Process Safety:
  - `PidWaitState` enum (`EXITED`, `RUNNING`, `UNKNOWN`) and `check_pid_state`.
  - Windows `OpenProcess` error handling distinguishes `ERROR_INVALID_PARAMETER (87)` (process exited) from `ERROR_ACCESS_DENIED (5)` (unknown state, fail-closed).
  - `wait_for_pid_to_exit` only proceeds on confirmed `EXITED`; aborts with fail-closed failure on `UNKNOWN` or timeout.
- [x] Strict Version & Manifest Binding:
  - Strict semver tag validation requires exact `^v\d+\.\d+\.\d+$`.
  - `disk-investigator-setup --version` requires `returncode == 0` and exact regex `^disk-investigator-setup\s+(\d+\.\d+\.\d+)$`.
  - `SHA256SUMS.txt` manifest parser rejects path separators (`/`, `\`, `..`) and raises on duplicate filenames.
- [x] E2E Integration & Rollback Test Coverage:
  - Added Gate 25 to 30 tests in `test_updates.py`.
  - Verified real upgrade from simulated older version (v2.3.2 -> v2.4.1) preserving user data.
  - Verified atomic rollback preserving prior version on installer failures.
  - Test suite expanded to 176 tests (176/176 passed, 100% green).

## 6. Completed Milestones (V2.4.2 Fail-Closed Lock Transfer, Tri-State Lock Liveness & Hermetic Packaged E2E)
- [x] Fail-Closed Lock Transfer:
  - `transfer_update_lock_to_installer()` returns boolean status, never silently swallowing errors.
  - Caller aborts child installer (`proc.terminate()`), releases staging lock, and transitions to `UpdateState.FAILED` if transfer fails.
- [x] Tri-State Lock Owner Liveness (`RUNNING`, `EXITED`, `UNKNOWN`):
  - `RUNNING`: Lock strictly maintained, never treated as stale even if age exceeds 10 minutes.
  - `EXITED`: Lock safely cleared immediately upon process termination.
  - `UNKNOWN` (e.g. `ERROR_ACCESS_DENIED`): Fail-closed, preserved during active 10-minute safety window.
  - Added Gates 31-34 unit tests in `test_updates.py`.
- [x] Hermetic Packaged E2E Self-Update & Rollback (`test_packaged_e2e.py`):
  - Gate 29: True Packaged E2E Self-Update verified with compiled binary `disk-investigator-setup.exe` against local HTTP mock release server (`127.0.0.1:0`).
  - Gate 30: True Packaged E2E Rollback verified under induced failure, guaranteeing previous binary intact and receipt updated.
  - Added `test_packaged_e2e` step to GitHub Actions CI workflow (`.github/workflows/ci.yml`).
  - Test suite expanded to 182 tests (182/182 passed, 100% green).

## 7. Completed Milestones (V2.4.3 Verified Child Process Termination & True Packaged CLI E2E)
- [x] Verified Child Installer Termination On Transfer Failure (P0-1):
  - In `UpdateEngine.execute_update()`, if `transfer_update_lock_to_installer` returns `False`, child installer is terminated (`proc.terminate()`), waited upon (`proc.wait(timeout=5.0)` or `proc.kill()`), and verified via `check_pid_state == EXITED`.
  - Only when child process is confirmed dead is staging lock released.
  - If child process state cannot be confirmed dead (e.g. timeout or access denied), staging lock is RETAINED (`retain_lock_on_failure = True`) failing closed.
  - Added Gates 35 & 36 in `test_updates.py`:
    * Gate 35: `test_lock_transfer_failure_and_child_terminate_failure_keeps_lock`
    * Gate 36: `test_lock_transfer_failure_waits_until_child_exit_before_releasing_lock`
- [x] True Packaged Updater CLI E2E Verification (P0-2):
  - Updated `test_packaged_e2e.py` to directly execute the compiled standalone single-file binary `disk_investigator.exe update --yes`.
  - Verified `disk_investigator.exe` bundles the `disk_investigator.updates` subsystem cleanly, honors dynamic environment overrides, and successfully hands off execution to `disk-investigator-setup.exe`.
  - Test suite expanded to 184 tests (184/184 passed, 100% green).

## 8. Completed Milestones (V2.4.4 Cryptographic Transaction Identity & Strict Lock Ownership Verification)
- [x] Transaction Identity (`update_id`) & Fail-Closed Pre-Mutation Verification:
  - Every update transaction generates a unique `update_id` (UUID4).
  - `update.lock` metadata holds `update_id`, `owner_pid`, `phase`, `target_version`, and `time`.
  - CLI passes `--update-id` to `disk-investigator-setup.exe`.
  - Installer strictly validates `lock.update_id == cli_update_id`, `lock.phase == "installer"`, `lock.owner_pid in (getpid(), getppid())`, and `lock.target_version == installer_version` BEFORE ANY filesystem mutation.
  - If mismatch occurs: Installer immediately aborts with `status='failed'`, performing ZERO mutation.
- [x] Targeted Lock Release Invariant:
  - `release_update_lock(expected_update_id, expected_owner_pid)` validates transaction identity and owner PID before unlinking.
  - Older aborting or waking child processes can NEVER delete a newer transaction's lock.
  - Added Gates 37, 38 & 39 in `test_updates.py`:
    * Gate 37: `test_installer_refuses_mutation_when_update_id_or_owner_mismatches`
    * Gate 38: `test_old_installer_cannot_delete_newer_transaction_lock`
    * Gate 39: `test_unconfirmed_old_child_and_parent_exit_cannot_overlap_second_update`
- [x] True Packaged Multi-Process Verification:
  - Both success and rollback E2E tests fully pass with packaged `disk_investigator.exe` and `disk-investigator-setup.exe`.
  - Test suite expanded to 187 tests (187/187 passed, 100% green).

## 9. Completed Milestones (V2.6.0 Trust & Safety Foundation — Restricted Preview)
- [x] Native COM Recycle Bin (`platform/windows/recycle_bin.py`) + BitBucket pre-flight eligibility & `restore_recycled_item` (verified on disposable NTFS fixtures) + `RestrictedPreviewRecycleBackend` (`RECYCLE_BACKEND_PENDING_NATIVE_VERIFICATION`, no bypass) for public pre-release binaries.
- [x] Native Tkinter Human Approval GUI (`cleanup/approval_gui.py`) rejecting headless/piped stdin and binding single-use nonces.
- [x] CLI `execute-plan` status/exit-code contract (`0=dry_run/success`, `1=failed`, `2=cancelled`, `3=partial`, `4=uncertain`, `5=skipped`; valid JSON emitted across all outcomes).
- [x] NTFS `FileIdInfo`, ancestor reparse checks, hardlink/ADS/placeholder guards, and `sha256-stat-tree-v1` fingerprinting (`platform/windows/file_identity.py`, `filesystem.py`).
- [x] DPAPI per-user HMAC key storage + win32 owner-only DACL (`platform/windows/dpapi.py`), Schema `v3` strict parsing, TTL expiry, and cross-process `.lck` lease (`cleanup/concurrency.py`).
- [x] Unified `ActionResult` status accounting across all 6 recycle handlers; global `docker`/`npm`/`pip` CLI purges downgraded to `REVIEW_ONLY` (`DOCKER_PRUNE_SCOPE_UNVERIFIED` / `CLI_PURGE_SCOPE_UNVERIFIED`).
- [x] Stdlib JSON Declarative Rule Engine (`detectors/rule_engine/`) + 13 priority ecosystems (`rules/`) with compiled `D07` investigation-only barriers.
- [x] Portable Multi-Agent Skill package (initially `skills/disk-cleanup/` in historical `v2.6.0`; migrated to `skills/disk-investigator/` in `v3.0.0`) + security/compatibility docs (`SECURITY.md`, `CHANGELOG.md`, `docs/`) + pre-release/draft channel protection in `UpdateEngine` + `UNINSTALL-FINAL-06` NTFS junction fixture fixed.

## 10. Completed Milestones (V3.0.0 Unified Rebrand & Transactional Legacy Migration)
- [x] **Unified Identity & Repository Migration (`UPGRADE-V300`)**:
  - Unified product display name (`APP_DISPLAY_NAME = "Disk Investigator"`), package version `3.0.0`, repository slug `codevcn/disk-investigator`, primary CLI EXE `disk-investigator.exe`, and canonical skill `skills/disk-investigator/` (`/disk-investigator`), while preserving `disk_investigator` Python package identity, `%LOCALAPPDATA%\DiskInvestigator`, and `DISK_INVESTIGATOR_*` env vars for seamless user continuity.
  - Added fail-closed process guards checking both `disk-investigator.exe` and legacy `disk_investigator.exe`, pre-existing collision backup protection, ownership-verified fail-closed cleanup of legacy `v2.x` binaries and unmodified `disk-cleanup` files after smoke test passes, and full rollback restoration to working `v2.x` installs on failure (`test_v30_migration_lifecycle.py`).
  - Hardened `get_app_version()` so frozen metadata (`build_info.json`) applies only in PyInstaller mode (`_MEIPASS`) and never shadows `disk_investigator/__init__.py` in source mode.
  - Verified embedded payload SHA-256 parity in `disk-investigator-setup.exe`, frozen/source `background_refresh.py` self-invocation, strict canonical `check_git_origin()`, and workspace cleanup of obsolete `.zip` archives.

## 11. Deferred Post-Release Verification Register (Mandatory GA Blockers)

Per `ACR-01` (`UPGRADE-V260-S1`), these items remain open blockers for any General Availability (`GA`) release and are tracked independently of pre-release approval:

| ID | Deferred Verification Requirement | GA Blocker |
|---|---|---|
| `PV01` | Native Windows verification of disabled Recycle Bin (`NukeOnDelete=1` / Explorer policy) | **Yes** |
| `PV02` | Native Windows verification of Recycle Bin quota exhaustion & eviction safety | **Yes** |
| `PV03` | Clean Python-free Windows 11 VM verification (`Level B`) of packaged EXEs | **Yes** |
| `PV04` | Native isolated Windows Registry `HKCU\Environment\Path` lifecycle verification | **Yes** |
| `PV05` | Full regression verification upon re-enabling destructive recycle execution | **Yes** |

## 12. Current Status
- **Status**: `v3.0.0` Pre-release Restricted Preview (`disk_investigator.__version__ == "3.0.0"`, repository `codevcn/disk-investigator`). Public GA distribution and stable automatic updates remain withheld pending `PV01–PV05` (`v2.5.1` remains `Latest`). See [Verification Report](docs/reports/v3.0.0-verification-report.md).
