# Changelog

All notable changes to **Disk Investigator** (`codevcn/disk-investigator`) are documented in this file.

> **Historical Note**: Releases `v2.6.0` and earlier were originally published under the prior repository slug (`codevcn/disk-cleaner`), legacy CLI executable (`disk_investigator.exe`), and legacy skill (`disk-cleanup`). Starting with `v3.0.0`, all active components unify under **Disk Investigator** (`codevcn/disk-investigator`).

## [3.0.0] - 2026-12-07 — Unified Rebrand (`Disk Investigator`) & Transactional `v2.x` Migration (Pre-release Restricted Preview)

> **Release Classification**: GitHub Pre-release (`Restricted Preview`). Not intended for GA distribution or stable auto-update promotion (`Latest` stable remains `v2.5.1`). Destructive recycle execution remains disabled (`RECYCLE_BACKEND_PENDING_NATIVE_VERIFICATION`) until independent isolated Windows 11 VM verification (`PV01–PV05`) completes.

### Product Identity, Repository & Skill Unification
- **Canonical Branding (`APP_DISPLAY_NAME = "Disk Investigator"`, version `3.0.0`)**:
  - Migrated GitHub repository identity and updater endpoints from `codevcn/disk-cleaner` to **`codevcn/disk-investigator`** across `common.py`, `version_checker.py`, `updates/`, `update_from_github.py`, CI workflows, and documentation.
  - Standardized standalone executables and manifest to **`disk-investigator.exe`**, **`disk-investigator-setup.exe`**, **`disk-investigator-uninstall.exe`**, and **`SHA256SUMS.txt`** while preserving Python import package `disk_investigator` (`python -m disk_investigator`), `%LOCALAPPDATA%\DiskInvestigator`, and `DISK_INVESTIGATOR_*` environment variables for user data continuity.
  - Migrated multi-agent portable skill package from legacy `skills/disk-cleanup/` to **`skills/disk-investigator/`** (`/disk-investigator`) across Antigravity `SKILL.md`, Codex `agents/openai.yaml`, Claude Code `adapters/claude-code/SKILL.md`, and `references/*.md`.

### Transactional Legacy Migration & Lifecycle Safety
- **Fail-Closed Dual Process Guards (`installer.py`, `uninstall_core.py`, `common.py`)**: Both installer and uninstaller now verify tri-state `ProcessState` across **both** `disk-investigator.exe` and legacy `disk_investigator.exe` before any mutation.
- **Transactional Upgrade & Ownership-Verified Cleanup**: After post-install smoke test passes (`v2.5.1`/`v2.6.0 -> v3.0.0`), the installer cleans legacy `disk_investigator.exe` and unmodified `disk-cleanup` files verified against `install_manifest.json` while strictly preserving user-modified files, untracked notes, `*.user-backup-*` backups, junctions/reparse points, and persistent app data (`plans`, `cache`, `secret.dpapi`). Missing or corrupt manifests fail closed. Failed upgrades roll back completely to a working previous installation.
- **Preserved `v2.6.0` Security Architecture**: Byte-level preserved security-sensitive modules (`recycle_bin.py`, `file_identity.py`, `filesystem.py`, `dpapi.py`, `plan_generator.py`, `safe_executor.py`, `approval_gui.py`, `artifact_policy.py`, `detectors/rule_engine/matcher.py`), `RestrictedPreviewRecycleBackend`, and `REVIEW_ONLY` Docker/npm/pip containment.
- **Installer GUI Tcl/Tk & Staging Fallback (`installer_gui.py`, `installer.py`)**: Added `ensure_usable_tcltk_env()` and `_safe_staging_temp_parent()` so double-clicking `disk-investigator-setup.exe` in sessions where `TEMP`/`TMP` resolves to `C:\Windows\Temp` automatically stages `_tcl_data`/`_tk_data`/`tcl8` into user-owned `%LOCALAPPDATA%\Temp` and avoids `_tkinter.TclError: Can't find a usable init.tcl`.

### AI Agent Audit UX, Parallel Win32 Scanner & Extended Windows Bloat Rules
- **Token-Efficient `investigate` Output (`--summary`, `--top N`, `--domain <name>`)**: Added `InvestigationResult.to_dict(summary=..., top_n=..., domains=...)` returning `by_domain`, `by_action`, `by_category`, slim capability metadata, and sorted top-`N` compact findings without full `evidence[]` / `detector_runs[]` bloat (reducing payload size by ~94% in default `--summary` mode on multi-domain hosts).
- **Parallel Uncapped Native Win32 Scanner & Accurate `allocated_bytes`**: Replaced the hardcoded `50,000`-file directory cap in `NativeWindowsBackend` / `_fast_dir_stats` with uncapped cycle-safe `(st_dev, st_ino)` multi-threaded traversal (`ThreadPoolExecutor`) and integrated Win32 `GetCompressedFileSizeW` on sparse/compressed NTFS files (`allocated_bytes`, skipping offline/cloud-recall placeholders without hydration).
- **21 Bundled Declarative Rules & Read-Only OS/Gaming Bloat Audit**: Expanded `disk_investigator/rules/` with 8 strictly `investigation_only` rules (`system.wsl2`, `system.msix_packages`, `developer.rust`, `developer.uv`, `developer.pnpm`, `gaming.epic`, `gaming.riot`, `gaming.xbox`) alongside read-only `WindowsSystemBloatDetector` (`Windows.old`, `SoftwareDistribution\Download`, `hiberfil.sys`, `pagefile.sys`, `swapfile.sys`) and `LauncherGamingDetector` (`ProgramData`/`Program Files`/`Drive:\XboxGames`/`Riot Games`).

## [2.6.0] - 2026-12-04 — Trust & Safety Foundation (Historical v2.x Pre-release Restricted Preview under prior `disk-cleaner` slug)

> **Release Classification**: GitHub Pre-release (`Restricted Preview`). Not intended for GA distribution or stable auto-update promotion. Destructive recycle execution is temporarily disabled (`RECYCLE_BACKEND_PENDING_NATIVE_VERIFICATION`) until independent isolated Windows 11 VM verification (`PV01–PV05`) completes.

### Security & Execution Hardening
- **Native Win32 COM Recycle Bin Backend (`disk_investigator/platform/windows/recycle_bin.py`)**:
  - Replaced legacy `SHFileOperationW` deletion calls with pure `ctypes` COM `IFileOperation` + `IFileOperationProgressSink` (`PreDeleteItem` / `PostDeleteItem`).
  - Removed `FOFX_EARLYFAILURE` / `FOPF_NONEWFOLDER` / bypass flags; strictly forbids silent permanent-delete fallback (`os.remove`, `shutil.rmtree`, `SHFileOperationW`).
  - Added pre-flight Recycle Bin eligibility checks (`SHQueryRecycleBinW` + BitBucket `NukeOnDelete` / `MaxCapacity` inspection) and `restore_recycled_item` support, verified on disposable NTFS test fixtures.
  - Added `RestrictedPreviewRecycleBackend` (no CLI flag, env var, or config bypass): production `SafeExecutor` and handlers refuse destructive recycle execution in public pre-release builds with `RECYCLE_BACKEND_PENDING_NATIVE_VERIFICATION` until `PV01/PV02` isolated VM verification completes.
- **Native Desktop Human Approval Gate (`disk_investigator/cleanup/approval_gui.py`)**:
  - Added mandatory native Tkinter approval window (`Disk Investigator - Cleanup Authorization`) for `execute-plan --apply`.
  - Default focus on Cancel; Enter guarded; Escape / `WM_CLOSE` / timeout (300s) / headless station fail closed (`DENIED`).
  - Removed all stdin text fallback (`input()` / piped `YES`) and banned bypass flags (`--yes` / `--force` / `--skip-approval` on `execute-plan`).
  - Cryptographic single-use `ApprovalGrant` bound to `plan_id`, `plan_hash`, `selection_hash`, `nonce`, and `expires_at`.
- **CLI Status & Exit-Code Contract (`disk_investigator/cli.py`, `safe_executor.py`)**:
  - `execute-plan` now maps `overall_status` to both structured JSON `"status"` and deterministic process exit codes: `DRY_RUN` (`"dry_run"`, `0`), `SUCCESS` (`"success"`, `0`), `FAILED` (`"failed"`, `1`), `CANCELLED` (`"cancelled"`, `2`), `PARTIAL` (`"partial"`, `3`), `UNCERTAIN` (`"uncertain"`, `4`), `SKIPPED` (`"skipped"`, `5`), prioritizing `UNCERTAIN` and preserving partial side effects. Non-zero exit codes always emit valid JSON on stdout.
- **NTFS File Identity & Anti-TOCTOU Engine (`disk_investigator/platform/windows/file_identity.py`, `filesystem.py`)**:
  - Binds 128-bit NTFS `FileIdInfo`, volume serial number, 64-bit integer file timestamps, ancestor reparse-point chain checks, and bounded `sha256-stat-tree-v1` directory fingerprints (`250,000` entries / `120s` cap) across planning, pre-flight, and COM `PreDeleteItem`.
  - Refuses hardlinks (`nNumberOfLinks > 1`), Alternate Data Streams (`path:stream`), cloud placeholders, non-fixed/non-NTFS drives, and junctions/symlinks.
- **DPAPI Per-User Secret Storage, Schema v3 & Unverified CLI Purge Containment (`disk_investigator/platform/windows/dpapi.py`, `plan_generator.py`, `action_registry.py`, `concurrency.py`)**:
  - Replaced plaintext secret key files with Windows DPAPI user-scope encryption (`CryptProtectData` / `CryptUnprotectData`), restrictive owner-only Win32 DACL (`SetNamedSecurityInfoW`), fail-closed corruption handling, and zero env-override bypasses.
  - Upgraded `CleanupPlan` to strict Schema `v3` with duplicate-key / `NaN` / `Infinity` rejection, explicit expiration deadlines (`TTL=1800s`), cross-process `.lck` concurrency lease, unified `ActionResult` status accounting, and immediate batch halt on `UNCERTAIN`.
  - Downgraded scope-unverified global CLI purges (`docker_builder`, `npm`, `pip`) to `REVIEW_ONLY` across detectors, `ArtifactPolicyEngine`, `PlanGenerator`, `SafeExecutor`, and `ActionRegistry` (`DOCKER_PRUNE_SCOPE_UNVERIFIED` / `CLI_PURGE_SCOPE_UNVERIFIED`).
  - Hardened `UpdateEngine` / `GitHubReleaseClient` to ignore/block `prerelease` and `draft` releases from auto-promoting onto stable users, and fixed `UNINSTALL-FINAL-06` NTFS junction fixture (`0` test skips).

### Declarative Rule Engine & Ecosystem Expansion
- **Stdlib JSON Declarative Rule Engine (`disk_investigator/detectors/rule_engine/`)**:
  - Added schema-validated declarative detector (`Schema v1.0`) supporting only core-anchored root tokens (`USER_HOME`, `LOCAL_APP_DATA`, `ROAMING_APP_DATA`, `PROGRAM_DATA`, `PROGRAM_FILES`, `TEMP`), rejecting traversal/UNC/ADS/`**`/forbidden shell or override keys, never following reparse points, and enforcing resource budgets.
- **13 Priority Ecosystem Definitions (`disk_investigator/rules/`)**:
  - **Bounded cache cleanup eligible (`ELIGIBLE_DECLARATIVE_CAPABILITIES`)**: `browser.firefox`, `browser.brave`, `browser.coccoc`, `developer.jetbrains` (strictly protecting bookmarks, history, logins, cookies, extensions, IDE config, plugins, and `LocalHistory`).
  - **Strictly `INVESTIGATION_ONLY` (D07 barrier)**: `developer.gradle`, `developer.maven`, `developer.nuget`, `developer.go`, `developer.android_sdk`, `developer.android_avd`, `ai_agent.claude_code`, `ai_agent.codex`, `ai_agent.antigravity`.

### Portable Multi-Agent Skill & Documentation (Historical v2.6.0 under legacy `disk-cleanup` path)
- Refactored `skills/disk-cleanup/` into a portable multi-agent package with canonical `SKILL.md` (`v2.6.0`), `agents/openai.yaml` (`allow_implicit_invocation: false`), `adapters/claude-code/SKILL.md` (`disable-model-invocation: true`), and `references/` guides.
- Updated `installer.py`, `uninstall_core.py`, `build_exe.py`, and `build_installer.py` to bundle `disk_investigator/rules`, Tkinter GUI support, and tracked skill assets while backing up/preserving user-modified skill files.
- Added security & architecture specifications under `SECURITY.md` and `docs/`.

## [2.5.1] - 2026-11-25
- Added non-blocking Tkinter installer GUI (`installer_gui.py`), standalone uninstaller EXE, SWR update engine, and lock ownership handoff.
