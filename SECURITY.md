# Security Policy & Trust Architecture

## Security Invariants (v3.0.0 Trust & Safety Foundation)

Disk Investigator is engineered with fail-closed security boundaries on Windows 11 NTFS systems:

1. **No Unapproved Destructive Execution**
   - Read-only commands (`doctor`, `discover-capabilities`, `investigate`, `overview`, `scan`, `drilldown`) never modify user storage.
   - `execute-plan` defaults to `--dry-run`. Applying changes (`--apply`) requires human confirmation in the native Tkinter approval GUI (`Disk Investigator - Cleanup Authorization`).
   - There are no `--yes`, `--force`, or `--skip-approval` bypass flags for `execute-plan`, and piped stdin cannot approve destructive actions.

2. **DPAPI-Protected Per-User Signing Key**
   - `CleanupPlan` v3 HMAC-SHA256 keys are protected with Windows DPAPI (`CryptProtectData` user scope) and owner-only Win32 DACLs under `%LOCALAPPDATA%\DiskInvestigator\`.
   - Corrupted secret blobs or invalid plan JSON (duplicate keys, `NaN`, `Infinity`, expired `expires_at`) fail closed without silent regeneration.

3. **NTFS Identity & COM `IFileOperation` Enforcement**
   - Cache recycling executes strictly through Windows COM `IFileOperation` with `IFileOperationProgressSink` (`PreDeleteItem` revalidation) and refuses fallback to `os.remove`, `shutil.rmtree`, or `SHFileOperationW`.
   - Targets are verified at plan creation, pre-flight, and deletion against 128-bit NTFS `FileIdInfo`, volume serial, 64-bit timestamps, reparse-point/junction ancestor chains, and bounded `sha256-stat-tree-v1` fingerprints.
   - Hardlinks, Alternate Data Streams (`:`), cloud placeholders, mapped/UNC shares, and drives with disabled/insufficient Recycle Bin capacity fail closed.

4. **Strict Policy Barriers (D07)**
   - Browser profile stores, creator source media/projects, Outlook `.pst`/`.ost`, medical DICOM files, Docker `.vhdx`, and the 9 `INVESTIGATION_ONLY` ecosystems (`gradle`, `maven`, `nuget`, `go`, `android_sdk`, `android_avd`, `claude_code`, `codex`, `antigravity`) can never enter a `CleanupPlan` or pass `SafeExecutor`.

5. **Adversarial Input & Rule Containment**
   - Declarative JSON rules must validate against Schema `v1.0` with allowed root tokens only, bounded traversal budgets, and no shell/override keys.
   - Scope-unverified global CLI cache purges (`docker_builder`, `npm`, `pip`) are downgraded to `REVIEW_ONLY` across detectors, `ArtifactPolicyEngine`, `PlanGenerator`, `SafeExecutor`, and handlers (`DOCKER_PRUNE_SCOPE_UNVERIFIED` / `CLI_PURGE_SCOPE_UNVERIFIED`).
   - `UpdateEngine` rejects `prerelease` and `draft` releases so preview builds never auto-promote onto stable users.

## Restricted Preview Gate & Deferred GA Blockers (v3.0.0 Pre-release)

- Public `v3.0.0` binaries are published strictly as a **GitHub Pre-release (`Restricted Preview`)** and enforce `RestrictedPreviewRecycleBackend` (`RECYCLE_BACKEND_PENDING_NATIVE_VERIFICATION`) with no CLI flag, environment variable, or config override bypass until isolated post-release native verification completes.
- **Mandatory Post-Release GA Blockers (`PV01–PV05`)**:
  - `PV01`: Native Windows verification of OS-disabled Recycle Bin (`NukeOnDelete=1` / Explorer policy).
  - `PV02`: Native Windows verification of Recycle Bin quota exhaustion & eviction safety.
  - `PV03`: Clean Python-free Windows 11 VM verification (`Level B`) across all 3 compiled EXEs.
  - `PV04`: Native isolated Windows Registry `HKCU\Environment\Path` lifecycle verification (without `DISK_INVESTIGATOR_SKIP_PATH_UPDATE`).
  - `PV05`: Full regression verification upon re-enabling destructive recycle execution for a subsequent `v3.0.1+` GA release.

## Reporting Security Issues

If you discover a safety bypass, TOCTOU gap, false-positive edge case, or packaging defect:
- Open a security advisory or issue in [`codevcn/disk-investigator`](https://github.com/codevcn/disk-investigator/issues) with reproduction steps and platform details (Windows build, volume filesystem, BitBucket state).
- Do not include personal DPAPI blobs, local secret files, or private session logs in public issue reports.

For deep design specifications, see:
- [Threat Model](docs/security/threat-model.md)
- [Approval Protocol](docs/security/approval-protocol.md)
- [Filesystem Safety](docs/security/filesystem-safety.md)
