# Disk Investigator v3.0.0 CLI & Plan Contract

## Executable Forms
- Compiled Windows CLI: `disk-investigator.exe <subcommand>` (no Python installation needed)
- Source checkout: `python -m disk_investigator <subcommand>`

Global flags:
- `--version`: prints current semantic version (`3.0.0`).
- `--compact`: emits compact JSON without whitespace indentation.

## Read-Only Subcommands
- `doctor`: inspects Windows runtime environment, COM/DPAPI readiness, Recycle Bin bitbucket availability, and optional `dust` binary status.
- `discover-capabilities`: runs read-only registry/filesystem/PATH probes for supported apps and ecosystems.
- `investigate [path] [--summary] [--top N] [--domain <name>]`: executes `CapabilityDiscovery` + all applicable detectors (21 bundled JSON declarative rules in `disk_investigator/rules/` + legacy & Windows OS/launcher read-only detectors), correlates overlapping findings conservatively, and enforces `ArtifactPolicyEngine`.
  - `--summary`: emits `summary_mode: true`, compact capability metadata, domain/action/category totals, and top `N` (default `15`) largest artifacts without verbose `evidence[]` or `detector_runs[]` (~90% token reduction).
  - `--top N`: sorts matching artifacts descending by size and caps `artifacts[]` to top `N` entries (`truncated`, `returned_artifacts_count`, `total_artifacts_count`).
  - `--domain <name>`: filters returned artifacts & scoped aggregations (`system`, `browser`, `office`, `creator`, `streaming`, `gaming`, `developer`, `ai_ml`, `general`; repeatable or comma-separated).
- `overview [drive] [--backend dust|native] [--deep]`: drive-level usage summary (multi-threaded Win32 scanner with `GetCompressedFileSizeW` `allocated_bytes`, uncapped traversal, and non-hydrating cloud/reparse safety).
- `scan <path> [-d N] [-n N] [-D] [--min-size N]`: directory usage breakdown.
- `drilldown <path> [-d N]`: focused directory inspection.

## Planning & Execution Subcommands
- `cleanup-plan [path] [--include-global] [--target-dir <dir>]`:
  - Emits a Schema `v3` `CleanupPlan` JSON file with a 30-minute `expires_at` deadline.
  - Signed with HMAC-SHA256 using a DPAPI-protected per-user secret (user-only DACL).
  - Captures NTFS `FileIdInfo`, timestamps, reparse chain check, and bounded `sha256-stat-tree-v1` fingerprint for every candidate item.
- `execute-plan <plan_id> --items 1,2,... [--apply]`:
  - Defaults to read-only dry-run mode when `--apply` is omitted.
  - **No `--yes`, `--force`, or `--skip-approval` flags exist.**
  - Under `--apply`:
    1. Acquires cross-process OS execution lock.
    2. Verifies Schema v3, HMAC signature, expiry, central policy, and NTFS identity/fingerprint snapshot.
    3. Opens native Tkinter human approval dialog (`Disk Investigator - Cleanup Authorization`).
    4. Dispatches verified actions: in `v3.0.0` public pre-release (`Restricted Preview`), destructive COM `IFileOperation` recycle actions are refused with `RECYCLE_BACKEND_PENDING_NATIVE_VERIFICATION` (`FAILED`, exit `1`) pending isolated VM verification (`PV01–PV05`), and global CLI purges (`docker`/`npm`/`pip`) fail closed (`DOCKER_PRUNE_SCOPE_UNVERIFIED` / `CLI_PURGE_SCOPE_UNVERIFIED`).
    5. Emits valid JSON on `stdout` across **all** `execute-plan` exit codes (agents MUST parse `stdout` JSON even when exit code != `0`; `argparse` CLI syntax errors remain exit `2` on `stderr`):
       - `0`: `"dry_run"` (`DRY_RUN`, all requested items valid) or `"success"` (`SUCCESS`)
       - `1`: `"failed"` (`FAILED` — includes malformed, missing, expired, or tampered `execute-plan` errors even under dry-run)
       - `2`: `"cancelled"` (`CANCELLED` — disambiguate from `argparse` exit 2 via JSON `"status": "cancelled"`)
       - `3`: `"partial"` (`PARTIAL` — includes mixed-validity dry-run selections where valid items coexist with failed or missing/skipped items, and never masks `CANCELLED` if prior items succeeded)
       - `4`: `"uncertain"` (`UNCERTAIN` — highest priority on unverified outcomes or post-dispatch exceptions; batch halted)
       - `5`: `"skipped"` (`SKIPPED` — all items safely skipped with zero side effects)
