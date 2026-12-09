# Troubleshooting (v3.0.0)

## `DENIED` / Native Approval GUI Cannot Open (`HEADLESS_DENIED` or `Approval Cancelled`)
- **Cause**: Command ran in a non-interactive/SSH/CI session without an interactive Windows desktop window station, the user closed (`X`) / pressed `Esc` / clicked Cancel, or the approval dialog timed out.
- **Resolution**: Run from a normal logged-in Windows desktop terminal session and click Confirm in the native Tkinter window directly. Stdin piping (`echo YES`) never authorizes execution.

## `PLAN_EXPIRED` or `HMAC_VERIFICATION_FAILED` / `DPAPI Secret Corrupted`
- **Cause**: CleanupPlan v3 exceeded its 30-minute TTL (`expires_at`), was modified on disk, or the DPAPI secret file failed integrity verification (`dpapi.py` fails closed rather than silently regenerating secrets on corruption).
- **Resolution**: Re-run `disk-investigator cleanup-plan` after confirming no tampering. If the local secret file in `%LOCALAPPDATA%\DiskInvestigator` is intentionally reset after investigating why it corrupted, generate a fresh plan.

## `APP_RUNNING_SKIP` / `APP_STATE_UNKNOWN_SKIP`
- **Cause**: A browser (`firefox.exe`, `brave.exe`, `browser.exe`, `chrome.exe`, `msedge.exe`) or IDE (`idea64.exe`, `pycharm64.exe`, etc.) cache lock guard detected a running process (or could not verify process state). Disk Investigator **never kills user apps**.
- **Resolution**: Ask the user to save work and close the application normally, then re-run `cleanup-plan` + `execute-plan`.

## `RECYCLE_BIN_DISABLED` / `RECYCLE_BIN_QUOTA_EXCEEDED` / `NOT_LOCAL_FIXED_NTFS`
- **Cause**: Target drive has Windows Recycle Bin disabled (`NukeOnDelete`), insufficient BitBucket capacity for the payload without eviction risk, or lies on a non-NTFS / network / removable volume.
- **Resolution**: Enable Recycle Bin and allocate adequate maximum size in Windows Recycle Bin Properties, or clean non-NTFS external storage manually.

## `RECYCLE_BACKEND_PENDING_NATIVE_VERIFICATION`
- **Cause**: Running a public `v3.0.0 Pre-release (Restricted Preview)` build, where destructive Recycle Bin execution is intentionally disabled until isolated Windows 11 VM verification (`PV01–PV05`) completes.
- **Resolution**: Inspection (`investigate`, `scan`, `drilldown`) and `CleanupPlan` dry-run previews remain fully functional; no flags or environment variables override this safeguard.

## `DOCKER_PRUNE_SCOPE_UNVERIFIED` / `CLI_PURGE_SCOPE_UNVERIFIED`
- **Cause**: Global `docker builder prune`, `npm`, and `pip` purges are downgraded to `REVIEW_ONLY` because tool-managed global caches cannot be safely bounded to single approved filesystem items across arbitrary config overrides.
- **Resolution**: Review reported sizes and clean manually with native tool commands if appropriate.

## `UNCERTAIN` Execution Status (Batch Halted, Exit Code `4`)
- **Cause**: Post-operation state could not be strictly confirmed (e.g., COM `PostDeleteItem` returned empty/mismatched Recycle Bin destination, `PreDeleteItem` callback was missing, `GetAnyOperationsAborted` failed, partial directory mutation was detected, or an unhandled exception occurred after action dispatch). Remaining batch items halt immediately for safety and JSON remains valid on `stdout`.
- **Resolution**: Inspect the target path and Windows Recycle Bin directly on disk before starting a new investigation (`investigate` + fresh `cleanup-plan`).
