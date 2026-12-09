# Human Approval Protocol (v3.0.0)

## Execution Flow (`execute-plan --apply`)

1. **Plan Verification First**: `SafeExecutor` parses JSON strictly (no duplicate keys, `NaN`, or `Infinity`), verifies `schema_version == 3`, checks HMAC-SHA256 using the DPAPI key, confirms `expires_at` has not passed, and runs pre-flight NTFS identity & central policy checks before requesting approval.
2. **Concurrency Lock**: `acquire_execution_lock` acquires a non-blocking exclusive byte lock on companion `.lck` alongside PID metadata in `.json` so two cleanup executions cannot race.
3. **Interactive Window Station Verification**: `NativeApprovalProvider` verifies Windows desktop window-station availability (`GetProcessWindowStation` + `GetUserObjectInformationW` visible flag) and refuses non-interactive/headless contexts before opening any GUI.
4. **Native Tkinter Confirmation Window**:
   - Title: `Disk Investigator - Cleanup Authorization`.
   - Displays sanitized (`sanitize_display_text` strips ANSI/control characters) itemized targets, byte sizes, action types, reversibility warnings (`IRREVERSIBLE CLI PURGE` for `npm`/`pip`/`docker`), and `plan_id`.
   - **Cancel** receives default keyboard focus; `<Return>` on the window triggers only the explicitly focused button; `Esc`, `WM_CLOSE`, or dialog timeout (300s `APPROVAL_TTL_SECONDS`) returns `DENIED`.
5. **Single-Use Cryptographic Grant Binding**:
   - Approving yields an `ApprovalGrant` containing `plan_id`, `plan_hash`, `selection_hash` (SHA-256 of sorted selected `item_ids`), single-use `nonce`, `issued_at`, and `expires_at`.
   - Replaying, modifying selected items, or using a grant across plans fails verification inside `ExecutionContext`.
6. **CLI Exit-Code & Preview Enforcement Contract**:
   - `execute-plan` emits structured JSON across all exit codes (`0` = `dry_run`/`success`, `1` = `failed`, `2` = `cancelled`, `3` = `partial`, `4` = `uncertain`, `5` = `skipped`).
   - In `v3.0.0 Pre-release (Restricted Preview)`, approving a recycle target reaches execution cleanly and refuses destructive COM execution with `RECYCLE_BACKEND_PENDING_NATIVE_VERIFICATION` (`FAILED`, exit `1`) without bypassing native GUI approval or failing into permanent deletion.
