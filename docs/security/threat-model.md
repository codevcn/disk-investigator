# Security Threat Model (v3.0.0)

## Scope & Trust Boundaries

Disk Investigator operates inside the current user's desktop security context (non-admin by default) with three trust boundaries:
1. **AI Agent / Caller Boundary**: External LLM agents, CLI scripts, or untrusted callers invoke CLI commands (`investigate`, `cleanup-plan`, `execute-plan`). Callers are treated as *untrusted* to self-approve destructive execution.
2. **Plan & Rule Persistence Boundary**: `CleanupPlan` v3 JSON files and declarative rule JSONs live on disk and may be inspected, expired, or tampered with prior to execution.
3. **Filesystem & Concurrency Boundary**: Concurrent user applications, file replacements, junctions/symlinks, hardlinks, ADS streams, CWD drop-in binaries, or depleted Recycle Bin quotas can alter target state between discovery and deletion.

## Key Threats & Mitigations

| Threat ID | Attack / Failure Vector | Mitigation Implemented (v2.6.0–v3.0.0) |
|---|---|---|
| `T01` | AI agent or script auto-approves deletion via `--yes` or piped stdin (`echo YES \| ...`) | Native Tkinter GUI (`approval_gui.py`) checks interactive window station, rejects headless/stdin approval, enforces `Cancel` default focus, and binds single-use nonces + `selection_hash`. |
| `T02` | Stolen or forged plaintext HMAC secret key on disk / via env var | `dpapi.py` wraps secret with user-scope DPAPI + owner-only DACL; no env secret override exists; corrupt secret fails closed. |
| `T03` | TOCTOU file/directory swap keeping path, byte size, and truncated mtime identical | `file_identity.py` captures 128-bit NTFS `FileIdInfo`, volume serial, 64-bit integer timestamps, ancestor reparse checks, and `sha256-stat-tree-v1` fingerprint, re-verified pre-flight and inside COM `PreDeleteItem`. |
| `T04` | Reparse point / directory junction escape during scan, rule matching, or uninstall | Reparse/symlink attributes are refused across rule matching, tree fingerprinting, `ArtifactPolicyEngine`, `SafeExecutor`, and `UninstallEngine`. |
| `T05` | Silent permanent deletion when OS Recycle Bin is disabled or capacity-exhausted | COM `IFileOperation` omits permanent fallback flags (`FOF_ALLOWUNDO` + `TSF_DELETE_RECYCLE_IF_POSSIBLE`) and `check_recycle_bin_eligibility` checks `NukeOnDelete` / `MaxCapacity` / `SHQueryRecycleBinW` pre-flight. |
| `T06` | Untested / ambiguous COM return or empty `PostDeleteItem` reported as `SUCCESS` | Unified `_run_verified_recycle` returns `UNCERTAIN` when source disappears with null destination or post-delete invariants fail, halting the rest of the batch immediately. |
| `T07` | Malicious or spoofed declarative rule targeting arbitrary paths or investigation-only caches | Validator rejects forbidden keys, unanchored paths, and unauthorized `cleanup_candidate` capabilities; central compiled `ELIGIBLE_DECLARATIVE_CAPABILITIES` + `INVESTIGATION_ONLY_CAPABILITIES` enforce D07 across `ArtifactPolicyEngine`, `PlanGenerator`, and `SafeExecutor`. |
| `T08` | CWD binary hijack or scope expansion when invoking `npm` / `pip` / `docker` | Global `docker`, `npm`, and `pip` CLI purge actions are downgraded to `REVIEW_ONLY` across detectors, `ArtifactPolicyEngine`, `PlanGenerator`, `SafeExecutor`, and handlers (`DOCKER_PRUNE_SCOPE_UNVERIFIED` / `CLI_PURGE_SCOPE_UNVERIFIED`). Helper checks (`resolve_trusted_cli_tool`, `get_tool_cache_path`) strip `.`/CWD and reject config redirections. |

## Residual Risk & Known Operational Constraints
- **Same-Account Local Compromise**: Processes already running as the exact same logged-in Windows user account share DPAPI user credentials and desktop window station (`WM_CLOSE` cancellation is safe, while OS desktop spoofing by local malware is outside user-space threat boundaries).
- **Non-Atomic User-Mode PreDeleteItem Window**: COM `IFileOperationProgressSink.PreDeleteItem` re-verifies NTFS `FileIdInfo`, timestamps, and `sha256-stat-tree-v1` immediately before shell deletion executes; Windows Shell `IFileOperation` does not provide an atomic OS transaction spanning pre-delete revalidation and final shell item removal, leaving a narrow residual user-mode race window.
- **v3.0.0 Restricted Preview & Deferred GA Blockers (`PV01–PV05`)**: Public `v3.0.0` pre-release binaries temporarily disable destructive COM recycle execution (`RECYCLE_BACKEND_PENDING_NATIVE_VERIFICATION`, no bypass flags/env switches) until independent post-release isolated VM verification completes `PV01` (live disabled Recycle Bin), `PV02` (quota exhaustion/eviction), `PV03` (clean Python-free Windows 11 VM), `PV04` (native isolated Registry PATH lifecycle if unverified interactively), and `PV05` (full regression upon re-enabling recycle execution).
