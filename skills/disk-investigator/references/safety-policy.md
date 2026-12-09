# Trust & Safety Policy (v3.0.0)

## 1. Execution & Recycle Bin Guarantees
- **COM `IFileOperation` Only**: Cache recycling uses `IFileOperation` with `FOF_ALLOWUNDO`, `TSF_DELETE_RECYCLE_IF_POSSIBLE`, `FOFX_RECYCLEONDELETE`, `FOFX_ADDUNDORECORD`, `FOF_WANTNUKEWARNING`, and `FOF_SILENT` (only after our native Tkinter approval gate has already explicitly authorized those exact targets), while **strictly forbidding** `FOF_NOCONFIRMATION`, `FOF_NOERRORUI`, `FOFX_NOSKIPJUNCTIONS`, or fallback to `os.remove` / `shutil.rmtree` / `SHFileOperationW`.
- **Pre-Flight Recycle Bin Eligibility & Restricted Preview Gate**: Before execution, `SHQueryRecycleBinW` and Windows BitBucket registry configuration are checked for the target NTFS fixed drive. In `v3.0.0 Pre-release (Restricted Preview)`, public binaries keep `WindowsIFileOperationBackend` tested on disposable fixtures while refusing destructive recycle execution via `RestrictedPreviewRecycleBackend` (`RECYCLE_BACKEND_PENDING_NATIVE_VERIFICATION`, no bypass) until isolated OS verification (`PV01–PV05`) completes. Global `docker`/`npm`/`pip` CLI purges remain `REVIEW_ONLY`.
- **TOCTOU & NTFS Identity Verification**: Targets bind 128-bit NTFS `FileIdInfo`, volume serial, size/timestamps, and bounded `sha256-stat-tree-v1` tree fingerprints at plan generation, pre-flight, and inside `IFileOperationProgressSink.PreDeleteItem`. Hardlinks (`nNumberOfLinks > 1`), Alternate Data Streams (`path:stream`), cloud placeholders, and reparse points/junctions in target or ancestor directories are refused.

## 2. Human Authorization Gate
- `execute-plan --apply` requires an active interactive desktop window station and manual confirmation in the native Tkinter approval GUI (`Cancel` focused by default, window close/Escape/timeout = `DENIED`, bound to single-use selection hash + nonce + TTL).
- Headless sessions (`stdin` piped or no desktop session) fail closed with `DENIED` — never downgrade or fall back to stdin text prompts.

## 3. Declarative Rule Engine & D07 Policy Barrier
- Bundled rules validate strictly against Schema `v1.0` (no duplicate keys, no `NaN`/`Infinity`, forbidden shell/override keys rejected, allowed roots strictly anchored to `USER_HOME`, `LOCAL_APP_DATA`, `ROAMING_APP_DATA`, `PROGRAM_DATA`, `PROGRAM_FILES`, `TEMP`, bounded depth/entries/time, zero symlink/junction traversal).
- **Eligible for bounded cache cleanup (`ELIGIBLE_DECLARATIVE_CAPABILITIES`)**:
  - `browser.firefox` (`cache2`, `startupCache`, `shader-cache`, `jumpListCache` — protects `places.sqlite`, `logins.json`, `key4.db`, `cookies.sqlite`, `extensions`)
  - `browser.brave` & `browser.coccoc` (`Cache`, `Code Cache`, `GPUCache`, `DawnCache`, `GrShaderCache` — protects `History`, `Login Data`, `Cookies`, `Bookmarks`, `Extensions`)
  - `developer.jetbrains` (`caches`, `index`, `tmp`, `log` — protects `%APPDATA%\JetBrains\*`, `LocalHistory`, `plugins`, `options`, projects)
- **Strictly `INVESTIGATION_ONLY`** (blocked at rule validation, `ArtifactPolicyEngine`, `PlanGenerator`, and `SafeExecutor` even if spoofed):
  - `system.wsl2` (`ext4.vhdx`), `system.msix_packages`, `system.windows_bloat` (`Windows.old`, `SoftwareDistribution\Download`, `hiberfil.sys`, `pagefile.sys`, `swapfile.sys`), `developer.gradle`, `developer.maven`, `developer.nuget`, `developer.go`, `developer.android_sdk`, `developer.android_avd`, `developer.rust`, `developer.uv`, `developer.pnpm`, `gaming.epic`, `gaming.riot`, `gaming.xbox`, `ai_agent.claude_code`, `ai_agent.codex`, `ai_agent.antigravity`.
