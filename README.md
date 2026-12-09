<div align="center">

<img src="assets/logo.svg" alt="Disk Investigator — Isometric Storage Strata logo" width="96">

# General-Purpose Windows AI Storage Investigator (Windows 11)

[![Python 3.12](https://img.shields.io/badge/python-3.12-blue.svg)](https://www.python.org/downloads/)
[![Version](https://img.shields.io/badge/version-3.0.0-blue.svg)](CHANGELOG.md)
[![Platform](https://img.shields.io/badge/platform-Windows%2011-0078D6.svg)](https://www.microsoft.com/windows/)
[![Architecture](https://img.shields.io/badge/safety-DPAPI%20%7C%20IFileOperation%20%7C%20NativeGUI-success.svg)](#safety-invariants--threat-model)
[![Standalone](https://img.shields.io/badge/executable-single--file%20exe-orange.svg)](#standalone-executable-packaging)

</div>

An autonomous filesystem investigation and safe storage cleanup harness designed specifically for **Windows 11** AI coding agents (**Google Antigravity**, **OpenAI Codex CLI**, **Claude Code**) and power users.

> **⚠️ Pre-release — Restricted Preview (`v3.0.0`)**: This public preview is limited to **read-only storage investigation, classification, cryptographically signed cleanup planning, and authorization/dry-run validation**. No destructive cleanup action (Recycle Bin or `docker`/`npm`/`pip` purge) is enabled in public preview binaries pending isolated Windows 11 VM verification (`PV01–PV05`). Not distributed via stable automatic updates (`Latest` stable remains `v2.5.1`).

Transformed into **Disk Investigator (`v3.0.0` — Unified Identity & Restricted Preview)**, covering 8 major software domains, **21 declarative ecosystems** (**Firefox**, **Brave**, **CocCoc**, **JetBrains**, plus strictly `INVESTIGATION_ONLY` diagnostics for **WSL2**, **MSIX Packages**, **Gradle**, **Maven**, **NuGet**, **Go**, **Android SDK**, **Android AVD**, **Rust**, **uv**, **pnpm**, **Epic Games**, **Riot Games**, **Xbox Games**, **Claude Code**, **Codex**, and **Antigravity**), and read-only Windows OS bloat auditing (`Windows.old`, `SoftwareDistribution\Download`, `hiberfil.sys`, `pagefile.sys`).

Instead of a traditional black-box cleaner that blindly wipes files without context, **Disk Investigator** enforces a human-in-the-loop, auditable storage optimization pipeline:

$$\text{Capabilities} \longrightarrow \text{Investigation} \longrightarrow \text{CleanupPlan v3} \longrightarrow \text{Dry Run} \longrightarrow \text{Native GUI Approval} \longrightarrow \text{COM Verification}$$

---

## Table of Contents

1. [Architectural Overview](#architectural-overview)
2. [Multi-Domain Coverage](#multi-domain-coverage)
3. [Safety Invariants & Threat Model](#safety-invariants--threat-model)
4. [Standalone Executable Packaging](#standalone-executable-packaging)
5. [Autonomous In-App Self-Update & Non-Blocking SWR Engine](#autonomous-in-app-self-update--non-blocking-swr-engine)
6. [Complete CLI Command Reference](#complete-cli-command-reference)
   - [`doctor`](#1-doctor---environment--runtime-capabilities)
   - [`overview`](#2-overview---high-level-drive-analysis--50ms)
   - [`scan`](#3-scan---recursive-filesystem-scanning)
   - [`drilldown`](#4-drilldown---targeted-forensic-drilldown)
   - [`detect-dev`](#5-detect-dev---developer-artifacts--stale-caches)
   - [`detect-docker`](#6-detect-docker---wsl2-vhdx--docker-storage)
   - [`detect-large`](#7-detect-large---large-files-discovery)
   - [`cleanup-plan`](#8-cleanup-plan---cryptographically-signed-plan-generation)
   - [`execute-plan`](#9-execute-plan---two-phase-safe-execution)
   - [`check-update`](#10-check-update---github-release-inspection)
   - [`update`](#11-update---autonomous-in-app-self-update)
7. [AI Agent Integration (Google Antigravity Skill)](#ai-agent-integration-google-antigravity-skill)
8. [Testing & Verification](#testing--verification)

---

## Multi-Domain Coverage

| Domain | Cleanable Ephemeral Caches (TYPED_CLEANUP / RECYCLE) | Strictly Protected User Data (BLOCK / REVIEW_ONLY) |
|---|---|---|
| **System** | `%TEMP%` (>24h stale), `%LOCALAPPDATA%\Temp` | `hiberfil.sys`, `pagefile.sys`, `Windows.old`, `%WINDIR%\SoftwareDistribution\Download`, `WSL2 ext4.vhdx`, MSIX `Packages\*`, Crash dumps (`BLOCK` / `REVIEW_ONLY`) |
| **Browser** | Chrome, Edge, **Firefox**, **Brave**, **CocCoc** `Cache` / `cache2` / `GPUCache` | `History`, `Login Data`, `Cookies`, `Bookmarks`, `places.sqlite`, `Sessions` (BLOCK) |
| **Office** | Office File Cache, Teams `Cache` / `blob_storage` | Outlook `.pst` (BLOCK), `.ost` offline mailbox (REVIEW_ONLY) |
| **Creator** | Premiere Media Cache, After Effects Disk Cache, CapCut cache, DaVinci `CacheClip` | Original video footage, `.prproj`, `.aep`, `.resolve` project DBs (BLOCK) |
| **Streaming** | OBS Studio `logs`, `crashes` | OBS stream recordings (`.mkv`, `.mp4`, `.flv`) (BLOCK) |
| **Gaming** | Steam Vulkan/DX `shadercache`, unfinished downloads | Steam, **Epic Games**, **Riot Games**, **Xbox Games** installs & launcher caches (`REVIEW_ONLY`) |
| **Developer** | `node_modules` (with lockfile), `.venv`, JetBrains caches, cargo `target`, `.next`, `__pycache__` | Source code, Docker/WSL2 `ext4.vhdx` (`BLOCK`); **Rust**, **uv**, **pnpm**, **Gradle**, **Maven**, **NuGet**, **Go**, **Android SDK/AVD** (`INVESTIGATION_ONLY`) |
| **AI / ML** | (None silently deleted) | Ollama model weights, HuggingFace model cache (REVIEW_ONLY) |
| **Healthcare** | (None) | DICOM medical scans (`.dcm`, `.dicom`, DICM header) (BLOCK) |

---

## Architectural Overview

```
                      +-----------------------------+
                      |   Google Antigravity Agent  |
                      |   (or Human CLI Operator)   |
                      +--------------+--------------+
                                     |
                                     v
                      +-----------------------------+
                      |   /disk-investigator Skill  |
                      |   (Reasoning + Orchestration)
                      +--------------+--------------+
                                     |
                                     v
                      +-----------------------------+
                      |  Disk Investigator Harness  |
                      |  (disk-investigator.exe)    |
                      +--------------+--------------+
                                     |
         +---------------------------+---------------------------+
         |                           |                           |
         v                           v                           v
+------------------+       +-------------------+       +--------------------+
|  Dual Scanner    |       | Semantic Analysis |       | 2-Phase Safety Gate|
|  - Dust (Rust)   |       | - Dev Detector    |       | - HMAC-SHA256 Sign |
|  - Win32 Native  |       | - Docker / WSL2   |       | - TOCTOU Defense   |
|  - Junction Loop |       | - Large Files     |       | - 8.3 Alias Guard  |
+------------------+       +-------------------+       +--------------------+
         |                           |                           |
         +---------------------------+---------------------------+
                                     |
                                     v
                      +-----------------------------+
                      | Windows COM IFileOperation  |
                      | (Native Undoable RecycleBin)|
                      +-----------------------------+
```

---

## Safety Invariants & Threat Model

Disk Investigator (`v3.0.0`) enforces strict, fail-closed security invariants at both the investigation and execution layers:

### 1. Read-Only by Default
All investigation commands (`doctor`, `discover-capabilities`, `investigate`, `overview`, `scan`, `drilldown`, `detect-*`, `cleanup-plan`) are **strictly read-only**. They examine disk usage, inspect metadata, and generate structured reports without altering a single byte on disk.

### 2. Cryptographic Plan Integrity (DPAPI + HMAC-SHA256, Schema v3)
Every generated `CleanupPlan` (Schema `v3`, with `expires_at` TTL) is sealed with **HMAC-SHA256** using a Windows DPAPI user-scope encrypted secret key protected by owner-only Win32 DACLs under `%LOCALAPPDATA%\DiskInvestigator\`. Duplicate JSON keys, `NaN`, `Infinity`, corrupted secret blobs, and expired or tampered plans fail closed.

### 3. NTFS Identity & Anti-TOCTOU Stat-Tree Verification
Between plan generation and execution, targets bind 128-bit NTFS `FileIdInfo`, volume serial, 64-bit timestamps, ancestor reparse checks, and bounded `sha256-stat-tree-v1` digests. Any drift at pre-flight or inside COM `PreDeleteItem` aborts cleanly (`STALE_PLAN`).

### 4. Windows 8.3 Short-Name Alias, Hardlink, ADS & Cloud Placeholder Defense
Short aliases are canonicalized to long NTFS paths, and hardlinks (`nNumberOfLinks > 1`), Alternate Data Streams (`path:stream`), and cloud placeholders are refused before execution.

### 5. Reparse Point & Junction Loop Prevention
The scanning engine, declarative rule matcher, `SafeExecutor`, and `UninstallEngine` refuse to follow symlinks, directory junctions, or volume mount points.

### 6. Critical Boundary & D07 Policy Protections
The system strictly hard-blocks cleanup targeting:
- Operating system roots (`C:\Windows`, `System32`, `WinSxS`), Cloud Sync roots, user profile roots, Docker `.vhdx`, and UNC/non-fixed drives.
- Browser profiles (`History`, `Login Data`, `Cookies`, `Bookmarks`, `places.sqlite`, `logins.json`, `key4.db`, `Extensions`) and JetBrains settings/`plugins`/`LocalHistory`.
- Strictly `INVESTIGATION_ONLY` ecosystems (`gradle`, `maven`, `nuget`, `go`, `android_sdk`, `android_avd`, `claude_code`, `codex`, `antigravity`).

> **⚠️ Pre-release — Restricted Preview (`v3.0.0`)**: This preview release preserves the Trust & Safety Foundation (`DPAPI`, NTFS identity, Schema v3 plans, Native GUI Approval, Declarative Rule Engine, and Portable Skill adapters) under unified `Disk Investigator` branding and transactional `v2.x -> v3.0.0` migration. **Destructive recycle execution is temporarily disabled in public pre-release binaries (`RECYCLE_BACKEND_PENDING_NATIVE_VERIFICATION`)** and global `docker`/`npm`/`pip` CLI purges remain `REVIEW_ONLY` until isolated post-release Windows 11 VM verification (`PV01–PV05`) is completed. Not distributed via stable automatic updates.

### 7. Native GUI Gate, COM `IFileOperation` & Restricted Preview
No raw permanent deletion (`rmdir /s /q` or `Remove-Item -Force`) is ever performed, and `execute-plan --apply` requires manual confirmation in the native Tkinter approval GUI (`Cancel` default focus; no `--yes`/`--force` or stdin bypass). The Windows COM `IFileOperation` backend (`FOF_ALLOWUNDO` + `TSF_DELETE_RECYCLE_IF_POSSIBLE` + BitBucket pre-flight eligibility check) is verified on disposable NTFS test fixtures, while public `v3.0.0` preview binaries refuse destructive recycle execution with reason code `RECYCLE_BACKEND_PENDING_NATIVE_VERIFICATION` until isolated VM verification completes. Global `docker`, `npm`, and `pip` cache purges are downgraded to `REVIEW_ONLY`.

---

## Distribution Options

Disk Investigator provides four tailored distribution assets:

| Distribution | File / Command | Target User / Audience | Setup Experience |
| :--- | :--- | :--- | :--- |
| **1-Click All-in-One Installer (Canonical)** | `disk-investigator-setup.exe` | **End-users & AI Agents** | **Zero dependencies, single file**. Installs binary to `%LOCALAPPDATA%\DiskInvestigator\bin`, configures User `PATH` safely via Registry (`winreg`), installs Antigravity Skill (`SKILL.md`), and provides `uninstall.cmd`. |
| **Standalone 1-Click Uninstaller** | `disk-investigator-uninstall.exe` | **End-users & System Admins** | **Zero dependencies, single file**. 1-Click clean uninstallation of Disk Investigator. Restores User PATH, removes binary and unmodified skill, preserves customized files and user backups. Supports `--purge-data` and `--silent`. |
| **Standalone Portable CLI** | `.\disk-investigator.exe <command>` | **Advanced CLI Users** | Portable single binary. Zero runtime dependencies. Perfect for portable USB drives or air-gapped systems. |
| **Python Developer Package** | `python -m disk_investigator <command>` | **Developers & CI/CD** | Full source code with automated unit, migration, and E2E tests. |

---

## 1-Click All-in-One Installer (`disk-investigator-setup.exe`)

For end-users who just want to download a single file and immediately have full capabilities:

### Installation
1. Download **`disk-investigator-setup.exe`** from [GitHub Releases](https://github.com/codevcn/disk-investigator/releases).
2. Double-click to open the native Windows GUI setup window (progress bar, step-by-step status, safe rollback summary, no black console window), or run from CMD/PowerShell:
   ```cmd
   disk-investigator-setup.exe
   ```
   *(Or run silently in background: `disk-investigator-setup.exe --silent`)*

### What the Installer Does Automatically:
- **Deploys Standalone Binary**: Installs `disk-investigator.exe` to `%LOCALAPPDATA%\DiskInvestigator\bin\`.
- **Configures User PATH (Registry Safe)**: Safely appends the binary directory to `HKCU\Environment\Path` using Python `winreg` and broadcasts `WM_SETTINGCHANGE`. Never uses `setx`, completely avoiding Windows 1024-character truncation bugs.
- **Deploys Antigravity AI Agent Skill**: Automatically copies `SKILL.md` and portable assets to `%USERPROFILE%\.gemini\config\skills\disk-investigator\`. If the user previously customized this skill, it automatically creates a safe backup (`*.user-backup-<timestamp>`) before updating.
- **Safe `v2.x -> v3.0.0` Legacy Migration**: Checks both `disk-investigator.exe` and `disk_investigator.exe` processes fail-closed before mutating files, and after verified installation cleans legacy `disk_investigator.exe` plus manifest-verified unmodified files from `disk-cleanup` while preserving any user customizations or backups.
- **Deploys Reference Documentation**: Places technical documentation at `%LOCALAPPDATA%\DiskInvestigator\README.md` and `%USERPROFILE%\.gemini\config\skills\disk-investigator\references\README.md` for AI Agent in-depth context.
- **Auditable Manifest**: Generates `%LOCALAPPDATA%\DiskInvestigator\install_manifest.json` with cryptographic SHA-256 hashes of all deployed files.
- **Automated Smoke Test**: Runs `disk-investigator --version` and `doctor` to verify readiness.

---

## Standalone Uninstaller (`disk-investigator-uninstall.exe`)

To cleanly remove Disk Investigator from your system, choose any of these convenient methods:
1. **Dedicated Uninstaller EXE**: Download and run **`disk-investigator-uninstall.exe`** directly from [GitHub Releases](https://github.com/codevcn/disk-investigator/releases).
2. **Local Shortcut**: Run `%LOCALAPPDATA%\DiskInvestigator\uninstall.cmd`.
3. **Installer CLI Flag**: Run `disk-investigator-setup.exe --uninstall`.

### Uninstaller Features & Safety Invariants:
- **Registry Restoration**: Cleanly removes `%LOCALAPPDATA%\DiskInvestigator\bin` from User PATH and broadcasts `WM_SETTINGCHANGE`.
- **Fail-Closed Process Protection**: Checks if `disk-investigator.exe` or legacy `disk_investigator.exe` is running and aborts before any modifications. If either process status is `UNKNOWN`, fails closed. Never terminates user processes.
- **Customization Preservation**: Checks cryptographic SHA-256 hash of `SKILL.md`. If customized by user or if backup files exist, they are 100% preserved.
- **Conservative Purge Mode (`--purge-data`)**: Removes tool-owned directories (`cache`, `logs`, `plans`) but **never deletes unknown user files**.
- **Deterministic Exit Codes**:
  - `0`: SUCCESS
  - `1`: FAILED
  - `2`: CANCELLED
  - `3`: PARTIAL
  - `4`: BLOCKED

---

## Standalone Executable Packaging

Disk Investigator includes an automated packaging pipeline that compiles the full application into standalone Windows executables:

### One-Click Build (`build.cmd`)

For quick, hands-free building on Windows, run `build.cmd`:

```cmd
build.cmd
```

`build.cmd` automatically:
1. Detects Python 3.12+ (`D:\Python-3-12\python.exe` or system PATH).
2. Verifies PyInstaller is installed.
3. Compiles `--onedir` CLI runtime (`disk-investigator/disk-investigator.exe` + `_internal/`) via `build_exe.py`.
4. Compiles the canonical single-file 1-Click installer `disk-investigator-setup.exe` via `build_installer.py` (embedding `disk-investigator-runtime.zip`).
5. Compiles the standalone single-file uninstaller `disk-investigator-uninstall.exe` via `build_uninstaller.py`.
6. Writes `SHA256SUMS.txt` and enforces post-compilation smoke & provenance gates.

### Packaging Scripts
- **`build_exe.py`**: Compiles `--onedir` CLI runtime into `disk-investigator/` (`disk-investigator.exe` + `_internal/`) and updates `build_history.json` (eliminating repeated `--onefile` `_MEI*` extraction latency).
- **`build_installer.py`**: Packages `installer.py` embedding `disk-investigator-runtime.zip`, `SKILL.md`, `skills/disk-investigator/*`, and `README.md` into single-file `disk-investigator-setup.exe`.
- **`build_uninstaller.py`**: Packages `uninstaller.py` embedding `SKILL.md` into single-file `disk-investigator-uninstall.exe`.

### Onedir CLI Runtime & Build History (`build_history.json`)

To prevent repository clutter and confusion across builds, `build_exe.py` enforces three core rules:

1. **Single Canonical Root Output (`disk-investigator/`)**:
   In the repository root, compiled CLI artifacts reside cleanly in `disk-investigator/disk-investigator.exe` + `disk-investigator/_internal/` (any legacy root single-file `disk-investigator.exe` is cleaned automatically), alongside single-file `disk-investigator-setup.exe` and `disk-investigator-uninstall.exe`.
2. **Pre-Build Lock Check & Atomic Runtime Swap**:
   Before compiling, the script checks active locks across `disk-investigator.exe` and runtime DLLs/PYDs in `_internal/`. If locked by a running instance, it aborts cleanly; otherwise it verifies `--version` and `doctor` in staging before atomically swapping `disk-investigator/`.
3. **Build History Management (`build_history.json`)**:
   Every successful build is recorded in `build_history.json` with comprehensive audit metadata:
   - `build_number`: Incremental integer (1, 2, 3...)
   - `version`: Application semantic version (e.g. `3.0.0`)
   - `packaging_mode`: `onedir`
   - `timestamp`: ISO-8601 timestamp with local timezone offset
   - `executable`: Output launcher path (`disk-investigator/disk-investigator.exe`)
   - `file_size_bytes` & `bundle_size_bytes`: Launcher size and full `--onedir` runtime bundle byte size (`file_size_formatted` for launcher)
   - `sha256` & `runtime_digest`: Launcher SHA-256 and deterministic inventory digest of the full `--onedir` folder
   - `build_duration_sec`: Compilation time in seconds
   - `python_version` & `pyinstaller_version`: Environment runtime info
   - `status`: Execution status (`SUCCESS`)

Example `build_history.json`:
```json
{
  "latest": {
    "build_number": 2,
    "version": "2.0.3",
    "timestamp": "2026-10-31T01:17:23.322364+07:00",
    "executable": "disk-investigator.exe",
    "file_size_bytes": 8383666,
    "file_size_formatted": "8.00 MB",
    "sha256": "89d1c241981ee832c03a2f26fbb9d72601fdb05521e7e7ea1b1d22c7e51ffaa7",
    "build_duration_sec": 19.93,
    "python_version": "3.12.0",
    "pyinstaller_version": "6.11.1",
    "platform": "Windows 11 (AMD64)",
    "status": "SUCCESS"
  },
  "history": [ ... ]
}
```

---

## Autonomous In-App Self-Update & Non-Blocking SWR Engine

Disk Investigator features a high-performance, resilient update system linked to the official repository: **[`codevcn/disk-investigator`](https://github.com/codevcn/disk-investigator)**. It is specifically engineered to operate seamlessly with AI agents and unattended automation.

### 1. Zero-Latency Non-Blocking Version Checking (SWR Engine)
- **Zero Latency on Foreground Commands**: Every routine execution (`doctor`, `overview`, `scan`, `investigate`, `cleanup-plan`, etc.) reads local cache at `%LOCALAPPDATA%\DiskInvestigator\updates\update_status.json` (24-hour TTL) without issuing synchronous network calls (0ms overhead).
- **Background Detached Worker**: If the cache is missing or older than 24 hours, the CLI automatically spawns a detached background child process (`disk-investigator _refresh-update-cache`). The foreground command proceeds instantly while the background process queries GitHub Releases and updates the cache atomically.
- **`stdout` Purity Guarantee**: If a newer version is detected, notice messages are printed **strictly to `stderr`**:
  ```text
  [disk-investigator] Notice: New version v3.0.1 available (current: v3.0.0).
  [disk-investigator] Run `disk-investigator update --yes` to update.
  [disk-investigator] Release: https://github.com/codevcn/disk-investigator/releases/tag/v3.0.1
  ```
  This preserves 100% JSON structure purity on `stdout`, completely preventing JSON parse crashes in AI agents.
- **Offline-First & Kill-Switch**: If there is no internet connection or GitHub is unreachable, the check silently continues without failing or displaying error messages. To completely disable version checks (e.g. in air-gapped or CI environments), set:
  ```cmd
  set DISK_INVESTIGATOR_NO_UPDATE_CHECK=1
  ```

### 2. Autonomous In-App Self-Update (`disk-investigator update --yes`)
When an update is detected, AI agents or users can perform a complete, transactional binary upgrade with a single command without needing Python, Git, or a web browser:

```bash
# Autonomously upgrade to the latest official release (unattended)
disk-investigator update --yes

# Check status and audit trail of previous updates
disk-investigator update --status
```

**Self-Update Lifecycle & Safety Architecture:**
1. **Official Release Resolution**: Queries GitHub Releases API for the latest stable immutable tag and asset manifest (automatically ignoring `prerelease` and `draft` builds).
2. **Cryptographic Verification (SHA-256)**: Downloads `disk-investigator-setup.exe` and `SHA256SUMS.txt` into an isolated staging directory. Verifies the SHA-256 cryptographic hash and setup `--version` before execution.
3. **Single-Owner PID Concurrency Guard**: Enforces an exclusive file lock (`update.lock`) with cross-process transaction ID and PID ownership verification.
4. **Atomic Handoff & Rollback Defense**: The running binary hands off with `--wait-for-pid` to the setup executable, which performs transactional replacement with automatic `.rollback` recovery on failure.
5. **Environment & Skill Sync**: Updates the User Registry `PATH` (if needed) and synchronizes the Google Antigravity Skill (`%USERPROFILE%\.gemini\config\skills\disk-investigator\SKILL.md`).
6. **Audit Receipt**: Writes full transaction metadata to `%LOCALAPPDATA%\DiskInvestigator\updates\last_update_result.json`.

---

## Complete CLI Command Reference

All CLI commands output structured JSON to standard output (`stdout`), making them immediately parseable by automated agents like Google Antigravity. Use `--compact` for single-line JSON.

### 1. `doctor` - Environment & Runtime Capabilities

Inspects system environment, storage drives, elevation status, and external tool backends (`dust`, `docker`, `czkawka`).

```bash
disk-investigator.exe doctor
# or
python -m disk_investigator doctor
```

**JSON Output Structure:**
```json
{
  "status": "success",
  "doctor": {
    "os": {
      "system": "Windows",
      "release": "11",
      "version": "10.0.26200",
      "platform": "Windows-11-10.0.26200-SP0",
      "is_windows": true
    },
    "python": {
      "version": "3.12.0",
      "has_listdrives": true,
      "has_isjunction": true
    },
    "security": {
      "is_admin": false,
      "execution_mode": "NON-ELEVATED (Standard)",
      "safety_recommendation": "Running non-elevated is safe for standard investigation."
    },
    "storage": {
      "drives_count": 2,
      "drives": ["C:\\", "D:\\"],
      "drive_details": {
        "C:\\": { "total_bytes": 262089469952, "used_bytes": 210982121472, "free_bytes": 51107348480, "percent_used": 80.5 },
        "D:\\": { "total_bytes": 230016675840, "used_bytes": 197537538048, "free_bytes": 32479137792, "percent_used": 85.88 }
      }
    },
    "tools": {
      "dust": { "available": true, "path": "...\\dust.EXE", "version": "Dust 1.2.6" },
      "docker": { "available": true }
    },
    "recommendation": "Ready for high-speed scanning with DustBackend."
  }
}
```

---

### 1b. `investigate` - Token-Efficient Multi-Domain Storage Audit

Runs `CapabilityDiscovery`, 21 JSON declarative rules, Windows OS bloat auditing (`WindowsSystemBloatDetector`), and gaming/developer/creator/office detectors with fail-closed policy hardening.

```powershell
# Token-efficient AI Agent mode (~90% smaller JSON: totals + top 15 largest findings)
disk-investigator.exe --compact investigate --summary

# Domain-filtered top-N view
disk-investigator.exe --compact investigate --summary --top 10 --domain system --domain developer

# Full detailed forensic output
disk-investigator.exe investigate "C:\"
```

---

### 2. `overview` - High-Level Drive Analysis (< 50ms)

Provides instantaneous drive utilization breakdown and enumerates root-level storage consumers.

```bash
# Overview for all mounted drives
disk-investigator.exe overview

# Overview for a specific drive
disk-investigator.exe overview D:

# Force native Python scanner
disk-investigator.exe overview D: --backend native
```

---

### 3. `scan` - Recursive Filesystem Scanning

Recursively analyzes directory sizes down to a specified depth. Uses the high-speed Rust `dust` backend if present, falling back gracefully to the safe Windows native backend.

```bash
disk-investigator.exe scan "C:\Users\<USER>" --depth 2 --only-dir --max-entries 25
```

| Option | Shorthand | Default | Description |
| :--- | :--- | :--- | :--- |
| `--depth` | `-d` | `1` | Depth of recursive scanning |
| `--max-entries` | `-n` | `30` | Maximum number of top consumers returned |
| `--only-dir` | `-D` | `false` | Restrict output to directories only |
| `--backend` | | `auto` | Force backend (`dust` or `native`) |

---

### 4. `drilldown` - Targeted Forensic Drilldown

Performs a targeted, deep dive into a specific storage hotspot. Every drilldown operation generates a unique, queryable `snapshot_id` saved under `.investigation_cache/` for audit lineage.

```bash
disk-investigator.exe drilldown "C:\Users\<USER>\AppData\Local" --depth 2 --max-entries 20
```

---

### 5. `detect-dev` - Developer Artifacts & Stale Caches

Scans paths for developer dependencies, build outputs, package caches, and virtual environments:
- `node_modules` (including stale detection: age > 90 days)
- Python virtual environments (`.venv`, `venv`, `env`)
- Next.js build caches (`.next`)
- Rust Cargo target directories (`target/`)
- Global package caches (`pip cache`, `npm-cache`, `.pnpm-store`)

```bash
# Scan local repository or directory
disk-investigator.exe detect-dev "D:\Projects\my-project"

# Include global user caches (AppData, npm, pip)
disk-investigator.exe detect-dev . --include-global
```

---

### 6. `detect-docker` - WSL2 VHDX & Docker Storage

Inspects Docker storage footprint on Windows. Identifies:
- Backing WSL2 `ext4.vhdx` virtual disk locations and actual allocated sizes.
- Docker daemon breakdown (images, containers, build cache) if Docker daemon is running.
- **Safety**: Strictly marks `ext4.vhdx` as `BLOCKED` to prevent accidental corruption of WSL2 distributions; `docker builder prune` remains `REVIEW_ONLY` (`DOCKER_PRUNE_SCOPE_UNVERIFIED`) in cleanup execution.

```bash
disk-investigator.exe detect-docker
```

---

### 7. `detect-large` - Large Files Discovery

Locates individual files exceeding a size threshold (default: 100 MB). Returns an itemized list sorted by size alongside extension-based category breakdowns (Archives, Media, Virtual Disks, Binaries, Documents).

```bash
disk-investigator.exe detect-large "C:\Users\<USER>\Downloads" --min-size-mb 100 --max-entries 50
```

---

### 8. `cleanup-plan` - Cryptographically Signed Plan Generation

Generates a structured, auditable `CleanupPlan` without deleting any data. Evaluates paths against safety policies, classifies risks (`LOW`, `MEDIUM`, `HIGH`), assigns dispositions (`CLEANABLE`, `REVIEW_REQUIRED`, `BLOCKED`), and seals the plan with an HMAC-SHA256 signature.

```bash
# Generate plan for developer artifacts in a folder
disk-investigator.exe cleanup-plan "D:\Projects\old-projects"

# Generate plan including global caches
disk-investigator.exe cleanup-plan . --include-global
```

**Plan Output Sample:**
```json
{
  "status": "success",
  "plan_id": "plan_9f81a7b4",
  "plan_hash": "2f4e8b...",
  "created_at": "2026-10-31T01:20:00+07:00",
  "summary": {
    "total_items": 3,
    "cleanable_items": 2,
    "review_required_items": 1,
    "blocked_items": 0,
    "cleanable_bytes": 1073741824
  },
  "items": [
    {
      "item_id": 1,
      "path": "D:\\old-project\\.next",
      "size_bytes": 524288000,
      "risk": "LOW",
      "disposition": "CLEANABLE",
      "action": "recycle_directory",
      "description": "Next.js build cache",
      "can_auto_recreate": true
    }
  ]
}
```

---

### 9. `execute-plan` - Two-Phase Safe Execution

Executes specific approved items from an existing `CleanupPlan`.

- **Dry-Run by Default**: Without `--apply`, previews actions and runs pre-flight TOCTOU / policy verification without moving any files (`"status": "dry_run"`, exit code `0`). Mixed-validity dry-run selections return `"partial"` (`3`), and malformed, missing, expired, or tampered `execute-plan` errors return `"failed"` (`1`).
- **Explicit Item Selection Required**: Must pass `--items <id1,id2,...>` to select exact IDs.
- **Public Pre-release Gate**: Public `v3.0.0` preview binaries still validate, preview, and invoke the Native Tkinter Approval GUI on `--apply`, then refuse destructive recycle execution cleanly with `RECYCLE_BACKEND_PENDING_NATIVE_VERIFICATION` (`"status": "failed"`, exit code `1`) with zero files modified.
- **Deterministic Exit Codes & Structured JSON Contract**:
  Every outcome and `execute-plan` error emits valid, parseable JSON on `stdout` (`{"status": ..., "execution": ...}` or `{"status": "failed", "error": ...}`). **Non-zero exit codes still emit valid JSON** and must be parsed by AI agents (`exit code 2` overlaps `argparse` CLI syntax errors on `stderr` — distinguish human cancellation via JSON `"status": "cancelled"`):
  - `0` -> `"dry_run"` (`DRY_RUN`) or `"success"` (`SUCCESS`)
  - `1` -> `"failed"` (`FAILED`, including `execute-plan` malformed/missing/expired/tampered errors)
  - `2` -> `"cancelled"` (`CANCELLED` — user denied / closed GUI / Esc / timeout before side effects)
  - `3` -> `"partial"` (`PARTIAL` — partial execution/mixed-validity dry-run; never masks `CANCELLED` if prior items succeeded)
  - `4` -> `"uncertain"` (`UNCERTAIN` — highest priority unverified outcome or post-dispatch exception; remaining batch halted)
  - `5` -> `"skipped"` (`SKIPPED` — all items skipped with zero side effects, e.g. `APP_RUNNING_SKIP`)

```bash
# 1. Preview execution in Dry-Run mode
disk-investigator.exe execute-plan plan_9f81a7b4 --items 1,2

# 2. Apply execution ONLY after explicit human GUI confirmation
disk-investigator.exe execute-plan plan_9f81a7b4 --items 1,2 --apply
```

---

### 10. `check-update` - GitHub Release Inspection

Queries GitHub Releases (or inspects the local 24-hour cache) to report version availability.

```bash
# Check update status using local 24-hour cache
disk-investigator.exe check-update

# Force query bypassing the 24-hour cache
disk-investigator.exe check-update --force

# JSON envelope output for AI Agent integration
disk-investigator.exe check-update --force --json
```

**JSON Output Structure:**
```json
{
  "status": "success",
  "update_info": {
    "current_version": "3.0.0",
    "latest_version": "3.0.0",
    "update_available": false,
    "release_url": "https://github.com/codevcn/disk-investigator/releases/tag/v3.0.0",
    "published_at": "2026-12-07T00:00:00Z",
    "cached": true
  }
}
```

---

### 11. `update` - Autonomous In-App Self-Update

Autonomously downloads, cryptographically verifies, and installs the latest official release directly from GitHub Releases without opening a browser or cloning source code.

- **Non-Interactive Upgrade**: Pass `--yes` (or `-y`) to skip interactive confirmation prompts (ideal for automated AI agents).
- **Audit Receipt**: Pass `--status` to inspect the last update receipt without making changes.
- **Fail-Closed Safety**: Enforces PID-aware file locking, SHA-256 integrity verification, and atomic swap with automatic `.rollback` recovery on error.

```bash
# Check status of previous update
disk-investigator.exe update --status

# Autonomously upgrade to the latest official release
disk-investigator.exe update --yes

# Agent JSON envelope
disk-investigator.exe update --yes --json
```

**JSON Output Structure:**
```json
{
  "status": "success",
  "update": {
    "state": "handoff_started",
    "from_version": "2.6.0",
    "target_version": "3.0.0",
    "asset_name": "disk-investigator-setup.exe",
    "target_path": "C:\\Users\\<USER>\\AppData\\Local\\DiskInvestigator\\bin\\disk-investigator.exe",
    "message": "Update to v3.0.0 staged successfully. Installer process launched."
  }
}
```

---

## AI Agent Integration (Multi-Agent Portable Skill)

Disk Investigator ships portable **`/disk-investigator`** skill assets under `skills/disk-investigator/`:

- **Google Antigravity (Automated Installer Deployment)**: Always deployed and SHA-256 tracked by `disk-investigator-setup.exe` to `%USERPROFILE%\.gemini\config\skills\disk-investigator\SKILL.md` (with user-modification backup/preservation and ownership-verified cleanup of legacy `disk-cleanup` files).
- **OpenAI Codex CLI & Claude Code (Conditional Multi-Agent Auto-Sync)**: When `%USERPROFILE%\.codex` or `%USERPROFILE%\.claude` exists, `disk-investigator-setup.exe` (and `update_from_github.py --sync-skill`) automatically syncs `%USERPROFILE%\.codex\skills\disk-investigator\` (`SKILL.md`, `agents/openai.yaml`, `references/*`) and standalone `%USERPROFILE%\.claude\skills\disk-investigator\` (`SKILL.md` with `disable-model-invocation: true` + `references/*`), with full `secondary_skills` SHA-256 tracking, rollback, backup preservation, and verified uninstall. Live Codex/Claude CLI runtime execution remains pending manual verification; see [Agent Compatibility](docs/compatibility/agent-support.md).

### Agent Workflow:
```
User: "Ổ D của tôi sắp đầy, hãy điều tra giúp tôi."
  │
  ├──> Step 1: Agent runs `overview D:` to identify top storage folders.
  ├──> Step 2: Agent runs `drilldown` on the largest hotspots.
  ├──> Step 3: Agent explains the semantic purpose of each directory to the user.
  ├──> Step 4: Agent generates a `cleanup-plan`.
  ├──> Step 5: Agent presents an itemized preview and requests Human Approval.
  ├──> Step 6: User approves specific items (e.g. Items #1, #3).
  ├──> Step 7: Agent executes `execute-plan <plan_id> --items 1,3 --apply`.
  └──> Step 8: Agent verifies reclaimed free space on the drive.
```

---

## Testing & Verification

The test suite verifies all storage domains, DPAPI key storage, COM Recycle Bin operations, NTFS FileIdInfo/fingerprint checks, native Tkinter approval gates, declarative rules across 13 priority ecosystems, lifecycle installers/uninstallers, and packaged standalone EXEs:

```bash
# Run full test suite using Python test runner
python -m unittest discover -s disk_investigator/tests -v
```

### Verified Test Categories:
- **`TestCapabilities`**: Probe mocking, registry checks, filesystem & executable detection across supported ecosystems.
- **`TestMultiDomainDetectors`**: Chromium, Outlook, Office/Teams, Adobe, DaVinci, CapCut, OBS Studio, Steam, Ollama, HuggingFace, DICOM.
- **`TestDeclarativeRuleEngineAndEcosystems`**: Strict JSON rule validation, reparse refusal, Firefox/Brave/CocCoc/JetBrains positive/protected fixtures, and `D07` refusal for all 9 investigation-only ecosystems.
- **`TestFalsePositives`**: Mandatory boundary vectors (active OBS recordings, Outlook PST/OST, DaVinci project DBs, Premiere source media, Steam game installs, DICOM medical files).
- **`TestActionFramework` & `TestV26SecurityHardening`**: Unified `ActionResult` accounting, tri-state process guards, Schema v3 strict parsing, DPAPI HMAC keys, COM `IFileOperation` recycle/restore, NTFS File ID replacement, hardlink/ADS/reparse refusals, native Tkinter approval GUI (`WM_CLOSE` + headless denial), and cross-process concurrency locking.
- **`TestBackends` / `TestClassifiers` / `TestDetectors` / `TestPathPolicy` / `TestServices` / `TestUpdateEngine` / `TestInstaller` / `TestUninstallEngine` / `TestPackagedSelfUpdateE2E`**.

See [Verification Report](docs/reports/v3.0.0-verification-report.md) and [SECURITY.md](SECURITY.md) for current verification scope and open VM requirements.

---

## Project Structure

```
disk-investigator/
├── disk-investigator.exe           # Standalone CLI binary
├── disk-investigator-setup.exe     # 1-Click Installer EXE
├── disk-investigator-uninstall.exe # Standalone Uninstaller EXE
├── build_exe.py / build_installer.py / build_uninstaller.py
├── build_info.json & build_history.json
├── README.md / CHANGELOG.md / SECURITY.md / ARCHITECTURE.md / PROJECT_STATE.md
├── docs/                           # Threat model, approval protocol, filesystem safety, reports
├── disk_investigator/              # Core Python package (v3.0.0)
│   ├── __init__.py                 # Canonical __version__ = "3.0.0"
│   ├── policy_constants.py        # Central D07 & protected-name constants
│   ├── platform/windows/          # DPAPI, NTFS FileIdInfo, filesystem guards, COM Recycle Bin
│   ├── detectors/rule_engine/     # Stdlib JSON declarative rule validator/matcher/loader
│   ├── rules/                     # Bundled 13 ecosystem JSON rules (Schema v1.0)
│   ├── cleanup/                   # Schema v3 planner, Tkinter approval GUI, concurrency lock, executor
│   ├── lifecycle/                 # Installer/uninstaller core, legacy migration & Tkinter GUI
│   ├── updates/                   # SWR update checker & verified handoff
│   └── tests/                     # Full unittest & packaged E2E suite
└── skills/disk-investigator/       # Portable multi-agent skill (Antigravity, Codex, Claude Code)
```

---

## License

Internal Developer Utility — Safe Storage Optimization for Windows 11 & Google Antigravity Agents.
