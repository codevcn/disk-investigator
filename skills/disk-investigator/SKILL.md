---
name: disk-investigator
version: "3.0.0"
description: "AI-native disk investigation and safe storage cleanup for Windows 11. Explores storage hierarchies across System, Browser, Office, Creator, Streaming, Gaming, Developer, and AI/ML domains, enforces strict investigation-only boundaries for build caches and AI agent state, and executes CleanupPlan v3 only after human-in-the-loop native GUI authorization."
compatibility:
  - Windows 11 (NTFS fixed volumes)
  - Google Antigravity
  - OpenAI Codex CLI
  - Claude Code
requires:
  - Standalone EXE (`disk-investigator.exe`) OR Python 3.12+ (only when running from source)
  - dust CLI (optional acceleration backend)
keywords:
  - disk-investigator
  - storage-analyzer
  - windows-cleanup
  - disk-investigation
  - browser-cache
  - developer-cache
  - trust-and-safety
---

# Disk Investigator Skill (v3.0.0 — Restricted Preview)

## 1. Core Invariants

1. **READ-ONLY INVESTIGATION FIRST**: During discovery (`discover-capabilities`, `investigate`, `overview`, `scan`, `drilldown`), NEVER delete, move, or modify files.
2. **NO ARBITRARY SHELL DELETION**: Never generate or execute raw `Remove-Item`, `del`, `rmdir /s /q`, or ad-hoc cleanup scripts. All storage actions flow strictly through:
   $$\text{Discovery} \rightarrow \text{Investigation} \rightarrow \text{CleanupPlan v3} \rightarrow \text{Dry Run} \rightarrow \text{Native Human GUI Approval} \rightarrow \text{Typed Verification}$$
3. **MANDATORY NATIVE HUMAN GUI GATE (FAIL-CLOSED)**:
   - Interactive approval for `execute-plan --apply` is enforced ONLY by the built-in native Tkinter dialog (`Disk Investigator - Cleanup Authorization`).
   - There are NO `--yes`, `--force`, or `--skip-approval` flags, and stdin prompting (`YES`) cannot authorize `--apply`.
   - **AGENT PROHIBITION**: AI Agents must **NEVER** attempt to click, drive, dismiss, spoof, or automate the native GUI approval dialog via desktop UI automation or subprocess input. Present the `--dry-run` preview clearly in chat and ask the user to click Confirm directly inside the native dialog when it opens.
4. **STANDALONE EXE vs SOURCE EXECUTION**:
   - Prefer `disk-investigator` / `disk-investigator.exe` when installed on `PATH` (requires **zero Python runtime**).
   - Use `python -m disk_investigator ...` ONLY when operating directly inside the Python 3.12+ source repository.
5. **HONESTY & EXECUTION ACCOUNTING (`0..5` EXIT CODE CONTRACT)**:
   - Every `execute-plan` outcome and error emits valid, machine-readable JSON on `stdout`. **A non-zero exit code still contains usable JSON** (`0`: `dry_run`/`success`, `1`: `failed` including malformed/missing/expired/tampered plans, `2`: `cancelled` [disambiguate from `argparse` exit 2 via JSON `"status": "cancelled"`], `3`: `partial` including mixed-validity dry-runs, `4`: `uncertain`, `5`: `skipped`).
   - Report exact execution statuses returned by the tool (`SUCCESS`, `PARTIAL`, `CANCELLED`, `SKIPPED`, `FAILED`, `UNCERTAIN`) and reason codes (including `RECYCLE_BACKEND_PENDING_NATIVE_VERIFICATION` in `v3.0.0 Restricted Preview`, `DOCKER_PRUNE_SCOPE_UNVERIFIED`, and `CLI_PURGE_SCOPE_UNVERIFIED`).
   - If `execute-plan --apply` reports `UNCERTAIN`, the batch halts immediately. Never fabricate reclaimed byte counts or claim success without `effect_verified: true`.
6. **STRICT INVESTIGATION-ONLY BOUNDARIES (D07)**:
   - Nine developer/AI-agent ecosystems are strictly `INVESTIGATION_ONLY` (`developer.gradle`, `developer.maven`, `developer.nuget`, `developer.go`, `developer.android_sdk`, `developer.android_avd`, `ai_agent.claude_code`, `ai_agent.codex`, `ai_agent.antigravity`). Report their footprint for user awareness; NEVER attempt to place them into a `CleanupPlan`.
7. **NON-BLOCKING UPDATE ADVISORY**:
   - Update banners on `stderr` are advisory only. Complete the user's storage task first; run `disk-investigator update --yes` only on explicit user instruction.

---

## 2. Ecosystem & Policy Matrix

| Scope | Cleanable Caches (`RECYCLE_KNOWN_CACHE` / `TYPED_CLEANUP`) | Protected / Investigation-Only (`BLOCK` / `REVIEW_ONLY`) |
|---|---|---|
| **Browsers** | Chrome, Edge, **Firefox**, **Brave**, **CocCoc** (`Cache`, `cache2`, `Code Cache`, `GPUCache`, `DawnCache`, `startupCache`, `shader-cache`, `jumpListCache`) | `History`, `Login Data`, `Cookies`, `Bookmarks`, `places.sqlite`, `logins.json`, `key4.db`, `cookies.sqlite`, `Extensions` (`BLOCK`) |
| **Developer IDEs** | **JetBrains** (`%LOCALAPPDATA%\JetBrains\*\caches`, `index`, `tmp`, `log`) + project `node_modules`/`.venv` (`RECYCLE_PATH`, disabled in public `v3.0.0` preview) | `%APPDATA%\JetBrains\*`, `LocalHistory`, `plugins`, `options` (`BLOCK`); global `npm`/`pip`/`docker_builder` (`REVIEW_ONLY`); **Gradle**, **Maven**, **NuGet**, **Go**, **Android SDK**, **Android AVD** (`INVESTIGATION_ONLY`) |
| **AI Coding Agents** | *(None auto-cleaned)* | **Claude Code** (`~/.claude`), **Codex** (`~/.codex`), **Antigravity** (`~/.gemini`), Ollama models, HuggingFace caches (`BLOCK` / `REVIEW_ONLY`) |
| **Office / Creator / Gaming / Streaming** | Office/Teams cache, Adobe/DaVinci/CapCut media render cache, Steam shaders, OBS logs | Outlook `.pst` (`BLOCK`), `.ost` (`REVIEW_ONLY`), source media/projects, Steam game installs, Docker `.vhdx`, DICOM medical files |

---

## 3. Essential Commands

Check [cli-contract.md](references/cli-contract.md), [safety-policy.md](references/safety-policy.md), [workflow.md](references/workflow.md), and [troubleshooting.md](references/troubleshooting.md) for full details.

```powershell
# 1. Inspect installed capabilities (zero disk mutation)
disk-investigator discover-capabilities

# 2. Full storage investigation (applies 13 declarative rules + legacy detectors)
disk-investigator investigate

# 3. Generate DPAPI-HMAC signed CleanupPlan v3 (reusable within 30 min TTL)
disk-investigator cleanup-plan

# 4. Mandatory Dry-Run preview before applying (omitting --apply runs dry-run)
disk-investigator execute-plan <plan_id> --items 1,2,3

# 5. Execute with Native Tkinter Human Approval Dialog (human clicks Confirm)
disk-investigator execute-plan <plan_id> --items 1,2,3 --apply
```
