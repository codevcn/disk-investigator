# Multi-Agent Portability & Compatibility Guide (v3.0.0)

`skills/disk-investigator/` packages one canonical Windows 11 storage investigator skill for multiple coding-agent ecosystems.

## Supported Agent Environments

| Agent | Integration Entry Point | Invocation Policy | Notes |
|---|---|---|---|
| **Google Antigravity** | `%USERPROFILE%\.gemini\config\skills\disk-investigator\SKILL.md` | User-guided via Antigravity Skill workflow | Always deployed, SHA-256 tracked, and preserved on upgrade/uninstall by `disk-investigator-setup.exe`. Upgrades from `v2.x` preserve customized/backup files under legacy `disk-cleanup/`. |
| **OpenAI Codex CLI** | `%USERPROFILE%\.codex\skills\disk-investigator\SKILL.md` + `agents/openai.yaml` + `references/*` | `allow_implicit_invocation: false` | Automatically synced (and SHA-256 tracked in `install_manifest.json`) by `disk-investigator-setup.exe` / `update_from_github.py` whenever `%USERPROFILE%\.codex` exists. Adapter metadata validated structurally by unit tests; live Codex CLI runtime invocation remains pending manual user run. |
| **Claude Code** | `%USERPROFILE%\.claude\skills\disk-investigator\SKILL.md` + `references/*` | `disable-model-invocation: true` | Automatically synced as a standalone skill (canonical instructions + local `references/*` links with `disable-model-invocation: true` frontmatter — no broken `../../` links) whenever `%USERPROFILE%\.claude` exists, SHA-256 tracked and preserved on upgrade/uninstall. Live Claude Code runtime invocation remains pending manual user run. |

## Installer Ownership & Preservation Guarantees
- `installer.py` records SHA-256 digests of `SKILL.md`, `installed_skill_assets`, and active `secondary_skills` entries (`codex`, `claude_code`) in `%LOCALAPPDATA%\DiskInvestigator\install_manifest.json`.
- If a user customizes `SKILL.md` or any tracked reference/adapter file prior to upgrade in Antigravity, Codex, or Claude Code, `installer.py` preserves a timestamped `*.user-backup-*` copy before updating.
- `UninstallEngine` removes only unmodified tracked files matching manifest hashes across all synced agent directories; modified files, user notes, and backups remain untouched.
