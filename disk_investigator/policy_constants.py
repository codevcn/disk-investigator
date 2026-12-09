"""
Shared immutable policy constants referenced by detectors, classifiers,
declarative rule validation, PlanGenerator, and SafeExecutor.
"""

from __future__ import annotations

# Only these declarative capabilities may propose bounded cache cleanup actions.
ELIGIBLE_DECLARATIVE_CAPABILITIES = frozenset({
    "browser.firefox",
    "browser.brave",
    "browser.coccoc",
    "developer.jetbrains",
})

# Priority investigation-only ecosystems (D07): visible in investigation output,
# strictly forbidden from entering CleanupPlan or execution even if spoofed.
INVESTIGATION_ONLY_CAPABILITIES = frozenset({
    "developer.gradle",
    "developer.maven",
    "developer.nuget",
    "developer.go",
    "developer.android_sdk",
    "developer.android_avd",
    "developer.rust",
    "developer.uv",
    "developer.pnpm",
    "system.wsl2",
    "system.msix_packages",
    "system.windows_bloat",
    "gaming.epic",
    "gaming.riot",
    "gaming.xbox",
    "ai_agent.claude_code",
    "ai_agent.codex",
    "ai_agent.antigravity",
})

INVESTIGATION_ONLY_OWNER_APPS = frozenset({
    "gradle",
    "maven",
    "nuget",
    "go",
    "android_sdk",
    "android_avd",
    "rust",
    "uv",
    "pnpm",
    "wsl2",
    "msix_packages",
    "windows_bloat",
    "windows_update",
    "epic_games",
    "riot_games",
    "xbox_games",
    "claude_code",
    "codex",
    "antigravity",
})

INVESTIGATION_ONLY_PATH_MARKERS = (
    "\\.gradle\\",
    "\\.gradle",
    "\\.m2\\",
    "\\.m2",
    "\\.nuget\\",
    "\\.nuget",
    "\\nuget\\v3-cache",
    "\\nuget\\plugins-cache",
    "\\go\\pkg\\mod",
    "\\go\\src",
    "\\go-build",
    "\\android\\sdk",
    "\\.android\\avd",
    "\\.android\\debug.keystore",
    "\\.cargo\\",
    "\\.cargo",
    "\\.rustup\\",
    "\\.rustup",
    "\\uv\\cache",
    "\\uv\\python",
    "\\.cache\\uv",
    "\\pnpm\\store",
    "\\pnpm-store",
    "\\pnpm-cache",
    "\\.pnpm-store",
    "\\ext4.vhdx",
    "\\docker\\wsl",
    "\\windows.old",
    "\\softwaredistribution\\download",
    "\\hiberfil.sys",
    "\\pagefile.sys",
    "\\swapfile.sys",
    "\\epicgameslauncher",
    "\\epic games",
    "\\riot games",
    "\\xboxgames",
    "\\.claude",
    "\\.codex",
    "\\.gemini\\antigravity",
    "\\.gemini\\config",
)

# Protected browser profile / user credential / IDE state basenames (lowercase).
PROTECTED_BROWSER_NAMES = frozenset({
    "history",
    "history-journal",
    "login data",
    "login data-journal",
    "cookies",
    "cookies-journal",
    "web data",
    "web data-journal",
    "bookmarks",
    "preferences",
    "secure preferences",
    "sessions",
    "current session",
    "last session",
    "current tabs",
    "last tabs",
    "places.sqlite",
    "places.sqlite-wal",
    "places.sqlite-shm",
    "logins.json",
    "logins-backup.json",
    "key4.db",
    "key3.db",
    "cert9.db",
    "cookies.sqlite",
    "formhistory.sqlite",
    "favicons.sqlite",
    "extensions",
    "extension rules",
})

JETBRAINS_ALLOWED_CACHE_DIRS = frozenset({
    "caches",
    "cache",
    "index",
    "tmp",
    "log",
    "logs",
})

JETBRAINS_PROTECTED_NAMES = frozenset({
    "options",
    "plugins",
    "localhistory",
    "keymaps",
    "codestyles",
    "ideaprojects",
    "pycharmprojects",
    "projects",
    "scratches",
    ".idea",
})


def is_investigation_only_target(
    canon_path: str,
    owner_app: str | None = None,
    capability_id: str | None = None,
) -> bool:
    """Return True if path, owner_app, or capability_id belongs to an investigation-only ecosystem (D07)."""
    if capability_id and capability_id.strip() in INVESTIGATION_ONLY_CAPABILITIES:
        return True
    if owner_app and owner_app.strip().lower() in INVESTIGATION_ONLY_OWNER_APPS:
        return True
    p_lower = canon_path.lower().replace("/", "\\")
    return any(marker in p_lower for marker in INVESTIGATION_ONLY_PATH_MARKERS)
