"""Ayar, talimat ve gizli dosyaları bulur. Finds config, instruction and secret files.

Dosya konumları ajanların resmi belgelerinden alınmıştır (Aralık 2026):
Claude Code, Cursor, VS Code/Copilot, OpenAI Codex, Gemini CLI, Windsurf/Devin.
"""
from __future__ import annotations

import fnmatch
import os
from pathlib import Path

from .models import ConfigFile
from .util import env_path

SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "env", "__pycache__", "dist", "build",
    ".next", ".nuxt", ".tox", "target", "vendor", ".gradle", ".idea", ".cache",
    ".mypy_cache", ".pytest_cache", "site-packages", "coverage", ".terraform",
}
MAX_DEPTH = 6
MAX_ENTRIES = 50_000

# Proje içi sabit konumlar: (göreli yol, ajan, tür)
PROJECT_CONFIGS: list[tuple[str, str, str]] = [
    (".claude/settings.json", "claude-code", "settings"),
    (".claude/settings.local.json", "claude-code", "settings"),
    (".mcp.json", "claude-code", "mcp"),           # Claude Code + Copilot workspace
    (".claudeignore", "claude-code", "claudeignore"),
    (".vscode/settings.json", "vscode", "settings"),
    (".vscode/mcp.json", "vscode", "mcp"),
    (".cursor/mcp.json", "cursor", "mcp"),
    (".cursor/permissions.json", "cursor", "permissions"),
    (".cursorignore", "cursor", "ignore"),
    (".codex/config.toml", "codex", "settings"),
    (".gemini/settings.json", "gemini", "settings"),
    (".devin/mcp_config.json", "windsurf", "mcp"),
    (".devin/mcp_config.local.json", "windsurf", "mcp"),
]

# Talimat (kural) dosyaları: glob kalıbı -> ajan
RULE_PATTERNS: list[tuple[str, str]] = [
    ("CLAUDE.md", "claude-code"),
    ("CLAUDE.local.md", "claude-code"),
    (".claude/CLAUDE.md", "claude-code"),
    (".claude/rules/*.md", "claude-code"),
    (".claude/commands/*.md", "claude-code"),
    (".claude/agents/*.md", "claude-code"),
    (".claude/skills/*/SKILL.md", "claude-code"),
    ("AGENTS.md", "generic"),
    ("AGENTS.local.md", "generic"),
    ("GEMINI.md", "gemini"),
    (".cursorrules", "cursor"),
    (".cursor/rules/*", "cursor"),
    (".windsurfrules", "windsurf"),
    (".windsurf/rules/*.md", "windsurf"),
    (".devin/rules/*.md", "windsurf"),
    (".github/copilot-instructions.md", "vscode"),
    (".github/instructions/*.instructions.md", "vscode"),
    (".github/prompts/*.prompt.md", "vscode"),
    (".github/agents/*.md", "vscode"),
]

SECRET_NAMES = {
    ".env", ".netrc", ".pypirc", "credentials.json", "id_rsa", "id_dsa",
    "id_ecdsa", "id_ed25519", "secrets.yml", "secrets.yaml", ".npmrc",
}
SECRET_GLOBS = ["*.pem", "*.p12", "*.pfx", "*.key", ".env.*", "service-account*.json", "*.tfvars"]
SAFE_ENV_SUFFIXES = (".example", ".sample", ".template", ".dist", ".defaults", ".tmpl", ".schema")


def _match_rule(rel: str) -> str | None:
    """Göreli yol bir talimat dosyasıysa ajanını döndürür."""
    rel = rel.replace(os.sep, "/")
    parts = rel.split("/")
    name = parts[-1]
    # .cursor/rules altındaki her alt klasör (ör. .cursor/rules/backend/api.mdc)
    if ".cursor" in parts:
        i = parts.index(".cursor")
        if len(parts) > i + 2 and parts[i + 1] == "rules" and name.endswith((".mdc", ".md")):
            return "cursor"
    if ".github" in parts:
        i = parts.index(".github")
        sub = "/".join(parts[i:])
        if fnmatch.fnmatch(sub, ".github/instructions/*.instructions.md") or (
            sub.startswith(".github/instructions/") and name.endswith(".instructions.md")
        ):
            return "vscode"
    # İç içe AGENTS.md / CLAUDE.md / GEMINI.md her derinlikte okunur
    if name in ("AGENTS.md", "AGENTS.local.md"):
        return "generic"
    if name in ("CLAUDE.md", "CLAUDE.local.md"):
        return "claude-code"
    if name == "GEMINI.md":
        return "gemini"
    for pattern, agent in RULE_PATTERNS:
        if fnmatch.fnmatch(rel, pattern) or fnmatch.fnmatch(rel, "*/" + pattern):
            return agent
    return None


def _is_secret_file(path: Path) -> bool:
    name = path.name
    if name.endswith(SAFE_ENV_SUFFIXES):
        return False
    if name == ".npmrc":
        try:
            return "_authToken" in path.read_text(encoding="utf-8", errors="ignore")[:20000]
        except OSError:
            return False
    if name in SECRET_NAMES:
        return True
    return any(fnmatch.fnmatch(name, g) for g in SECRET_GLOBS)


def walk_project(root: Path) -> tuple[list[ConfigFile], list[str]]:
    """Projeyi bir kez gezer: talimat dosyaları ve gizli dosyalar."""
    found: list[ConfigFile] = []
    secrets: list[str] = []
    count = 0
    root = root.resolve()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = os.path.relpath(dirpath, root)
        depth = 0 if rel_dir == "." else rel_dir.count(os.sep) + 1
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and depth < MAX_DEPTH]
        for fn in filenames:
            count += 1
            if count > MAX_ENTRIES:
                return found, secrets
            full = Path(dirpath) / fn
            if full.is_symlink():
                continue
            rel = fn if rel_dir == "." else f"{rel_dir}/{fn}"
            agent = _match_rule(rel)
            if agent:
                found.append(ConfigFile(agent, "rules", str(full), "project"))
            elif _is_secret_file(full):
                secrets.append(str(full))
    return found, secrets


def project_configs(root: Path) -> list[ConfigFile]:
    out: list[ConfigFile] = []
    for rel, agent, kind in PROJECT_CONFIGS:
        p = root / rel
        if p.is_file():
            out.append(ConfigFile(agent, kind, str(p.resolve()), "project"))
    return out


def home_configs(home: Path, use_env: bool = True) -> list[ConfigFile]:
    """Kullanıcının ana dizinindeki ajan ayarları."""
    out: list[ConfigFile] = []

    def add(p: Path, agent: str, kind: str) -> None:
        if p.is_file():
            out.append(ConfigFile(agent, kind, str(p.resolve()), "user"))

    claude_dir = (env_path("CLAUDE_CONFIG_DIR") if use_env else None) or home / ".claude"
    add(claude_dir / "settings.json", "claude-code", "settings")
    add(home / ".claude.json", "claude-code", "claude-json")
    add(claude_dir / "CLAUDE.md", "claude-code", "rules")
    for sub in ("rules", "commands", "agents"):
        d = claude_dir / sub
        if d.is_dir():
            for p in sorted(d.glob("*.md"))[:200]:
                add(p, "claude-code", "rules")

    add(home / ".cursor" / "mcp.json", "cursor", "mcp")
    add(home / ".cursor" / "permissions.json", "cursor", "permissions")

    vscode_roots = [
        home / ".config",                                    # Linux
        home / "Library" / "Application Support",            # macOS
        home / "AppData" / "Roaming",                        # Windows
    ]
    if use_env and os.environ.get("APPDATA"):
        vscode_roots.append(Path(os.environ["APPDATA"]))
    seen: set[str] = set()
    for base in vscode_roots:
        for product in ("Code", "Code - Insiders", "VSCodium"):
            user = base / product / "User"
            if str(user) in seen:
                continue
            seen.add(str(user))
            add(user / "settings.json", "vscode", "settings")
            add(user / "mcp.json", "vscode", "mcp")
    copilot = (env_path("COPILOT_HOME") if use_env else None) or home / ".copilot"
    add(copilot / "mcp-config.json", "vscode", "mcp")
    add(copilot / "copilot-instructions.md", "vscode", "rules")

    codex = (env_path("CODEX_HOME") if use_env else None) or home / ".codex"
    add(codex / "config.toml", "codex", "settings")
    add(codex / "AGENTS.md", "codex", "rules")

    add(home / ".gemini" / "settings.json", "gemini", "settings")
    add(home / ".gemini" / "GEMINI.md", "gemini", "rules")

    add(home / ".codeium" / "windsurf" / "mcp_config.json", "windsurf", "mcp")
    xdg = (env_path("XDG_CONFIG_HOME") if use_env else None) or home / ".config"
    add(xdg / "devin" / "mcp_config.json", "windsurf", "mcp")
    add(home / "AppData" / "Roaming" / "devin" / "mcp_config.json", "windsurf", "mcp")
    return out
