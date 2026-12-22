"""Taramayı yöneten ana modül. Orchestrates a scan.

Ağa hiçbir istek atmaz, hiçbir dosyayı değiştirmez. No network, no writes.
"""
from __future__ import annotations

from pathlib import Path

from . import discovery
from .checks import files as file_checks
from .checks import mcp as mcp_checks
from .checks import settings as set_checks
from .models import ConfigFile, ScanResult
from .rules import Ctx
from .util import load_json, load_toml, read_text


def scan(target: str | Path, home: str | Path | None = None, include_home: bool = True,
         lang: str = "tr", use_env: bool = True) -> ScanResult:
    root = Path(target).expanduser().resolve()
    home_path = Path(home).expanduser().resolve() if home else Path.home()
    result = ScanResult(target=str(root), home=str(home_path) if include_home else None)
    ctx = Ctx(lang)

    configs: list[ConfigFile] = discovery.project_configs(root)
    rule_files, secret_files = discovery.walk_project(root)
    configs.extend(rule_files)
    if include_home:
        configs.extend(discovery.home_configs(home_path, use_env=use_env))
    # aynı dosya iki kez gelirse tekilleştir
    uniq: dict[str, ConfigFile] = {}
    for cf in configs:
        uniq.setdefault(cf.path, cf)
    configs = list(uniq.values())
    result.files = configs

    claude_deny: list[str] = []
    cursorignore: list[str] | None = None
    agents_in_use: set[str] = set()

    for cf in configs:
        agents_in_use.add(cf.agent)
        try:
            if cf.kind == "rules":
                file_checks.check_rule_file(ctx, cf)
            elif cf.kind == "claudeignore":
                ctx.add("AK108", cf,
                        ".claudeignore bulundu ama Claude Code bu dosyayı okumuyor; buradaki dosyalar korunmuyor.",
                        ".claudeignore was found but Claude Code doesn't read it; the files listed there are not protected.",
                        snippet='"permissions": { "deny": ["Read(./.env)", "Read(./secrets/**)"] }')
            elif cf.kind == "ignore":
                cursorignore = read_text(cf.path).splitlines()
            elif cf.kind in ("mcp", "claude-json"):
                data = load_json(cf.path)
                for name, entry in mcp_checks.servers_from(cf, data):
                    mcp_checks.check_server(ctx, cf, name, entry, result.mcp_servers)
            elif cf.kind == "permissions":
                data = load_json(cf.path)
                if isinstance(data, dict):
                    set_checks.check_cursor_permissions(ctx, cf, data)
            elif cf.kind == "settings":
                if cf.agent == "codex":
                    data = load_toml(cf.path)
                    set_checks.check_codex(ctx, cf, data)
                    for name, entry in mcp_checks.servers_from(cf, data):
                        mcp_checks.check_server(ctx, cf, name, entry, result.mcp_servers)
                    continue
                data = load_json(cf.path)
                if not isinstance(data, dict):
                    continue
                if cf.agent == "claude-code":
                    set_checks.check_claude_settings(ctx, cf, data)
                    perms = data.get("permissions") or {}
                    claude_deny.extend(r for r in (perms.get("deny") or []) if isinstance(r, str))
                elif cf.agent == "vscode":
                    set_checks.check_vscode_settings(ctx, cf, data)
                elif cf.agent == "gemini":
                    set_checks.check_gemini(ctx, cf, data)
                    for name, entry in mcp_checks.servers_from(cf, data):
                        mcp_checks.check_server(ctx, cf, name, entry, result.mcp_servers)
        except Exception as exc:  # bozuk dosya taramayı durdurmasın
            result.errors.append(f"{cf.path}: {type(exc).__name__}: {exc}")

    file_checks.check_secret_files(
        ctx, root, secret_files, claude_deny, cursorignore, agents_in_use,
        home_path if include_home else None,
    )
    result.findings = ctx.findings
    return result
