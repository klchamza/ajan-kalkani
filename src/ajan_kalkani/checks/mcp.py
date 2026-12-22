"""MCP sunucu tanımlarının kontrolü (tüm ajanlar). MCP server checks for every agent."""
from __future__ import annotations

import re
import shlex
from typing import Any
from urllib.parse import parse_qsl, urlparse

from ..models import ConfigFile, Severity
from ..rules import Ctx
from ..util import detect_secret, find_line, kind_label, redact, redact_tokens, short

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal"}
EXACT_VERSION = re.compile(r"^v?\d+(\.\d+){0,3}([\-+][0-9A-Za-z.\-]+)?$")
DOWNLOAD_EXEC = re.compile(
    r"(curl|wget|iwr|invoke-webrequest)[^|;&]*\|\s*(sudo\s+)?(ba|z|da)?sh\b|"
    r"(iex|invoke-expression)\s*\(?\s*(iwr|irm|invoke-webrequest|invoke-restmethod|new-object)",
    re.I,
)

# npx/bunx/pnpm dlx gibi bayrak alan seçenekler / options that take a value
NPX_VALUE_OPTS = {"-p", "--package", "--registry", "--cache", "--userconfig", "-c", "--call"}
DOCKER_VALUE_OPTS = {
    "-e", "--env", "-v", "--volume", "--name", "--network", "--net", "-p", "--publish",
    "-w", "--workdir", "-u", "--user", "--entrypoint", "--env-file", "--mount", "-l",
    "--label", "--platform", "--add-host", "--cpus", "-m", "--memory", "--pull",
}


def _tokens(entry: dict[str, Any]) -> list[str]:
    cmd = entry.get("command")
    toks: list[str] = []
    if isinstance(cmd, str) and cmd.strip():
        try:
            toks.extend(shlex.split(cmd))
        except ValueError:
            toks.extend(cmd.split())
    elif isinstance(cmd, list):
        toks.extend(str(c) for c in cmd)
    args = entry.get("args")
    if isinstance(args, list):
        toks.extend(str(a) for a in args)
    return toks


def _base(tok: str) -> str:
    t = tok.replace("\\", "/").rsplit("/", 1)[-1].lower()
    for ext in (".cmd", ".exe", ".bat", ".ps1"):
        if t.endswith(ext):
            t = t[: -len(ext)]
    return t


def _npm_pinned(spec: str) -> bool:
    if spec.startswith((".", "/", "~", "file:", "git+", "http")):
        return True  # yerel yol ya da açık kaynak adresi
    at = spec.rfind("@")
    if at <= 0:
        return False
    return bool(EXACT_VERSION.match(spec[at + 1:]))


def _py_pinned(spec: str) -> bool:
    if spec.startswith((".", "/", "~", "git+", "http")):
        return True
    if "==" in spec:
        return bool(EXACT_VERSION.match(spec.split("==", 1)[1].strip()))
    if "@" in spec:
        return bool(EXACT_VERSION.match(spec.rsplit("@", 1)[1].strip()))
    return False


def analyze_launch(toks: list[str]) -> dict[str, Any] | None:
    """Paket yöneticisiyle başlatılan sunucunun paketini ve sabitlenip sabitlenmediğini bulur."""
    for i, tok in enumerate(toks):
        b = _base(tok)
        rest = toks[i + 1:]
        if b in ("npx", "bunx") or (b in ("pnpm", "yarn") and rest[:1] == ["dlx"]) or (
            b == "npm" and rest[:1] == ["exec"]
        ):
            if b in ("pnpm", "yarn", "npm"):
                rest = rest[1:]
            pkg = None
            j = 0
            while j < len(rest):
                a = rest[j]
                if a == "--":
                    j += 1
                    continue
                if a in ("-p", "--package"):
                    pkg = rest[j + 1] if j + 1 < len(rest) else None
                    break
                if a.startswith("--package="):
                    pkg = a.split("=", 1)[1]
                    break
                if a in NPX_VALUE_OPTS:
                    j += 2
                    continue
                if a.startswith("-"):
                    j += 1
                    continue
                pkg = a
                break
            if pkg:
                return {"launcher": b if b not in ("pnpm", "yarn", "npm") else f"{b} {toks[i+1]}",
                        "package": pkg, "pinned": _npm_pinned(pkg)}
        if b == "uvx" or (b == "uv" and rest[:2] == ["tool", "run"]) or (b == "pipx" and rest[:1] == ["run"]):
            if b == "uv":
                rest = rest[2:]
            elif b == "pipx":
                rest = rest[1:]
            pkg = None
            j = 0
            while j < len(rest):
                a = rest[j]
                if a == "--from" and j + 1 < len(rest):
                    pkg = rest[j + 1]
                    break
                if a.startswith("--from="):
                    pkg = a.split("=", 1)[1]
                    break
                if a == "--spec" and j + 1 < len(rest):
                    pkg = rest[j + 1]
                    break
                if a in ("--python", "-p", "--with", "--index-url", "--index"):
                    j += 2
                    continue
                if a.startswith("-"):
                    j += 1
                    continue
                pkg = a
                break
            if pkg:
                return {"launcher": b, "package": pkg, "pinned": _py_pinned(pkg)}
        if b in ("docker", "podman") and rest[:1] == ["run"]:
            rest = rest[1:]
            j = 0
            while j < len(rest):
                a = rest[j]
                if a in DOCKER_VALUE_OPTS:
                    j += 2
                    continue
                if a.startswith("-"):
                    j += 1
                    continue
                image = a
                last = image.rsplit("/", 1)[-1]
                pinned = "@sha256:" in image or (":" in last and not last.endswith(":latest"))
                return {"launcher": b, "package": image, "pinned": pinned,
                        "digest": "@sha256:" in image}
            return None
    return None


def _pin_suggestion(info: dict[str, Any]) -> str:
    pkg = info["package"]
    if info["launcher"] in ("docker", "podman"):
        base = pkg.split("@", 1)[0]
        base = base if ":" in base.rsplit("/", 1)[-1] else base + ":<sürüm|version>"
        return f"{base.replace(':latest', ':<sürüm|version>')}@sha256:<digest>"
    if info["launcher"] in ("uvx", "uv", "pipx"):
        name = re.split(r"[=@<>~!]", pkg, maxsplit=1)[0]
        return f"{name}==<x.y.z>"
    at = pkg.rfind("@")
    name = pkg[:at] if at > 0 else pkg
    return f"{name}@<x.y.z>"


def _walk_strings(obj: Any, prefix: str = ""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _walk_strings(v, str(k))
    elif isinstance(obj, list):
        for v in obj:
            yield from _walk_strings(v, prefix)
    elif isinstance(obj, str):
        yield prefix, obj


def check_server(ctx: Ctx, cf: ConfigFile, name: str, entry: Any, inventory: list[dict[str, Any]]) -> None:
    if not isinstance(entry, dict):
        return
    toks = _tokens(entry)
    url = entry.get("url") or entry.get("serverUrl") or entry.get("httpUrl") or ""
    transport = entry.get("type") or entry.get("transport") or ("http" if url else "stdio")
    info = analyze_launch(toks) if toks else None
    line = find_line(cf.path, f'"{name}"') or find_line(cf.path, f"mcp_servers.{name}") or find_line(cf.path, name)

    inventory.append({
        "agent": cf.agent, "scope": cf.scope, "path": cf.path, "name": name,
        "transport": str(transport), "launcher": (info or {}).get("launcher", ""),
        "package": (info or {}).get("package", "") or (url if isinstance(url, str) else ""),
        "pinned": (info or {}).get("pinned"),
        "disabled": bool(entry.get("disabled")),
    })

    # AK601: sürümü sabitlenmemiş paket
    if info and not info["pinned"]:
        pkg = info["package"]
        ctx.add(
            "AK601", cf,
            f"'{name}' sunucusu {info['launcher']} ile '{pkg}' paketini sürüm belirtmeden çalıştırıyor; "
            "paket sahibinin hesabı ele geçirilirse bir sonraki açılışta yeni kod sorgusuz çalışır.",
            f"Server '{name}' runs '{pkg}' via {info['launcher']} without a pinned version; "
            "if the package owner is compromised, new code runs on the next launch without review.",
            line=line,
            evidence=short(redact_tokens(toks)),
            snippet=f'"{pkg}"  →  "{_pin_suggestion(info)}"',
        )

    # AK604: indir-çalıştır
    joined = " ".join(toks)
    if DOWNLOAD_EXEC.search(joined):
        ctx.add(
            "AK604", cf,
            f"'{name}' sunucusunun komutu internetten betik indirip doğrudan kabukta çalıştırıyor.",
            f"Server '{name}' downloads a script and pipes it straight into a shell.",
            line=line, evidence=short(redact_tokens(toks)),
        )

    # AK603: şifresiz uzak HTTP
    if isinstance(url, str) and url.lower().startswith("http://"):
        host = (urlparse(url).hostname or "").lower()
        if host and host not in LOCAL_HOSTS and not host.endswith(".localhost"):
            ctx.add(
                "AK603", cf,
                f"'{name}' sunucusu {host} adresine şifresiz HTTP ile bağlanıyor; araç çağrıları ve tokenlar yolda okunabilir.",
                f"Server '{name}' connects to {host} over plain HTTP; tool calls and tokens can be read in transit.",
                line=line, evidence=short(url),
                snippet=f'"{url}"  →  "{url.replace("http://", "https://", 1)}"',
            )

    # AK602: düz metin sırlar (env, headers, args, url sorgusu, bearer_token)
    sev = Severity.CRITICAL if cf.scope == "project" else Severity.HIGH
    hits: list[tuple[str, str, str]] = []
    for field in ("env", "headers", "http_headers"):
        block = entry.get(field)
        if isinstance(block, dict):
            for k, v in block.items():
                kind = detect_secret(v, str(k))
                if kind:
                    hits.append((f"{field}.{k}", str(v), kind))
    if isinstance(entry.get("bearer_token"), str):
        kind = detect_secret(entry["bearer_token"], "bearer_token") or "bearer token"
        hits.append(("bearer_token", entry["bearer_token"], kind))
    prev = ""
    for tok in toks:
        key = prev.lstrip("-") if prev.startswith("-") else None
        val = tok
        if tok.startswith("--") and "=" in tok:
            key, val = tok[2:].split("=", 1)
        kind = detect_secret(val, key)
        if kind:
            hits.append(("args", val, kind))
        prev = tok
    if isinstance(url, str) and "?" in url:
        for k, v in parse_qsl(urlparse(url).query):
            kind = detect_secret(v, k)
            if kind:
                hits.append((f"url?{k}", v, kind))
    seen: set[str] = set()
    for where, value, kind in hits:
        if value in seen:
            continue
        seen.add(value)
        key_name = where.split(".", 1)[-1]
        var = re.sub(r"[^A-Z0-9_]", "_", key_name.upper()) if where.startswith(("env", "headers", "http_headers")) else "MCP_TOKEN"
        ref = f"${{{var}}}" if cf.agent not in ("vscode", "windsurf") else f"${{env:{var}}}"
        if cf.agent == "codex" and where == "bearer_token":
            tv = re.sub(r"[^A-Z0-9_]", "_", name.upper()) + "_TOKEN"
            snip = f'bearer_token_env_var = "{tv}"   +   export {tv}=...'
        elif cf.agent == "codex":
            snip = f'env_vars = ["{var}"]   +   export {var}=...'
        elif where == "args":
            snip = f'"args": [..., "{ref}"]   +   export {var}=...'
        else:
            bearer = "Bearer " if "authorization" in key_name.lower() else ""
            snip = f'"{key_name}": "{bearer}{ref}"   +   export {var}=...'
        ctx.add(
            "AK602", cf,
            f"'{name}' sunucusunda {where} alanında düz metin {kind_label(kind, 'tr')} var"
            + (" ve bu dosya depoya girebilir." if cf.scope == "project" else "."),
            f"Server '{name}' has a plaintext {kind_label(kind, 'en')} in {where}"
            + (" and this file can end up in the repository." if cf.scope == "project" else "."),
            severity=sev,
            line=find_line(cf.path, value[:12]) or line,
            evidence=redact(value),
            snippet=snip,
        )


def servers_from(cf: ConfigFile, data: Any) -> list[tuple[str, Any]]:
    """Dosya biçimine göre sunucu listesini çıkarır."""
    out: list[tuple[str, Any]] = []
    if not isinstance(data, dict):
        return out
    if cf.kind == "claude-json":
        for n, e in (data.get("mcpServers") or {}).items():
            out.append((n, e))
        for proj, pdata in (data.get("projects") or {}).items():
            if isinstance(pdata, dict):
                for n, e in (pdata.get("mcpServers") or {}).items():
                    out.append((f"{n} [{proj}]", e))
        return out
    if cf.agent == "codex":
        for n, e in (data.get("mcp_servers") or {}).items():
            out.append((n, e))
        return out
    for key in ("mcpServers", "servers"):
        block = data.get(key)
        if isinstance(block, dict):
            out.extend(block.items())
    return out
