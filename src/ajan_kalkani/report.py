"""Çıktı biçimleri: terminal, JSON, SARIF ve tek dosyalık HTML.

Output formats: terminal, JSON, SARIF and single-file HTML.
"""
from __future__ import annotations

import html
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .models import ScanResult, Severity
from .rules import RULES

AGENT_NAMES = {
    "claude-code": "Claude Code", "cursor": "Cursor", "vscode": "VS Code / Copilot",
    "codex": "OpenAI Codex", "gemini": "Gemini CLI", "windsurf": "Windsurf / Devin",
    "generic": "AGENTS.md",
    "all": "Tüm ajanlar / all agents",
}
SEV_TR = {"critical": "KRİTİK", "high": "YÜKSEK", "medium": "ORTA", "low": "DÜŞÜK", "info": "BİLGİ"}
SEV_COLOR = {"critical": "\033[1;97;41m", "high": "\033[1;31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[2m"}
RESET = "\033[0m"


def _rel(path: str, result: ScanResult) -> str:
    try:
        if os.path.commonpath([path, result.target]) == result.target:
            return os.path.relpath(path, result.target)
    except ValueError:
        pass
    if result.home:
        try:
            if os.path.commonpath([path, result.home]) == result.home:
                return "~/" + os.path.relpath(path, result.home)
        except ValueError:
            pass
    return path


def _sev_label(sev: str, lang: str) -> str:
    return SEV_TR[sev] if lang == "tr" else sev.upper()


# ------------------------------------------------------------------ terminal
def to_text(result: ScanResult, lang: str = "tr", color: bool = True, min_sev: Severity = Severity.INFO) -> str:
    T = (lambda tr, en: en) if lang == "en" else (lambda tr, en: tr)
    c = (lambda code, s: f"{code}{s}{RESET}") if color else (lambda code, s: s)
    out: list[str] = []
    out.append(c("\033[1m", "🛡  Ajan Kalkanı " + __version__) + "  " + T("— kodlama ajanı ayar denetimi", "— coding-agent config audit"))
    out.append(T("Hedef", "Target") + f": {result.target}")
    out.append(T("Ana dizin", "Home") + f": {result.home or T('taranmadı', 'not scanned')}")
    agents = sorted({AGENT_NAMES.get(f.agent, f.agent) for f in result.files})
    out.append(T("Bulunan dosya", "Files found") + f": {len(result.files)}  ({', '.join(agents) or '-'})")
    out.append(T("MCP sunucusu", "MCP servers") + f": {len(result.mcp_servers)}")
    out.append("")
    shown = [f for f in result.sorted_findings() if f.severity >= min_sev]
    if not shown:
        out.append(c("\033[1;32m", T("✔ Bulgu yok.", "✔ No findings.")))
    for f in shown:
        sev = f.severity.label
        loc = _rel(f.path, result) + (f":{f.line}" if f.line else "")
        out.append(c(SEV_COLOR[sev], f"[{_sev_label(sev, lang)}]") + f" {f.rule_id} {c(chr(27)+'[1m', f.title)}")
        out.append(f"    {T('Yer', 'Where')}: {loc}  ({AGENT_NAMES.get(f.agent, f.agent)}, {T('proje' if f.scope == 'project' else 'kullanıcı', f.scope)})")
        out.append(f"    {f.detail}")
        if f.evidence:
            out.append(f"    {T('Kanıt', 'Evidence')}: {f.evidence}")
        out.append(f"    {T('Düzeltme', 'Fix')}: {f.fix}")
        if f.snippet:
            for ln in f.snippet.splitlines():
                out.append("      " + c("\033[32m", ln))
        out.append("")
    counts = result.counts()
    out.append("─" * 60)
    summary = "  ".join(f"{_sev_label(k, lang)}: {v}" for k, v in counts.items())
    out.append(summary)
    grade_col = {"A": "\033[1;32m", "B": "\033[32m", "C": "\033[33m", "D": "\033[31m", "F": "\033[1;31m"}[result.grade]
    out.append(T("Puan", "Score") + ": " + c(grade_col, f"{result.score}/100 ({result.grade})"))
    if result.errors:
        out.append("")
        out.append(T("Okunamayan dosyalar:", "Files that could not be read:"))
        out.extend("  - " + e for e in result.errors)
    out.append(T("Not: Ajan Kalkanı hiçbir veriyi ağa göndermez ve hiçbir dosyayı değiştirmez.",
                 "Note: Ajan Kalkanı sends nothing over the network and changes no files."))
    return "\n".join(out)


# ------------------------------------------------------------------ JSON
def to_dict(result: ScanResult, lang: str = "tr") -> dict[str, Any]:
    return {
        "tool": "ajan-kalkani",
        "version": __version__,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "language": lang,
        "target": result.target,
        "home": result.home,
        "score": result.score,
        "grade": result.grade,
        "counts": result.counts(),
        "files": [vars(f) for f in result.files],
        "mcp_servers": result.mcp_servers,
        "findings": [f.to_dict() for f in result.sorted_findings()],
        "errors": result.errors,
    }


def to_json(result: ScanResult, lang: str = "tr") -> str:
    return json.dumps(to_dict(result, lang), ensure_ascii=False, indent=2)


# ------------------------------------------------------------------ SARIF (GitHub code scanning)
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def to_sarif(result: ScanResult, lang: str = "tr") -> str:
    used = sorted({f.rule_id for f in result.findings})
    rules = []
    for rid in used:
        r = RULES[rid]
        rules.append({
            "id": rid,
            "name": rid,
            "shortDescription": {"text": r.title_en if lang == "en" else r.title_tr},
            "help": {"text": r.fix_en if lang == "en" else r.fix_tr},
            "helpUri": r.ref or None,
            "properties": {"security-severity": {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}[r.severity.label]},
        })
    results = []
    for f in result.sorted_findings():
        rel = _rel(f.path, result)
        loc: dict[str, Any] = {"artifactLocation": {"uri": rel.replace(os.sep, "/")}}
        if f.line:
            loc["region"] = {"startLine": f.line}
        results.append({
            "ruleId": f.rule_id,
            "level": SARIF_LEVEL[f.severity.label],
            "message": {"text": f"{f.title}: {f.detail} {f.fix}"},
            "locations": [{"physicalLocation": loc}],
        })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "ajan-kalkani", "version": __version__,
                                "rules": rules}},
            "results": results,
        }],
    }
    return json.dumps(doc, ensure_ascii=False, indent=2)


# ------------------------------------------------------------------ HTML
CSS = """
:root{--bg:#0d1117;--card:#161b22;--line:#30363d;--tx:#e6edf3;--mut:#8b949e;--crit:#f85149;--high:#ff7b72;--med:#d29922;--low:#58a6ff;--info:#8b949e;--ok:#3fb950}
@media (prefers-color-scheme: light){:root{--bg:#f6f8fa;--card:#fff;--line:#d0d7de;--tx:#1f2328;--mut:#59636e;--crit:#cf222e;--high:#d1242f;--med:#9a6700;--low:#0969da;--info:#59636e;--ok:#1a7f37}}
*{box-sizing:border-box}body{margin:0;font:15px/1.55 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--tx)}
.wrap{max-width:980px;margin:0 auto;padding:32px 20px 60px}
h1{font-size:26px;margin:0 0 4px}.mut{color:var(--mut)}
.top{display:grid;grid-template-columns:180px 1fr;gap:20px;margin:24px 0}
.score{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:18px;text-align:center}
.score b{display:block;font-size:52px;line-height:1}.score span{font-size:20px;font-weight:600}
.meta{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:16px 18px}
.counts{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px}
.pill{border-radius:999px;padding:2px 10px;font-size:13px;font-weight:600;border:1px solid var(--line)}
.critical{color:var(--crit)}.high{color:var(--high)}.medium{color:var(--med)}.low{color:var(--low)}.info{color:var(--info)}
.f{background:var(--card);border:1px solid var(--line);border-left:4px solid var(--line);border-radius:10px;padding:14px 16px;margin:12px 0}
.f.critical{border-left-color:var(--crit)}.f.high{border-left-color:var(--high)}.f.medium{border-left-color:var(--med)}.f.low{border-left-color:var(--low)}
.f h3{margin:0 0 6px;font-size:16px;color:var(--tx)}.f .loc{font:13px ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--mut)}
pre{background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:10px;overflow:auto;font:13px ui-monospace,SFMono-Regular,Menlo,monospace;white-space:pre-wrap}
table{width:100%;border-collapse:collapse;font-size:14px}td,th{border-bottom:1px solid var(--line);padding:6px 8px;text-align:left}
.ok{color:var(--ok);font-weight:600}footer{margin-top:30px;font-size:13px}
@media (max-width:640px){.top{grid-template-columns:1fr}}
"""


def to_html(result: ScanResult, lang: str = "tr") -> str:
    T = (lambda tr, en: en) if lang == "en" else (lambda tr, en: tr)
    e = html.escape
    counts = result.counts()
    grade_cls = {"A": "ok", "B": "ok", "C": "medium", "D": "high", "F": "critical"}[result.grade]
    parts = [
        f"<!DOCTYPE html><html lang='{lang}'><head><meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width,initial-scale=1'>",
        f"<title>Ajan Kalkanı — {e(T('Rapor', 'Report'))}</title><style>{CSS}</style></head><body><div class='wrap'>",
        f"<h1>🛡 Ajan Kalkanı</h1><div class='mut'>{e(T('Kodlama ajanı ayar denetimi', 'Coding-agent configuration audit'))} · v{__version__} · "
        f"{e(datetime.now().strftime('%Y-%m-%d %H:%M'))}</div>",
        "<div class='top'>",
        f"<div class='score'><b class='{grade_cls}'>{result.score}</b><span class='{grade_cls}'>{e(result.grade)}</span>"
        f"<div class='mut'>/100</div></div>",
        "<div class='meta'>",
        f"<div><b>{e(T('Hedef', 'Target'))}:</b> <code>{e(result.target)}</code></div>",
        f"<div><b>{e(T('Ana dizin', 'Home'))}:</b> <code>{e(result.home or T('taranmadı', 'not scanned'))}</code></div>",
        f"<div><b>{e(T('Dosya', 'Files'))}:</b> {len(result.files)} · <b>MCP:</b> {len(result.mcp_servers)}</div>",
        "<div class='counts'>" + "".join(
            f"<span class='pill {k}'>{e(_sev_label(k, lang))}: {v}</span>" for k, v in counts.items()) + "</div>",
        "</div></div>",
    ]
    findings = result.sorted_findings()
    parts.append(f"<h2>{e(T('Bulgular', 'Findings'))}</h2>")
    if not findings:
        parts.append(f"<p class='ok'>{e(T('Bulgu yok.', 'No findings.'))}</p>")
    for f in findings:
        sev = f.severity.label
        loc = _rel(f.path, result) + (f":{f.line}" if f.line else "")
        parts.append(f"<div class='f {sev}'><h3><span class='{sev}'>[{e(_sev_label(sev, lang))}]</span> {e(f.rule_id)} · {e(f.title)}</h3>")
        parts.append(f"<div class='loc'>{e(loc)} · {e(AGENT_NAMES.get(f.agent, f.agent))}</div>")
        parts.append(f"<p>{e(f.detail)}</p>")
        if f.evidence:
            parts.append(f"<div class='loc'>{e(T('Kanıt', 'Evidence'))}: {e(f.evidence)}</div>")
        parts.append(f"<p><b>{e(T('Düzeltme', 'Fix'))}:</b> {e(f.fix)}</p>")
        if f.snippet:
            parts.append(f"<pre>{e(f.snippet)}</pre>")
        if f.ref:
            parts.append(f"<div class='loc'>{e(T('Kaynak', 'Reference'))}: {e(f.ref)}</div>")
        parts.append("</div>")
    if result.mcp_servers:
        parts.append(f"<h2>{e(T('MCP sunucu envanteri', 'MCP server inventory'))}</h2><table><tr>"
                     f"<th>{e(T('Ad', 'Name'))}</th><th>{e(T('Ajan', 'Agent'))}</th><th>{e(T('Paket / adres', 'Package / URL'))}</th>"
                     f"<th>{e(T('Sabit sürüm', 'Pinned'))}</th></tr>")
        for s in result.mcp_servers:
            pinned = {True: "✔", False: "✘", None: "–"}[s.get("pinned")]
            parts.append(f"<tr><td>{e(s['name'])}</td><td>{e(AGENT_NAMES.get(s['agent'], s['agent']))}</td>"
                         f"<td><code>{e(str(s.get('package') or s.get('transport')))}</code></td><td>{pinned}</td></tr>")
        parts.append("</table>")
    parts.append(f"<h2>{e(T('Taranan dosyalar', 'Scanned files'))}</h2><table>")
    for cf in result.files:
        parts.append(f"<tr><td><code>{e(_rel(cf.path, result))}</code></td><td>{e(AGENT_NAMES.get(cf.agent, cf.agent))}</td><td>{e(cf.kind)}</td></tr>")
    parts.append("</table>")
    if result.errors:
        parts.append(f"<h2>{e(T('Okunamayan dosyalar', 'Unreadable files'))}</h2><ul>" + "".join(f"<li>{e(x)}</li>" for x in result.errors) + "</ul>")
    parts.append(f"<footer class='mut'>{e(T('Bu rapor tamamen yerelde üretildi. Ajan Kalkanı ağa veri göndermez ve dosya değiştirmez. Sırlar maskelenmiştir.', 'This report was generated entirely locally. Ajan Kalkanı sends no data over the network and changes no files. Secrets are masked.'))}</footer>")
    parts.append("</div></body></html>")
    return "".join(parts)


def write(path: str, content: str) -> None:
    Path(path).write_text(content, encoding="utf-8")
