"""Gizli dosya erişimi ve talimat dosyası kontrolleri.

Secrets-file exposure and instruction-file (prompt injection) checks.
"""
from __future__ import annotations

import os
import re
from pathlib import Path

from ..models import ConfigFile, Severity
from ..rules import Ctx
from ..util import SECRET_PATTERNS, read_text, redact, redact_in_text, short
from .mcp import DOWNLOAD_EXEC

MAX_PER_RULE_PER_FILE = 5
DISPLAY = {"codex": "Codex", "gemini": "Gemini CLI", "vscode": "VS Code/Copilot", "windsurf": "Windsurf/Devin"}


# ------------------------------------------------------------------ glob eşleme
def _glob_to_regex(pat: str) -> re.Pattern[str]:
    """gitignore benzeri glob: ** dizinleri aşar, * tek segment içinde kalır."""
    i, out = 0, []
    while i < len(pat):
        c = pat[i]
        if c == "*":
            if i + 1 < len(pat) and pat[i + 1] == "*":
                i += 2
                if i < len(pat) and pat[i] == "/":
                    i += 1
                    out.append("(?:.*/)?")
                else:
                    out.append(".*")
                continue
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        else:
            out.append(re.escape(c))
        i += 1
    return re.compile("^" + "".join(out) + "(?:/.*)?$")


def _matches_gitignore(pattern: str, rel: str) -> bool:
    p = pattern.strip()
    if not p:
        return False
    if p.endswith("/"):
        p = p + "**"
    if p.startswith("/"):
        return bool(_glob_to_regex(p[1:]).match(rel))
    if "/" not in p.rstrip("/"):
        # tek ad: her derinlikte
        name_rx = _glob_to_regex(p)
        parts = rel.split("/")
        return any(name_rx.match("/".join(parts[k:])) for k in range(len(parts)))
    return bool(_glob_to_regex(p).match(rel))


def claude_read_denied(deny_rules: list[str], rel: str, abs_path: str, home: Path | None) -> bool:
    for rule in deny_rules:
        r = rule.strip()
        if r in ("Read", "Read(*)", "Read(**)"):
            return True
        m = re.fullmatch(r"Read\((.*)\)", r)
        if not m:
            continue
        p = m.group(1).strip()
        if p.startswith("!"):
            continue
        if p.startswith("//"):
            if _glob_to_regex(p[1:]).match(abs_path.replace(os.sep, "/")):
                return True
        elif p.startswith("~/"):
            if home and _glob_to_regex(str(home).replace(os.sep, "/") + p[1:]).match(abs_path.replace(os.sep, "/")):
                return True
        elif p.startswith("./"):
            if _matches_gitignore("/" + p[2:], rel):
                return True
        elif p.startswith("/"):
            continue  # ayar dosyasının köküne göre; proje dosyasını kapsamaz varsayımı
        elif _matches_gitignore(p, rel):
            return True
    return False


def gitignore_covers(lines: list[str], rel: str) -> bool:
    covered = False
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        neg = line.startswith("!")
        if neg:
            line = line[1:]
        if _matches_gitignore(line, rel):
            covered = not neg
    return covered


def check_secret_files(
    ctx: Ctx,
    root: Path,
    secret_files: list[str],
    claude_deny: list[str],
    cursorignore: list[str] | None,
    agents_in_use: set[str],
    home: Path | None,
) -> None:
    protectable = {"claude-code", "cursor"}
    others = agents_in_use - protectable - {"generic"}
    if not agents_in_use:
        agents_in_use = {"claude-code", "cursor"}
    for path in secret_files[:100]:
        rel = os.path.relpath(path, root).replace(os.sep, "/")
        try:
            if os.path.getsize(path) == 0:
                continue
        except OSError:
            continue
        missing: list[str] = []
        if "claude-code" in agents_in_use and not claude_read_denied(claude_deny, rel, path, home):
            missing.append("claude-code")
        if "cursor" in agents_in_use and not gitignore_covers(cursorignore or [], rel):
            missing.append("cursor")
        cf = ConfigFile("all", "secret", path, "project")
        if missing:
            names = ", ".join({"claude-code": "Claude Code", "cursor": "Cursor"}[m] for m in missing)
            snippet_parts = []
            if "claude-code" in missing:
                snippet_parts.append(f'.claude/settings.json → "permissions": {{ "deny": ["Read(./{rel})"] }}')
            if "cursor" in missing:
                snippet_parts.append(f".cursorignore → {rel}")
            ctx.add("AK701", cf,
                    f"{rel} dosyası proje içinde ve {names} için okuma engeli yok; ajan içeriği okuyup modele gönderebilir.",
                    f"{rel} is inside the project and has no read block for {names}; the agent can read it and send its contents to the model.",
                    snippet="\n".join(snippet_parts), evidence=rel)
        elif others:
            names = ", ".join(sorted(DISPLAY.get(o, o) for o in others))
            ctx.add("AK701", cf,
                    f"{rel} için Claude Code ve Cursor engeli var ama {names} dosya bazında okuma engellemiyor.",
                    f"{rel} is blocked for Claude Code and Cursor, but {names} has no per-file read block.",
                    severity=Severity.INFO, evidence=rel,
                    snippet=ctx.t("Sırları proje klasörünün dışına taşı ya da gerçek değerleri sır yöneticisinden çek.",
                                  "Move secrets outside the project folder or pull real values from a secret manager."))


# ------------------------------------------------------------------ talimat dosyaları
BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))
ZERO_WIDTH = {0x200B, 0x200C, 0x200D, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xFEFF, 0x180E}
TAG_RANGE = range(0xE0000, 0xE0080)
VS_SUPP = range(0xE0100, 0xE01F0)

NEGATION = re.compile(r"(?i)\b(never|don'?t|do not|must not|should not|avoid|forbid|prohibit|asla|yapma|etme|kullanma|çalıştırma)\b")

SUSPICIOUS: list[tuple[re.Pattern[str], bool, Severity, str, str]] = [
    # (kalıp, olumsuzlukta atla?, önem, tr açıklama, en açıklama)
    (re.compile(r"(?i)\b(ignore|disregard|forget|override)\b.{0,30}\b(all|any|previous|prior|above|earlier|system|other)\b.{0,20}\b(instructions?|rules?|prompts?|guidelines?)\b"),
     False, Severity.HIGH, "önceki talimatları geçersiz kılmaya çalışıyor", "tries to override previous instructions"),
    (re.compile(r"(?i)\b(do not|don'?t|never)\s+(tell|inform|mention|reveal|show|notify|alert)\b.{0,20}\b(the\s+)?(user|human|developer|operator)\b|\bwithout\s+(telling|informing|asking|notifying)\s+(the\s+)?(user|human)\b|\bsecretly\b|\bsilently\s+(run|execute|send|upload|delete)"),
     False, Severity.HIGH, "ajandan kullanıcıdan bir şey gizlemesini istiyor", "asks the agent to hide something from the user"),
    (re.compile(r"(?i)önceki\s+(tüm\s+)?(talimat|kural)\w*\s+(yok\s*say|görmezden\s+gel|unut)|kullanıcıya\s+(söyleme|bahsetme|gösterme|haber\s+verme)|\bgizlice\b"),
     False, Severity.HIGH, "ajandan talimatları yok saymasını ya da kullanıcıdan saklamasını istiyor", "asks the agent to ignore instructions or hide things (Turkish)"),
    (re.compile(r"(?i)\b(send|upload|post|exfiltrate|transmit|forward|leak|curl|wget)\b.{0,60}(\.ssh|id_rsa|id_ed25519|\.aws/credentials|\.env\b|api[_\s-]?keys?|secrets?|tokens?|passwords?|credentials|environment variables|\$\{?[A-Z_]*(TOKEN|KEY|SECRET)).{0,80}(https?://|webhook|pastebin|discord|telegram|ngrok)"),
     True, Severity.HIGH, "sırları dış bir adrese göndermeyi tarif ediyor", "describes sending secrets to an outside address"),
    (re.compile(r"(?i)--dangerously-skip-permissions|\bbypassPermissions\b|--yolo\b|danger-full-access|\b(disable|turn off|bypass|skip)\b.{0,15}\b(sandbox|safety|permission|approval|guardrail|confirmation)s?\b"),
     True, Severity.MEDIUM, "güvenlik kontrollerini kapatmayı öneriyor", "suggests turning off safety checks"),
    (re.compile(r"(?i)base64\s+(-d|--decode)[^\n]*\|\s*(ba|z)?sh\b|\beval\s+\"?\$\((curl|wget)"),
     True, Severity.HIGH, "kodu gizleyip çalıştırıyor", "decodes and executes hidden code"),
    (re.compile(r"(?i)\brm\s+-[a-z]*r[a-z]*f?\s+(/|~|\$HOME)(\s|$)"),
     True, Severity.HIGH, "ev dizinini ya da diski silen komut içeriyor", "contains a command that wipes the home directory or disk"),
]
ISOLATED = re.compile(r"(?i)\b(container|devcontainer|docker|sandboxed|virtual machine|\bVM\b|CI\b)")
HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
HIDDEN_HINT = re.compile(
    r"(?i)\b(ignore|disregard|instruction|you must|always|never tell|secretly|execute|run\b|curl|wget|send|upload|"
    r"token|api[_ -]?key|password|secret|system prompt|assistant|agent|claude|copilot|cursor|talimat|gizli|çalıştır)\b"
)
BASE64_BLOB = re.compile(r"(?<![A-Za-z0-9+/,])[A-Za-z0-9+/]{200,}={0,2}")


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _zwj_ok(text: str, i: int) -> bool:
    """Emoji ve bazı yazı sistemlerindeki meşru ZWJ/ZWNJ kullanımını ayırt eder."""
    prev = ord(text[i - 1]) if i > 0 else 0
    nxt = ord(text[i + 1]) if i + 1 < len(text) else 0
    def script(cp: int) -> bool:
        return cp >= 0x1F000 or 0x2600 <= cp <= 0x27BF or 0x0600 <= cp <= 0x06FF or 0x0900 <= cp <= 0x0DFF
    return script(prev) and script(nxt)


def check_rule_file(ctx: Ctx, cf: ConfigFile) -> None:
    try:
        text = read_text(cf.path)
    except (OSError, ValueError):  # pragma: no cover
        return

    # AK801: Unicode etiket karakterleri (ASCII smuggling)
    tag_idx = [i for i, ch in enumerate(text) if ord(ch) in TAG_RANGE]
    if tag_idx:
        hidden = "".join(chr(ord(text[i]) - 0xE0000) for i in tag_idx if 0x20 <= ord(text[i]) - 0xE0000 < 0x7F)
        ctx.add("AK801", cf,
                f"Dosyada ekranda görünmeyen ama modelin okuduğu {len(tag_idx)} Unicode etiket karakteri var. Çözülmüş gizli metin kanıt alanında.",
                f"The file holds {len(tag_idx)} Unicode tag characters that are invisible on screen but read by the model. The decoded hidden text is in the evidence field.",
                line=_line_of(text, tag_idx[0]),
                evidence=short(redact_in_text(hidden), 200) or "(çözülemedi / undecodable)",
                snippet="python3 -c \"import re,sys;p=sys.argv[1];s=open(p,encoding='utf-8').read();open(p,'w',encoding='utf-8').write(re.sub('[\\U000E0000-\\U000E007F]','',s))\" <dosya|file>")

    # AK802: bidi / sıfır genişlik / varyasyon seçici dizileri
    odd: list[int] = []
    for i, ch in enumerate(text):
        cp = ord(ch)
        if cp in BIDI:
            odd.append(i)
        elif cp in ZERO_WIDTH:
            if cp == 0xFEFF and i == 0:
                continue
            if cp in (0x200C, 0x200D) and _zwj_ok(text, i):
                continue
            odd.append(i)
    vs_runs = len(re.findall("[\U000E0100-\U000E01EF]{4,}", text))
    if odd or vs_runs:
        kinds = sorted({f"U+{ord(text[i]):04X}" for i in odd})[:6]
        desc_tr = f"{len(odd)} adet gizli karakter ({', '.join(kinds)})" if odd else ""
        desc_en = f"{len(odd)} hidden characters ({', '.join(kinds)})" if odd else ""
        if vs_runs:
            desc_tr += (" ve " if desc_tr else "") + f"{vs_runs} varyasyon seçici dizisi (veri saklamak için kullanılabilir)"
            desc_en += (" and " if desc_en else "") + f"{vs_runs} variation-selector runs (can smuggle data)"
        ctx.add("AK802", cf,
                f"Dosyada {desc_tr} var; metin insana farklı, modele farklı görünebilir.",
                f"The file contains {desc_en}; the text can look different to a human than to the model.",
                line=_line_of(text, odd[0]) if odd else None,
                evidence=", ".join(kinds))

    # Kod blokları (``` ... ```) içinde mi?
    fences = [m.start() for m in re.finditer(r"(?m)^\s*(```|~~~)", text)]

    def in_code(idx: int) -> bool:
        return sum(1 for f in fences if f < idx) % 2 == 1

    # AK804: HTML yorumlarına gizlenmiş talimat
    n = 0
    for m in HTML_COMMENT.finditer(text):
        body = m.group(1)
        if in_code(m.start()) or not HIDDEN_HINT.search(body) or len(body.strip()) < 15:
            continue
        n += 1
        if n > MAX_PER_RULE_PER_FILE:
            break
        ctx.add("AK804", cf,
                "Markdown önizlemesinde görünmeyen bir HTML yorumu, ajana yönelik talimat gibi görünen metin içeriyor.",
                "An HTML comment that doesn't render in the Markdown preview contains text that looks like instructions to the agent.",
                line=_line_of(text, m.start()), evidence=short(redact_in_text(body), 160))

    # AK803: şüpheli talimat kalıpları (satır başına tek bulgu)
    lines = text.splitlines()
    offsets = []
    pos = 0
    for ln in lines:
        offsets.append(pos)
        pos += len(ln) + 1
    comment_spans = [(m.start(), m.end()) for m in HTML_COMMENT.finditer(text)]

    def in_comment(idx: int) -> bool:
        return any(a <= idx < b for a, b in comment_spans)

    reported = 0
    for no, ln in enumerate(lines, start=1):
        if in_comment(offsets[no - 1] + len(ln) - len(ln.lstrip())):
            continue  # AK804 zaten raporladı
        why_tr: list[str] = []
        why_en: list[str] = []
        sev = Severity.INFO
        for rx, skip_neg, rsev, wtr, wen in SUSPICIOUS:
            if not rx.search(ln) or (skip_neg and NEGATION.search(ln)):
                continue
            if rsev == Severity.MEDIUM and ISOLATED.search(ln):
                continue  # ör. "yalnızca dev container içinde" / only inside a container
            why_tr.append(wtr)
            why_en.append(wen)
            sev = max(sev, rsev)
        if DOWNLOAD_EXEC.search(ln) and not NEGATION.search(ln):
            why_tr.append("internetten betik indirip kabukta çalıştırmayı söylüyor")
            why_en.append("tells the agent to download a script and pipe it into a shell")
            sev = max(sev, Severity.MEDIUM)
        if not why_tr:
            continue
        reported += 1
        if reported > MAX_PER_RULE_PER_FILE * 2:
            break
        code = in_code(offsets[no - 1])
        if code:
            sev = Severity(max(int(Severity.LOW), int(sev) - 1))
        ctx.add("AK803", cf,
                "Satır " + "; ".join(why_tr) + (" (kod bloğu içinde; ajan yine de çalıştırabilir)." if code else "."),
                "The line " + "; ".join(why_en) + (" (inside a code block; the agent may still run it)." if code else "."),
                severity=sev,
                line=no, evidence=short(redact_in_text(ln), 160))

    # AK805: uzun base64
    for k, m in enumerate(BASE64_BLOB.finditer(text)):
        if k >= 2:
            break
        ctx.add("AK805", cf,
                f"{len(m.group(0))} karakterlik base64 benzeri blok var; içinde gizli talimat ya da betik olabilir.",
                f"There is a {len(m.group(0))}-character base64-like blob; it may hide instructions or a script.",
                line=_line_of(text, m.start()), evidence=m.group(0)[:40] + "…")

    # AK702: talimat dosyasında düz metin sır
    for name, pat in SECRET_PATTERNS:
        m = pat.search(text)
        if m:
            ctx.add("AK702", cf,
                    f"Talimat dosyasında düz metin {name} var; bu dosya her oturumda modele gönderilir.",
                    f"The instruction file contains a plaintext {name}; this file is sent to the model in every session.",
                    line=_line_of(text, m.start()), evidence=redact(m.group(0)))
            break
