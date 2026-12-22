"""Yardımcılar: JSONC/TOML okuma, sır tespiti ve maskeleme.

Helpers: JSONC/TOML loading, secret detection and redaction.
Only the Python standard library is used.
"""
from __future__ import annotations

import json
import math
import os
import re
from pathlib import Path
from typing import Any

try:  # Python 3.11+
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MB: daha büyük ayar dosyalarını okuma


def read_text(path: str | Path) -> str:
    p = Path(path)
    if p.stat().st_size > MAX_FILE_BYTES:
        raise ValueError(f"file too large: {p}")
    return p.read_text(encoding="utf-8", errors="replace")


def strip_jsonc(text: str) -> str:
    """// ve /* */ yorumlarını ve sondaki virgülleri kaldırır (string içlerine dokunmaz)."""
    out: list[str] = []
    i, n = 0, len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] not in "\r\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            i = n if end == -1 else end + 2
            continue
        out.append(ch)
        i += 1
    cleaned = "".join(out)
    # sondaki virgüller: ,  } veya ,  ]
    return re.sub(r",(\s*[}\]])", r"\1", cleaned)


def load_json(path: str | Path, jsonc: bool = True) -> Any:
    text = read_text(path)
    if text.startswith("\ufeff"):
        text = text[1:]
    if not text.strip():
        return {}
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        if not jsonc:
            raise
        return json.loads(strip_jsonc(text))


def load_toml(path: str | Path) -> dict[str, Any]:
    if tomllib is None:  # pragma: no cover
        raise RuntimeError("Python 3.11+ is required to read TOML (tomllib)")
    with open(path, "rb") as fh:
        return tomllib.load(fh)


def find_line(path: str | Path, needle: str) -> int | None:
    """needle geçen ilk satırın numarası (1'den başlar)."""
    if not needle:
        return None
    try:
        for no, line in enumerate(read_text(path).splitlines(), start=1):
            if needle in line:
                return no
    except (OSError, ValueError):
        return None
    return None


# --------------------------------------------------------------------------
# Sır tespiti / secret detection
# --------------------------------------------------------------------------

# (ad, regex). Kalıplar yaygın sağlayıcıların herkese açık belgelenmiş önekleridir.
SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Anthropic API key", re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}")),
    ("OpenAI API key", re.compile(r"sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}")),
    ("GitHub token", re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}")),
    ("GitHub fine-grained token", re.compile(r"github_pat_[A-Za-z0-9_]{40,}")),
    ("GitLab token", re.compile(r"glpat-[A-Za-z0-9_\-]{20,}")),
    ("Slack token", re.compile(r"xox[abprs]-[A-Za-z0-9\-]{10,}")),
    ("AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("Google API key", re.compile(r"AIza[0-9A-Za-z_\-]{35}")),
    ("Stripe secret key", re.compile(r"(?:sk|rk)_live_[A-Za-z0-9]{20,}")),
    ("Hugging Face token", re.compile(r"hf_[A-Za-z0-9]{30,}")),
    ("npm token", re.compile(r"npm_[A-Za-z0-9]{36}")),
    ("Private key block", re.compile(r"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----")),
    ("Bearer token", re.compile(r"(?i)\bbearer\s+(?!\$\{)[A-Za-z0-9_\-\.=]{20,}")),
]

SECRET_KEY_NAME = re.compile(
    r"(?i)(token|secret|passw(or)?d|api[_\-]?key|apikey|access[_\-]?key|private[_\-]?key|auth|credential|pat)$"
)

# Değişken referansları: ${VAR}, ${env:VAR}, ${input:id}, ${file:/p}, $VAR
REFERENCE = re.compile(r"^\s*(?:Bearer\s+)?\$\{?[A-Za-z_:][^}]*\}?\s*$|\$\{(?:env|input|file):")

PLACEHOLDER = re.compile(
    r"(?i)^(<.*>|\*+|x{4,}|your[_\- ].*|changeme|example|placeholder|dummy|test|todo|none|null|"
    r"\.\.\.|replace[_\- ]?me.*|<?token>?)$"
)


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    return -sum((c / len(s)) * math.log2(c / len(s)) for c in freq.values())


def is_reference(value: str) -> bool:
    return bool(REFERENCE.search(value))


def detect_secret(value: Any, key: str | None = None) -> str | None:
    """Değer düz metin bir sır gibi görünüyorsa türünü döndürür, değilse None."""
    if not isinstance(value, str):
        return None
    v = value.strip()
    if not v or is_reference(v) or PLACEHOLDER.match(v):
        return None
    for name, pat in SECRET_PATTERNS:
        if pat.search(v):
            return name
    if key and SECRET_KEY_NAME.search(key.replace("-", "_")):
        token = v.split()[-1]
        if len(token) >= 16 and shannon_entropy(token) >= 3.3 and not token.startswith(("/", "./", "~")):
            return f"high-entropy value in '{key}'"
    return None


def kind_label(kind: str, lang: str) -> str:
    """detect_secret sonucunu dile göre yazar."""
    m = re.match(r"high-entropy value in '(.*)'", kind)
    if m:
        return f"'{m.group(1)}' alanında rastgele görünen değer" if lang == "tr" else f"random-looking value in '{m.group(1)}'"
    return kind


def redact_tokens(toks: list[str]) -> str:
    """Komut satırını sır gibi görünen argümanlar maskelenmiş olarak birleştirir."""
    out: list[str] = []
    prev = ""
    for tok in toks:
        key = prev.lstrip("-") if prev.startswith("-") else None
        val = tok
        prefix = ""
        if tok.startswith("--") and "=" in tok:
            k, val = tok[2:].split("=", 1)
            key, prefix = k, tok[: len(tok) - len(val)]
        out.append(prefix + redact(val) if detect_secret(val, key) else redact_in_text(tok))
        prev = tok
    return " ".join(out)


def redact(value: str, keep: int = 4) -> str:
    """Sırrı maskeler: ilk birkaç karakter + ****."""
    v = value.strip()
    if len(v) <= keep:
        return "****"
    return v[:keep] + "****" + f" ({len(v)} chars)"


def redact_in_text(text: str) -> str:
    out = text
    for _, pat in SECRET_PATTERNS:
        out = pat.sub(lambda m: redact(m.group(0)), out)
    return out


def short(text: str, limit: int = 160) -> str:
    t = " ".join(str(text).split())
    return t if len(t) <= limit else t[: limit - 1] + "…"


def env_path(var: str) -> Path | None:
    v = os.environ.get(var)
    return Path(v).expanduser() if v else None
