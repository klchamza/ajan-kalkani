"""Komut satırı arayüzü. Command-line interface.

Çıkış kodları / exit codes:
  0  --fail-on eşiğinde ya da üstünde bulgu yok / no findings at or above --fail-on
  1  eşik üstünde bulgu var / findings at or above the threshold
  2  kullanım ya da çalışma hatası / usage or runtime error
"""
from __future__ import annotations

import argparse
import os
import sys

from . import __version__
from . import report
from .models import Severity
from .rules import RULES
from .scanner import scan


def _default_lang() -> str:
    for var in ("AJAN_KALKANI_LANG", "LC_ALL", "LC_MESSAGES", "LANG"):
        v = os.environ.get(var, "")
        if v:
            return "tr" if v.lower().startswith("tr") else "en"
    return "en"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ajan-kalkani",
        description="Ajan Kalkanı — Claude Code, Cursor, VS Code/Copilot, Codex, Gemini CLI ve Windsurf "
                    "ayarlarını yerelde denetler. / Audits coding-agent configs locally.",
    )
    p.add_argument("path", nargs="?", default=".", help="taranacak proje klasörü / project folder (default: .)")
    p.add_argument("--home", help="ana dizin yerine bu klasörü tara / scan this folder as the home directory")
    p.add_argument("--no-home", action="store_true", help="ana dizindeki ayarları tarama / skip user-level configs")
    p.add_argument("--format", choices=["text", "json", "sarif", "html"], default="text",
                   help="standart çıktı biçimi / stdout format (default: text)")
    p.add_argument("--json", metavar="FILE", help="JSON raporu bu dosyaya da yaz / also write JSON to FILE")
    p.add_argument("--html", metavar="FILE", help="HTML raporu bu dosyaya yaz / also write an HTML report to FILE")
    p.add_argument("--sarif", metavar="FILE", help="SARIF raporu bu dosyaya yaz / also write SARIF to FILE")
    p.add_argument("--fail-on", default="low",
                   choices=["critical", "high", "medium", "low", "never"],
                   help="bu önem ya da üstü bulgu varsa çıkış kodu 1 / exit 1 at or above this severity (default: low)")
    p.add_argument("--min-severity", default="info", choices=["critical", "high", "medium", "low", "info"],
                   help="terminalde gösterilecek en düşük önem / lowest severity shown in text output")
    p.add_argument("--lang", choices=["tr", "en"], default=None, help="dil / language (default: from $LANG)")
    p.add_argument("--no-color", action="store_true", help="renksiz çıktı / disable colors")
    p.add_argument("--list-rules", action="store_true", help="kural listesini göster / list all rules")
    p.add_argument("--version", action="version", version=f"ajan-kalkani {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    lang = args.lang or _default_lang()

    if args.list_rules:
        for r in RULES.values():
            title = r.title_en if lang == "en" else r.title_tr
            print(f"{r.id}  {r.severity.label:<8}  {title}")
        return 0

    if not os.path.isdir(args.path):
        print(f"ajan-kalkani: '{args.path}' bir klasör değil / is not a directory", file=sys.stderr)
        return 2

    try:
        result = scan(args.path, home=args.home, include_home=not args.no_home, lang=lang,
                      use_env=args.home is None)
    except Exception as exc:  # pragma: no cover
        print(f"ajan-kalkani: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2

    color = not args.no_color and sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
    if args.format == "text":
        print(report.to_text(result, lang=lang, color=color, min_sev=Severity.parse(args.min_severity)))
    elif args.format == "json":
        print(report.to_json(result, lang))
    elif args.format == "sarif":
        print(report.to_sarif(result, lang))
    else:
        print(report.to_html(result, lang))

    if args.json:
        report.write(args.json, report.to_json(result, lang))
    if args.html:
        report.write(args.html, report.to_html(result, lang))
    if args.sarif:
        report.write(args.sarif, report.to_sarif(result, lang))

    if args.fail_on == "never":
        return 0
    threshold = Severity.parse(args.fail_on)
    return 1 if any(f.severity >= threshold for f in result.findings) else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
