"""Temel veri tipleri / Core data types."""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> "Severity":
        return cls[value.strip().upper()]

    @property
    def label(self) -> str:
        return self.name.lower()


# Puan düşüşü / score penalty per finding
PENALTY = {
    Severity.CRITICAL: 30,
    Severity.HIGH: 15,
    Severity.MEDIUM: 7,
    Severity.LOW: 3,
    Severity.INFO: 0,
}


@dataclass
class ConfigFile:
    """Bulunan bir ayar dosyası / A discovered configuration file."""

    agent: str          # claude-code, cursor, vscode, codex, gemini, windsurf, generic
    kind: str           # settings, mcp, rules, permissions, ignore, secret
    path: str           # absolute path
    scope: str          # project | user


@dataclass
class Finding:
    rule_id: str
    severity: Severity
    agent: str
    path: str
    scope: str
    title: str
    detail: str
    fix: str
    snippet: str = ""      # önerilen düzeltme / suggested config
    line: int | None = None
    evidence: str = ""      # kısaltılmış, sırları maskelenmiş / redacted
    ref: str = ""

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.label
        return d


@dataclass
class ScanResult:
    target: str
    home: str | None
    files: list[ConfigFile] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    mcp_servers: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def score(self) -> int:
        s = 100
        for f in self.findings:
            s -= PENALTY[f.severity]
        return max(0, s)

    @property
    def grade(self) -> str:
        s = self.score
        if s >= 90:
            return "A"
        if s >= 75:
            return "B"
        if s >= 55:
            return "C"
        if s >= 30:
            return "D"
        return "F"

    def counts(self) -> dict[str, int]:
        c = {sev.label: 0 for sev in sorted(Severity, reverse=True)}
        for f in self.findings:
            c[f.severity.label] += 1
        return c

    def sorted_findings(self) -> list[Finding]:
        return sorted(
            self.findings,
            key=lambda f: (-int(f.severity), f.rule_id, f.path, f.line or 0),
        )
