"""Normalized data model shared by adapters, catalogue, evaluation and reports."""

from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass, field

# Ordered from worst to least severe. Tolerances are counts per severity.
SEVERITIES: tuple[str, ...] = ("critical", "high", "medium", "low", "info")

_CWE_RE = re.compile(r"CWE[-_ ]?(\d+)", re.IGNORECASE)


def normalize_cwe(value: str | int) -> str | None:
    """'CWE-89: SQL Injection', 'cwe_89', 89 -> 'CWE-89'."""
    if isinstance(value, int):
        return f"CWE-{value}"
    m = _CWE_RE.search(str(value))
    return f"CWE-{int(m.group(1))}" if m else None


def normalize_severity(value: str | None, default: str = "medium") -> str:
    """Map the vocabularies of SARIF, Semgrep/Opengrep, gitleaks and OSV onto SEVERITIES."""
    if not value:
        return default
    text = str(value).strip().lower()
    aliases = {
        "error": "high",
        "warning": "medium",
        "note": "low",
        "none": "info",
        "moderate": "medium",
        "informational": "info",
        "severe": "critical",
    }
    text = aliases.get(text, text)
    return text if text in SEVERITIES else default


def severity_from_cvss(score: float | str | None) -> str | None:
    """CVSS base score -> severity band (NVD v3 bands)."""
    try:
        s = float(score)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    if s >= 9.0:
        return "critical"
    if s >= 7.0:
        return "high"
    if s >= 4.0:
        return "medium"
    if s > 0:
        return "low"
    return "info"


@dataclass
class Finding:
    """One issue reported by one tool, in a tool-neutral shape."""

    tool: str
    rule_id: str
    title: str
    severity: str
    file: str = ""
    line: int = 0
    cwes: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()
    message: str = ""

    @property
    def key(self) -> str:
        """Stable identity used by the baseline: survives line moves inside a file."""
        raw = f"{self.tool}|{self.rule_id}|{self.file}|{self.title}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def to_dict(self) -> dict:
        d = asdict(self)
        d["cwes"] = list(self.cwes)
        d["tags"] = list(self.tags)
        d["key"] = self.key
        return d


@dataclass
class ToolRun:
    """Result of running (or ingesting) one tool."""

    name: str
    ran: bool
    findings: list[Finding] = field(default_factory=list)
    error: str = ""
    inventory: dict | None = None  # e.g. Noir's endpoint map
    version: str = ""
    elapsed_s: float = 0.0  # wall time of the run, set by the CLI

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "ran": self.ran,
            "error": self.error,
            "version": self.version,
            "elapsed_s": self.elapsed_s,
            "findings": len(self.findings),
            "inventory": self.inventory,
        }
