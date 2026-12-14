"""Configuration: the ``security`` section of ``security-compliance.yaml``.

The same file is read by the gate in CI and by the editor skills
(``/assurance-review``, ``/sec-review``, ``/compliance-review``), each taking its
own section. Unknown sections are ignored here.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .models import SEVERITIES

DEFAULT_SETS = ("owasp_top10_2025", "owasp_llm_2025")
DEFAULT_TOOLS = ("opengrep", "noir", "gitleaks", "osv")

# Max findings per severity a control may carry and still pass. None = unlimited.
DEFAULT_TOLERANCES: dict[str, int | None] = {
    "critical": 0,
    "high": 0,
    "medium": 5,
    "low": None,
    "info": None,
}

# Anchored at the target root; "**/" matches at any depth (see evaluate._excluded).
DEFAULT_EXCLUDE = ("**/.git/", "**/.venv/", "**/venv/", "**/node_modules/", "data/", "runs/")


@dataclass
class SecurityConfig:
    sets: list[str] = field(default_factory=lambda: list(DEFAULT_SETS))
    tools: dict[str, dict] = field(default_factory=lambda: {t: {} for t in DEFAULT_TOOLS})
    tolerances: dict[str, int | None] = field(default_factory=lambda: dict(DEFAULT_TOLERANCES))
    exclude: list[str] = field(default_factory=lambda: list(DEFAULT_EXCLUDE))
    catalog_dirs: list[Path] = field(default_factory=list)
    baseline: Path | None = None
    strict: bool = True  # not_evidenced controls fail the run


def _tools(raw) -> dict[str, dict]:
    if raw is None:
        return {t: {} for t in DEFAULT_TOOLS}
    if isinstance(raw, list):
        return {t: {} for t in raw}
    out: dict[str, dict] = {}
    for name, opts in raw.items():
        if opts is False or (isinstance(opts, dict) and opts.get("enabled") is False):
            continue
        out[name] = dict(opts) if isinstance(opts, dict) else {}
        out[name].pop("enabled", None)
    return out


def parse_tolerances(items: list[str], base: dict[str, int | None]) -> dict[str, int | None]:
    """``high=0 medium=10 low=none`` -> tolerance dict."""
    tol = dict(base)
    for item in items:
        key, _, val = item.partition("=")
        key = key.strip().lower()
        if key not in SEVERITIES:
            raise ValueError(f"unknown severity {key!r}; valid: {', '.join(SEVERITIES)}")
        tol[key] = None if val.strip().lower() in {"none", "", "inf"} else int(val)
    return tol


def load(path: Path | None) -> SecurityConfig:
    cfg = SecurityConfig()
    if path is None:
        return cfg
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    sec = data.get("security", {}) or {}
    base = Path(path).resolve().parent
    if "sets" in sec:
        cfg.sets = list(sec["sets"])
    if "tools" in sec:
        cfg.tools = _tools(sec["tools"])
    if "tolerances" in sec:
        cfg.tolerances = {**DEFAULT_TOLERANCES, **{k.lower(): v for k, v in sec["tolerances"].items()}}
    if "exclude" in sec:
        cfg.exclude = list(sec["exclude"])
    cfg.catalog_dirs = [base / d for d in sec.get("catalog_dirs", [])]
    if sec.get("baseline"):
        cfg.baseline = base / sec["baseline"]
    cfg.strict = bool(sec.get("strict", True))
    return cfg
