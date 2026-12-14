"""OSV-Scanner: known vulnerabilities in dependencies (A03, LLM03).

Each vulnerable package version becomes one finding at its worst severity
(the advisory group's max CVSS), tagged ``dependency`` and CWE-1395.
"""

from __future__ import annotations

import json
from pathlib import Path

from ..models import Finding, ToolRun, normalize_severity, severity_from_cvss
from ._exec import ToolUnavailable, find_binary, run_tool, tool_version

NAME = "osv"

_ORDER = ("critical", "high", "medium", "low", "info")


def _worst(levels: list[str]) -> str:
    for s in _ORDER:
        if s in levels:
            return s
    return "medium"


def parse(doc: dict) -> list[Finding]:
    findings: list[Finding] = []
    for result in doc.get("results") or []:
        source = (result.get("source") or {}).get("path", "")
        for pkg in result.get("packages") or []:
            meta = pkg.get("package") or {}
            vulns = pkg.get("vulnerabilities") or []
            if not vulns:
                continue
            levels: list[str] = []
            for g in pkg.get("groups") or []:
                s = severity_from_cvss(g.get("max_severity"))
                if s:
                    levels.append(s)
            for v in vulns:
                db = (v.get("database_specific") or {}).get("severity")
                if db:
                    levels.append(normalize_severity(db))
            ids = sorted({v.get("id", "") for v in vulns})
            aliases = sorted({a for v in vulns for a in v.get("aliases", []) if a.startswith("CVE-")})
            name = f"{meta.get('ecosystem', '')}/{meta.get('name', '')}@{meta.get('version', '')}"
            findings.append(Finding(
                tool=NAME,
                rule_id=f"osv-{meta.get('name', 'package')}",
                title=f"{name}: {len(vulns)} known vulnerabilit{'y' if len(vulns) == 1 else 'ies'}",
                severity=_worst(levels),
                file=source,
                line=0,
                cwes=("CWE-1395",),
                tags=("dependency",),
                message=", ".join(aliases or ids),
            ))
    return findings


def run(target: Path, options: dict) -> ToolRun:
    report = options.get("report")
    if report:
        doc = json.loads(Path(report).read_text(encoding="utf-8"))
        return ToolRun(name=NAME, ran=True, findings=parse(doc))
    try:
        binary = find_binary("osv-scanner", options)
    except ToolUnavailable as exc:
        return ToolRun(name=NAME, ran=False, error=str(exc))
    argv = [binary, "scan", "source", "--format", "json"]
    lockfiles = options.get("lockfiles") or []
    if lockfiles:
        # Scan named lockfiles instead of walking the tree (large repos, .venv, data folders).
        for lf in lockfiles:
            argv += ["-L", str(target / lf)]
    else:
        argv += ["-r", str(target)]
    if options.get("no_resolve"):
        # Skip transitive resolution: it hangs on private dependencies (git+ssh) it cannot reach.
        argv.append("--no-resolve")
    try:
        # exit 1 = vulnerabilities found; 128 = no packages found (nothing to scan).
        out = run_tool(argv, timeout=int(options.get("timeout", 600)), ok_codes=(0, 1, 128))
    except Exception as exc:  # noqa: BLE001
        return ToolRun(name=NAME, ran=False, error=str(exc))
    doc = json.loads(out) if out.strip() else {"results": []}
    return ToolRun(name=NAME, ran=True, findings=parse(doc), version=tool_version([binary, "--version"]))
