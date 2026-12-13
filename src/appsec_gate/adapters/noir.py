"""OWASP Noir: endpoint inventory, passive rules and per-endpoint review signals.

Noir is the attack-surface layer of the gate. It contributes three things:

* an inventory (endpoints, methods, parameters, tags) stored in the report, so
  reviewers see what the scanners were looking at;
* passive-scan results (secrets, risky calls) as findings;
* ``--ai-context`` signals: a state-changing endpoint with ``guard_absence``
  becomes a missing-authorization finding (CWE-862, A01).
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from ..models import Finding, ToolRun, normalize_severity
from ._exec import ToolUnavailable, find_binary, run_tool, tool_version

NAME = "noir"

PASSIVE_CWE = {"secret": "CWE-798"}


def _endpoint_findings(doc: dict) -> list[Finding]:
    out: list[Finding] = []
    for ep in doc.get("endpoints", []):
        ctx = ep.get("ai_context") or {}
        signals = {s.get("kind"): s for s in ctx.get("signals", []) if isinstance(s, dict)}
        tags = {t.get("name", "").lower() for t in ep.get("tags", []) if isinstance(t, dict)}
        if "guard_absence" in signals and "state_change" in signals:
            handler = ep.get("handler") or {}
            privileged = bool({"admin", "payment"} & tags) or "admin" in signals
            out.append(Finding(
                tool=NAME,
                rule_id="noir-unguarded-state-change",
                title=f"{ep.get('method')} {ep.get('url')} changes state with no guard detected",
                severity="high" if privileged else "medium",
                file=handler.get("path", ""),
                line=int(handler.get("line", 0) or 0),
                cwes=("CWE-862",),
                tags=tuple(sorted({"unguarded-endpoint", *tags})),
                message="Noir found no authentication/authorization guard on this handler.",
            ))
    return out


def _passive_findings(doc: dict) -> list[Finding]:
    out: list[Finding] = []
    for p in doc.get("passive_results", []):
        info = p.get("info", {})
        category = (p.get("category") or "").lower()
        cwe = PASSIVE_CWE.get(category)
        out.append(Finding(
            tool=NAME,
            rule_id=p.get("id", "noir-passive"),
            title=info.get("name", p.get("id", "")),
            severity=normalize_severity(info.get("severity")),
            file=p.get("file_path", ""),
            line=int(p.get("line_number", 0) or 0),
            cwes=(cwe,) if cwe else (),
            tags=tuple(t for t in (category,) if t),
            message=info.get("description", ""),
        ))
    return out


def inventory(doc: dict) -> dict:
    eps = doc.get("endpoints", [])
    return {
        "technologies": doc.get("scan_technologies", []),
        "endpoints": [
            {
                "method": e.get("method"),
                "url": e.get("url"),
                "params": [p.get("name") for p in e.get("params", [])],
                "tags": [t.get("name") for t in e.get("tags", []) if isinstance(t, dict)],
                "file": (e.get("handler") or {}).get("path", ""),
                "line": (e.get("handler") or {}).get("line", 0),
            }
            for e in eps
        ],
        "count": len(eps),
    }


def parse(doc: dict) -> ToolRun:
    findings = _passive_findings(doc) + _endpoint_findings(doc)
    return ToolRun(name=NAME, ran=True, findings=findings, inventory=inventory(doc))


def run(target: Path, options: dict) -> ToolRun:
    report = options.get("report")
    if report:
        return parse(json.loads(Path(report).read_text(encoding="utf-8")))
    try:
        binary = find_binary("noir", options)
    except ToolUnavailable as exc:
        return ToolRun(name=NAME, ran=False, error=str(exc))
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "noir.json"
        argv = [binary, "scan", str(target), "-f", "json", "-o", str(out),
                "--ai-context", "--use-all-taggers"]
        if options.get("passive", True):
            argv += ["-P", "--passive-scan-severity", options.get("passive_severity", "medium")]
        for rules_dir in options.get("passive_rules", []):
            argv += ["--passive-scan-path", rules_dir]
        try:
            run_tool(argv, timeout=int(options.get("timeout", 600)))
        except Exception as exc:  # noqa: BLE001
            return ToolRun(name=NAME, ran=False, error=str(exc))
        result = parse(json.loads(out.read_text(encoding="utf-8")))
    result.version = tool_version([binary, "--version"])
    return result
