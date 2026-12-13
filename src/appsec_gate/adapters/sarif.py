"""Generic SARIF 2.1.0 ingest: the common language of most scanners.

Used directly for any SARIF-writing tool (``name`` + ``report`` options), and by
the Opengrep and gitleaks adapters to parse their output.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from ..models import Finding, ToolRun, normalize_cwe, normalize_severity, severity_from_cvss

NAME = "sarif"

_OWASP_RE = re.compile(r"owasp[-_ ]?((?:a|llm|asi|ml)\d{1,2}:\d{4})", re.IGNORECASE)


def _tags_to_codes(tags: list[str]) -> tuple[set[str], set[str], set[str]]:
    """Split SARIF rule tags into CWE ids, OWASP codes and plain tags (lower-case)."""
    cwes, owasp, plain = set(), set(), set()
    for t in tags or []:
        c = normalize_cwe(t) if "cwe" in t.lower() else None
        if c:
            cwes.add(c)
            continue
        m = _OWASP_RE.search(t)
        if m:
            owasp.add(m.group(1).lower())
            continue
        plain.add(t.strip().lower())
    return cwes, owasp, plain


def parse(doc: dict, tool_name: str, extra_tags: tuple[str, ...] = (),
          default_cwes: tuple[str, ...] = (), redact_snippets: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    for run in doc.get("runs", []):
        rules = {r.get("id"): r for r in run.get("tool", {}).get("driver", {}).get("rules", [])}
        for res in run.get("results", []):
            rule_id = res.get("ruleId") or (res.get("rule") or {}).get("id", "unknown")
            rule = rules.get(rule_id, {})
            props = {**rule.get("properties", {}), **res.get("properties", {})}
            cwes, owasp, plain = _tags_to_codes(list(props.get("tags", [])))
            for c in props.get("cwe", []) if isinstance(props.get("cwe"), list) else []:
                n = normalize_cwe(c)
                if n:
                    cwes.add(n)
            if not cwes:
                cwes.update(default_cwes)
            level = res.get("level") or rule.get("defaultConfiguration", {}).get("level")
            severity = severity_from_cvss(props.get("security-severity")) or normalize_severity(level)
            loc = (res.get("locations") or [{}])[0].get("physicalLocation", {})
            file = loc.get("artifactLocation", {}).get("uri", "")
            line = int(loc.get("region", {}).get("startLine", 0) or 0)
            title = (rule.get("shortDescription") or {}).get("text") or rule_id
            message = (res.get("message") or {}).get("text", "")
            if redact_snippets:
                message = re.sub(r"\S{12,}", "[REDACTED]", message)
            findings.append(Finding(
                tool=tool_name,
                rule_id=rule_id,
                title=title,
                severity=severity,
                file=file,
                line=line,
                cwes=tuple(sorted(cwes)),
                tags=tuple(sorted(owasp | plain | set(extra_tags))),
                message=message,
            ))
    return findings


def run(target: Path, options: dict) -> ToolRun:
    name = options.get("name", NAME)
    report = options.get("report")
    if not report:
        return ToolRun(name=name, ran=False, error="sarif adapter needs a 'report' path")
    path = Path(report)
    if not path.is_file():
        return ToolRun(name=name, ran=False, error=f"report not found: {path}")
    doc = json.loads(path.read_text(encoding="utf-8"))
    return ToolRun(name=name, ran=True, findings=parse(doc, name, tuple(options.get("tags", ()))))
