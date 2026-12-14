"""Evidence artifacts: JSON (machine), Markdown (people), SARIF (code scanning).

The JSON keeps the shape of safety-trust-engine's ``st-*.json`` (``overall``,
``compliance[]`` with ``status`` and ``binding``) with ``sets`` in place of
``regimes``, so reports from the safety, appsec and release gates read alike.
"""

from __future__ import annotations

import json
from pathlib import Path

from . import __version__
from .evaluate import GateReport
from .models import SEVERITIES

STATUS_ORDER = ("fail", "not_evidenced", "manual", "pass")


def to_dict(r: GateReport) -> dict:
    return {
        "schema": "appsec-gate/1",
        "gate_version": __version__,
        "run_id": r.run_id,
        "timestamp": r.timestamp,
        "overall": "pass" if r.overall_pass else "fail",
        "demo": r.demo,
        "target": r.target,
        "sets": [{"id": s.id, "framework": s.framework, "version": s.version,
                  "source": s.source} for s in r.sets],
        "policy": {"strict": r.strict, "tolerances": r.tolerances},
        "tools": [t.to_dict() for t in r.tools],
        "compliance": [
            {
                "set": v.control.set_id,
                "framework": v.control.framework,
                "id": v.control.id,
                "ref": v.control.ref,
                "title": v.control.title,
                "label": v.control.label,
                "status": v.status,
                "binding": v.control.binding,
                "evidence_tools": list(v.control.any_of or v.control.all_of),
                "counts": v.counts,
                "breaches": v.breaches,
                "findings": [f.key for f in v.findings],
                "baselined": [f.key for f in v.baselined],
                "cheatsheets": list(v.control.cheatsheets),
                "checklist": list(v.control.checklist),
                "note": v.control.note,
            }
            for v in r.verdicts
        ],
        "findings": [f.to_dict() for f in r.findings],
        "unmapped": [f.key for f in r.unmapped],
        "excluded": dict(r.excluded),
        "review": r.review,
    }


def write_json(r: GateReport, path: Path) -> None:
    path.write_text(json.dumps(to_dict(r), indent=2), encoding="utf-8")


def _sev_cell(counts: dict[str, int]) -> str:
    return ", ".join(f"{n} {s}" for s, n in counts.items()) or "0"


def write_markdown(r: GateReport, path: Path) -> None:
    badge = "PASS" if r.overall_pass else "FAIL"
    lines = [
        f"# AppSec gate evidence -- {badge}",
        "",
        f"- Run: `{r.run_id}`{' (demo, recorded tool output)' if r.demo else ''}  ",
        f"- Timestamp: {r.timestamp}  ",
        f"- Target: `{r.target}`  ",
        f"- Control sets: {', '.join(f'`{s.id}`' for s in r.sets)}  ",
        "- Tolerances (max findings per control): "
        + ", ".join(f"{s} {r.tolerances.get(s) if r.tolerances.get(s) is not None else 'any'}"
                    for s in SEVERITIES)
        + "  ",
        f"- Policy: {'strict (not evidenced fails the run)' if r.strict else 'lenient'}",
        "",
        "## Tools",
        "",
        "| Tool | Ran | Findings | Elapsed | Note |",
        "| --- | --- | --- | --- | --- |",
    ]
    for t in r.tools:
        lines.append(f"| {t.name} | {'yes' if t.ran else '**no**'} | {len(t.findings)} | "
                     f"{t.elapsed_s} s | {t.error or t.version} |")
    inv = r.inventory
    if inv:
        lines += ["", f"Attack surface (Noir): {inv['count']} endpoints, "
                  f"technologies: {', '.join(inv['technologies']) or 'n/a'}."]

    for cs in r.sets:
        lines += ["", f"## {cs.framework}", "", f"Source: {cs.source}", "",
                  "| Control | Status | Findings | Over tolerance |",
                  "| --- | --- | --- | --- |"]
        for v in (x for x in r.verdicts if x.control.set_id == cs.id):
            status = f"**{v.status}**" if v.status in ("fail", "not_evidenced") else v.status
            over = _sev_cell(v.breaches) if v.breaches else ""
            lines.append(f"| {v.control.ref} {v.control.title} | {status} | "
                         f"{_sev_cell(v.counts)} | {over} |")

    failing = [v for v in r.verdicts if v.status == "fail"]
    if failing:
        lines += ["", "## Remediation required", ""]
        for v in failing:
            lines.append(f"### {v.control.ref} {v.control.title}")
            lines.append("")
            if v.control.cheatsheets:
                lines.append("Cheat sheets: " + ", ".join(
                    f"[{c.replace('_', ' ')}](https://cheatsheetseries.owasp.org/cheatsheets/"
                    f"{c}_Cheat_Sheet.html)" for c in v.control.cheatsheets))
                lines.append("")
            for f in sorted(v.findings, key=lambda x: SEVERITIES.index(x.severity)):
                loc = f"{f.file}:{f.line}" if f.line else f.file
                lines.append(f"- [{f.severity}] `{loc}` {f.title} ({f.tool}: {f.rule_id})")
            lines.append("")

    pending = [v for v in r.verdicts if v.status in ("not_evidenced", "manual")]
    if pending:
        lines += ["", "## Not verified by tools", ""]
        for v in pending:
            why = ("no evidencing tool ran: needs " + ", ".join(v.control.any_of or v.control.all_of)
                   if v.status == "not_evidenced" else "manual review")
            note = f" {v.control.note}" if v.control.note else ""
            lines.append(f"- {v.control.ref} {v.control.title}: {why}.{note}")

    if r.excluded:
        lines += ["", "## Excluded by config", "",
                  "Findings dropped by `exclude` (not judged): " + ", ".join(
                      f"{t} {n}" for t, n in sorted(r.excluded.items())) + "."]

    if r.review is not None:
        rv = r.review
        lines += ["", "## Reviewer (advisory)", "",
                  "Notes from an LLM about controls the scanners could not verify. Advice to read, not "
                  "evidence: they change no status."]
        if rv.get("error"):
            lines += ["", f"Not run: {rv['error']}."]
        else:
            lines += ["", f"{rv['provider']}/{rv['model']}: {len(rv['files'])} files, {rv['chars']} chars, "
                      f"{len(rv['controls'])} controls; {len(rv['notes'])} notes, {rv['dropped']} dropped "
                      "(unknown control or file).", ""]
            for n in rv["notes"]:
                lines.append(f"- {n['control']} [{n['severity']}] `{n['file']}:{n['line']}` {n['issue']} "
                             f"Fix: {n['fix']}")

    if r.unmapped:
        lines += ["", "## Findings outside the selected sets", ""]
        for f in r.unmapped:
            lines.append(f"- [{f.severity}] `{f.file}:{f.line}` {f.title} ({f.tool})")
    lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")


_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note",
                "info": "note"}


def write_sarif(r: GateReport, path: Path) -> None:
    """One SARIF run with every finding, tagged with the controls it maps to."""
    controls_for: dict[str, list[str]] = {}
    for v in r.verdicts:
        for f in v.findings + v.baselined:
            controls_for.setdefault(f.key, []).append(v.control.ref)
    rules, results = {}, []
    for f in r.findings:
        rid = f"{f.tool}/{f.rule_id}"
        mapped = ", ".join(controls_for.get(f.key, [])) or "none"
        rules.setdefault(rid, {
            "id": rid,
            "shortDescription": {"text": f.title[:200]},
            "properties": {"tags": [*f.cwes, *f.tags]},
        })
        res = {
            "ruleId": rid,
            "level": _SARIF_LEVEL.get(f.severity, "warning"),
            "message": {"text": f"{f.title}. Controls: {mapped}"},
            "partialFingerprints": {"appsecGate/v1": f.key},
        }
        if f.file:
            region = {"startLine": f.line} if f.line else {}
            res["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": f.file},
                                                      **({"region": region} if region else {})}}]
        results.append(res)
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "appsec-gate", "version": __version__,
                                      "rules": list(rules.values())}},
                  "results": results}],
    }
    path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
