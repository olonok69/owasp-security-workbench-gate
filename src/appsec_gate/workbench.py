"""Plain functions behind the Streamlit workbench (``ui/app.py``): no Streamlit import here.

The UI runs the same CLI as CI (``appsec-gate``), so what it shows is what the gate decides.
"""

from __future__ import annotations

import contextlib
import io
import json
from dataclasses import dataclass
from pathlib import Path

from . import catalog
from .cli import main as cli_main

STATUS_ORDER = {"fail": 0, "not_evidenced": 1, "manual": 2, "pass": 3}


@dataclass
class GateRun:
    exit_code: int
    console: str
    report: dict
    markdown: str
    json_path: Path | None


def list_reports(out: Path) -> list[Path]:
    """Gate JSON reports under ``out`` (any depth), newest first."""
    out = Path(out)
    return sorted(out.rglob("appsec-*.json"), key=lambda p: p.stem, reverse=True) if out.is_dir() else []


def load(json_path: Path) -> tuple[dict, str]:
    md = json_path.with_suffix(".md")
    return (json.loads(json_path.read_text(encoding="utf-8")),
            md.read_text(encoding="utf-8") if md.is_file() else "")


def run_gate(target: str, *, demo: bool = False, sets: list[str] | None = None,
             tools: list[str] | None = None, review: bool = False, out: Path = Path("runs/ui"),
             config: str | None = None) -> GateRun:
    """Run ``appsec-gate`` in-process and return its console output and newest report."""
    out = Path(out)
    argv = [target, "--out", str(out)]
    if demo:
        argv.append("--demo")
    if sets:
        argv += ["--sets", ",".join(sets)]
    if tools:
        argv += ["--tools", ",".join(tools)]
    if config:
        argv += ["--config", config]
    if review:
        argv.append("--review")
    before = set(list_reports(out))
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
        try:
            code = cli_main(argv)
        except SystemExit as exc:  # argparse usage errors
            code = int(exc.code or 2)
    new = [p for p in list_reports(out) if p not in before] or list_reports(out)[:1]
    if not new or code == 2:
        return GateRun(code, buf.getvalue(), {}, "", None)
    report, md = load(new[0])
    return GateRun(code, buf.getvalue(), report, md, new[0])


def summary(report: dict) -> dict[str, int]:
    counts = {s: 0 for s in STATUS_ORDER}
    for c in report.get("compliance", []):
        counts[c["status"]] = counts.get(c["status"], 0) + 1
    return counts


def control_rows(report: dict) -> list[dict]:
    rows = [{
        "set": c["set"], "id": c["id"], "title": c["title"], "status": c["status"],
        "findings": ", ".join(f"{n} {s}" for s, n in c.get("counts", {}).items()) or "",
        "evidence": ", ".join(c.get("evidence_tools", [])),
    } for c in report.get("compliance", [])]
    return sorted(rows, key=lambda r: STATUS_ORDER.get(r["status"], 9))


def set_ids() -> list[str]:
    return sorted(catalog.discover())


def set_rows(set_id: str) -> list[dict]:
    (cs,) = catalog.load_sets([set_id])
    return [{"id": c.id, "ref": c.ref, "title": c.title, "mode": c.mode, "label": c.label,
             "checklist": len(c.checklist)} for c in cs.controls]
