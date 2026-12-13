"""Opengrep (or Semgrep CE) SAST adapter.

Runs the bundled rule packs in ``appsec_gate/rules`` plus any extra configs, and
parses the SARIF. ``bin: semgrep`` swaps in Semgrep CE: same rules, same output.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from ..models import ToolRun
from . import sarif
from ._exec import ToolUnavailable, find_binary, run_tool, tool_version

NAME = "opengrep"
BUNDLED_RULES = Path(__file__).resolve().parent.parent / "rules"


def _short_rule_id(rule_id: str) -> str:
    # Opengrep prefixes rule ids with the config path (a.b.rules.py-sql-...); keep the id.
    return rule_id.rsplit(".", 1)[-1]


def run(target: Path, options: dict) -> ToolRun:
    report = options.get("report")
    if report:
        doc = json.loads(Path(report).read_text(encoding="utf-8"))
        version = ""
    else:
        try:
            binary = find_binary(options.get("bin", "opengrep"), options)
        except ToolUnavailable as exc:
            return ToolRun(name=NAME, ran=False, error=str(exc))
        configs = [str(BUNDLED_RULES)] if options.get("bundled_rules", True) else []
        configs += list(options.get("configs", []))
        argv = [binary, "scan", "--sarif", "--quiet"]
        for c in configs:
            argv += ["--config", c]
        for pattern in options.get("exclude", []):
            argv += ["--exclude", pattern]
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "opengrep.sarif"
            argv += ["-o", str(out), str(target)]
            try:
                run_tool(argv, timeout=int(options.get("timeout", 900)), ok_codes=(0, 1))
            except Exception as exc:  # noqa: BLE001 - surface any tool failure as not-ran
                return ToolRun(name=NAME, ran=False, error=str(exc))
            doc = json.loads(out.read_text(encoding="utf-8"))
        version = tool_version([binary, "--version"])
    findings = sarif.parse(doc, NAME)
    for f in findings:
        f.title = _short_rule_id(f.title) if f.title == f.rule_id else f.title
        f.rule_id = _short_rule_id(f.rule_id)
        if f.title.startswith(("Opengrep Finding", "Semgrep Finding")) or f.title == f.rule_id:
            # The rule message is the readable title; keep its first sentence.
            f.title = (f.message.split(". ")[0].rstrip(".") or f.rule_id)[:120]
    return ToolRun(name=NAME, ran=True, findings=findings, version=version)
