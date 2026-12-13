"""gitleaks secret scanner. Secrets map to CWE-798 and the ``secret`` tag.

The report never carries the secret itself: gitleaks puts it in the SARIF
snippet, which this adapter does not read.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from ..models import ToolRun
from . import sarif
from ._exec import ToolUnavailable, find_binary, run_tool, tool_version

NAME = "gitleaks"


def run(target: Path, options: dict) -> ToolRun:
    report = options.get("report")
    version = ""
    if report:
        doc = json.loads(Path(report).read_text(encoding="utf-8"))
    else:
        try:
            binary = find_binary("gitleaks", options)
        except ToolUnavailable as exc:
            return ToolRun(name=NAME, ran=False, error=str(exc))
        # `dir` scans the working tree; `git` (history) is opt-in because it is slower.
        mode = "git" if options.get("history") else "dir"
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "gitleaks.sarif"
            argv = [binary, mode, str(target), "--report-format", "sarif",
                    "--report-path", str(out), "--exit-code", "0", "--no-banner"]
            if options.get("config"):
                argv += ["--config", options["config"]]
            try:
                run_tool(argv, timeout=int(options.get("timeout", 600)))
            except Exception as exc:  # noqa: BLE001
                return ToolRun(name=NAME, ran=False, error=str(exc))
            doc = json.loads(out.read_text(encoding="utf-8"))
        version = tool_version([binary, "version"])
    findings = sarif.parse(doc, NAME, extra_tags=("secret",), default_cwes=("CWE-798",),
                           redact_snippets=True)
    for f in findings:
        f.severity = "high"
        f.title = f"Hard-coded secret ({f.rule_id})"
    return ToolRun(name=NAME, ran=True, findings=findings, version=version)
