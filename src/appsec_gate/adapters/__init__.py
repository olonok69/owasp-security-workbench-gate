"""Tool adapters. Each one runs its tool (or ingests a report it already wrote)
and returns a ToolRun of normalized Findings.

To add a vendor: write a module with ``NAME`` and ``run(target, options) -> ToolRun``
and register it below; or, if the tool writes SARIF, use the ``sarif`` adapter
with ``report:`` pointing at its output and ``name:`` set to the tool name.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from ..models import ToolRun
from . import gitleaks, noir, opengrep, osv, sarif, zap

Runner = Callable[[Path, dict], ToolRun]

ADAPTERS: dict[str, Runner] = {
    opengrep.NAME: opengrep.run,
    noir.NAME: noir.run,
    gitleaks.NAME: gitleaks.run,
    osv.NAME: osv.run,
    sarif.NAME: sarif.run,
    zap.NAME: zap.run,
}


def available() -> list[str]:
    return sorted(ADAPTERS)
