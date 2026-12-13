"""Map findings to controls and decide pass / fail / not_evidenced / manual.

Mirrors safety-trust-engine's report.build_report: a control passes only when
the tools that evidence it ran and its findings stay within tolerance. A
control whose tools did not run is ``not_evidenced`` -- never ``pass`` -- and,
under the default strict policy, fails the run. ``manual`` controls are listed
for a person to review; tools cannot prove them met, but a finding over
tolerance proves them broken, so it turns them into ``fail``.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime

from .catalog import Control, ControlSet
from .models import SEVERITIES, Finding, ToolRun


@dataclass
class ControlVerdict:
    control: Control
    status: str  # pass | fail | not_evidenced | manual
    findings: list[Finding] = field(default_factory=list)
    baselined: list[Finding] = field(default_factory=list)
    breaches: dict[str, int] = field(default_factory=dict)  # severity -> count over tolerance

    @property
    def counts(self) -> dict[str, int]:
        c = Counter(f.severity for f in self.findings)
        return {s: c[s] for s in SEVERITIES if c[s]}


@dataclass
class GateReport:
    run_id: str
    timestamp: str
    target: str
    sets: list[ControlSet]
    tools: list[ToolRun]
    verdicts: list[ControlVerdict]
    findings: list[Finding]
    unmapped: list[Finding]
    tolerances: dict[str, int | None]
    strict: bool
    demo: bool = False

    @property
    def overall_pass(self) -> bool:
        if any(v.status == "fail" for v in self.verdicts):
            return False
        return not (self.strict and any(v.status == "not_evidenced" for v in self.verdicts))

    @property
    def inventory(self) -> dict | None:
        for t in self.tools:
            if t.inventory:
                return t.inventory
        return None


def _excluded(f: Finding, prefixes: list[str]) -> bool:
    """True when any path segment sequence of the finding's file starts with an excluded prefix."""
    path = "/" + f.file.replace("\\", "/").removeprefix("./")
    for p in prefixes:
        p = "/" + p.strip("/")
        if path.endswith(p) or (p + "/") in path:
            return True
    return False


def _over_tolerance(counts: dict[str, int], tol: dict[str, int | None]) -> dict[str, int]:
    out = {}
    for sev, n in counts.items():
        limit = tol.get(sev)
        if limit is not None and n > limit:
            out[sev] = n - limit
    return out


def evaluate(
    target: str,
    sets: list[ControlSet],
    tools: list[ToolRun],
    tolerances: dict[str, int | None],
    *,
    exclude: list[str] = (),  # type: ignore[assignment]
    baseline_keys: set[str] | None = None,
    strict: bool = True,
    demo: bool = False,
) -> GateReport:
    ran = {t.name for t in tools if t.ran}
    findings = [f for t in tools if t.ran for f in t.findings if not _excluded(f, list(exclude))]
    baseline_keys = baseline_keys or set()

    verdicts: list[ControlVerdict] = []
    matched_ids: set[int] = set()
    for cs in sets:
        for c in cs.controls:
            hits = [f for f in findings if c.matches(f)]
            matched_ids.update(id(f) for f in hits)
            new = [f for f in hits if f.key not in baseline_keys]
            old = [f for f in hits if f.key in baseline_keys]
            if c.mode == "manual":
                v = ControlVerdict(c, "manual", new, old)
                v.breaches = _over_tolerance(v.counts, tolerances)
                if v.breaches:
                    v.status = "fail"
            elif not c.evidenced_by(ran):
                v = ControlVerdict(c, "not_evidenced", new, old)
            else:
                v = ControlVerdict(c, "pass", new, old)
                v.breaches = _over_tolerance(v.counts, tolerances)
                if v.breaches:
                    v.status = "fail"
            verdicts.append(v)

    unmapped = [f for f in findings if id(f) not in matched_ids]
    now = datetime.now(UTC)
    return GateReport(
        run_id=now.strftime("appsec-%Y%m%dT%H%M%SZ"),
        timestamp=now.isoformat(timespec="seconds"),
        target=target,
        sets=sets,
        tools=tools,
        verdicts=verdicts,
        findings=findings,
        unmapped=unmapped,
        tolerances=tolerances,
        strict=strict,
        demo=demo,
    )
