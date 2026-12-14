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
from pathlib import Path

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
    excluded: dict[str, int] = field(default_factory=dict)  # per tool, dropped by `exclude`
    review: dict | None = None  # advisory LLM notes (--review); never changes a status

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


def _relative(path: str, root: Path | None) -> str:
    """The finding's path relative to the target root, as tools report it absolute or cwd-relative."""
    path = path.replace("\\", "/")
    if root is not None:
        p = Path(path)
        candidate = p if p.is_absolute() else Path.cwd() / p
        try:
            return candidate.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            pass  # not under the root as given: assume the tool already reported it root-relative
    while path.startswith("./"):
        path = path[2:]
    return path.lstrip("/") if root is None else path


def _excluded(path: str, patterns: list[str], root: Path | None = None) -> bool:
    """True when the path is under an excluded directory.

    A pattern is anchored at the target root (``data/`` excludes ``data/x`` but not
    ``src/data/x``); a leading ``**/`` matches at any depth (``**/node_modules/``).
    Anchoring keeps the exclude list from silently hiding findings in nested folders.
    """
    rel = _relative(path, root)
    segs = [s for s in rel.split("/") if s]
    for pat in patterns:
        anywhere = pat.startswith("**/")
        want = [s for s in pat.removeprefix("**/").split("/") if s]
        if not want:
            continue
        starts = range(len(segs) - len(want) + 1) if anywhere else (0,)
        if any(segs[i:i + len(want)] == want for i in starts):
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
    root: Path | None = None,
    baseline_keys: set[str] | None = None,
    strict: bool = True,
    demo: bool = False,
) -> GateReport:
    ran = {t.name for t in tools if t.ran}
    findings: list[Finding] = []
    excluded: dict[str, int] = {}
    for t in tools:
        if not t.ran:
            continue
        for f in t.findings:
            if _excluded(f.file, list(exclude), root):
                excluded[t.name] = excluded.get(t.name, 0) + 1
            else:
                findings.append(f)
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
                # its evidencing tool did not run, but another tool may still prove a breach
                v = ControlVerdict(c, "not_evidenced", new, old)
                v.breaches = _over_tolerance(v.counts, tolerances)
                if v.breaches:
                    v.status = "fail"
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
        excluded=excluded,
    )
