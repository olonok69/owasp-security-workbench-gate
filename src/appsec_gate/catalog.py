"""Control catalogue: YAML control sets selectable with ``--sets``.

Each file in ``sets/`` (or in a directory passed with ``--catalog-dir``)
declares one set. Adding a set is adding a file; nothing in the code changes.

A control says which tools can evidence it (``evidence.any_of`` /
``evidence.all_of``) and which findings fail it (``match``: CWE ids, OWASP
codes, finding tags or rule ids). ``mode: manual`` marks controls no scanner
can verify; they are reported as ``manual`` and never as ``pass``, but a tool
finding over tolerance still fails them. ``checklist`` holds the review items a
person or the LLM reviewer works through for a manual control.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .models import Finding, normalize_cwe

BUILTIN_DIR = Path(__file__).parent / "sets"
_SET_ID = re.compile(r"^set:[ \t]*(.+)$", re.M)


@dataclass(frozen=True)
class Control:
    set_id: str
    framework: str
    id: str
    ref: str
    title: str
    label: str
    any_of: tuple[str, ...] = ()
    all_of: tuple[str, ...] = ()
    cwes: frozenset[str] = frozenset()
    owasp: frozenset[str] = frozenset()
    tags: frozenset[str] = frozenset()
    rules: frozenset[str] = frozenset()
    cheatsheets: tuple[str, ...] = ()
    checklist: tuple[str, ...] = ()
    binding: str = "standard"
    mode: str = "automated"  # automated | manual
    note: str = ""

    @property
    def uid(self) -> str:
        return f"{self.set_id}:{self.id}"

    def matches(self, f: Finding) -> bool:
        if self.rules and any(f.rule_id == r or f.rule_id.endswith("." + r) for r in self.rules):
            return True
        if self.cwes and self.cwes.intersection(f.cwes):
            return True
        ftags = {t.lower() for t in f.tags}
        if self.owasp and {o.lower() for o in self.owasp}.intersection(ftags):
            return True
        return bool(self.tags and {t.lower() for t in self.tags}.intersection(ftags))

    def evidenced_by(self, ran_tools: set[str]) -> bool:
        """True when the tools named in ``evidence`` ran (any_of: one; all_of: every one)."""
        if self.mode == "manual":
            return False
        if self.all_of and not set(self.all_of).issubset(ran_tools):
            return False
        if self.any_of and not set(self.any_of).intersection(ran_tools):
            return False
        return bool(self.any_of or self.all_of)


@dataclass
class ControlSet:
    id: str
    framework: str
    version: str
    source: str
    binding: str
    controls: list[Control] = field(default_factory=list)


def _cwe_list(values: Iterable) -> frozenset[str]:
    out = set()
    for v in values or ():
        c = normalize_cwe(v)
        if c:
            out.add(c)
    return frozenset(out)


def load_set(path: Path) -> ControlSet:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    set_id = data["set"]
    framework = data["framework"]
    binding = data.get("binding", "standard")
    cs = ControlSet(
        id=set_id,
        framework=framework,
        version=str(data.get("version", "")),
        source=data.get("source", ""),
        binding=binding,
    )
    for raw in data.get("controls", []):
        ev = raw.get("evidence", {}) or {}
        match = raw.get("match", {}) or {}
        cs.controls.append(
            Control(
                set_id=set_id,
                framework=framework,
                id=raw["id"],
                ref=raw.get("ref", raw["id"]),
                title=raw.get("title", ""),
                label=raw.get("label", ""),
                any_of=tuple(ev.get("any_of", ())),
                all_of=tuple(ev.get("all_of", ())),
                cwes=_cwe_list(match.get("cwe", ())),
                owasp=frozenset(match.get("owasp", ())),
                tags=frozenset(match.get("tags", ())),
                rules=frozenset(match.get("rules", ())),
                cheatsheets=tuple(raw.get("cheatsheets", ())),
                checklist=tuple(raw.get("checklist", ())),
                binding=raw.get("binding", binding),
                mode=raw.get("mode", "automated"),
                note=raw.get("note", ""),
            )
        )
    return cs


def discover(extra_dirs: Sequence[Path] = ()) -> dict[str, Path]:
    """Map set id -> YAML file. Later directories override built-ins with the same id."""
    found: dict[str, Path] = {}
    for d in (BUILTIN_DIR, BUILTIN_DIR / "cheatsheets", *extra_dirs):
        for p in sorted(Path(d).glob("*.y*ml")):
            # Only the top-level `set:` id is needed; parsing every file in full is slow.
            m = _SET_ID.search(p.read_text(encoding="utf-8"))
            if m:
                found[yaml.safe_load(m.group(1))] = p
    return found


def load_sets(names: Sequence[str], extra_dirs: Sequence[Path] = ()) -> list[ControlSet]:
    available = discover(extra_dirs)
    unknown = [n for n in names if n not in available]
    if unknown:
        raise ValueError(f"unknown control set(s): {unknown}; available: {sorted(available)}")
    seen: list[str] = []
    for n in names:
        if n not in seen:
            seen.append(n)
    return [load_set(available[n]) for n in seen]
