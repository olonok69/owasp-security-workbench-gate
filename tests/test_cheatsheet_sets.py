"""OWASP Cheat Sheet sets: generated from the sheets' Markdown, selectable as cheatsheet:<Name>."""

import importlib.util
from pathlib import Path

from appsec_gate import catalog
from appsec_gate.config import DEFAULT_TOLERANCES
from appsec_gate.evaluate import evaluate
from appsec_gate.models import ToolRun

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location(
    "build_cheatsheet_sets", ROOT / "scripts" / "build_cheatsheet_sets.py")
b = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(b)

SAMPLE = """# Secrets Management Cheat Sheet

## Introduction

Organizations share secrets. This text is background.

## 2 General Secrets Management

The following sections address the main concepts.

### 2.1 High Availability

It is important to select a technology that is robust enough.

### 2.2 Centralize and Standardize

Secrets used by your DevOps teams should be centralized.

## Detection

You should have controls in place that **detect** secrets:

- Use [pre-commit hooks](https://example.org/hooks) to stop secrets entering the repo.
* Scan the full git history, not only the latest commit.
1. Rotate any secret that was ever committed.

```bash
gitleaks detect   # code blocks are not checklist items
```

## References

- [NIST](https://example.org)
"""


def test_sections_become_manual_controls_with_checklists():
    data = b.build("Secrets_Management", SAMPLE, sha="0123456789abcdef", retrieved="2026-12-14")
    assert data["set"] == "cheatsheet:Secrets_Management"
    assert data["framework"] == "OWASP Cheat Sheet: Secrets Management"
    assert data["source"].startswith("https://github.com/OWASP/CheatSheetSeries/blob/0123456789abcdef/")
    titles = [c["title"] for c in data["controls"]]
    # a ## with ### subsections yields one control per subsection; intro and references skipped
    assert titles == ["High Availability", "Centralize and Standardize", "Detection"]
    for c in data["controls"]:
        assert c["mode"] == "manual" and c["checklist"]
        assert c["ref"].startswith("https://cheatsheetseries.owasp.org/cheatsheets/"
                                   "Secrets_Management_Cheat_Sheet.html#")
    ha, _, detection = data["controls"]
    assert ha["ref"].endswith("#21-high-availability")
    assert ha["checklist"] == ["It is important to select a technology that is robust enough."]
    assert detection["checklist"] == [
        "Use pre-commit hooks to stop secrets entering the repo.",
        "Scan the full git history, not only the latest commit.",
        "Rotate any secret that was ever committed.",
    ]
    assert detection["label"] == "You should have controls in place that detect secrets:"
    assert [c["id"] for c in data["controls"]] == ["CS-01", "CS-02", "CS-03"]


def test_subsections_of_a_skipped_section_are_kept():
    md = "# X Cheat Sheet\n\n## Introduction\n\nBackground.\n\n### Deploy\n\n- Sign artifacts\n"
    data = b.build("X", md, sha="abc", retrieved="2026-12-14")
    assert [c["title"] for c in data["controls"]] == ["Deploy"]


def test_builtin_cheatsheet_sets_load_by_family_id():
    found = [s for s in catalog.discover() if s.startswith("cheatsheet:")]
    assert "cheatsheet:Secrets_Management" in found
    assert "cheatsheet:LLM_Prompt_Injection_Prevention" in found
    for name in b.DEFAULT_SHEETS:
        assert f"cheatsheet:{name}" in found, name
        (cs,) = catalog.load_sets([f"cheatsheet:{name}"])
        assert len(cs.controls) >= 2, name


def test_every_sheet_a_control_references_is_built():
    referenced = {s for cs in catalog.load_sets([s for s in catalog.discover()
                                                 if not s.startswith("cheatsheet:")])
                  for c in cs.controls for s in c.cheatsheets}
    assert referenced <= set(b.DEFAULT_SHEETS)


def test_cheatsheet_controls_are_manual_never_pass():
    sets = catalog.load_sets(["cheatsheet:Secrets_Management"])
    runs = [ToolRun(t, True) for t in ("opengrep", "noir", "gitleaks", "osv")]
    report = evaluate("t", sets, runs, DEFAULT_TOLERANCES, strict=False)
    assert report.verdicts and {v.status for v in report.verdicts} == {"manual"}


def test_one_line_triple_backtick_span_is_not_a_fence():
    md = ("## Recs\n\n### A\n\n```https://x/?id=1```\n\n### B\n\n- keep me\n")
    data = b.build("X", md, sha="abc", retrieved="2026-12-14")
    assert [c["title"] for c in data["controls"]] == ["A", "B"]
