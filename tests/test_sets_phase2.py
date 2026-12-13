import importlib.util
from pathlib import Path

import pytest

from appsec_gate import catalog
from appsec_gate.config import DEFAULT_TOLERANCES
from appsec_gate.evaluate import evaluate
from appsec_gate.models import Finding, ToolRun

ROOT = Path(__file__).resolve().parents[1]
ALL_TOOLS = [ToolRun(t, True) for t in ("opengrep", "noir", "gitleaks", "osv")]


def _status(report):
    return {v.control.id: v.status for v in report.verdicts}


@pytest.mark.parametrize("set_id", sorted(catalog.discover()))
def test_every_builtin_set_is_well_formed(set_id):
    (cs,) = catalog.load_sets([set_id])
    ids = [c.id for c in cs.controls]
    assert len(ids) == len(set(ids)), "duplicate control id"
    assert cs.source.startswith("https://")
    for c in cs.controls:
        # automated controls name the tools that evidence them; manual ones never can pass
        assert (c.mode == "manual") != bool(c.any_of or c.all_of), c.id


def test_cwe_top25_ranks_and_evidence():
    (cs,) = catalog.load_sets(["cwe_top25"])
    assert [c.ref.split()[0] for c in cs.controls] == [f"#{i}" for i in range(1, 26)]
    by_id = {c.id: c for c in cs.controls}
    assert by_id["CWE-89"].any_of == ("opengrep",)
    assert by_id["CWE-862"].any_of == ("noir",)
    assert by_id["CWE-787"].mode == "manual"  # memory safety: not reachable from pure Python
    assert by_id["CWE-79"].mode == "manual"  # no bundled rule: never a silent pass
    assert "CWE-95" in by_id["CWE-94"].cwes


def test_agentic_set_is_manual_with_checklists():
    (cs,) = catalog.load_sets(["owasp_agentic_2026"])
    assert [c.id for c in cs.controls] == [f"ASI{i:02d}" for i in range(1, 11)]
    assert all(c.mode == "manual" and c.checklist for c in cs.controls)


def test_asvs_levels_are_cumulative():
    (l1,) = catalog.load_sets(["asvs_5_l1"])
    (l2,) = catalog.load_sets(["asvs_5_l2"])
    assert (len(l1.controls), len(l2.controls)) == (70, 253)
    assert {c.id for c in l1.controls} <= {c.id for c in l2.controls}
    assert all(c.mode == "manual" for c in l2.controls)
    v124 = {c.id: c for c in l1.controls}["V1.2.4"]  # parameterized queries
    assert v124.matches(Finding("opengrep", "py-sql-string-build", "sqli", "high",
                                cwes=("CWE-89",)))


def test_manual_control_fails_on_a_finding_but_never_passes():
    sets = catalog.load_sets(["owasp_agentic_2026"])
    clean = evaluate("t", sets, ALL_TOOLS, DEFAULT_TOLERANCES)
    assert set(_status(clean).values()) == {"manual"}
    hit = Finding("opengrep", "appsec_gate.rules.llm-output-to-shell", "shell", "high", "a.py", 1)
    runs = [ToolRun("opengrep", True, [hit])]
    r = evaluate("t", sets, runs, DEFAULT_TOLERANCES, strict=False)
    assert _status(r)["ASI02"] == "fail" and _status(r)["ASI05"] == "fail"
    assert _status(r)["ASI03"] == "manual"


def test_demo_against_the_new_sets(demo_runs):
    agentic = evaluate("demo", catalog.load_sets(["owasp_agentic_2026"]), demo_runs,
                       DEFAULT_TOLERANCES)
    assert {k for k, v in _status(agentic).items() if v == "fail"} == {"ASI01", "ASI02", "ASI05"}
    cwe = evaluate("demo", catalog.load_sets(["cwe_top25"]), demo_runs, DEFAULT_TOLERANCES)
    assert {k for k, v in _status(cwe).items() if v == "fail"} == {
        "CWE-89", "CWE-862", "CWE-78", "CWE-94", "CWE-502", "CWE-200", "CWE-918", "CWE-77"}


def _builder():
    spec = importlib.util.spec_from_file_location("build_asvs", ROOT / "scripts/build_asvs_sets.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_asvs_builder_renumbers_cwe_and_filters_levels():
    b = _builder()
    cwes = b.cwe_by_requirement({"v5.0.be-5.3.4": "89", "v5.0.be-9.9.9": "1"},
                                {"v5.0.be-5.3.4": "v5.0.0-1.2.4"})
    assert cwes == {"1.2.4": [89]}  # ids dropped before 5.0.0 are skipped
    reqs = [
        {"req_id": "V1.2.4", "L": "1", "chapter_name": "C", "section_name": "S",
         "req_description": "Verify ..."},
        {"req_id": "V1.1.1", "L": "2", "chapter_name": "C", "section_name": "S",
         "req_description": "Verify ..."},
    ]
    l1 = b.build(reqs, cwes, 1)
    assert [c["id"] for c in l1["controls"]] == ["V1.2.4"]
    assert l1["controls"][0]["match"] == {"cwe": [89]}
    assert len(b.build(reqs, cwes, 2)["controls"]) == 2


def test_skill_references_match_the_catalogue():
    """The /sec-review skill ships a copy of the sets; it must not drift from the gate's."""
    skill = ROOT / ".claude" / "skills" / "sec-review" / "references" / "sets"
    src = ROOT / "src" / "appsec_gate" / "sets"
    assert sorted(p.name for p in skill.glob("*.yaml")) == sorted(p.name for p in src.glob("*.yaml"))
    for p in src.glob("*.yaml"):
        assert (skill / p.name).read_bytes() == p.read_bytes(), f"re-copy {p.name}"
