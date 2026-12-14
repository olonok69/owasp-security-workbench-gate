from appsec_gate import catalog
from appsec_gate.config import DEFAULT_TOLERANCES, parse_tolerances
from appsec_gate.evaluate import evaluate
from appsec_gate.models import Finding, ToolRun

EXPECTED_FAIL = {"A01", "A03", "A05", "A07", "A08", "LLM02",
                 "LLM01", "LLM03", "LLM05", "LLM06", "LLM07"}


def _sets():
    return catalog.load_sets(["owasp_top10_2025", "owasp_llm_2025"])


def _status(report):
    return {v.control.id: v.status for v in report.verdicts}


def test_demo_blocks_on_the_planted_weaknesses(demo_runs):
    r = evaluate("demo", _sets(), demo_runs, DEFAULT_TOLERANCES)
    st = _status(r)
    assert {k for k, v in st.items() if v == "fail"} == EXPECTED_FAIL
    assert {k for k, v in st.items() if v == "manual"} == {"A06", "LLM04", "LLM08", "LLM09"}
    assert not r.overall_pass


def test_manual_controls_never_pass_and_never_block():
    r = evaluate("t", _sets(), [ToolRun(t, True) for t in ("opengrep", "noir", "gitleaks", "osv")],
                 DEFAULT_TOLERANCES)
    assert _status(r)["A06"] == "manual"
    assert r.overall_pass


def test_tool_not_run_means_not_evidenced_and_strict_fails():
    runs = [ToolRun("opengrep", True), ToolRun("noir", True), ToolRun("gitleaks", True),
            ToolRun("osv", False, error="api unreachable")]
    r = evaluate("t", _sets(), runs, DEFAULT_TOLERANCES)
    assert _status(r)["A03"] == "not_evidenced"
    assert _status(r)["LLM03"] == "pass"  # opengrep alone can evidence LLM03 (any_of)
    assert not r.overall_pass
    lenient = evaluate("t", _sets(), runs, DEFAULT_TOLERANCES, strict=False)
    assert lenient.overall_pass


def test_tolerance_override_turns_fail_into_pass():
    f = Finding("opengrep", "py-weak-hash", "md5", "medium", "a.py", 3, ("CWE-328",),
                ("a04:2025",))
    runs = [ToolRun("opengrep", True, [f])]
    sets = catalog.load_sets(["owasp_top10_2025"])
    strict = evaluate("t", sets, runs, parse_tolerances(["medium=0"], DEFAULT_TOLERANCES),
                      strict=False)
    assert _status(strict)["A04"] == "fail"
    relaxed = evaluate("t", sets, runs, DEFAULT_TOLERANCES, strict=False)
    assert _status(relaxed)["A04"] == "pass"


def test_baseline_only_blocks_new_findings(demo_runs):
    keys = {f.key for r in demo_runs for f in r.findings}
    r = evaluate("demo", _sets(), demo_runs, DEFAULT_TOLERANCES, baseline_keys=keys)
    assert r.overall_pass
    assert any(v.baselined for v in r.verdicts)


def test_excluded_paths_are_dropped(demo_runs):
    r = evaluate("demo", _sets(), demo_runs, DEFAULT_TOLERANCES, exclude=["examples/"])
    assert r.findings == [] and r.overall_pass


def test_unmapped_findings_are_kept():
    f = Finding("opengrep", "odd", "odd", "high", "a.py", 1, ("CWE-1",), ())
    r = evaluate("t", catalog.load_sets(["owasp_llm_2025"]), [ToolRun("opengrep", True, [f])],
                 DEFAULT_TOLERANCES, strict=False)
    assert r.unmapped == [f]


def test_breach_proven_by_another_tool_fails_a_not_evidenced_control():
    """A05 is evidenced by opengrep; if only a DAST tool ran and found XSS over tolerance,
    the control is a proven fail, not 'not evidenced'."""
    f = Finding("zap", "zap-40012", "XSS", "high", "http://x/", 0, ("CWE-79",), ("dast",))
    sets = catalog.load_sets(["owasp_top10_2025"])
    r = evaluate("t", sets, [ToolRun("zap", True, [f])], DEFAULT_TOLERANCES, strict=False)
    st = _status(r)
    assert st["A05"] == "fail"
    assert st["A01"] == "not_evidenced"  # no finding: still not evidenced, never pass
