import pytest

from appsec_gate import catalog
from appsec_gate.models import Finding


def test_builtin_sets_are_discovered():
    sets = catalog.discover()
    assert {"owasp_top10_2025", "owasp_llm_2025"} <= set(sets)


def test_top10_has_ten_controls_with_official_cwes():
    (cs,) = catalog.load_sets(["owasp_top10_2025"])
    assert [c.id for c in cs.controls] == [f"A{i:02d}" for i in range(1, 11)]
    by_id = {c.id: c for c in cs.controls}
    assert "CWE-918" in by_id["A01"].cwes  # SSRF folded into A01 in 2025
    assert "CWE-1395" in by_id["A03"].cwes
    assert "CWE-89" in by_id["A05"].cwes
    assert by_id["A06"].mode == "manual"


def test_unknown_set_is_rejected():
    with pytest.raises(ValueError, match="unknown control set"):
        catalog.load_sets(["owasp_top10_1999"])


def test_extra_catalog_dir_adds_a_set(tmp_path):
    (tmp_path / "mine.yaml").write_text(
        "set: internal\nframework: Internal\ncontrols:\n"
        "  - id: I1\n    title: No TODO secrets\n    evidence: {any_of: [gitleaks]}\n"
        "    match: {tags: [secret]}\n"
    )
    (cs,) = catalog.load_sets(["internal"], [tmp_path])
    c = cs.controls[0]
    assert c.matches(Finding("gitleaks", "x", "t", "high", tags=("secret",)))
    assert not c.matches(Finding("opengrep", "y", "t", "high", cwes=("CWE-89",)))


def test_evidence_any_of_and_all_of():
    any_c = catalog.Control("s", "f", "1", "1", "", "", any_of=("a", "b"))
    all_c = catalog.Control("s", "f", "2", "2", "", "", all_of=("a", "b"))
    assert any_c.evidenced_by({"b"})
    assert not all_c.evidenced_by({"b"})
    assert all_c.evidenced_by({"a", "b"})
