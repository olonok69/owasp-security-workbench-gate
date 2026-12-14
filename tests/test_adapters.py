import json
from pathlib import Path

from appsec_gate.adapters import noir, sarif
from appsec_gate.models import normalize_cwe, normalize_severity, severity_from_cvss


def test_normalizers():
    assert normalize_cwe("CWE-89: SQL Injection") == "CWE-89"
    assert normalize_cwe(918) == "CWE-918"
    assert normalize_severity("ERROR") == "high"
    assert normalize_severity("MODERATE") == "medium"
    assert severity_from_cvss("9.8") == "critical"


def test_opengrep_findings_carry_owasp_codes(demo_runs):
    og = demo_runs[0]
    assert og.ran and len(og.findings) == 15
    rules = {f.rule_id for f in og.findings}
    assert {"py-sql-string-build", "llm-untrusted-input-in-prompt", "llm-output-to-shell"} <= rules
    sqli = next(f for f in og.findings if f.rule_id == "py-sql-string-build")
    assert "CWE-89" in sqli.cwes and "a05:2025" in sqli.tags
    assert sqli.line == 29 and sqli.file.endswith("app.py")
    assert not sqli.title.startswith("Opengrep Finding")


def test_gitleaks_demo_is_clean_but_evidences(demo_runs):
    gl = demo_runs[2]
    assert gl.ran and gl.findings == []


def test_gitleaks_maps_secrets_and_drops_the_value(tmp_path: Path):
    from appsec_gate.adapters import gitleaks

    doc = {"runs": [{"tool": {"driver": {"name": "gitleaks", "rules": []}}, "results": [{
        "ruleId": "generic-api-key",
        "message": {"text": "generic-api-key has detected secret for file cfg.py."},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "cfg.py"},
                       "region": {"startLine": 4, "snippet": {"text": "PLACEHOLDER-VALUE"}}}}]}]}]}
    p = tmp_path / "gl.sarif"
    p.write_text(json.dumps(doc))
    (f,) = gitleaks.run(tmp_path, {"report": str(p)}).findings
    assert f.cwes == ("CWE-798",) and "secret" in f.tags and f.severity == "high"
    assert "PLACEHOLDER-VALUE" not in json.dumps(f.to_dict())


def test_noir_flags_unguarded_admin_endpoint(demo_runs):
    nr = demo_runs[1]
    assert nr.inventory["count"] == 7
    admin = [f for f in nr.findings if "/admin/delete" in f.title]
    assert admin and admin[0].severity == "high" and admin[0].cwes == ("CWE-862",)
    # A GET endpoint is not a state change and must not be reported.
    assert not any("GET /users" in f.title for f in nr.findings)


def test_noir_passive_secret_maps_to_cwe_798():
    doc = {"endpoints": [], "passive_results": [{
        "id": "aws-access-key", "category": "secret", "file_path": "a.py", "line_number": 3,
        "info": {"name": "Detect AWS key", "severity": "critical"}}]}
    (f,) = noir.parse(doc).findings
    assert f.severity == "critical" and f.cwes == ("CWE-798",)


def test_osv_worst_severity_per_package(demo_runs):
    by_pkg = {f.rule_id: f for f in demo_runs[3].findings}
    assert by_pkg["osv-pyyaml"].severity == "critical"
    assert by_pkg["osv-flask"].severity == "high"
    assert "CVE-2018-18074" in by_pkg["osv-requests"].message


def test_generic_sarif_ingest(tmp_path: Path):
    doc = {"runs": [{"tool": {"driver": {"name": "x", "rules": [
        {"id": "R1", "properties": {"tags": ["CWE-79", "OWASP-A05:2025 - Injection"],
                                    "security-severity": "7.1"}}]}},
        "results": [{"ruleId": "R1", "message": {"text": "xss"},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": "v.py"},
                                                         "region": {"startLine": 9}}}]}]}]}
    p = tmp_path / "x.sarif"
    p.write_text(json.dumps(doc))
    run = sarif.run(tmp_path, {"name": "codeql", "report": str(p)})
    (f,) = run.findings
    assert (f.tool, f.severity, f.line) == ("codeql", "high", 9)
    assert "CWE-79" in f.cwes and "a05:2025" in f.tags


def test_missing_binary_is_not_ran(tmp_path):
    from appsec_gate.adapters import gitleaks

    run = gitleaks.run(tmp_path, {"bin": "definitely-not-a-real-binary"})
    assert not run.ran and "not found" in run.error


def test_osv_lockfiles_and_no_resolve_replace_the_recursive_walk(monkeypatch, tmp_path):
    from appsec_gate.adapters import osv

    seen = {}

    def fake_run(argv, timeout, ok_codes):
        seen["argv"] = argv
        return '{"results": []}'

    monkeypatch.setattr(osv, "find_binary", lambda name, opts: "osv-scanner")
    monkeypatch.setattr(osv, "run_tool", fake_run)
    monkeypatch.setattr(osv, "tool_version", lambda argv: "x")
    r = osv.run(tmp_path, {"lockfiles": ["requirements.txt"], "no_resolve": True})
    assert r.ran
    argv = seen["argv"]
    assert "-r" not in argv and str(tmp_path) not in argv
    assert argv[argv.index("-L") + 1] == str(tmp_path / "requirements.txt")
    assert "--no-resolve" in argv


def test_osv_default_is_still_the_recursive_walk(monkeypatch, tmp_path):
    from appsec_gate.adapters import osv

    seen = {}
    monkeypatch.setattr(osv, "find_binary", lambda name, opts: "osv-scanner")
    monkeypatch.setattr(osv, "run_tool", lambda argv, timeout, ok_codes: seen.setdefault("a", argv) and "")
    monkeypatch.setattr(osv, "tool_version", lambda argv: "x")
    osv.run(tmp_path, {})
    assert seen["a"][-2:] == ["-r", str(tmp_path)] or ("-r" in seen["a"] and str(tmp_path) in seen["a"])
    assert "--no-resolve" not in seen["a"]
