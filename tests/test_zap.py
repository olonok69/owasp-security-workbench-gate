"""ZAP adapter: a passive DAST baseline of a running app, optionally seeded by Noir's OpenAPI."""

import json
from pathlib import Path

from appsec_gate import catalog
from appsec_gate.adapters import ADAPTERS, zap
from appsec_gate.config import DEFAULT_TOLERANCES
from appsec_gate.evaluate import evaluate

# Shape of ZAP's JSON report (-J); values written by hand for the unit tests.
REPORT = {
    "@version": "2.16.1",
    "site": [{
        "@name": "http://127.0.0.1:5000",
        "alerts": [
            {"pluginid": "40012", "alert": "Cross Site Scripting (Reflected)", "riskcode": "3",
             "cweid": "79", "instances": [{"uri": "http://127.0.0.1:5000/search?q=x", "method": "GET"}],
             "solution": "<p>Encode output.</p>"},
            {"pluginid": "10038", "alert": "Content Security Policy (CSP) Header Not Set",
             "riskcode": "2", "cweid": "693",
             "instances": [{"uri": "http://127.0.0.1:5000/"}, {"uri": "http://127.0.0.1:5000/users"}]},
            {"pluginid": "10049", "alert": "Storable and Cacheable Content", "riskcode": "0",
             "cweid": "-1", "instances": []},
        ],
    }],
}


def test_parse_maps_risk_cwe_and_counts_instances():
    fs = zap.parse(REPORT)
    assert [(f.rule_id, f.severity, f.cwes) for f in fs] == [
        ("zap-40012", "high", ("CWE-79",)),
        ("zap-10038", "medium", ("CWE-693",)),
        ("zap-10049", "info", ()),
    ]
    assert fs[0].file == "http://127.0.0.1:5000/search?q=x" and "dast" in fs[0].tags
    assert fs[1].message.startswith("2 instance(s)") and "<p>" not in fs[0].message


def test_registered_and_skips_without_a_url(tmp_path):
    assert ADAPTERS["zap"] is zap.run
    run = zap.run(tmp_path, {})
    assert not run.ran and "url" in run.error


def test_report_option_ingests_existing_output(tmp_path):
    p = tmp_path / "zap.json"
    p.write_text(json.dumps(REPORT))
    run = zap.run(tmp_path, {"report": str(p)})
    assert run.ran and len(run.findings) == 3


def test_a_dast_finding_fails_the_mapped_control(tmp_path):
    p = tmp_path / "zap.json"
    p.write_text(json.dumps(REPORT))
    sets = catalog.load_sets(["owasp_top10_2025"])
    report = evaluate("t", sets, [zap.run(tmp_path, {"report": str(p)})], DEFAULT_TOLERANCES,
                      strict=False)
    a05 = next(v for v in report.verdicts if v.control.id == "A05")  # Injection lists CWE-79
    assert any(f.rule_id == "zap-40012" for f in a05.findings) and a05.status == "fail"


def _fake_docker(calls, payload):
    def run_tool(argv, timeout=900, ok_codes=(0,)):
        calls.append(list(argv))
        mount = next(a for a in argv if a.endswith(":/zap/wrk:rw")).rsplit(":/zap/wrk", 1)[0]
        if "noir" in Path(argv[0]).name:
            out = argv[argv.index("-o") + 1]
            Path(out).write_text(json.dumps({"openapi": "3.0.0", "paths": {}}))
        else:
            (Path(mount) / "zap.json").write_text(json.dumps(payload))
        return ""
    return run_tool


def test_baseline_runs_in_docker_passive_only(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(zap, "find_binary", lambda name, opts: f"/usr/bin/{name}")
    monkeypatch.setattr(zap, "run_tool", _fake_docker(calls, REPORT))
    run = zap.run(tmp_path, {"url": "http://127.0.0.1:5000"})
    assert run.ran and len(run.findings) == 3
    argv = calls[-1]
    assert argv[:3] == ["/usr/bin/docker", "run", "--rm"] and zap.IMAGE in argv
    assert "zap-baseline.py" in argv and "-t" in argv and "http://127.0.0.1:5000" in argv
    assert "zap-full-scan.py" not in argv  # never an active scan


def test_openapi_from_noir_uses_api_scan_in_safe_mode(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(zap, "find_binary", lambda name, opts: f"/usr/bin/{name}")
    monkeypatch.setattr(zap, "run_tool", _fake_docker(calls, REPORT))

    def fake_noir(argv, timeout=900, ok_codes=(0,)):
        calls.append(list(argv))
        Path(argv[argv.index("-o") + 1]).write_text(json.dumps({"openapi": "3.0.0", "paths": {}}))
        return ""

    real = zap.run_tool
    monkeypatch.setattr(zap, "run_tool",
                        lambda argv, **kw: fake_noir(argv, **kw) if "noir" in argv[0] else real(argv, **kw))
    run = zap.run(tmp_path, {"url": "http://127.0.0.1:5000", "openapi_from_noir": True})
    assert run.ran
    noir_argv, zap_argv = calls[0], calls[-1]
    assert "oas3" in noir_argv and "http://127.0.0.1:5000" in noir_argv
    assert "zap-api-scan.py" in zap_argv and "-S" in zap_argv and "openapi" in zap_argv
