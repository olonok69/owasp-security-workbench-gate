import json

import pytest

from appsec_gate.cli import main


def test_demo_fails_and_writes_three_artifacts(tmp_path, capsys):
    assert main(["--demo", "--out", str(tmp_path)]) == 1
    files = sorted(p.suffix for p in tmp_path.iterdir())
    assert files == [".json", ".md", ".sarif"]
    payload = json.loads(next(tmp_path.glob("*.json")).read_text())
    assert payload["schema"] == "appsec-gate/1" and payload["overall"] == "fail"
    assert {"set", "ref", "status", "binding", "counts"} <= set(payload["compliance"][0])
    sarif = json.loads(next(tmp_path.glob("*.sarif")).read_text())
    assert sarif["runs"][0]["results"]
    assert "Overall: FAIL" in capsys.readouterr().out


def test_demo_passes_when_everything_is_tolerated(tmp_path):
    rc = main(["--demo", "--out", str(tmp_path),
               "--fail-under", "critical=none", "high=none", "medium=none"])
    assert rc == 0


def test_set_and_tool_selection(tmp_path):
    rc = main(["--demo", "--out", str(tmp_path), "--sets", "owasp_llm_2025",
               "--tools", "opengrep"])
    payload = json.loads(next(tmp_path.glob("*.json")).read_text())
    assert {c["set"] for c in payload["compliance"]} == {"owasp_llm_2025"}
    assert [t["name"] for t in payload["tools"]] == ["opengrep"]
    assert rc == 1


def test_bad_severity_is_a_usage_error(tmp_path):
    with pytest.raises(SystemExit) as exc:
        main(["--demo", "--out", str(tmp_path), "--fail-under", "urgent=0"])
    assert exc.value.code == 2


def test_baseline_roundtrip(tmp_path):
    cfg = tmp_path / "security-compliance.yaml"
    cfg.write_text("security:\n  tools: {gitleaks: {}}\n  sets: [owasp_top10_2025]\n"
                   "  baseline: base.json\n  strict: false\n")
    leak = tmp_path / "leak.sarif"
    leak.write_text(json.dumps({"runs": [{"tool": {"driver": {"name": "gitleaks", "rules": []}},
        "results": [{"ruleId": "generic-api-key", "message": {"text": "x"},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.py"},
                                                         "region": {"startLine": 1}}}]}]}]}))
    args = [str(tmp_path), "--report", f"gitleaks={leak}", "--out", str(tmp_path / "runs")]
    assert main(args) == 1
    assert main([*args, "--write-baseline"]) == 0
    assert (tmp_path / "base.json").is_file()
    assert main(args) == 0


def test_each_tool_records_its_elapsed_time(tmp_path, capsys):
    """Slow tools near their timeout must be visible: every tool entry carries elapsed_s."""
    main(["--demo", "--out", str(tmp_path)])
    payload = json.loads(next(tmp_path.glob("*.json")).read_text())
    for t in payload["tools"]:
        assert isinstance(t["elapsed_s"], float) and t["elapsed_s"] >= 0
    md = next(tmp_path.glob("*.md")).read_text()
    assert "elapsed" in md.lower()
    assert "s)" in capsys.readouterr().out  # console: "[noir     ] ran (1.2 s): ..."
