"""Workbench helpers behind the Streamlit UI: run the gate, read reports, browse sets."""

import json
from pathlib import Path

import pytest

from appsec_gate import workbench

ROOT = Path(__file__).resolve().parents[1]


def test_run_gate_demo_returns_report_and_console(tmp_path):
    res = workbench.run_gate(".", demo=True, out=tmp_path)
    assert res.exit_code == 1 and "Overall: FAIL" in res.console
    assert res.report["overall"] == "fail" and res.markdown.startswith("#")
    assert res.json_path.parent == tmp_path


def test_run_gate_passes_sets_tools_and_review_flags(tmp_path, monkeypatch):
    seen = {}

    def fake_main(argv):
        seen["argv"] = argv
        (tmp_path / "appsec-x.json").write_text(json.dumps({"overall": "pass", "compliance": []}))
        (tmp_path / "appsec-x.md").write_text("# r")
        return 0

    monkeypatch.setattr(workbench, "cli_main", fake_main)
    workbench.run_gate("/repo", sets=["owasp_top10_2025", "cheatsheet:Secrets_Management"],
                       tools=["opengrep", "zap"], review=True, out=tmp_path)
    argv = seen["argv"]
    assert argv[0] == "/repo" and "--review" in argv
    assert argv[argv.index("--sets") + 1] == "owasp_top10_2025,cheatsheet:Secrets_Management"
    assert argv[argv.index("--tools") + 1] == "opengrep,zap"


def test_summary_counts_and_rows(tmp_path):
    report = workbench.run_gate(".", demo=True, out=tmp_path).report
    s = workbench.summary(report)
    assert s["fail"] == 11 and sum(s[k] for k in ("pass", "fail", "not_evidenced", "manual")) == 20
    rows = workbench.control_rows(report)
    assert rows[0]["status"] == "fail"  # failures first
    assert {"set", "id", "title", "status", "findings"} <= set(rows[0])


def test_list_reports_newest_first(tmp_path):
    for name in ("appsec-20260101T000000Z", "appsec-20260102T000000Z"):
        (tmp_path / f"{name}.json").write_text("{}")
    (tmp_path / "noise.json").write_text("{}")
    found = workbench.list_reports(tmp_path)
    assert [p.stem for p in found] == ["appsec-20260102T000000Z", "appsec-20260101T000000Z"]


def test_set_rows_cover_builtin_and_cheatsheet_sets():
    ids = workbench.set_ids()
    assert "owasp_top10_2025" in ids and "cheatsheet:Secrets_Management" in ids
    rows = workbench.set_rows("cheatsheet:Secrets_Management")
    assert rows and rows[0]["mode"] == "manual" and rows[0]["ref"].startswith("https://")


def test_streamlit_app_renders_without_errors():
    pytest.importorskip("streamlit")
    from streamlit.testing.v1 import AppTest

    at = AppTest.from_file(str(ROOT / "ui" / "app.py"), default_timeout=120)
    at.run()
    assert not at.exception
    assert any("appsec-gate" in t.value for t in at.title)


def test_streamlit_run_button_shows_the_demo_verdict(tmp_path, monkeypatch):
    pytest.importorskip("streamlit")
    from streamlit.testing.v1 import AppTest

    monkeypatch.chdir(tmp_path)  # runs/ui is written here, not in the repo
    at = AppTest.from_file(str(ROOT / "ui" / "app.py"), default_timeout=180)
    at.run()
    at.button[0].click().run()
    assert not at.exception
    assert any("FAIL" in h.value for h in at.subheader)
    fail_metric = next(m for m in at.metric if "fail" in m.label and "not" not in m.label)
    assert fail_metric.value == "11"
