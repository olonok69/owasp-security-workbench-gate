from pathlib import Path

import pytest

from appsec_gate.adapters import gitleaks, noir, opengrep, osv

DEMO = Path(__file__).resolve().parents[1] / "src" / "appsec_gate" / "demo"


@pytest.fixture
def demo_runs():
    """Tool runs built from the recorded demo output, as the CLI's --demo does."""
    return [
        opengrep.run(Path("."), {"report": str(DEMO / "opengrep.sarif")}),
        noir.run(Path("."), {"report": str(DEMO / "noir.json")}),
        gitleaks.run(Path("."), {"report": str(DEMO / "gitleaks.sarif")}),
        osv.run(Path("."), {"report": str(DEMO / "osv.json")}),
    ]


@pytest.fixture(autouse=True)
def no_live_llm(monkeypatch, tmp_path_factory):
    """No test reads the real .env or reaches a model provider."""
    from appsec_gate import reviewer

    monkeypatch.setattr(reviewer, "ENV_FILE", tmp_path_factory.mktemp("env") / "none.env")

    def refuse(provider, model):
        raise RuntimeError("tests never call a live model")

    monkeypatch.setattr(reviewer, "make_llm", refuse)
