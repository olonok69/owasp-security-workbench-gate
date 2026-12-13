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
