"""Both skills that run the gate must find it from another repo, and say why when they cannot."""

import os
import subprocess
from pathlib import Path

SKILLS = Path(__file__).resolve().parents[1] / ".claude" / "skills"
LOOKUP = 'G=$(command -v appsec-gate || echo "${APPSEC_GATE:-}")'


def _block(name: str) -> str:
    text = (SKILLS / name / "SKILL.md").read_text(encoding="utf-8")
    line = next(ln for ln in text.splitlines() if ln.startswith(LOOKUP))
    return line


def test_both_skills_share_the_lookup_and_explain_a_miss():
    for name in ("sec-review", "compliance-review"):
        text = (SKILLS / name / "SKILL.md").read_text(encoding="utf-8")
        assert LOOKUP in text, name
        assert "uv tool install --editable" in text, name


def test_lookup_finds_the_gate_from_a_foreign_cwd_via_env(tmp_path):
    gate = tmp_path / "bin" / "appsec-gate"
    gate.parent.mkdir()
    gate.write_text("#!/bin/sh\necho ok\n")
    gate.chmod(0o755)
    env = {"PATH": "/usr/bin:/bin", "APPSEC_GATE": str(gate), "HOME": os.environ.get("HOME", "")}
    out = subprocess.run(["bash", "-c", _block("sec-review")], cwd=tmp_path, env=env,
                         capture_output=True, text=True).stdout
    assert f"gate: {gate}" in out


def test_lookup_says_where_it_looked_when_missing(tmp_path):
    env = {"PATH": "/usr/bin:/bin", "HOME": os.environ.get("HOME", "")}
    out = subprocess.run(["bash", "-c", _block("compliance-review")], cwd=tmp_path, env=env,
                         capture_output=True, text=True).stdout
    assert "gate: not found (not on PATH, APPSEC_GATE unset" in out
