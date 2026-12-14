"""LLM reviewer: opt-in, advisory. It adds notes to the report and never changes a status."""

import json

import pytest

from appsec_gate import catalog, reviewer
from appsec_gate.cli import main
from appsec_gate.config import DEFAULT_TOLERANCES
from appsec_gate.evaluate import evaluate
from appsec_gate.models import Finding, ToolRun
from appsec_gate.report import to_dict


class FakeLLM:
    """Stands in for a provider client: records the prompt, returns a canned answer."""

    def __init__(self, answer: str):
        self.answer, self.prompts = answer, []

    def __call__(self, system: str, user: str) -> str:
        self.prompts.append((system, user))
        return self.answer


def _tree(tmp_path):
    (tmp_path / "app.py").write_text("def handler(event):\n    return eval(event['q'])\n")
    (tmp_path / "creds.py").write_text("TOKEN = 'x'\n")
    (tmp_path / ".env").write_text("ENV_MARKER=should-never-be-sent\n")
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "client.py").write_text("CLIENT = 'never sent'\n")
    return tmp_path


def test_collect_code_skips_env_excluded_and_secret_files(tmp_path):
    root = _tree(tmp_path)
    secret = Finding("gitleaks", "generic-api-key", "", "high", str(root / "creds.py"), 1, (), ())
    files = reviewer.collect_code(root, exclude=["data/"], secret_findings=[secret])
    assert [f for f, _ in files] == ["app.py"]


def test_collect_code_caps_the_characters_sent(tmp_path):
    for i in range(5):
        (tmp_path / f"m{i}.py").write_text("x = 1\n" * 100)
    files = reviewer.collect_code(tmp_path, max_chars=1000)
    assert sum(len(t) for _, t in files) <= 1000


def test_provider_from_env_mirrors_safety_trust_engine(monkeypatch):
    for k in ("MODEL_PROVIDER", "AZURE_OPENAI_CHAT_MODEL", "FOUNDRY_MODEL_DEPLOYMENT_NAME",
              "AZURE_DEPLOYMENT_NAME", "OPENAI_CHAT_MODEL", "ANTHROPIC_CHAT_MODEL"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("MODEL_PROVIDER", "foundry")
    monkeypatch.setenv("FOUNDRY_MODEL_DEPLOYMENT_NAME", "dep-1")
    assert reviewer.provider_from_env() == ("azure", "dep-1")
    monkeypatch.setenv("MODEL_PROVIDER", "anthropic")
    monkeypatch.setenv("ANTHROPIC_CHAT_MODEL", "claude-x")
    assert reviewer.provider_from_env() == ("anthropic", "claude-x")
    monkeypatch.setenv("MODEL_PROVIDER", "nope")
    with pytest.raises(ValueError):
        reviewer.provider_from_env()


def _report(tmp_path):
    sets = catalog.load_sets(["owasp_llm_2025"])
    runs = [ToolRun("opengrep", True)]  # gitleaks/osv did not run: some controls not_evidenced
    return evaluate(str(tmp_path), sets, runs, DEFAULT_TOLERANCES, strict=False)


def test_review_keeps_valid_notes_and_drops_invented_ones(tmp_path):
    root = _tree(tmp_path)
    report = _report(root)
    before = {v.control.id: v.status for v in report.verdicts}
    answer = json.dumps({"notes": [
        {"control": "LLM05", "file": "app.py", "line": 2, "severity": "high",
         "issue": "model output reaches eval", "fix": "parse with a schema"},
        {"control": "LLM99", "file": "app.py", "line": 1, "severity": "low", "issue": "x", "fix": "y"},
        {"control": "LLM05", "file": "ghost.py", "line": 1, "severity": "low", "issue": "x", "fix": "y"},
    ]})
    llm = FakeLLM("Here you go:\n```json\n" + answer + "\n```")
    review = reviewer.review(report, root, llm=llm, provider="azure", model="dep-1", exclude=["data/"])
    assert [(n["control"], n["file"]) for n in review["notes"]] == [("LLM05", "app.py")]
    assert review["dropped"] == 2 and review["files"] == ["app.py", "creds.py"]
    system, user = llm.prompts[0]
    assert "never" in system.lower() and "should-never-be-sent" not in user
    # only controls the scanners could not verify are asked about
    asked = {v.control.id for v in report.verdicts if v.status in ("manual", "not_evidenced")}
    assert all(cid in user for cid in asked)
    report.review = review
    assert {v.control.id: v.status for v in report.verdicts} == before  # advisory: no status change
    assert to_dict(report)["review"]["notes"][0]["control"] == "LLM05"


def test_unparseable_answer_is_reported_not_guessed(tmp_path):
    review = reviewer.review(_report(_tree(tmp_path)), tmp_path, llm=FakeLLM("sorry"),
                             provider="openai", model="m")
    assert review["notes"] == [] and "unparseable" in review["error"]


def test_cli_review_without_provider_says_so_and_still_gates(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("MODEL_PROVIDER", raising=False)
    monkeypatch.setattr(reviewer, "ENV_FILE", tmp_path / "missing.env")
    rc = main(["--demo", "--review", "--out", str(tmp_path)])
    assert rc == 1  # the demo still fails on its own findings
    out = capsys.readouterr().out
    assert "Review: not run" in out
    payload = json.loads(next(tmp_path.glob("*.json")).read_text())
    assert payload["review"]["error"]
    md = next(tmp_path.glob("*.md")).read_text()
    assert "## Reviewer (advisory)" in md


def test_in_a_git_tree_only_tracked_files_are_sent(tmp_path):
    import subprocess

    (tmp_path / ".gitignore").write_text("local_secrets.py\n")
    (tmp_path / "app.py").write_text("x = 1\n")
    (tmp_path / "local_secrets.py").write_text("PASSWORD = 'planted'\n")
    (tmp_path / "scratch.py").write_text("y = 2\n")  # untracked, not ignored: also not sent
    git = ["git", "-C", str(tmp_path), "-c", "user.email=t@t", "-c", "user.name=t"]
    subprocess.run([*git, "init", "-q"], check=True)
    subprocess.run([*git, "add", "app.py", ".gitignore"], check=True)
    assert [f for f, _ in reviewer.collect_code(tmp_path)] == ["app.py"]


def test_azure_endpoint_and_key_are_taken_as_a_pair(monkeypatch):
    for k in ("AZURE_OPENAI_ENDPOINT", "AZURE_OPENAI_API_KEY", "AZURE_ENDPOINT", "AZURE_API_KEY",
              "AZURE_OPENAI_CHAT_MODEL", "FOUNDRY_MODEL_DEPLOYMENT_NAME", "AZURE_DEPLOYMENT_NAME"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("AZURE_OPENAI_ENDPOINT", "https://old.openai.azure.com/")
    monkeypatch.setenv("AZURE_ENDPOINT", "https://new.services.ai.azure.com")
    monkeypatch.setenv("AZURE_API_KEY", "k2")
    # the openai.azure.com endpoint has no key of its own: use the pair that is complete
    assert reviewer.azure_endpoint_and_key() == ("https://new.services.ai.azure.com", "k2")
    monkeypatch.setenv("AZURE_OPENAI_CHAT_MODEL", "gpt-old")
    monkeypatch.setenv("FOUNDRY_MODEL_DEPLOYMENT_NAME", "gpt-new")
    monkeypatch.setenv("MODEL_PROVIDER", "foundry")
    assert reviewer.provider_from_env() == ("azure", "gpt-new")  # the deployment of the live pair
    monkeypatch.setenv("AZURE_OPENAI_API_KEY", "k1")
    assert reviewer.azure_endpoint_and_key() == ("https://old.openai.azure.com", "k1")
    assert reviewer.provider_from_env() == ("azure", "gpt-old")


def test_load_env_last_line_wins_but_real_env_comes_first(tmp_path, monkeypatch):
    env = tmp_path / ".env"
    env.write_text("A_X=1\nA_X=2\nB_X='q'\n")
    monkeypatch.delenv("A_X", raising=False)
    monkeypatch.setenv("B_X", "real")
    reviewer.load_env(env)
    import os
    assert os.environ["A_X"] == "2" and os.environ["B_X"] == "real"
