"""The /assurance-review skill: well-formed, and wired to the two skills it runs."""

import re
from pathlib import Path

import yaml

SKILLS = Path(__file__).resolve().parents[1] / ".claude" / "skills"
SKILL = SKILLS / "assurance-review" / "SKILL.md"


def _split():
    text = SKILL.read_text(encoding="utf-8")
    _, front, body = text.split("---", 2)
    return yaml.safe_load(front), body


def test_frontmatter_matches_the_other_skills():
    front, _ = _split()
    assert front["name"] == "assurance-review"
    assert front["trigger"] == "/assurance-review"
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}\.\d+", str(front["version"]))
    assert "Use when" in front["description"]


def test_points_at_the_two_reviews_it_runs():
    _, body = _split()
    for name in ("sec-review", "compliance-review"):
        assert f"../{name}/SKILL.md" in body
        assert (SKILLS / name / "SKILL.md").is_file()


def test_decision_example_has_every_required_field():
    _, body = _split()
    block = body.split("```yaml", 1)[1].split("```", 1)[0]
    entry = yaml.safe_load(block)["decisions"][0]
    assert {"control", "decision", "reason", "owner", "date", "expires"} <= set(entry)
    assert entry["decision"] in {"accept", "override"}


def test_verdicts_and_disclaimer():
    _, body = _split()
    assert "NO-GO" in body and "GO" in body
    assert "Not legal advice" in body
    assert ".security/decisions.yaml" in body
