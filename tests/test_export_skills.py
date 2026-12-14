"""scripts/export_skills.py: copies the three skills and detects drift in the copies."""

import importlib.util
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("export_skills", ROOT / "scripts" / "export_skills.py")
ex = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ex)


def _front(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8").split("---", 2)[1])


def test_cursor_export_keeps_only_name_and_description(tmp_path):
    assert ex.main([str(tmp_path), "--format", "cursor"]) == 0
    for name in ex.SKILLS:
        md = tmp_path / name / "SKILL.md"
        assert set(_front(md)) == {"name", "description"}
        assert "exported from owasp-security-workbench-gate" in md.read_text(encoding="utf-8")
    assert (tmp_path / "compliance-review" / "references" / "packs" / "gdpr.yaml").is_file()
    assert (tmp_path / "sec-review" / "references" / "sets" / "owasp_top10_2025.yaml").is_file()


def test_claude_export_is_a_byte_copy(tmp_path):
    ex.main([str(tmp_path)])
    for name in ex.SKILLS:
        src = ROOT / ".claude" / "skills" / name / "SKILL.md"
        assert (tmp_path / name / "SKILL.md").read_bytes() == src.read_bytes()


def test_check_detects_drift(tmp_path):
    ex.main([str(tmp_path), "--format", "cursor"])
    assert ex.main([str(tmp_path), "--format", "cursor", "--check"]) == 0
    (tmp_path / "sec-review" / "SKILL.md").write_text("edited", encoding="utf-8")
    (tmp_path / "assurance-review" / "stray.md").write_text("x", encoding="utf-8")
    assert sorted(ex.drift(tmp_path, "cursor")) == [
        "differs: sec-review/SKILL.md", "extra: assurance-review/stray.md"]
    assert ex.main([str(tmp_path), "--format", "cursor", "--check"]) == 1


def test_demo_cursor_copy_is_in_step():
    """examples/skills/cursor is the copy installed in other repos; re-export it after a skill edit."""
    assert ex.drift(ROOT / "examples" / "skills" / "cursor", "cursor") == []


FLAVOURS = {
    # fmt: (frontmatter keys, how a skill is invoked)
    "codex": ({"name", "trigger", "version", "description"}, "$"),
    "openclaw": ({"name", "trigger", "version", "description", "metadata"}, "$"),
    "pi": ({"name", "description", "version"}, "/skill:"),
    "copilot": ({"name", "description"}, "/"),
}


def test_flavour_formats_use_each_tools_keys_and_invocation(tmp_path):
    for fmt, (keys, prefix) in FLAVOURS.items():
        out = tmp_path / fmt
        assert ex.main([str(out), "--format", fmt]) == 0
        md = out / "assurance-review" / "SKILL.md"
        front, text = _front(md), md.read_text(encoding="utf-8")
        assert set(front) == keys, fmt
        assert f"runs {prefix}sec-review and {prefix}compliance-review" in front["description"], fmt
        assert "`../sec-review/SKILL.md`" in text, fmt  # relative paths are not invocations
        if "trigger" in front:
            assert front["trigger"] == f"{prefix}assurance-review"
        if prefix != "/":
            assert " /sec-review" not in text and "`/sec-review" not in text, fmt
        assert (out / "compliance-review" / "references" / "packs" / "gdpr.yaml").is_file()
    assert _front(tmp_path / "openclaw" / "sec-review" / "SKILL.md")["metadata"] == {
        "openclaw": {"requires": {"bins": ["git"]}}}
