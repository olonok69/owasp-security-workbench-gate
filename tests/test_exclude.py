"""Exclude paths: anchored at the target root, `**/` for any depth, and never silent."""

import json
from pathlib import Path

from appsec_gate import catalog
from appsec_gate.config import DEFAULT_EXCLUDE, DEFAULT_TOLERANCES
from appsec_gate.evaluate import _excluded, evaluate
from appsec_gate.models import Finding, ToolRun
from appsec_gate.report import write_json, write_markdown


def _f(path, tool="opengrep"):
    return Finding(tool, "py-sql-string-concat", "SQL", "high", path, 3, ("CWE-89",), ())


def test_plain_pattern_is_anchored_at_the_root():
    assert _excluded("data/x.py", ["data/"])
    assert _excluded("data", ["data/"])
    assert not _excluded("src/app/data/db.py", ["data/"])
    assert not _excluded("metadata/x.py", ["data/"])


def test_double_star_matches_at_any_depth():
    assert _excluded("pkg/web/node_modules/a.js", ["**/node_modules/"])
    assert _excluded("node_modules/a.js", ["**/node_modules/"])
    assert not _excluded("src/node_modules_util.py", ["**/node_modules/"])


def test_nested_pattern_still_anchored():
    assert _excluded("tests/fixtures/x.json", ["tests/fixtures/"])
    assert not _excluded("src/tests/fixtures/x.json", ["tests/fixtures/"])


def test_defaults_keep_tool_dirs_anywhere_but_data_only_at_root():
    assert _excluded("lib/.venv/site.py", list(DEFAULT_EXCLUDE))
    assert _excluded("data/client.pdf", list(DEFAULT_EXCLUDE))
    assert not _excluded("src/app/data/db.py", list(DEFAULT_EXCLUDE))


def test_paths_are_made_relative_to_the_target(tmp_path):
    root = tmp_path / "repo"
    (root / "examples").mkdir(parents=True)
    absolute = str(root / "examples" / "app.py")
    assert _excluded(absolute, ["examples/"], root=root)
    assert _excluded("./examples/app.py", ["examples/"], root=root)
    assert not _excluded(str(root / "src" / "app.py"), ["examples/"], root=root)


def test_excluded_findings_are_counted_and_reported(tmp_path):
    runs = [ToolRun("opengrep", True, [_f("examples/a.py"), _f("src/data/b.py")])]
    r = evaluate("t", catalog.load_sets(["owasp_top10_2025"]), runs, DEFAULT_TOLERANCES,
                 exclude=["examples/", "data/"], strict=False)
    assert [f.file for f in r.findings] == ["src/data/b.py"]
    assert r.excluded == {"opengrep": 1}
    write_json(r, tmp_path / "r.json")
    write_markdown(r, tmp_path / "r.md")
    assert json.loads((tmp_path / "r.json").read_text())["excluded"] == {"opengrep": 1}
    assert "excluded" in Path(tmp_path / "r.md").read_text().lower()
