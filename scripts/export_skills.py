"""Copy the editor skills (/sec-review, /compliance-review, /assurance-review) to another repo.

    uv run python scripts/export_skills.py DEST [--format FMT] [--check]

DEST is the skills folder of the target, e.g. ``../ILS_2/document-parser-lambda/.cursor/skills``.
Each skill is copied with its ``references/``. FMT is ``claude`` (byte copy, default) or
one of ``cursor``, ``copilot``, ``codex``, ``openclaw``, ``pi``: each writes that tool's frontmatter
keys, notes the version in the body, and rewrites the skills' mentions of each other
(``/sec-review``) to the tool's invocation (``$sec-review`` for Codex and OpenClaw,
``/skill:sec-review`` for Pi).
``--check`` writes nothing and exits 1 if DEST differs from what an export would write
(drift check for the copies).
"""

from __future__ import annotations

import argparse
import re
import sys
import textwrap
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
SKILLS = ("sec-review", "compliance-review", "assurance-review")
SOURCE = ROOT / ".claude" / "skills"


# How each tool invokes a skill; the skills mention each other as /sec-review etc.
INVOKE = {"claude": "/", "cursor": "/", "copilot": "/", "codex": "$", "openclaw": "$", "pi": "/skill:"}
_SKILL_REF = re.compile(r"(?<![\w./-])/(" + "|".join(SKILLS) + r")\b")
OPENCLAW_META = '{"openclaw": {"requires": {"bins": ["git"]}}}'


def render_skill_md(text: str, fmt: str) -> str:
    """The SKILL.md as it should look in the target format."""
    if fmt == "claude":
        return text
    _, front, body = text.split("---", 2)
    meta = yaml.safe_load(front)
    prefix = INVOKE[fmt]

    def invoke(s: str) -> str:
        return _SKILL_REF.sub(lambda m: prefix + m.group(1), s)

    name, version = meta["name"], meta["version"]
    desc = "\n".join("  " + line for line in textwrap.wrap(invoke(meta["description"]), 96))
    head = f"name: {name}\n"
    if fmt in ("codex", "openclaw"):
        head += f"trigger: {prefix}{name}\nversion: {version}\n"
    head += f"description: >-\n{desc}\n"
    if fmt == "pi":
        head += f"version: {version}\n"
    if fmt == "openclaw":
        head += f"metadata: {OPENCLAW_META}\n"
    note = (f"\n> Version {version}, exported from owasp-security-workbench-gate. "
            f"Edit it there and re-export.\n")
    body = invoke(body).lstrip("\n")
    title, _, rest = body.partition("\n")
    return f"---\n{head}---\n\n{title}\n{note}{rest}"


def planned(fmt: str) -> dict[Path, bytes]:
    """Relative path -> bytes for every file an export writes."""
    out: dict[Path, bytes] = {}
    for name in SKILLS:
        src = SOURCE / name
        for f in sorted(p for p in src.rglob("*") if p.is_file()):
            rel = Path(name) / f.relative_to(src)
            data = f.read_bytes()
            if f.name == "SKILL.md":
                data = render_skill_md(data.decode("utf-8"), fmt).encode("utf-8")
            out[rel] = data
    return out


def drift(dest: Path, fmt: str) -> list[str]:
    """Files missing, different or extra under DEST's exported skill folders."""
    want = planned(fmt)
    problems = [f"{'missing' if not (dest / rel).is_file() else 'differs'}: {rel}"
                for rel, data in want.items()
                if not (dest / rel).is_file() or (dest / rel).read_bytes() != data]
    for name in SKILLS:
        for f in (dest / name).rglob("*") if (dest / name).is_dir() else ():
            if f.is_file() and f.relative_to(dest) not in want:
                problems.append(f"extra: {f.relative_to(dest)}")
    return problems


def export(dest: Path, fmt: str) -> int:
    n = 0
    for rel, data in planned(fmt).items():
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        n += 1
    return n


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("dest", type=Path)
    ap.add_argument("--format", choices=tuple(INVOKE), default="claude")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args(argv)
    if args.check:
        problems = drift(args.dest, args.format)
        for p in problems:
            print(p)
        print("in step" if not problems else f"{len(problems)} file(s) out of step: re-export")
        return 1 if problems else 0
    print(f"{export(args.dest, args.format)} files written to {args.dest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
