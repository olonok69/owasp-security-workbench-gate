"""Generate control sets from OWASP Cheat Sheets: one set per sheet, id ``cheatsheet:<Name>``.

    uv run python scripts/build_cheatsheet_sets.py                 # the default sheets, latest commit
    uv run python scripts/build_cheatsheet_sets.py Name ... [--sha SHA] [--src DIR]

Source: the sheets' Markdown in github.com/OWASP/CheatSheetSeries (``cheatsheets/<Name>_Cheat_Sheet.md``),
pinned to one commit, recorded in each file. ``--src DIR`` reads ``<Name>_Cheat_Sheet.md`` files from DIR
instead (offline). No API key.

Each ``###`` subsection (or a ``##`` section without subsections) becomes one ``manual`` control:
its first paragraph is the label, its bullet points the checklist (or its ``####`` headings, else
the label). Introduction, references and similar sections are skipped. Cheat sheet controls never
pass on a clean scan; they are a checklist and the context a reviewer reads (the control's ``ref``
links the section). Sheet content: OWASP Cheat Sheet Series, CC BY-SA 4.0.
"""

from __future__ import annotations

import argparse
import json
import re
import urllib.request
from datetime import date
from pathlib import Path

import yaml

REPO = "OWASP/CheatSheetSeries"
OUT = Path(__file__).resolve().parent.parent / "src" / "appsec_gate" / "sets" / "cheatsheets"
HTML = "https://cheatsheetseries.owasp.org/cheatsheets/{name}_Cheat_Sheet.html"

# Every sheet a built-in control links in `cheatsheets:`, plus the LLM sheet (no LLM control links one).
DEFAULT_SHEETS = (
    "Authentication", "Authorization", "Cryptographic_Storage", "Deserialization", "Error_Handling",
    "Infrastructure_as_Code_Security", "Input_Validation",
    "Insecure_Direct_Object_Reference_Prevention", "LLM_Prompt_Injection_Prevention", "Logging",
    "Logging_Vocabulary", "OS_Command_Injection_Defense", "SQL_Injection_Prevention",
    "Secrets_Management", "Secure_Product_Design", "Server_Side_Request_Forgery_Prevention",
    "Session_Management", "Software_Supply_Chain_Security", "Threat_Modeling",
    "Transport_Layer_Security", "Vulnerable_Dependency_Management", "XML_External_Entity_Prevention",
)
SKIP = {"introduction", "references", "related articles", "related cheat sheets", "tools",
        "resources", "further reading", "external references", "authors and primary editors",
        "contributors", "sources", "table of contents", "context", "objective", "purpose",
        "scope", "background", "glossary", "terminology", "citations", "credits"}
MAX_ITEMS = 15
MAX_LEN = 240

_BULLET = re.compile(r"^\s{0,3}(?:[-*+]|\d+\.)\s+(.*)")
_NUMBER = re.compile(r"^\d+(?:\.\d+)*\.?\s+")


def _clean(text: str) -> str:
    text = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", text)      # links and images -> their text
    text = re.sub(r"(\*\*|__)(.+?)\1", r"\2", text)               # bold
    text = re.sub(r"(?<![\w*])\*(?!\s)(.+?)(?<!\s)\*(?!\w)", r"\1", text)  # italics
    text = re.sub(r"<[^>]+>", "", text)                           # inline html
    text = " ".join(text.split())
    return text if len(text) <= MAX_LEN else text[: MAX_LEN - 1].rstrip() + "…"


def _anchor(heading: str) -> str:
    """The section anchor as the cheat sheet site (MkDocs toc) builds it."""
    slug = re.sub(r"[^\w\s-]", "", heading.lower())
    return re.sub(r"[\s]+", "-", slug.strip())


def _units(md: str) -> list[tuple[str, list[str]]]:
    """(heading, body lines) per control unit, fenced code removed.

    A ``##`` section with ``###`` subsections yields one unit per subsection (the finer
    recommendation); a ``##`` without subsections is one unit.
    """
    sections: list[tuple[str, list[str], list[tuple[str, list[str]]]]] = []
    fenced = False
    for line in md.splitlines():
        s = line.strip()
        if s.startswith("```") and not (len(s) > 6 and s.endswith("```")):  # not a one-line span
            fenced = not fenced
            continue
        if fenced:
            continue
        if line.startswith("## "):
            sections.append((line[3:].strip(), [], []))
        elif line.startswith("### ") and sections:
            sections[-1][2].append((line[4:].strip(), []))
        elif sections:
            (sections[-1][2][-1][1] if sections[-1][2] else sections[-1][1]).append(line)
    units: list[tuple[str, list[str]]] = []
    for heading, body, subs in sections:
        units.extend(subs if subs else [(heading, body)])
    return units


def _control(index: int, name: str, heading: str, body: list[str]) -> dict | None:
    title = _clean(_NUMBER.sub("", heading))
    if title.lower().rstrip(":") in SKIP:
        return None
    bullets = [_clean(m.group(1)) for ln in body if (m := _BULLET.match(ln))]
    subheads = [_clean(_NUMBER.sub("", ln.lstrip("#").strip())) for ln in body if ln.startswith("####")]
    para = next((ln for ln in body if ln.strip() and not ln.startswith(("#", "|", ">"))
                 and not _BULLET.match(ln)), "")
    label = _clean(para) or title
    checklist = [x for x in bullets if x][:MAX_ITEMS] or subheads[:MAX_ITEMS] or [label]
    return {
        "id": f"CS-{index:02d}",
        "ref": f"{HTML.format(name=name)}#{_anchor(heading)}",
        "title": title,
        "label": label,
        "mode": "manual",
        "checklist": checklist,
    }


def build(name: str, md: str, sha: str, retrieved: str) -> dict:
    controls = []
    for heading, body in _units(md):
        c = _control(len(controls) + 1, name, heading, body)
        if c:
            controls.append(c)
    return {
        "set": f"cheatsheet:{name}",
        "framework": f"OWASP Cheat Sheet: {name.replace('_', ' ')}",
        "version": sha[:12],
        "source": f"https://github.com/{REPO}/blob/{sha}/cheatsheets/{name}_Cheat_Sheet.md",
        "retrieved": retrieved,
        "binding": "guidance",
        "controls": controls,
    }


def _get(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=60) as resp:  # noqa: S310 (fixed https URLs)
        return resp.read()


def latest_sha() -> str:
    return json.loads(_get(f"https://api.github.com/repos/{REPO}/commits/master"))["sha"]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("names", nargs="*", help="sheet names, e.g. Secrets_Management (default: all built-in)")
    ap.add_argument("--sha", help="CheatSheetSeries commit (default: latest on master)")
    ap.add_argument("--src", type=Path, help="read <Name>_Cheat_Sheet.md files from this directory")
    ap.add_argument("--out", type=Path, default=OUT)
    args = ap.parse_args(argv)
    sha = args.sha or ("local" if args.src else latest_sha())
    today = str(date.today())
    args.out.mkdir(parents=True, exist_ok=True)
    for name in args.names or DEFAULT_SHEETS:
        fname = f"{name}_Cheat_Sheet.md"
        md = ((args.src / fname).read_bytes() if args.src else
              _get(f"https://raw.githubusercontent.com/{REPO}/{sha}/cheatsheets/{fname}"))
        data = build(name, md.decode("utf-8"), sha, today)
        header = (f"# Generated by scripts/build_cheatsheet_sets.py on {today} -- do not edit by hand.\n"
                  f"# Source: OWASP Cheat Sheet Series ({REPO} commit {sha[:12]}), CC BY-SA 4.0.\n"
                  "# One manual control per subsection; checklist = its bullets.\n")
        path = args.out / f"{name}.yaml"
        path.write_text(header + yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=100),
                        encoding="utf-8")
        print(f"{path.name}: {len(data['controls'])} controls")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
