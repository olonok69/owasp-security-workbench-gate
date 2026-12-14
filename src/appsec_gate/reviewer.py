"""Advisory LLM reviewer (``appsec-gate --review``): off unless asked for.

It sends the target's source (capped, without ``.env*``, config-excluded paths or files a secrets
scanner flagged) and the controls the scanners could not verify (``manual`` / ``not_evidenced``) to
a model, and adds the notes it returns to the report. It never changes a status: a note is advice
to read, not evidence, so nothing it says can turn a control into ``pass`` (or ``fail``).

Provider wiring mirrors safety-trust-engine (``providers.py``): ``MODEL_PROVIDER`` is ``openai``,
``azure`` / ``foundry`` (an OpenAI client on ``<AZURE_OPENAI_ENDPOINT>/openai/v1``) or ``anthropic``.
Keys come from the environment, or from this repo's ``.env`` (gitignored); never from the target's.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from collections.abc import Callable, Iterable
from pathlib import Path

from .evaluate import GateReport, _excluded
from .models import SEVERITIES, Finding

ENV_FILE = Path(__file__).resolve().parents[2] / ".env"
SOURCE_SUFFIXES = {".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".go", ".rb", ".php", ".cs",
                   ".kt", ".rs", ".scala", ".sh", ".yaml", ".yml", ".toml", ".json", ".tf"}
ALWAYS_SKIP = ("**/.git/", "**/.venv/", "**/venv/", "**/node_modules/", "runs/")
MAX_CHARS = 60_000
MAX_CONTROLS = 40
MAX_OUTPUT_TOKENS = 4096

Llm = Callable[[str, str], str]

SYSTEM = """You are an application-security reviewer assisting an automated gate.
You get source files (with line numbers) and a list of controls that the scanners could not verify.
Report only concrete weaknesses you can see in the code, each tied to one listed control id, with the
file and line. Do not report a control as met or compliant: you never pass a control, and no note
means nothing. Do not repeat secret values. Answer with JSON only:
{"notes": [{"control": "<id>", "file": "<path>", "line": <int>,
 "severity": "critical|high|medium|low|info", "issue": "<one sentence>", "fix": "<one sentence>"}]}"""


def load_env(path: Path | None = None) -> None:
    """KEY=VALUE lines from ``path`` (default: ENV_FILE) into os.environ; set variables are kept."""
    path = path or ENV_FILE  # looked up at call time, so tests can point it elsewhere
    if not path.is_file():
        return
    values: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.removeprefix("export ").partition("=")
        values[key.strip()] = value.strip().strip("'\"")  # last line wins, as in python-dotenv
    for key, value in values.items():
        os.environ.setdefault(key, value)


def provider_from_env() -> tuple[str, str]:
    """(provider, model) from MODEL_PROVIDER and the provider's model variable."""
    provider = (os.getenv("MODEL_PROVIDER") or "").strip().lower()
    if provider in ("azure", "foundry"):
        # the deployment belongs to the endpoint/key pair in use (see azure_endpoint_and_key)
        if os.getenv("AZURE_OPENAI_ENDPOINT") and os.getenv("AZURE_OPENAI_API_KEY"):
            model = os.getenv("AZURE_OPENAI_CHAT_MODEL")
        else:
            model = (os.getenv("FOUNDRY_MODEL_DEPLOYMENT_NAME") or os.getenv("AZURE_DEPLOYMENT_NAME")
                     or os.getenv("AZURE_OPENAI_CHAT_MODEL"))
        provider = "azure"
    elif provider == "openai":
        model = os.getenv("OPENAI_CHAT_MODEL") or os.getenv("OPENAI_MODEL")
    elif provider == "anthropic":
        model = os.getenv("ANTHROPIC_CHAT_MODEL")
    else:
        raise ValueError("MODEL_PROVIDER must be openai, azure, foundry or anthropic "
                         f"(got {provider or 'nothing'})")
    if not model:
        raise ValueError(f"no model name set for provider {provider}")
    return provider, model


def azure_endpoint_and_key() -> tuple[str, str]:
    """An endpoint with the key that belongs to it: AZURE_OPENAI_* when both are set, else AZURE_*.

    Mixing them (one resource's endpoint, another's key) fails, and a stale endpoint variable
    left beside a working pair is common.
    """
    for ep, key in (("AZURE_OPENAI_ENDPOINT", "AZURE_OPENAI_API_KEY"), ("AZURE_ENDPOINT", "AZURE_API_KEY")):
        if os.getenv(ep) and os.getenv(key):
            return os.environ[ep].rstrip("/"), os.environ[key]
    raise ValueError("set AZURE_OPENAI_ENDPOINT + AZURE_OPENAI_API_KEY or AZURE_ENDPOINT + AZURE_API_KEY")


def make_llm(provider: str, model: str) -> Llm:
    """A (system, user) -> text function for the provider. SDKs are imported lazily."""
    if provider in ("openai", "azure"):
        from openai import OpenAI

        if provider == "azure":
            base, key = azure_endpoint_and_key()
            client = OpenAI(base_url=base + "/openai/v1", api_key=key)
        else:
            client = OpenAI(api_key=os.getenv("OPENAI_API_KEY"),
                            base_url=os.getenv("OPENAI_BASE_URL") or None)

        def call(system: str, user: str) -> str:
            r = client.chat.completions.create(
                model=model, max_completion_tokens=MAX_OUTPUT_TOKENS,
                messages=[{"role": "system", "content": system}, {"role": "user", "content": user}])
            return r.choices[0].message.content or ""
        return call
    if provider == "anthropic":
        from anthropic import Anthropic

        client = Anthropic()

        def call(system: str, user: str) -> str:
            r = client.messages.create(model=model, max_tokens=MAX_OUTPUT_TOKENS, system=system,
                                       messages=[{"role": "user", "content": user}])
            return "".join(b.text for b in r.content if b.type == "text")
        return call
    raise ValueError(f"unknown provider {provider}")


def collect_code(root: Path, exclude: Iterable[str] = (), secret_findings: Iterable[Finding] = (),
                 max_chars: int = MAX_CHARS) -> list[tuple[str, str]]:
    """(relative path, text) of source files to send: no secrets, nothing excluded.

    In a git work tree only tracked files are candidates: ignored files are where local secrets
    live (e.g. the demo's planted credential), and untracked ones were never meant to be shared.
    """
    root = Path(root)
    patterns = [*ALWAYS_SKIP, *exclude]
    flagged = {_rel(f.file, root) for f in secret_findings}
    tracked = _git_tracked(root)
    candidates = ([root / r for r in tracked] if tracked is not None
                  else [p for p in root.rglob("*")])
    out, used = [], 0
    for p in sorted(candidates):
        if not p.is_file() or p.suffix not in SOURCE_SUFFIXES or p.name.startswith(".env"):
            continue
        rel = p.relative_to(root).as_posix()
        if rel in flagged or _excluded(rel, patterns):
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        if used + len(text) > max_chars:
            continue
        out.append((rel, text))
        used += len(text)
    return out


def _git_tracked(root: Path) -> list[str] | None:
    """Tracked paths under ``root`` (relative to it), or None when it is not in a git work tree."""
    try:
        r = subprocess.run(["git", "-C", str(root), "ls-files", "-z", "--", "."],
                           capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0:
        return None
    return [x for x in r.stdout.split("\0") if x]


def _rel(path: str, root: Path) -> str:
    p = Path(path)
    try:
        return (p if p.is_absolute() else Path.cwd() / p).resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.removeprefix("./")


def _prompt(controls, files) -> str:
    lines = ["Controls to review (not verified by the scanners):"]
    for c in controls:
        lines.append(f"- {c.id}: {c.title}. {c.label}")
        lines += [f"    * {item}" for item in c.checklist[:5]]
    lines.append("\nSource files:")
    for rel, text in files:
        numbered = "\n".join(f"{i:5} {ln}" for i, ln in enumerate(text.splitlines(), 1))
        lines.append(f"\n=== {rel} ===\n{numbered}")
    return "\n".join(lines)


def _parse(answer: str) -> list[dict] | None:
    m = re.search(r"\{.*\}", answer, re.S)
    if not m:
        return None
    try:
        notes = json.loads(m.group(0)).get("notes")
    except (json.JSONDecodeError, AttributeError):
        return None
    return notes if isinstance(notes, list) else None


def review(report: GateReport, root: Path, *, llm: Llm, provider: str, model: str,
           exclude: Iterable[str] = (), log: Callable[[str], None] = lambda _m: None) -> dict:
    """Ask the model about the unverified controls; return the advisory review for the report."""
    controls = [v.control for v in report.verdicts
                if v.status in ("not_evidenced", "manual")][:MAX_CONTROLS]
    secrets = [f for t in report.tools if t.name == "gitleaks" for f in t.findings]
    files = collect_code(root, exclude, secrets)
    result = {"provider": provider, "model": model, "files": [f for f, _ in files],
              "chars": sum(len(t) for _, t in files), "controls": [c.id for c in controls],
              "notes": [], "dropped": 0, "error": ""}
    if not controls or not files:
        result["error"] = "nothing to review (no unverified controls or no source files)"
        return result
    log(f"Review: sending {result['chars']} chars from {len(files)} files and "
        f"{len(controls)} controls to {provider}/{model}")
    notes = _parse(llm(SYSTEM, _prompt(controls, files)))
    if notes is None:
        result["error"] = "unparseable answer from the model"
        return result
    known_controls = {v.control.id for v in report.verdicts}
    known_files = set(result["files"])
    for n in notes:
        if not isinstance(n, dict) or n.get("control") not in known_controls \
                or n.get("file") not in known_files:
            result["dropped"] += 1
            continue
        sev = str(n.get("severity", "medium")).lower()
        line = n.get("line")
        result["notes"].append({
            "control": n["control"], "file": n["file"],
            "line": line if isinstance(line, int) else 0,
            "severity": sev if sev in SEVERITIES else "medium",
            "issue": str(n.get("issue", ""))[:500], "fix": str(n.get("fix", ""))[:500],
        })
    return result
