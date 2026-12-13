"""Small helpers shared by adapters: locate a binary and run it safely."""

from __future__ import annotations

import os
import shutil
import subprocess
from collections.abc import Sequence


class ToolUnavailable(RuntimeError):
    pass


def find_binary(name: str, options: dict) -> str:
    """Binary from ``options['bin']``, ``$APPSEC_<NAME>_BIN`` or PATH."""
    candidate = options.get("bin") or os.environ.get(f"APPSEC_{name.upper().replace('-', '_')}_BIN")
    path = shutil.which(candidate or name)
    if not path:
        raise ToolUnavailable(f"{candidate or name} not found on PATH")
    return path


def run_tool(argv: Sequence[str], timeout: int = 900, ok_codes: Sequence[int] = (0,)) -> str:
    """Run a scanner (argument list, never a shell) and return stdout."""
    proc = subprocess.run(list(argv), capture_output=True, text=True, timeout=timeout)
    if proc.returncode not in ok_codes:
        tail = (proc.stderr or proc.stdout).strip().splitlines()[-3:]
        raise RuntimeError(f"{argv[0]} exited {proc.returncode}: {' | '.join(tail)}")
    return proc.stdout


def tool_version(argv: Sequence[str]) -> str:
    try:
        out = subprocess.run(list(argv), capture_output=True, text=True, timeout=60)
        return (out.stdout or out.stderr).strip().splitlines()[0] if (out.stdout or out.stderr) else ""
    except Exception:
        return ""
