"""OWASP ZAP: a passive DAST baseline of a running instance of the target, in Docker.

Off unless configured: it needs ``url``, a running copy of the app (never production). It runs
``zap-baseline.py`` (spider + passive rules, no attacks). With ``openapi_from_noir: true`` it first
asks Noir for an OpenAPI 3 description of the routes it found in the code (``-f oas3``, base URL
``url``) and runs ``zap-api-scan.py -S`` (safe mode: the same passive baseline, seeded with every
route instead of only what the spider reaches). An active scan is never run.

Options: ``url`` (required), ``openapi_from_noir``, ``openapi`` (an existing spec), ``image``,
``docker_args`` (default ``["--network", "host"]``: a local app on 127.0.0.1 is reachable on Linux; with
Docker Desktop (Windows / WSL, macOS) use ``url: http://host.docker.internal:<port>`` and
``docker_args: ["--add-host=host.docker.internal:host-gateway"]``; ``url`` is as the container sees it),
``minutes`` (spider time, default 1), ``timeout``, ``report`` (ingest an existing ``-J`` JSON report).
One finding per alert, at the first affected URL; CWE from the alert, severity from ZAP's risk.
"""

from __future__ import annotations

import html
import json
import re
import shutil
import tempfile
from pathlib import Path

from ..models import Finding, ToolRun
from ._exec import ToolUnavailable, find_binary, run_tool

NAME = "zap"
IMAGE = "ghcr.io/zaproxy/zaproxy:stable"
RISK = {"3": "high", "2": "medium", "1": "low", "0": "info"}
OK_CODES = (0, 1, 2)  # 1 = FAIL rules hit, 2 = warnings; the report is written either way


def _text(value: str) -> str:
    return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", value or "")).split())


def parse(doc: dict) -> list[Finding]:
    out: list[Finding] = []
    for site in doc.get("site", []):
        for a in site.get("alerts", []):
            instances = a.get("instances") or []
            cwe = str(a.get("cweid") or "")
            first = instances[0].get("uri", "") if instances else ""
            out.append(Finding(
                tool=NAME,
                rule_id=f"zap-{a.get('pluginid', '')}",
                title=a.get("alert") or a.get("name", ""),
                severity=RISK.get(str(a.get("riskcode")), "info"),
                file=first or site.get("@name", ""),
                line=0,
                cwes=(f"CWE-{cwe}",) if cwe.isdigit() and cwe != "0" else (),
                tags=("dast",),
                message=f"{len(instances)} instance(s). {_text(a.get('solution', ''))}".strip(),
            ))
    return out


def _noir_openapi(target: Path, url: str, dest: Path, options: dict) -> None:
    noir = find_binary("noir", options.get("noir", {}))
    run_tool([noir, "scan", str(target), "-f", "oas3", "-u", url, "-o", str(dest)],
             timeout=int(options.get("timeout", 900)))


def run(target: Path, options: dict) -> ToolRun:
    report = options.get("report")
    if report:
        return ToolRun(name=NAME, ran=True, findings=parse(json.loads(Path(report).read_text("utf-8"))))
    url = options.get("url")
    if not url:
        return ToolRun(name=NAME, ran=False,
                       error="no url: set tools.zap.url to a running (non-production) instance")
    try:
        docker = find_binary("docker", options)
    except ToolUnavailable as exc:
        return ToolRun(name=NAME, ran=False, error=str(exc))
    image = options.get("image", IMAGE)
    with tempfile.TemporaryDirectory() as tmp:
        wrk = Path(tmp)
        wrk.chmod(0o777)  # the image runs as user `zap`
        try:
            spec = None
            if options.get("openapi"):
                spec = wrk / "openapi.json"
                shutil.copyfile(options["openapi"], spec)
            elif options.get("openapi_from_noir"):
                spec = wrk / "openapi.json"
                _noir_openapi(target, url, spec, options)
            if spec is not None:
                script = ["zap-api-scan.py", "-t", f"/zap/wrk/{spec.name}", "-f", "openapi", "-S"]
            else:
                script = ["zap-baseline.py", "-t", url, "-m", str(options.get("minutes", 1))]
            argv = [docker, "run", "--rm", *options.get("docker_args", ["--network", "host"]),
                    "-v", f"{wrk}:/zap/wrk:rw", image, *script, "-I", "-J", "zap.json"]
            run_tool(argv, timeout=int(options.get("timeout", 900)), ok_codes=OK_CODES)
            doc = json.loads((wrk / "zap.json").read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            return ToolRun(name=NAME, ran=False, error=str(exc))
    return ToolRun(name=NAME, ran=True, findings=parse(doc), version=doc.get("@version", image))
