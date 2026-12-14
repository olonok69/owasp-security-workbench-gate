"""Command line: run the selected tools, evaluate the control sets, write the
evidence, exit 1 on a breach.

Examples
--------
    appsec-gate --demo                               # recorded scan of the demo app, no tools needed
    appsec-gate .                                     # scan the repo with security-compliance.yaml if present
    appsec-gate . --sets owasp_llm_2025 --tools opengrep
    appsec-gate . --report gitleaks=leaks.sarif       # ingest a report a tool already wrote
    appsec-gate . --fail-under high=0 medium=10
    appsec-gate . --write-baseline                    # accept today's findings, block only new ones
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

from . import catalog, config
from .adapters import ADAPTERS
from .evaluate import evaluate
from .models import ToolRun
from .report import write_json, write_markdown, write_sarif

DEMO_DIR = Path(__file__).parent / "demo"
DEMO_TARGET = "examples/vulnerable_app"
DEMO_REPORTS = {
    "opengrep": "opengrep.sarif",
    "noir": "noir.json",
    "gitleaks": "gitleaks.sarif",
    "osv": "osv.json",
}
CONFIG_NAME = "security-compliance.yaml"


def _csv(value: str | None) -> list[str]:
    return [v.strip() for v in (value or "").split(",") if v.strip()]


def _parse_reports(items: list[str]) -> dict[str, str]:
    out = {}
    for item in items:
        tool, _, path = item.partition("=")
        if not path:
            raise ValueError(f"--report expects TOOL=PATH, got {item!r}")
        out[tool.strip()] = path.strip()
    return out


def _load_baseline(path: Path | None) -> set[str]:
    if path and path.is_file():
        return set(json.loads(path.read_text(encoding="utf-8")).get("findings", []))
    return set()


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="appsec-gate", description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", nargs="?", default=".", help="directory to scan (default: .)")
    ap.add_argument("--config", type=Path, default=None,
                    help=f"config file (default: <target>/{CONFIG_NAME} if it exists)")
    ap.add_argument("--sets", default=None, help="comma list of control sets (overrides config)")
    ap.add_argument("--tools", default=None, help="comma list of tools to run (overrides config)")
    ap.add_argument("--report", nargs="*", default=[], metavar="TOOL=PATH",
                    help="ingest an existing report instead of running the tool")
    ap.add_argument("--fail-under", nargs="*", default=[], metavar="SEVERITY=N",
                    help="max findings per control for a severity, e.g. high=0 medium=10")
    ap.add_argument("--catalog-dir", action="append", type=Path, default=[],
                    help="extra directory of control-set YAML files")
    ap.add_argument("--out", type=Path, default=Path("runs"), help="artifact directory")
    ap.add_argument("--lenient", action="store_true",
                    help="not_evidenced controls do not fail the run")
    ap.add_argument("--write-baseline", action="store_true",
                    help="write current findings to the baseline file and exit 0")
    ap.add_argument("--demo", action="store_true",
                    help="evaluate recorded tool output for examples/vulnerable_app (no tools needed)")
    ap.add_argument("--list-sets", action="store_true", help="list available control sets")
    ap.add_argument("--review", action="store_true",
                    help="advisory LLM review of unverified controls; sends source to MODEL_PROVIDER")
    return ap


def _review(report, root: Path, exclude) -> dict:
    """Run the advisory reviewer; any failure is reported, never fatal to the gate."""
    from . import reviewer

    try:
        reviewer.load_env()
        provider, model = reviewer.provider_from_env()
        llm = reviewer.make_llm(provider, model)
        result = reviewer.review(report, root, llm=llm, provider=provider, model=model,
                                 exclude=exclude, log=print)
    except Exception as exc:  # noqa: BLE001 (no provider, missing SDK, API error)
        result = {"notes": [], "error": f"{type(exc).__name__}: {exc}"}
    if result.get("error"):
        print(f"Review: not run ({result['error']})")
    else:
        print(f"Review: {len(result['notes'])} advisory notes ({result['dropped']} dropped)")
    return result


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    target = Path(args.target)

    if args.list_sets:
        for set_id, path in sorted(catalog.discover(args.catalog_dir).items()):
            cs = catalog.load_set(path)
            print(f"{set_id:22} {len(cs.controls):3} controls  {cs.framework}")
        return 0

    cfg_path = args.config
    # --demo judges the bundled demo app, so it ignores the scanned repo's own config.
    if cfg_path is None and not args.demo and (target / CONFIG_NAME).is_file():
        cfg_path = target / CONFIG_NAME
    cfg = config.load(cfg_path)

    try:
        if args.sets:
            cfg.sets = _csv(args.sets)
        if args.tools:
            cfg.tools = {t: cfg.tools.get(t, {}) for t in _csv(args.tools)}
        cfg.tolerances = config.parse_tolerances(args.fail_under, cfg.tolerances)
        reports = _parse_reports(args.report)
        sets = catalog.load_sets(cfg.sets, [*cfg.catalog_dirs, *args.catalog_dir])
    except ValueError as exc:
        ap.error(str(exc))
    if args.lenient:
        cfg.strict = False

    if args.demo:
        target_label = DEMO_TARGET
        reports = {t: str(DEMO_DIR / f) for t, f in DEMO_REPORTS.items() if t in cfg.tools}
    else:
        target_label = str(target)

    unknown = [t for t in cfg.tools if t not in ADAPTERS]
    if unknown:
        ap.error(f"unknown tool(s): {unknown}; available: {sorted(ADAPTERS)}")

    print(f"Target: {target_label}  sets={cfg.sets}  tools={list(cfg.tools)}"
          f"{'  (demo)' if args.demo else ''}\n")
    runs: list[ToolRun] = []
    for name, opts in cfg.tools.items():
        opts = dict(opts)
        if name in reports:
            opts["report"] = reports[name]
        start = time.monotonic()
        result = ADAPTERS[name](target, opts)
        result.elapsed_s = round(time.monotonic() - start, 1)
        status = (f"ran ({result.elapsed_s} s)" if result.ran
                  else f"SKIPPED ({result.error}, {result.elapsed_s} s)")
        print(f"  [{name:9}] {status}: {len(result.findings)} findings")
        runs.append(result)

    if args.write_baseline:
        keys = sorted({f.key for r in runs if r.ran for f in r.findings})
        path = cfg.baseline or target / ".security" / "baseline.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"findings": keys}, indent=2), encoding="utf-8")
        print(f"\nBaseline: {len(keys)} findings written to {path}")
        return 0

    report = evaluate(target_label, sets, runs, cfg.tolerances, exclude=cfg.exclude,
                      root=None if args.demo else target,
                      baseline_keys=_load_baseline(cfg.baseline), strict=cfg.strict,
                      demo=args.demo)
    if args.review:
        report.review = _review(report, Path(target_label), cfg.exclude)
    args.out.mkdir(parents=True, exist_ok=True)
    base = args.out / report.run_id
    write_json(report, base.with_suffix(".json"))
    write_markdown(report, base.with_suffix(".md"))
    write_sarif(report, base.with_suffix(".sarif"))

    print("\nControls:")
    quiet = 0  # manual controls with nothing found: listed in the report, not on the console
    for v in report.verdicts:
        if v.status == "manual" and not v.findings:
            quiet += 1
            continue
        counts = ", ".join(f"{n} {s}" for s, n in v.counts.items()) or "-"
        print(f"  [{v.status:13}] {v.control.ref:12} {v.control.title[:40]:40} {counts}")
    if quiet:
        print(f"  ... {quiet} manual controls with no findings (checklist in the report)")
    by = {s: sum(1 for v in report.verdicts if v.status == s) for s in
          ("pass", "fail", "not_evidenced", "manual")}
    print(f"\n{len(report.verdicts)} controls: " + ", ".join(f"{n} {s}" for s, n in by.items()))
    if report.excluded:
        print("Excluded by config (not judged): "
              + ", ".join(f"{t} {n}" for t, n in sorted(report.excluded.items())))
    print(f"Artifacts: {base}.json / .md / .sarif")
    print(f"Overall: {'PASS' if report.overall_pass else 'FAIL'}")
    return 0 if report.overall_pass else 1


if __name__ == "__main__":
    raise SystemExit(main())
