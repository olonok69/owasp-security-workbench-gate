---
name: sec-review
description: >-
  Read-only security review tied to OWASP / ASVS / CWE / agentic control sets. Use when asked for
  a security review or "is this safe to ship" on a repo, folder or diff, before a commit or PR, or
  when security-compliance.yaml is present.
---

# /sec-review

> Version 2026-12-14.2, exported from owasp-security-workbench-gate. Edit it there and re-export.

Security review focused by a control set (OWASP Top 10 2025, LLM Top 10 2025, Agentic Top 10
2026, ASVS 5.0 L1/L2, CWE Top 25). Every finding is tied to a control; every control gets a
status; what could not be verified is listed, never passed. The control sets are
`references/sets/*.yaml` (same files as the appsec-gate catalogue).

Advisory: it does not edit code. It proposes fixes; it writes a diff only when asked.

## 1. Scope

- Target: the path or diff the user names, else the repo root.
- Read `security-compliance.yaml` at the repo root, section `security`: `sets`, `tools`,
  `tolerances`, `exclude`. A set named by the user (`/sec-review --set owasp_llm_2025`)
  replaces `sets`. No config and no set named: use `owasp_top10_2025` + `owasp_llm_2025`.
- Default tolerances per control: critical 0, high 0, medium 5, low/info unlimited.
- Skip the config's `exclude` paths, except a path the user names as the target (theirs wins).
- Never open `data/`, `.env` or any `*secrets*` file, whatever the target. A secret is reported
  by `file:line` and rule, never by value.

## 2. Mode: check the tools first, always

Run this before reading any code, even when the user is in a hurry (it takes a second):

```bash
command -v opengrep noir gitleaks osv-scanner
G=$(command -v appsec-gate || echo "${APPSEC_GATE:-}"); if [ -n "$G" ] && [ -x "$G" ]; then echo "gate: $G"; elif uv run appsec-gate --help >/dev/null 2>&1; then echo "gate: uv run appsec-gate"; else echo "gate: not found (not on PATH, APPSEC_GATE unset or not executable, not inside the gate's uv project)"; fi
```

The gate is found on `PATH`, else at `$APPSEC_GATE` (the path to the binary), else by `uv run`, which
works only inside the gate's own repo. Run it as `$G` below (`uv run appsec-gate` in the last case).
If it is not found, put the `gate: not found (...)` text in the report's `Missing:` line, so the
reader sees a lookup failure rather than a missing tool, and suggest
`uv tool install --editable <path to owasp-security-workbench-gate>` (installs `appsec-gate` into
`~/.local/bin`) or setting `APPSEC_GATE`. Do not install it yourself.

| Found | Mode | Do |
| --- | --- | --- |
| The gate and at least one scanner | **Tool mode** | `$G <target> --sets <sets> --out "$(mktemp -d)"` (keeps `runs/` out of the repo), then read the JSON it wrote. A control the gate marks `pass` or `fail` keeps that status. A control it marks `not_evidenced` gets read mode (below) |
| Scanners but no gate | **Partial** | Run the scanners present (SARIF/JSON), map findings by each control's `match` (CWE, OWASP code, rule id); read mode for the rest |
| No scanner (the gate alone counts as nothing) | **Read mode** | Review the code control by control (below) |

In tool mode, still read the code at each finding to confirm it and write the fix.
If reading shows a weakness the gate did not report (or mapped to another control), add it to
that control as a finding marked "(review)". It counts against the tolerance, so it can turn a
gate `pass` (or `manual`) into `fail`; under tolerance the status stays and the finding is listed
in the row. Review never turns `fail` into `pass`. Severity of a (review) finding: the severity a
bundled rule gives the same CWE if there is one; else high if reachable from untrusted input,
medium for missing hardening, low for hygiene.

## 3. Read mode

For each control in each selected set, read its `label`, `match.cwe`, `checklist` and `note`
from `references/sets/<set>.yaml`, then look for that weakness in the target.

A read-mode review is evidence of a problem, not of its absence. So in read mode:
- a weakness found, over tolerance → `fail`;
- nothing found on an automated control → `not_evidenced` (note "reviewed, nothing seen");
- a `mode: manual` control → `manual`, unless something is found (then `fail`).

`pass` comes only from tool mode, from the gate.

## 4. Report (this exact shape)

```markdown
# Security review: <target> -- FAIL | NOT VERIFIED | PASS

Mode: tool | partial | read. Sets: <ids>. Tools ran: <list or none>. Missing: <list or none>.

| Control | Status | Findings (file:line, severity) | Minimal fix |
| --- | --- | --- | --- |
| LLM05 Improper Output Handling | fail | `app.py:41` high: model output passed to eval() | Parse with a strict schema; never eval model output |

## Not verified
- LLM04 Data and Model Poisoning: manual -- needs data lineage review.
- A03 Software Supply Chain Failures: not_evidenced -- osv-scanner not available.

## Outside the selected sets
- `app.py:12` high: Flask debug=True (CWE-489) -- add the set that covers it, or fix.
```

Rules for the report:
- One row per control in the selected sets, in catalogue order. Every row has a status.
- A finding is `file:line`, severity (critical/high/medium/low) and one line of what is wrong.
  One finding may fail several controls (the gate maps it the same way); list it under each.
  A dependency finding has no line: give the manifest file and `package@version`.
- Verdict: `FAIL` if any control fails; else `NOT VERIFIED` if any is `not_evidenced`;
  `PASS` only when the gate reported pass. `manual` alone does not block, but is listed.
- Every `not_evidenced` and `manual` control appears under "Not verified" with the reason.
- Large sets (ASVS L2, 253 controls): table rows only for `fail` and `not_evidenced`; manual
  controls with nothing found are counted in one line ("239 manual controls, checklist in
  references/sets/asvs_5_l2.yaml").
- Cheat sheet sets (`cheatsheet:<Name>`, gate only): every control is manual. Read the sheet
  section at the control's `ref` as context for the code under review, report a "(review)"
  finding where the code contradicts a checklist item, and count the rest in one line.

## Common mistakes

| Mistake | Instead |
| --- | --- |
| Skipping the tool check because the code "obviously" fails | Run the one-line check; the report must say which mode it used |
| "Nothing found for LLM04/08/09" | Those are `manual`: list them under Not verified |
| Endpoint names (`/summarise`) as locations | `file:line` for every finding |
| Judging from memory of OWASP | Use the control's label, CWEs and checklist from the YAML |
| `pass` after reading the code | Read mode never passes a control |
| Fixing the code | Propose the fix; edit only when asked |
