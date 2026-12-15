# appsec-gate user guide

Author: Juan Huertas. State of the repository on 2026-12-14. Spanish version:
[user-guide_es.md](user-guide_es.md). The short reference is the [README](../README.md); this guide walks
through the same features in the order you meet them.

Contents:

1. [What the gate does](#1-what-the-gate-does)
2. [Install](#2-install)
3. [First run: the demo](#3-first-run-the-demo)
4. [Scanning a real repository](#4-scanning-a-real-repository)
5. [Configuration](#5-configuration-security-complianceyaml)
6. [The four statuses](#6-the-four-statuses)
7. [Reading a report](#7-reading-a-report)
8. [Baseline: judge only what is new](#8-baseline-judge-only-what-is-new)
9. [Recorded decisions](#9-recorded-decisions-securitydecisionsyaml)
10. [The editor skills](#10-the-editor-skills)
11. [The LLM reviewer (advisory)](#11-the-llm-reviewer-advisory)
12. [DAST with OWASP ZAP](#12-dast-with-owasp-zap)
13. [The workbench UI](#13-the-workbench-ui)
14. [CI](#14-ci)
15. [Troubleshooting](#15-troubleshooting)

## 1. What the gate does

`appsec-gate` runs open-source scanners on a repository, maps every finding to the controls of the
standards you choose (OWASP Top 10, OWASP LLM Top 10, ASVS, cheat sheets, your own), and gives one
verdict per control plus an exit code for CI. Its main rule is **no silent green**: a control passes only
when a tool that can verify it ran and found nothing over tolerance.

## 2. Install

Requirements: Python 3.11 or later and [uv](https://docs.astral.sh/uv/). Linux or WSL for the scanner
installer. Docker only for ZAP.

```bash
git clone https://github.com/olonok69/owasp-security-workbench-gate
cd owasp-security-workbench-gate
uv sync                      # the gate only
uv sync --extra review       # + the LLM reviewer SDKs (openai, anthropic)
uv sync --extra ui           # + the Streamlit workbench
```

Scanners (pinned versions, checksum-verified binaries):

```bash
bash scripts/install-tools.sh ~/.local/bin   # opengrep, noir, gitleaks, osv-scanner
export PATH="$HOME/.local/bin:$PATH"
```

`uv run appsec-gate` works only inside this repository. To call the gate from any other repository (which
the editor skills need), install it once per machine:

```bash
uv tool install --editable '.[review]'      # puts appsec-gate on PATH, tracking this checkout
# or: export APPSEC_GATE=/path/to/appsec-gate
```

A container with the gate and the four scanners: `docker build -f docker/Dockerfile -t appsec-gate .`

## 3. First run: the demo

```bash
uv run appsec-gate --demo
```

No scanners and no keys are needed. `--demo` evaluates recorded scanner output of
`examples/vulnerable_app`, a small Flask + LLM app with one planted weakness per control. It ends with:

```text
20 controls: 5 pass, 11 fail, 0 not_evidenced, 4 manual
Overall: FAIL
```

and exits 1 on purpose. The 11 failing controls are A01, A03, A05, A07, A08, LLM01, LLM02, LLM03, LLM05,
LLM06 and LLM07. CI asserts exactly this set.

The demo app is insecure on purpose. Never deploy it. The repository holds no credential, not even a
fake one; to see the secrets scanner fire, plant a throwaway value locally as the
[demo app README](../examples/vulnerable_app/README.md) explains.

## 4. Scanning a real repository

```bash
uv run appsec-gate path/to/repo
```

The gate reads `path/to/repo/security-compliance.yaml` if it exists (section 5), runs the configured
scanners, and writes three files to `runs/`: `appsec-<timestamp>.json`, `.md` and `.sarif`.

Useful flags:

| Flag | Effect |
| --- | --- |
| `--list-sets` | Show every control set and its size |
| `--sets owasp_llm_2025,cheatsheet:Secrets_Management` | Focus on these sets (overrides the config) |
| `--tools opengrep,gitleaks` | Run only these scanners |
| `--report gitleaks=leaks.sarif` | Ingest a report a tool already wrote instead of running it |
| `--fail-under high=0 medium=10` | Tolerance per severity (`none` = unlimited) |
| `--write-baseline` | Accept today's findings; later runs block only new ones (section 8) |
| `--lenient` | `not_evidenced` no longer fails the run |
| `--catalog-dir DIR` | Load extra control sets from your own YAML files |
| `--config FILE` | Use this config instead of the target's |
| `--out DIR` | Where to write the reports (default `runs/`) |
| `--review` | Add advisory notes from an LLM (section 11) |

Exit code: 0 when the overall verdict is PASS, 1 when it is FAIL.

## 5. Configuration (`security-compliance.yaml`)

One file at the root of the scanned repository. The gate reads the `security` section; the editor skills
also read `compliance`.

```yaml
version: 1
project: my-service

security:
  sets: [owasp_top10_2025, owasp_llm_2025]
  tools:
    opengrep: {configs: [], exclude: []}   # extra rule packs; folders to skip before the scan
    noir: {passive_severity: medium}
    gitleaks: {history: false}             # true = committed history only
    osv: {}                                # or {lockfiles: [requirements.txt], no_resolve: true}
  tolerances: {critical: 0, high: 0, medium: 5}
  exclude: [data/, "**/node_modules/"]
  baseline: .security/baseline.json
  strict: true

compliance:                                # read by /compliance-review only
  packs:
    eu: [ai_act, gdpr, dora]
    uk: [uk_gdpr, ai_cyber_code, fca_ps21_3]
    us: [nist_ai_rmf, nist_ssdf, sr_26_02]
  profile: {ai_system: true, high_risk: false, interacts_with_people: true}
```

Points to know:

- **Tolerances** are the maximum number of findings per control for each severity. The default is
  0 critical, 0 high, 5 medium, low and info unlimited.
- **`exclude`** is anchored at the target root: `data/` drops `data/x` but not `src/app/data/x`. A
  leading `**/` matches at any depth. Defaults: `**/.git/`, `**/.venv/`, `**/venv/`, `**/node_modules/`,
  `data/`, `runs/`. Excluded findings are never silent: the console, the JSON (`excluded`) and the Markdown
  count them per tool.
- **`exclude` filters after the scan.** On large repositories, also stop the scanners from reading big
  folders: opengrep `exclude`, gitleaks `history: true`, osv `lockfiles` and `no_resolve: true` (no
  transitive resolution, which can hang on private `git+ssh` dependencies).
- **`profile`** sets the applicability of the regulatory packs. Legal classifications (`high_risk`,
  `gpai_systemic`, `eu_financial_entity`, `uk_fca_firm`, `us_banking_org`) are never inferred; a person
  sets them.

## 6. The four statuses

| Status | When | Blocks the run? |
| --- | --- | --- |
| `pass` | Every tool the control needs ran, and its findings are within tolerance | No |
| `fail` | Findings over tolerance for at least one severity | Yes |
| `not_evidenced` | The tool that evidences the control did not run (missing binary, network, error, not selected) | Yes, unless `--lenient` |
| `manual` | No scanner can verify the control (for example A06 Insecure Design, LLM09 Misinformation, most of ASVS, every cheat-sheet control) | No. It is listed with its checklist for a person |

Two rules complete the table:

- A tool can prove a control **broken**, never **met**. A `manual` control with findings over tolerance
  becomes `fail`.
- A tool that proves a breach fails the control even when the control's own evidencing tool did not run.
  For example, a ZAP-only run that finds reflected XSS fails A05.

## 7. Reading a report

Each run writes three files with the same content:

| File | For |
| --- | --- |
| `appsec-<ts>.md` | People: verdict, tools, one table per set, remediation with cheat-sheet links, reviewer notes |
| `appsec-<ts>.json` | Machines and the skills. Schema `appsec-gate/1`: `overall`, `compliance[]` (one entry per control with `status`, `binding`, `counts`, `breaches`, `findings`, `baselined`, `checklist`), `findings`, `unmapped`, `excluded`, `tools[]` with `elapsed_s`, `review` |
| `appsec-<ts>.sarif` | GitHub code scanning and any SARIF viewer |

Read the Markdown top to bottom:

1. **Header.** Verdict (PASS or FAIL), run id, target, sets, tolerances, policy (strict or lenient).
2. **Tools.** Which scanners ran, how many findings each, how long each took, and any error. A tool that
   did not run is listed here and its controls show `not_evidenced`.
3. **One table per set.** Control, status, findings by severity, and how far over tolerance.
4. **Remediation required.** For each failing control: the findings as `file:line`, the rule that fired,
   and links to the OWASP cheat sheets for the fix.
5. **Manual controls.** Their checklists, for a person.
6. **Reviewer (advisory).** Only with `--review`.

The JSON keeps the same shape as the other gates of the family (`overall`, `compliance[]`, `status`,
`binding`), so reports can be combined later.

## 8. Baseline: judge only what is new

On an existing codebase the first run usually fails on findings that predate any change. To adopt the
gate without blocking every pull request:

```bash
appsec-gate . --write-baseline        # writes .security/baseline.json
```

Then set `baseline: .security/baseline.json` in the config and commit both. Later runs judge only new
findings; old ones stay listed as `baselined` in the report. Rewrite the baseline only on purpose,
through review.

Known limitation: a finding's key leaves out the line number, so a baseline survives code moving. Two
hits of the same rule in the same file share a key, so baselining one also hides the other.

## 9. Recorded decisions (`.security/decisions.yaml`)

The gate itself never accepts a failure. Accepting a risk is a human decision, recorded in a file at the
target root and read by `/assurance-review`:

```yaml
decisions:
  - control: A08                    # control id from a set or a pack
    scope: src/session.py:52        # optional: path, path prefix or file:line; omitted = whole target
    decision: accept                # accept | override
    reason: Internal-only endpoint behind mTLS; replace pickle in Q1
    owner: Security lead
    date: 2026-12-01
    expires: 2027-03-01
  - control: A07
    scope: src/settings.py
    decision: override
    status: not_applicable          # override only: pass | not_applicable
    reason: Values are read from the environment; scanner false positive
    owner: Security lead
    date: 2026-12-01
    expires: 2027-06-01
```

- `accept`: the control stays `fail`, shown as "fail (accepted: owner, expiry)", and no longer blocks.
- `override`: a named person sets the status to `pass` or `not_applicable`, for example a false positive.
- A decision is valid only with `control`, `decision`, `reason`, `owner`, `date` and an `expires` date that
  has not passed. With a `scope`, findings outside it still block.
- Every decision, valid or not, is listed in the report. Nothing is accepted silently.
- What someone says in chat ("we accepted that last sprint") is not a decision. The skill proposes the
  entry; a person writes it.

## 10. The editor skills

Three skills for AI coding tools read the same `security-compliance.yaml`. They are read-only: they
propose fixes and decision entries, and never edit code or write decisions.

| Skill | Does |
| --- | --- |
| `/sec-review` | Runs the gate when it and a scanner are installed (tool mode); otherwise reviews the code control by control (read mode, which never reports `pass`). One row per control, findings as `file:line` |
| `/compliance-review` | Code-level evidence for 48 controls in 9 regulatory packs (EU, UK, US), each quoted from its primary text with a retrieval date and a `binding`. Not legal advice |
| `/assurance-review` | Runs both on one shared gate run and gives one GO / NO-GO. NO-GO while any control fails without a valid recorded decision. A GO always lists what was accepted, overridden and not verified |

The source of the skills is `.claude/skills/` in this repository. Export them to another repository or
tool:

```bash
uv run python scripts/export_skills.py DEST --format FMT          # FMT: claude, cursor, copilot, codex, openclaw, pi
uv run python scripts/export_skills.py DEST --format FMT --check  # confirm the copy is in step
```

Each format writes that tool's frontmatter and rewrites the skills' mentions of each other to its
invocation (`$sec-review` in Codex and OpenClaw, `/skill:sec-review` in Pi). The skills look for the gate
on `PATH`, then `$APPSEC_GATE`, then `uv run`. If none works, the report says so on its `Missing:` line.

## 11. The LLM reviewer (advisory)

```bash
uv sync --extra review
uv run appsec-gate --demo --review
```

The reviewer asks a model about the controls the scanners could not verify (`manual` and
`not_evidenced`, up to 40) and lists its notes under "Reviewer (advisory)". **Its notes change no
status.** It is off unless you pass `--review`, and never runs in CI.

What is sent: the target's git-tracked source only, without `.env*`, without anything in `exclude`, and
without any file a secrets scanner flagged; at most 60,000 characters. The console says how much goes to
which provider. Get approval before sending code that is not yours to share.

Keys come from the environment, or else from the gate repository's gitignored `.env` (template in
`.env.example`), never from the scanned repository:

| `MODEL_PROVIDER` | Variables |
| --- | --- |
| `openai` | `OPENAI_API_KEY`, `OPENAI_CHAT_MODEL` |
| `azure` / `foundry` | `AZURE_OPENAI_ENDPOINT` + `AZURE_OPENAI_API_KEY` + `AZURE_OPENAI_CHAT_MODEL`, or `AZURE_ENDPOINT` + `AZURE_API_KEY` + `FOUNDRY_MODEL_DEPLOYMENT_NAME`. Each set is used as a matching set |
| `anthropic` | `ANTHROPIC_API_KEY`, `ANTHROPIC_CHAT_MODEL` |

Notes that name an unknown control or file are dropped, and the report counts them.

## 12. DAST with OWASP ZAP

The `zap` adapter runs a **passive** baseline (spider and passive rules, no attacks) against a **running
copy** of the application in Docker (`ghcr.io/zaproxy/zaproxy:stable`). Never point it at production. It
is off unless `url` is set.

```yaml
security:
  tools:
    zap: {url: "http://127.0.0.1:5000", openapi_from_noir: true}   # Linux: --network host (default)
    # Docker Desktop (Windows/WSL, macOS):
    # zap: {url: "http://host.docker.internal:5000", openapi_from_noir: true,
    #       docker_args: ["--add-host=host.docker.internal:host-gateway"]}
```

`url` is the address as the container sees it. With `openapi_from_noir: true`, Noir first writes the
route inventory as OpenAPI 3, and ZAP's API scan in safe mode uses it as its seed, so it visits every
route Noir found in the code, not only those a spider can reach.

To try it on the demo app, run it in a sandbox with its own virtual environment, on 127.0.0.1 and with
the debugger off:

```bash
python -m venv /tmp/demo-venv
/tmp/demo-venv/bin/pip install -r examples/vulnerable_app/requirements.txt
cd examples/vulnerable_app && /tmp/demo-venv/bin/flask --app app run --host 127.0.0.1 --port 5000
```

Then, from another terminal, run the gate with a config that sets `tools.zap.url`. On 2026-12-14 this
gave 8 alerts in about 80 seconds, all under tolerance (missing CSP mapped to A06, error disclosure to A10).

## 13. The workbench UI

```bash
uv run --extra ui streamlit run ui/app.py --server.address localhost
```

A local Streamlit page over the same CLI:

- **Run.** Pick a target or the demo, control sets (including `cheatsheet:<Name>`), tools and the advisory
  review, then "Run appsec-gate". It shows the verdict, the control table, the Noir endpoint inventory, the
  reviewer notes and the full report.
- **Reports.** Reopens any `runs/**/appsec-*.json`.
- **Control sets.** Browses every set, with links to the source.

Statuses always come from the gate, never from the UI.

## 14. CI

`.github/workflows/appsec-gate.yml` has three jobs:

| Job | What it proves |
| --- | --- |
| `lint-and-test` | Ruff and the unit tests (the Streamlit tests skip when the `ui` extra is absent) |
| `demo-gate` | The demo blocks, and exactly on the 11 expected controls |
| `self-scan` | The gate installs the pinned scanners and passes on its own code (16 pass, 4 manual). On pushes to `main` it uploads its SARIF to GitHub code scanning |

To gate another repository in CI, install the scanners and the gate, then run `appsec-gate .` and let the
exit code decide. Keep `--review` out of CI.

## 15. Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| A control shows `not_evidenced` | Its tool did not run. The Tools table gives the reason. Install the binary or fix its config; do not use `--lenient` to hide it |
| A skill says "gate: not found" on `Missing:` | The gate is not on `PATH` for that repository. `uv tool install --editable '.[review]'` or set `APPSEC_GATE` |
| A scan is slow or times out | A large `.venv` or `data/` is being read. Use opengrep `exclude`, osv `lockfiles`, gitleaks `history: true`; raise noir `timeout` and say so |
| OSV hangs | Transitive resolution of a private dependency. Set `no_resolve: true` |
| A secret finding is a false positive | Record an `override` with an owner in `.security/decisions.yaml`, or tune the scanner. One false positive can affect several controls (A07, LLM02 and the compliance rows that use them) |
| Many old findings block every PR | Write a baseline (section 8) |
