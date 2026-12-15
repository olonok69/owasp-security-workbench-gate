# appsec-gate architecture

Author: Juan Huertas. State of the repository on 2026-12-14. Spanish version:
[architecture_es.md](architecture_es.md). How to use it: [user-guide.md](user-guide.md).

## 1. The idea in one paragraph

**appsec-gate** is an open, configurable application-security gate for AI and LLM applications. It runs
open-source scanners and maps every finding to the controls of the standards you choose. Standards are
data (YAML files), scanners are plug-ins (adapters), and the verdict follows one rule: **no silent
green**. Around the gate sit three editor skills, an opt-in advisory LLM reviewer, a Streamlit
workbench and a deliberately vulnerable demo app.

It is one of three gates that share one evidence shape (`overall`, `compliance[]` with `status` and
`binding`):

| Gate | Judges |
| --- | --- |
| [safety-trust-engine](https://github.com/olonok69/safety-trust-engine) | A running model or agent, by red-teaming it |
| appsec-gate (this repository) | The source code around it, against OWASP control sets |
| [graimatter_ML](https://github.com/olonok69/graimatter_ML) compliance gate | Classic ML models (privacy, evasion, poisoning, supply chain) |

## 2. Components

```mermaid
flowchart LR
  subgraph Target["Target repo (or running app)"]
    code[Source + lockfiles]
    app[Running app - DAST only]
  end
  subgraph Scanners["Scanners (adapters)"]
    og[Opengrep SAST + bundled rules]
    noir[OWASP Noir endpoints + passive]
    gl[gitleaks secrets]
    osv[OSV-Scanner dependencies]
    zap[OWASP ZAP passive DAST, Docker]
    sarif[Any SARIF tool]
  end
  cfg[security-compliance.yaml: sets, tools, tolerances, exclude, baseline]
  cat[Control sets, 28: Top 10, LLM Top 10, Agentic, CWE Top 25, ASVS L1/L2, 22 cheat sheets]
  ev[evaluate: pass / fail / not_evidenced / manual]
  rep[Reports: JSON / Markdown / SARIF]
  rev[LLM reviewer: advisory, opt-in]
  ui[Streamlit workbench]
  ci[CI: lint+tests, demo-gate, self-scan, SARIF to code scanning]
  skills[Editor skills: /sec-review /compliance-review /assurance-review]
  dec[.security/decisions.yaml: accept / override, owner, expiry]
  code --> og & noir & gl & osv
  noir -- OpenAPI --> zap
  app --> zap
  og & noir & gl & osv & zap & sarif --> ev
  cfg --> ev
  cat --> ev
  ev --> rep
  rev -. notes only .-> rep
  rep --> ui & ci & skills
  dec --> skills
```

The flow of one run:

1. The CLI reads `security-compliance.yaml` (or the flags) to know which sets, tools, tolerances,
   exclusions and baseline to use.
2. Each selected adapter runs its scanner, or ingests a report the scanner already wrote, and returns a
   `ToolRun`: whether it ran, its error if any, its elapsed time and a list of normalised `Finding`s
   (file, line, rule, severity, CWE ids, OWASP codes, tags).
3. `evaluate` drops excluded findings (and counts them), matches the rest against every control, splits
   them into new and baselined, and decides a status per control.
4. `report` writes JSON, Markdown and SARIF. With `--review`, the reviewer adds advisory notes to the
   report, after the statuses are fixed.
5. The exit code is 1 if the overall verdict is FAIL.

## 3. Code map

| Path | Role |
| --- | --- |
| `src/appsec_gate/cli.py` | The CLI: `appsec-gate [target] --sets --tools --demo --review --write-baseline` |
| `src/appsec_gate/models.py` | `Finding`, `ToolRun`, severity and CWE normalisers |
| `src/appsec_gate/catalog.py`, `sets/` | Control sets as YAML. `sets/cheatsheets/` holds the 22 generated cheat-sheet sets |
| `src/appsec_gate/evaluate.py` | Findings to verdicts, with tolerances, baseline and exclude |
| `src/appsec_gate/report.py` | JSON (`schema: appsec-gate/1`), Markdown, SARIF |
| `src/appsec_gate/adapters/` | `opengrep`, `noir`, `gitleaks`, `osv`, `zap`, `sarif` |
| `src/appsec_gate/rules/` | Bundled Opengrep rules: 12 OWASP + 7 LLM (Python) |
| `src/appsec_gate/reviewer.py` | Advisory LLM reviewer (`--review`) |
| `src/appsec_gate/workbench.py`, `ui/app.py` | Workbench UI (Streamlit). `workbench.py` has no Streamlit import and is unit-tested |
| `src/appsec_gate/demo/` | Recorded scanner output for `--demo` |
| `.claude/skills/{sec-review,compliance-review,assurance-review}` | Editor skills (source of truth) |
| `scripts/export_skills.py` | Exports the skills in 6 tool formats, with a drift check |
| `scripts/build_asvs_sets.py`, `scripts/build_cheatsheet_sets.py` | Generate sets from OWASP's own files |
| `scripts/install-tools.sh` | Installs the scanners at pinned versions, checksum-verified |
| `examples/vulnerable_app/` | The demo app (Flask + LLM). Never deploy it |

## 4. Control sets: standards as data

A control set is one YAML file. Each control says which tools can evidence it and which findings fail it:

```yaml
set: internal_baseline
framework: Internal secure-coding baseline
controls:
  - id: SEC-1
    ref: "SEC-1"
    title: No hard-coded secrets
    evidence: {any_of: [gitleaks, noir]}   # which tools must run for the control to count
    match: {cwe: [798], tags: [secret]}    # which findings fail it
    cheatsheets: [Secrets_Management]
```

- `evidence` uses `any_of` or `all_of`. A control with no evidencing tool is `mode: manual`.
- `match` can use CWE ids, OWASP codes carried by the rule metadata, tags and rule ids.
- `checklist` (optional) lists what a person checks for a manual control.
- Adding a standard is adding a file (`--catalog-dir` loads files from outside the package).
- The ASVS and cheat-sheet sets are generated from OWASP's own files at a pinned version, so they can be
  rebuilt and diffed.

## 5. Adapters: vendors are pluggable

An adapter is a module with a `NAME` and `run(target, options) -> ToolRun`, registered in
`adapters/__init__.py`. Every adapter can also ingest an existing report (`--report tool=path`).

| Adapter | Tool | Contributes |
| --- | --- | --- |
| `opengrep` | Opengrep (or Semgrep CE) | SAST with the 19 bundled rules plus any rule pack you add |
| `noir` | OWASP Noir | Endpoint inventory, passive rules, and `--ai-context` signals: a state-changing endpoint with no guard becomes CWE-862 |
| `gitleaks` | gitleaks | Secrets (CWE-798). The secret value never reaches the report |
| `osv` | OSV-Scanner | Known-vulnerable dependencies (CWE-1395) |
| `zap` | OWASP ZAP in Docker | Passive DAST of a running copy of the app, optionally seeded with Noir's OpenAPI inventory |
| `sarif` | Any SARIF writer (CodeQL, Bandit, Trivy, commercial tools) | Generic ingest: CWE and OWASP codes from rule tags, severity from `security-severity` |

Switching vendor is a config change. A tool that writes SARIF needs no code at all.

## 6. The evaluate rules

For each control, `evaluate` (in `src/appsec_gate/evaluate.py`) does this:

1. **Collect.** Take the findings of the tools that ran. Drop those under an `exclude` path (anchored at
   the target root; `**/` matches at any depth) and count them per tool.
2. **Match.** Keep the findings that match the control (CWE, OWASP code, tag or rule id).
3. **Split.** Findings whose key is in the baseline are `baselined`: listed, not judged.
4. **Decide.**

   | Control | Condition | Status |
   | --- | --- | --- |
   | `manual` | New findings over tolerance | `fail` |
   | `manual` | Otherwise | `manual` |
   | Automated, evidencing tool did not run | New findings over tolerance (from another tool) | `fail` |
   | Automated, evidencing tool did not run | Otherwise | `not_evidenced` |
   | Automated, evidencing tool ran | New findings over tolerance | `fail` |
   | Automated, evidencing tool ran | Otherwise | `pass` |

   Tolerance is per severity: default 0 critical, 0 high, 5 medium, low and info unlimited.
5. **Overall.** FAIL if any control is `fail`, or, under the default strict policy, if any control is
   `not_evidenced`. `manual` never fails the run on its own.

Findings that match no control are kept as `unmapped` in the JSON, so nothing is dropped silently.

## 7. Beyond the gate

- **Editor skills.** `/sec-review` explains a gate run control by control (or reviews by reading when no
  tool is installed, never giving `pass`). `/compliance-review` maps code evidence to 48 regulatory
  controls. `/assurance-review` runs both on one gate run and gives GO / NO-GO against
  `.security/decisions.yaml`. Source in `.claude/skills/`, exported to six AI coding tools.
- **LLM reviewer.** Reads the controls the scanners could not verify and the git-tracked source, and
  writes notes. It runs after the statuses are decided and cannot change them.
- **Workbench.** A Streamlit page that calls the same CLI and shows its report.
- **CI.** Lint and tests, the demo that must fail exactly on 11 controls, and a self-scan that must pass.

## 8. Design choices and known limits

- **Evidence over opinion.** A missing tool is visible (`not_evidenced`), and AI output is never evidence.
- **Static rules see how the code wires an LLM in.** Whether the model resists attack is measured at
  runtime by safety-trust-engine.
- **Baseline key without the line number.** Baselines survive code moving, but two hits of one rule in one
  file share a key.
- **Paths as tools report them.** Noir and OSV report absolute paths, so the report shows them as given.
  Normalising them would change finding keys and the baseline format.
- **ASVS CWE mapping is coarse.** It comes from OWASP's retired v5.0 CWE export. Treat an ASVS `fail` as a
  pointer to the finding and read the finding.
