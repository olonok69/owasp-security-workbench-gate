# OWASP Security Workbench Gate

An open, configurable **application-security gate**. Pick a focus (OWASP Top 10
2025, OWASP LLM Top 10 2025, or your own control set), plug in the scanners you
use, and get one auditable verdict per control plus a CI exit code.

It is the code-level companion of
[safety-trust-engine](https://github.com/olonok69/safety-trust-engine): that gate
red-teams a running model; this one reads the code around it. Both write the same
shape of evidence (`overall`, `compliance[]`, `status`, `binding`).

```text
 security-compliance.yaml ──► sets + tools + tolerances
                                   │
   Opengrep ─┐                     ▼
   Noir ─────┤   Findings    ┌───────────┐   pass / fail /        runs/appsec-<ts>.json
   gitleaks ─┼──(CWE, OWASP──► catalogue ├──► not_evidenced / ──►  runs/appsec-<ts>.md
   OSV ──────┤    code, tag)  │  (YAML)  │   manual              runs/appsec-<ts>.sarif
   any SARIF ┘               └───────────┘                        exit 0 / 1
```

## Quick start (no tools, no keys)

```bash
uv sync
uv run appsec-gate --demo
```

`--demo` evaluates recorded output of the four scanners against
[`examples/vulnerable_app`](examples/vulnerable_app), a Flask + LLM app with one
planted weakness per control. It **exits 1** on purpose: 10 of 20 controls fail.
The repository holds no credential; to see the secrets scanner fire, plant a
throwaway one locally as described in the
[demo app README](examples/vulnerable_app/README.md#planting-a-secret-locally-gitleaks-a07--llm02).

## Scanning a real repository

```bash
scripts/install-tools.sh            # opengrep, noir, gitleaks, osv-scanner -> ~/.local/bin (Linux / WSL)
uv run appsec-gate path/to/repo     # reads path/to/repo/security-compliance.yaml if present
```

Useful flags:

| Flag | Effect |
| --- | --- |
| `--sets owasp_llm_2025` | Focus on one or more control sets (`--list-sets` shows them) |
| `--tools opengrep,gitleaks` | Run only these scanners |
| `--report gitleaks=leaks.sarif` | Ingest a report a tool already wrote instead of running it |
| `--fail-under high=0 medium=10` | Max findings per control for a severity (`none` = unlimited) |
| `--write-baseline` | Accept today's findings; later runs block only new ones |
| `--lenient` | `not_evidenced` controls no longer fail the run |
| `--catalog-dir DIR` | Load extra control sets from YAML files |

## How a control is decided

| Status | Meaning |
| --- | --- |
| `pass` | Every tool the control needs ran, and its findings stay within tolerance |
| `fail` | Findings above tolerance for at least one severity |
| `not_evidenced` | The tool that evidences it did not run (missing binary, network, error). Never shown as `pass`; fails the run unless `--lenient` |
| `manual` | No scanner can verify it (for example A06 Insecure Design, LLM09 Misinformation). Listed for a person; does not change the verdict |

Default tolerances per control: 0 critical, 0 high, 5 medium, low and info unlimited.

## Control sets

| Set | Controls | Mapping |
| --- | --- | --- |
| `owasp_top10_2025` | A01–A10 | The CWE list OWASP publishes for each category, plus the OWASP code in rule metadata |
| `owasp_llm_2025` | LLM01–LLM10 | OWASP LLM codes carried by the bundled LLM rules; secrets and dependencies by tool |

A set is a YAML file in [`src/appsec_gate/sets/`](src/appsec_gate/sets). Adding
ASVS, the Agentic Top 10 or an internal standard is adding a file:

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

## Scanners (security providers)

| Adapter | Tool | Contributes |
| --- | --- | --- |
| `opengrep` | [Opengrep](https://github.com/opengrep/opengrep) (or Semgrep CE with `bin: semgrep`) | SAST with the bundled rules in [`rules/`](src/appsec_gate/rules): 12 OWASP and 7 LLM rules for Python, plus any `configs` you add |
| `noir` | [OWASP Noir](https://owasp-noir.github.io/noir/) | Endpoint inventory, passive rules, and `--ai-context` signals: a state-changing endpoint with no guard becomes CWE-862 |
| `gitleaks` | [gitleaks](https://github.com/gitleaks/gitleaks) | Secrets (CWE-798). The secret itself never reaches the report |
| `osv` | [OSV-Scanner](https://github.com/google/osv-scanner) | Known-vulnerable dependencies (CWE-1395, A03 / LLM03) |
| `sarif` | Anything that writes SARIF (CodeQL, Bandit, Trivy, commercial tools) | Generic ingest: CWE and OWASP codes from rule tags, severity from `security-severity` |

Changing vendor is a config change. A new tool is a module with `NAME` and
`run(target, options) -> ToolRun` registered in `adapters/__init__.py`, or no
code at all if it writes SARIF.

## Configuration

One `security-compliance.yaml` at the repository root is shared by the gate and
by the editor skills (`/assurance-review`, `/sec-review`, `/compliance-review`).
The gate reads the `security` section:

```yaml
security:
  sets: [owasp_top10_2025, owasp_llm_2025]
  tools:
    opengrep: {configs: [], exclude: []}
    noir: {passive_severity: medium}
    gitleaks: {history: false}
    osv: {}
  tolerances: {critical: 0, high: 0, medium: 5}
  exclude: [data/, .venv/]
  baseline: .security/baseline.json
  strict: true
```

## CI

[`.github/workflows/appsec-gate.yml`](.github/workflows/appsec-gate.yml):

| Job | What it proves |
| --- | --- |
| `lint-and-test` | Ruff and the unit tests (parsers run on recorded tool output) |
| `demo-gate` | The demo blocks, and exactly on the 10 expected controls |
| `self-scan` | The gate installs the pinned scanners and passes on its own code |

A container with the gate and all four tools: `docker build -f docker/Dockerfile -t appsec-gate .`

## Notes

- The OSV fixture in `src/appsec_gate/demo/osv.json` was written offline from
  GitHub Advisory Database ids. The other three fixtures are real tool output.
- Static rules see how code wires an LLM in. Whether the model resists attack is
  measured at runtime by safety-trust-engine.
