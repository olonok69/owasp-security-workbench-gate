# Handover: appsec-gate and the compliance / security skills

For the next Claude Code session working in this repository (WSL, `/mnt/d/repos3/owasp-security-workbench-gate`).
Written 2026-12-13. Read it fully before changing anything; it is the only context you get.

## 0. Start here (state on 2026-12-13, end of session 2)

Done and committed (Juan pushes):
- Phase 1: the gate (`appsec-gate`), 4 adapters + generic SARIF, demo, CI.
- Phase 2 item 1: sets `owasp_agentic_2026`, `cwe_top25`, `asvs_5_l1`, `asvs_5_l2`; `checklist:` field;
  `manual` + findings over tolerance = `fail`. See §4 Phase 2.
- Phase 3, first skill: `/sec-review` in `.claude/skills/sec-review/` (version 2026-12-13.3), tested
  read mode and tool mode. See §4 Phase 3.
- Scanners installed in `~/.local/bin` (run `export PATH="$HOME/.local/bin:$PATH"`). Live self-scan
  passes (16 pass, 4 manual); live demo scan fails exactly `EXPECTED_FAIL`; `uv run pytest -q` 39 passed.

Order agreed with Juan: phase 3 (skills) before phase 2 items 2-5.

**Next task: `/compliance-review`.** Method (the one used for `/sec-review`, from the
superpowers:writing-skills skill):
1. Read `olonok69/safety-trust-engine` `src/safety_engine/compliance.py` and
   `docs/REGULATORY_RESEARCH.md`, and `olonok69/graimatter_ML` `demo/compliance_gate/controls.py`
   (GitHub; use a subagent so the file dumps stay out of the main context). Reuse only what is cited
   there; anything new needs the primary text, a retrieval date and its `binding`
   (statute / guidance / supervisory). Effective dates move: check them.
2. RED: run a subagent on "is examples/vulnerable_app compliant with GDPR / EU AI Act / UK / US
   rules?" without the skill; record what it gets wrong.
3. Write `.claude/skills/compliance-review/SKILL.md` (frontmatter `name`, `trigger`, `version`,
   `description` starting with what it does + "Use when ...") and `references/` with the regulatory
   controls in YAML (same shape as the sets: id, ref, title, label, binding, checklist, match).
   It reads the `compliance` section of `security-compliance.yaml` (spec in §4 Phase 3), states
   "not legal advice", cites `st-*.json` from safety-trust-engine for robustness controls if present,
   never reports `pass` for what it cannot evidence, and gives the same report shape as `/sec-review`
   (control, status, findings `file:line`, remediation, "Not verified" list).
4. GREEN: same scenario with the skill; close the gaps; re-test on a second scenario.
5. Add a drift test if references copy anything from the gate; `ruff` + `pytest`; update this file
   and both READMEs; ask Juan before committing (author Juan Huertas, no AI attribution).

Then: `/assurance-review` (runs `/sec-review` + `/compliance-review`, one verdict; NOT `/aml-review`),
then install in `document-parser-lambda` (see §4 Phase 3b and the notes under Phase 3 about its
`.cursor/skills` format and outbound gate), then publish to the six flavours of
`vibe_coding_ml_engineer` (Claude files there live under `claude_code/ejemplos/`), then phase 2
items 2-5 (cheat sheets, LLM reviewer, workbench UI, code scanning / ZAP).

Open items: LLM02 gap (system-prompt credential rule tagged LLM07 only; fixing it changes
`EXPECTED_FAIL`, the `demo-gate` job and fixtures); unverified "LLM Top 10 for 2026" on
genai.owasp.org; Claude Desktop access request is Juan's to approve in the Desktop app.

## 1. Goal

Build an **open, configurable application-security gate**, focused by selectable control sets
(OWASP Top 10, OWASP LLM Top 10, Agentic Top 10, ASVS, Cheat Sheets, internal standards), with
**pluggable security providers** (Noir, Opengrep, gitleaks, OSV-Scanner, any SARIF tool, commercial
tools later). Then build **editor skills** that use the same catalogue and config file, and use them first in
the ILS Lambda repo (`document-parser-lambda`).

It is the second gate of a family that shares one evidence format:

| Gate | Repo | Judges | Status |
| --- | --- | --- | --- |
| Safety & trust | `olonok69/safety-trust-engine` | A running LLM / agent (garak, AgentDojo, PyRIT) vs EU/UK/US regimes | Done |
| AppSec (this repo) | `olonok69/owasp-security-workbench-gate` | Source code vs OWASP control sets | Phase 1 done |
| Release / AML | `olonok69/graimatter_ML` (`demo/compliance_gate/`) | Classic ML models (privacy, evasion, poisoning, supply chain) | Done |

All three write `overall`, `compliance[]` with `status` (`pass` / `fail` / `not_evidenced` [/ `manual`])
and `binding`. Keep that shape so the reports can be combined later.

The agreed plan (Spanish) with all decisions: https://claude.ai/artifact/B2ME8nzaTvSrwDv2NTfEVY

## 2. Non-negotiable conventions

- **No AI attribution anywhere.** Not in commits (no `Co-Authored-By`, no `Claude-Session`), not in PR
  titles or bodies, not in files ("Generated with ...", session links). Commit as
  `Juan Huertas <olonok@gmail.com>`. Juan pushes and opens PRs himself.
- **Never commit a secret, not even a fake one.** GitHub runs GitGuardian on this repo. The demo
  credential is planted locally in `examples/vulnerable_app/local_secrets.py`, which is gitignored
  (see `examples/vulnerable_app/README.md`).
- **No silent green.** A control whose evidencing tool did not run is `not_evidenced`, never `pass`.
  A control no tool can verify is `manual`. Do not weaken this to make a run pass.
- **Cite primary sources** for every control set and regulation, and record the retrieval date in the
  YAML header (as `sets/owasp_top10_2025.yaml` does). If a source has an error, keep what it says and
  note it (see the CWE-447/477 note in A03).
- **Docs in EN and ES.** `README.md` and `README_es.md` change together.
- **Evidence over claims.** Run `uv run ruff check .` and `uv run pytest -q` before saying something works;
  show real tool output.
- In the ILS repo: `data/` holds client documents. Never read it into reports, prompts or examples, and never
  copy client names out of it. Its own `CLAUDE.md` and `.cursor/rules` take precedence there.

## 2b. Related local repositories (WSL paths)

Read these before writing skills; they hold the methodology and the conventions the skills must follow.

| Path (WSL) | What it is | Use it for |
| --- | --- | --- |
| `/mnt/d/repos3/ILS_2/document-parser-lambda` | The working repo where the skills will be used. Has an up-to-date `CLAUDE.md`, `AGENTS.md`, `.cursor/skills` (`sanitise-diff`, `evidence`, `kg`, `methodology-plan`, ...) and `.cursor/rules` (`02-gates-and-handoff.mdc` defines the outbound gate) | Target of phase 3b. Match its skill format and conventions; plug `/assurance-review` into its outbound gate. Never read or copy anything from its `data/` folder (client documents) |
| `/mnt/d/repos3/vibe_coding_ml_engineer` | The course repo: the same methodology in six flavours (`claude_code/`, `cursor_code_ml_engineer/`, `pi_code_ml_engineer/`, `copilot_code_ml_engineer/`, `codex_code_ml_engineer/`, `openclaw_code_ml_engineer/`) | Reference for how a skill is written in each AI tool (`.claude/skills`, `.cursor/skills`, `.agents/skills`, `.github/skills`, `.pi/skills`, OpenClaw), and where the new skills get published once they work. Existing related pieces: `sanitise-diff`, `audit` / `audit-python`, subagent `security-reviewer` |
| `olonok69/safety-trust-engine` (GitHub) | Safety gate | `compliance.py` (Control, regime packs, `binding`), `docs/REGULATORY_RESEARCH.md` (cited regulations) |
| `olonok69/graimatter_ML` (GitHub) | Release / AML gate | `demo/compliance_gate/` (packs `eu_uk`, `nist_aml`, `graimatter`, `us`) for `/aml-review` |
| `olonok69/OWASP-Security-Workbench-Crewai_ml` (GitHub) | Original Streamlit + CrewAI workbench | Phase 2 UI port; `src/top10_data.py`, `src/cheatsheet_parser.py`, `agents/code_review_crew` |

Order of work for the skills: write and test them here against `examples/vulnerable_app`, install them in
`document-parser-lambda` (Claude Code first, then its `.cursor/skills` copy), then publish them to every
flavour in `vibe_coding_ml_engineer`.

## 3. Current state (phase 1)

```bash
uv sync --extra dev
uv run pytest -q                    # 39 tests
uv run appsec-gate --demo           # recorded scans of examples/vulnerable_app, exits 1: 10/20 controls fail
scripts/install-tools.sh            # opengrep 1.12.1, noir 1.6.0, gitleaks 8.28.0, osv-scanner 2.2.4 (sha256-pinned)
uv run appsec-gate .                # live self-scan with security-compliance.yaml; must pass
```

Before it was moved here, phase 1 ran green on GitHub Actions: lint-and-test, demo-gate and self-scan (all four tools live,
including OSV).

Layout:

| Path | What |
| --- | --- |
| `src/appsec_gate/models.py` | `Finding`, `ToolRun`, severity and CWE normalisers |
| `src/appsec_gate/sets/*.yaml` | Control sets. `owasp_top10_2025` (official CWE lists), `owasp_llm_2025`, `owasp_agentic_2026`, `cwe_top25`, `asvs_5_l1` / `asvs_5_l2` (generated) |
| `scripts/build_asvs_sets.py` | Regenerates the ASVS sets from the v5.0.0 release export + OWASP's retired CWE export (pinned commit) |
| `src/appsec_gate/catalog.py` | Loads sets; `Control.matches()` (CWE, OWASP code, tag, rule id); `evidenced_by()` (`any_of` / `all_of`) |
| `src/appsec_gate/rules/*.yaml` | Bundled Opengrep rules: 12 OWASP + 7 LLM (Python). Metadata `cwe` + `owasp` drive the mapping |
| `src/appsec_gate/adapters/` | `opengrep`, `noir`, `gitleaks`, `osv`, generic `sarif`. Each: run the tool or ingest `report:` |
| `src/appsec_gate/evaluate.py` | Findings to verdicts, tolerances per severity, baseline, exclude |
| `src/appsec_gate/report.py` | JSON (`schema: appsec-gate/1`), Markdown, SARIF |
| `src/appsec_gate/cli.py` | `appsec-gate` CLI (`--sets --tools --report --fail-under --write-baseline --lenient --demo`) |
| `src/appsec_gate/demo/` | Recorded tool output. `osv.json` was written offline from GHSA ids (say so if asked) |
| `examples/vulnerable_app/` | Flask + LLM app, one planted weakness per control |
| `security-compliance.yaml` | The shared config: `security` section today; `compliance` and `aml` sections come with the skills |
| `.github/workflows/appsec-gate.yml` | lint-and-test, demo-gate (asserts the exact failing set), self-scan |

If you change the demo app or rules, regenerate fixtures from the repo root and update the expected failing
set in **both** `tests/test_evaluate.py::EXPECTED_FAIL` and the `demo-gate` job:

```bash
T=examples/vulnerable_app; D=src/appsec_gate/demo
opengrep scan --sarif --quiet --config src/appsec_gate/rules -o $D/opengrep.sarif $T
NO_COLOR=1 noir scan $T -f json -o $D/noir.json --ai-context --use-all-taggers -P --passive-scan-severity medium
# gitleaks: run WITHOUT local_secrets.py present, so the fixture stays clean
gitleaks dir $T --report-format sarif --report-path $D/gitleaks.sarif --exit-code 0 --no-banner
osv-scanner scan source -r --format json $T > $D/osv.json   # needs api.osv.dev
```

Then trim unused `rules` from the SARIF drivers (keeps fixtures small) and drop any `snippet` from gitleaks.

### Gotchas already found

- Opengrep taint does not propagate through slicing (`eval(text[5:])` is missed; `eval(text.removeprefix(..))`
  is caught). Write rules and examples with that in mind.
- Opengrep scans only git-tracked files; gitleaks `dir` scans everything, ignored files included.
- Noir: `--no-color` is global, so use `NO_COLOR=1`. `--ai-context` gives `signals` (`guard_absence`,
  `state_change`, `admin`) used by the adapter for CWE-862.
- OSV-Scanner exit 1 = vulns found, 128 = no packages; both are "ran".
- `--demo` ignores the repo's own `security-compliance.yaml` (whose `exclude: [examples/]` would hide the demo).
- On `/mnt/d` (Windows drive) tools are slower. Clone into the WSL filesystem if scans get slow.

## 4. Roadmap

### Phase 2: wider focus and the workbench demo

1. **More sets: done (2026-12-13).** `asvs_5_l1` (70), `asvs_5_l2` (253, cumulative), `owasp_agentic_2026`
   (ASI01–ASI10, checklist = each entry's mitigation headings), `cwe_top25` (2025; 10 of 25 automated).
   Two engine changes came with it: controls may carry `checklist:` (emitted in the JSON), and a `manual`
   control with findings over tolerance is now `fail` (tools can prove a breach, never compliance). The
   console hides manual controls with no findings. Known noise: the retired ASVS CWE export is coarse
   (CWE-770 lands on V4.3.1 GraphQL). Unverified lead: genai.owasp.org's menu lists an "LLM Top 10 for
   2026"; check the primary text before adding an `owasp_llm_2026` set.
2. **Cheat sheets** as a set family `cheatsheet:<Name>`: read the Markdown from the OWASP CheatSheetSeries
   GitHub repo (no Firecrawl, no API key). Turn recommendations into `manual` checklist controls and pass the
   sheet as context to the reviewer.
3. **LLM reviewer adapter** (`reviewer`), advisory only. It can add findings and fill `manual` checklists, but it can
   never turn a control into `pass`. Provider-agnostic `ai_provider` block in config (`openai`, `azure`,
   `anthropic`, `bedrock`, `google`, `ollama`), the same pattern as `safety-trust-engine/src/safety_engine/providers.py`
   or LiteLLM. Off by default in CI. A `crewai` variant may reuse the `security_engineer` crew of
   `OWASP-Security-Workbench-Crewai_ml` for the demo only.
4. **Workbench UI**: port the Streamlit app of `olonok69/OWASP-Security-Workbench-Crewai_ml` (`app.py`,
   `src/`), replace its Code Review panel's free-form crew with: choose set, choose tools, run `appsec-gate`,
   show the Markdown report and the Noir inventory. Keep the Top 10 / Cheat Sheet browsers.
5. Optional: upload the consolidated SARIF to GitHub code scanning; ZAP baseline fed by Noir's OpenAPI output.

### Phase 3: skills (start with Claude Code)

**Order changed on 2026-12-13 (Juan): phase 3 runs before phase 2 items 2-5.** The skills need only the
sets and `security-compliance.yaml`, which exist. Do them one at a time, each tested before the next:
`/sec-review` first, then `/compliance-review`, then `/assurance-review`. Cheat sheets, the LLM reviewer
and the UI come back afterwards.

**`/sec-review`: done (2026-12-13)**, `.claude/skills/sec-review/` (SKILL.md + `references/sets/`, a copy
of the catalogue kept in step by `tests/test_sets_phase2.py::test_skill_references_match_the_catalogue`;
re-copy after any set change). Tested RED/GREEN with subagents: without it, the review skipped the tool check,
gave endpoints instead of `file:line` and read "nothing found" as a pass. With it: mode check, one row and status
per control, "Not verified" list, no `pass` outside tool mode. Not yet installed in document-parser-lambda
(it has no `.claude/` there; skills live in `.cursor/skills/`, frontmatter `name`/`description` only). Its
outbound gate has five checks plus "Document + sanitise"; `/assurance-review` slots before sanitise-diff and
must also be added to `data/changes/WORKING_DAY.md` §4 and its `CLAUDE.md` rule 5 (Juan's call). Tool mode verified 2026-12-13 with the four scanners
installed: live scan of the demo fails exactly `EXPECTED_FAIL` and matches the fixture counts (15/5/0/3); the
live self-scan passes (16 pass, 4 manual). Known gate gap seen there: the system-prompt credential rule carries
LLM07 only, so LLM02 passes on the demo; tagging it LLM02 too would change `EXPECTED_FAIL` and the CI job.
Next: `/compliance-review`.

Write them in `.claude/skills/<name>/SKILL.md` **here** (reference copies, tested against
`examples/vulnerable_app`), then install them in the ILS Lambda repo. Skill frontmatter: `name`,
`description` (when to use it, one sentence). Keep each SKILL.md short and put catalogues in `references/`.

All four read one file at the target repo root, `security-compliance.yaml`:

```yaml
version: 1
project: document-parser-lambda
security:              # /sec-review and the gate
  sets: [owasp_top10_2025, owasp_llm_2025]
  tools: {opengrep: {}, noir: {}, gitleaks: {}, osv: {}}
  tolerances: {critical: 0, high: 0, medium: 5}
  exclude: [data/, .venv/]
compliance:            # /compliance-review
  regimes: [eu, uk, us]
  packs:
    eu: [ai_act, gdpr, dora]
    uk: [uk_gdpr, ai_cyber_code, fca_ps21_3]
    us: [nist_ai_rmf, nist_ssdf, sr_26_02]
aml:                   # /aml-review (separate skill, NOT run by /assurance-review)
  packs: [nist_aml, graimatter, owasp_ml_top10]
```

| Skill | Reads | Does |
| --- | --- | --- |
| `/assurance-review` | `security` + `compliance` | Runs the two below and merges one report with a single verdict |
| `/sec-review` | `security` | Tool mode: if `appsec-gate` (or the tools) is installed, run it and explain the report. Read mode: no tools, so review control by control with the set's YAML and cheat sheets as context. Every finding is `file:line` + control + severity + minimal fix. Uncheckable controls are listed, not passed |
| `/compliance-review` | `compliance` | Code-level evidence for regulatory obligations: PII in logs, retention, human-oversight path for automated decisions, AI disclosure to users, audit log of model calls, SBOM / model card present, secrets. Statuses and `binding` (statute / guidance / supervisory) as in `safety-trust-engine/src/safety_engine/compliance.py`. States "not legal advice". If safety-trust-engine output (`st-*.json`) exists, cite it for robustness controls |
| `/aml-review` | `aml` | ML pipeline review vs NIST AI 100-2e2025, GRAIMATTER TECH recommendations, OWASP ML Top 10: unsafe model loading (pickle / torch.load), stored training rows (kNN, SVM), no query budget, full probability vectors returned, no hash on downloaded weights. Suggests which graimatter gate demo/metric would evidence each gap. Separate skill because AML is a field of its own |

Regulatory content: reuse only what is already researched and cited in
`safety-trust-engine/docs/REGULATORY_RESEARCH.md` and `graimatter_ML/demo/compliance_gate/controls.py`.
Anything new (Colorado AI Act, CCPA automated-decision rules, EU CRA) must be verified against the primary
text, dated, and marked with its binding before it goes in. Effective dates move, so check them each time.

Report shape for all skills (Markdown, same columns as the gate): control, status, findings (`file:line`),
remediation, plus a "not verified" list. No skill edits code unless asked; they propose diffs.

### Phase 3b: install in the ILS Lambda repo

`document-parser-lambda` (Python 3.12/3.13, WSL) already follows the vibe-coding methodology
(`.cursor/skills`, `sanitise-diff`, rules `02-gates-and-handoff.mdc`, `CLAUDE.md`). Integration:

- Add `security-compliance.yaml` (exclude `data/`).
- Add `/assurance-review` as a step of the **outbound gate**, before `sanitise-diff`: "no `fail` control
  without a recorded decision".
- Optional CI job in `pr-validate.yaml` (runner `ils-nonprod`) running `appsec-gate` in tools-only mode;
  no LLM reviewer there unless the team approves sending code to a provider.
- Focus that matters there: the Lambda parses third-party DOCX/DOC/PDF and sends their text to an LLM
  (`openai` SDK): LLM01 indirect injection from documents, LLM05 parsing of model output (`dirtyjson`),
  A05 around LibreOffice/OCR subprocesses, A03 (private git+ssh dependency, spaCy models by URL), PII in
  CloudWatch logs (GDPR / UK GDPR).
- Check whether Noir detects the Lambda handlers; if not, add Opengrep rules for the handler entry points.

### Phase 4: ML / AML

`owasp_ml_top10` set; adapters for ModelScan, picklescan, fickling; `/aml-review` above; combined report of
the three gates per system.

### Phase 5 (optional)

Extract a shared `gate-core` (Control, evaluation, report schema) if the three gates drift.

## 5. Sources

- OWASP Top 10:2025: https://top10.owasp.org/2025/ (CWE lists retrieved 2026-12-13)
- OWASP LLM Top 10 2025: https://genai.owasp.org/llm-top-10/
- OWASP Top 10 for Agentic Applications 2026: https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/ (PDF, Dec 2025; retrieved 2026-12-13)
- MITRE CWE Top 25 2025: https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html (retrieved 2026-12-13)
- OWASP ASVS 5.0.0: https://github.com/OWASP/ASVS/releases/tag/v5.0.0_release; CWE export in `5.0/mappings/` at commit 817d521a418c
- OWASP Noir: https://owasp-noir.github.io/noir/ (v1.6.0; passive scan, `--ai-context`, taggers)
- Opengrep: https://github.com/opengrep/opengrep
- OWASP Cheat Sheet Series: https://cheatsheetseries.owasp.org/
