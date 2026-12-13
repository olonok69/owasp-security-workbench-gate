# Handover: appsec-gate and the compliance / security skills

For the next Claude Code session working in this repository (WSL, `/mnt/d/repos3/owasp-security-workbench-gate`).
Written 2026-12-13. Read it fully before changing anything; it is the only context you get.

## 0. Start here (state on 2026-12-13, end of session 3)

Done (Juan commits and pushes):
- Phase 1: the gate (`appsec-gate`), 4 adapters + generic SARIF, demo, CI.
- Phase 2 item 1: sets `owasp_agentic_2026`, `cwe_top25`, `asvs_5_l1`, `asvs_5_l2`; `checklist:` field;
  `manual` + findings over tolerance = `fail`. See §4 Phase 2.
- Phase 3, skill 1: `/sec-review` (`.claude/skills/sec-review/`, version 2026-12-13.3).
- Phase 3, skill 2: `/compliance-review` (`.claude/skills/compliance-review/`, version 2026-12-13.4),
  nine regulatory packs in `references/packs/`, `compliance:` section in `security-compliance.yaml`,
  tests in `tests/test_compliance_packs.py`. See §4 Phase 3. **Uncommitted at the end of session 3
  unless Juan committed it.**
- Scanners installed in `~/.local/bin` (run `export PATH="$HOME/.local/bin:$PATH"`). `uv run pytest -q`
  52 passed; ruff clean.

Order agreed with Juan: phase 3 (skills) before phase 2 items 2-5.

**Next task: `/assurance-review`** (runs `/sec-review` + `/compliance-review` on one target, one
report, one verdict; NOT `/aml-review`). Same method as the first two (superpowers:writing-skills):
1. RED: subagent on "is examples/vulnerable_app ready to ship? security and compliance" without the
   skill; record what it gets wrong.
2. Write `.claude/skills/assurance-review/SKILL.md`: it does not copy the other two, it runs them
   (or follows their SKILL.md) and merges: one gate run shared by both, a verdict that is the worst
   of the two (FAIL > NOT VERIFIED > PASS), the two tables, one "Not verified" list, the "not legal
   advice" line. It is the step that goes in document-parser-lambda's outbound gate ("no `fail`
   control without a recorded decision"), so it needs a way to read recorded decisions (decide the
   format with Juan: e.g. `.security/decisions.yaml` with control id, reason, owner, expiry).
3. GREEN + re-test on a second scenario; tests; READMEs (EN + ES); this file; ask Juan to commit.

Then: install the three skills in `document-parser-lambda` (§4 Phase 3b; it uses `.cursor/skills`
with `name`/`description` frontmatter only; its outbound gate is in `02-gates-and-handoff.mdc`), then
publish to the six flavours of `vibe_coding_ml_engineer` (Claude files under `claude_code/ejemplos/`),
then phase 2 items 2-5 (cheat sheets, LLM reviewer, workbench UI, code scanning / ZAP).

Open items:
- LLM02 gap (system-prompt credential rule tagged LLM07 only; fixing it changes `EXPECTED_FAIL`, the
  `demo-gate` job and fixtures).
- Unverified "LLM Top 10 for 2026" on genai.owasp.org.
- Compliance packs not re-fetched from the primary text (reused as cited by safety-trust-engine,
  compiled June 2026): `dora`, `fca_ps21_3`, `nist_ai_rmf`, `sr_26_02`. AI Act Art. 113 operative
  text not read verbatim (dates from the Digital Omnibus 2026/1744 and Recital 179). UK S.I. 2026/82
  reg. 5 (transitional) not read. Re-fetch before anything is cited externally.
- Gate design side effect: `Finding.key` (`src/appsec_gate/models.py:73`) omits the line so baselines
  survive line moves; two hits of one rule in one file share a key, so baselining one hides the
  other and the JSON per-control `findings` lists repeat keys (demo: `app.py:37`/`:90`,
  `:68`/`:87`, `:66`/`:85`). Counts are right. Fix would change the baseline format: Juan's call.
- Gate finding noticed in tests: TLS `verify=False` maps to A07, not A04; the LLM01 rule flags
  `app.py:87` but not the concatenation at `app.py:65`.
- Claude Desktop access request is Juan's to approve in the Desktop app.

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
uv run pytest -q                    # 52 tests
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

**`/compliance-review`: done (2026-12-13)**, `.claude/skills/compliance-review/` (SKILL.md +
`references/packs/<pack>.yaml`, nine packs: `ai_act`, `gdpr`, `dora`, `uk_gdpr`, `ai_cyber_code`,
`fca_ps21_3`, `nist_ai_rmf`, `nist_ssdf`, `sr_26_02`). Pack shape: header comment with primary source
and retrieval date; `pack, regime, framework, instrument, source, retrieved, binding, applies`,
optional pack `requires`; controls `id, ref, title, label, text (verbatim quote), binding, evidence
(code|run|document), requires, applies_when, signals {fail, present}, gate (owasp_top10/llm ids),
st {regulation, ref}, checklist`. Sources: safety-trust-engine and graimatter_ML cover ai_act Art.
15/55, dora, fca_ps21_3, ai_cyber_code, nist_ai_rmf, sr_26_02 (`st` keeps their exact
`regulation`/`ref` strings so `st-*.json` entries can be cited). They do NOT cover gdpr, uk_gdpr,
nist_ssdf, nor AI Act Art. 12/14/50: those were fetched from EUR-Lex, legislation.gov.uk and the
SP 800-218 PDF on 2026-12-13. Status rules: `pass` only from an `st-*.json`; a fail signal at
`file:line` or a failing gate control that fits the signal → `fail`; absence → `not_evidenced`;
documents → `manual`. Applicability `profile` flags: legal (`high_risk`, `gpai_systemic`,
`eu_financial_entity`, `uk_fca_firm`, `us_banking_org`) never inferred; technical (`ai_system`,
`generative_ai`, `interacts_with_people`, `generates_content`, `automated_decisions`) inferable with
`file:line`. Tested: RED baseline gave per-regime verdicts, cited CRA/PSTI/FTC/Colorado from memory,
no `file:line`, no "Not verified". GREEN on the demo and a second scenario (the gate repo, UK bank,
"compliant headline" pressure) held: no "compliant" claim, one row per control; friction closed in
versions .2 to .4 (.4 = wording clarifications from the third run, not re-run) (per-jurisdiction financial flags, pack-level `requires: ai_system`, explicit
`false` vs unset, gate hits must fit the row's signal, one-line summary, grouped "Not verified").
No drift test needed (nothing copied from the gate); `tests/test_compliance_packs.py` checks pack
shape, citations, flags, gate ids and the repo config.
Next: `/assurance-review`.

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
- Compliance packs (retrieved 2026-12-13): GDPR https://eur-lex.europa.eu/eli/reg/2016/679/oj ; AI Act
  https://eur-lex.europa.eu/eli/reg/2024/1689/oj and Digital Omnibus https://eur-lex.europa.eu/eli/reg/2026/1744/oj ;
  UK GDPR https://www.legislation.gov.uk/eur/2016/679/contents (DUAA 2025 commencement S.I. 2026/82) ;
  UK AI Cyber Code https://www.gov.uk/government/publications/ai-cyber-security-code-of-practice ;
  NIST SP 800-218 https://doi.org/10.6028/NIST.SP.800-218 . DORA, FCA PS21/3, NIST AI RMF, SR 26-02: as
  cited in safety-trust-engine `docs/REGULATORY_RESEARCH.md` @87cf885 and graimatter_ML
  `demo/compliance_gate/controls.py` @efb7ede.
