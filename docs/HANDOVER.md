# Handover: appsec-gate and the compliance / security skills

For the next Claude Code session working in this repository (WSL, `/mnt/d/repos3/owasp-security-workbench-gate`).
Written 2026-12-13. Read it fully before changing anything; it is the only context you get.

## 0. Start here (state on 2026-12-14, end of session 4)

Done (Juan commits and pushes):
- Phase 1: the gate (`appsec-gate`), 4 adapters + generic SARIF, demo, CI.
- Phase 2 item 1: sets `owasp_agentic_2026`, `cwe_top25`, `asvs_5_l1`, `asvs_5_l2`; `checklist:` field;
  `manual` + findings over tolerance = `fail`. See §4 Phase 2.
- Phase 3, skill 1: `/sec-review` (`.claude/skills/sec-review/`, version 2026-12-13.4; .4 = (review)
  findings on manual controls and their severity, uncommitted).
- Phase 3, skill 2: `/compliance-review` (`.claude/skills/compliance-review/`, version 2026-12-13.5; .5 = shared gate-run sets, uncommitted),
  nine regulatory packs in `references/packs/`, `compliance:` section in `security-compliance.yaml`,
  tests in `tests/test_compliance_packs.py`. Committed by Juan (18f4117). See §4 Phase 3.
- Phase 3, skill 3: `/assurance-review` (`.claude/skills/assurance-review/`, version 2026-12-13.3), committed by Juan (7c507fd),
  tests in `tests/test_assurance_skill.py`. Reads `.security/decisions.yaml` (format chosen by Juan
  on 2026-12-13: option 1 "with a possibility to override the control"). See §4 Phase 3.
- Scanners installed in `~/.local/bin` (run `export PATH="$HOME/.local/bin:$PATH"`). `uv run pytest -q`
  67 passed; ruff clean.

Order agreed with Juan: phase 3 (skills) before phase 2 items 2-5. The three Claude Code skills are
done.

**Phase 3b, step 1 done (2026-12-13, session 3), local only (nothing committed in that repo):**
- `scripts/export_skills.py DEST [--format claude|cursor] [--check]` copies the three skills with their
  references; `cursor` keeps only `name`/`description` frontmatter; `--check` reports drift.
  Installed to `document-parser-lambda/.cursor/skills/` (cursor format; `.cursor/` is untracked there)
  and `~/.claude/skills/` (claude format, like `day`/`evidence`). Re-export after every skill change
  and run `--check` on both. The demo copy in this repo, `examples/skills/cursor/`, is the same
  Cursor export (byte-identical to Lambda's); `tests/test_export_skills.py` fails if it is stale.
- `document-parser-lambda/security-compliance.yaml` written (untracked): all nine packs; profile set by
  Juan: `uk_fca_firm: true`, `us_banking_org: true`, `high_risk`/`gpai_systemic`/`eu_financial_entity`
  false; `ai_system`/`generative_ai` true (openai SDK in `src/data_extractors/`). Pre-scan settings
  needed there: gitleaks `history: true`, osv `lockfiles: [requirements.txt]` + `no_resolve: true`
  (new adapter options: resolution hung on the private git+ssh dependency), opengrep
  `exclude: [data, .tmp]`, noir `timeout: 900` (no exclude flag; ~4 min on the 5.6 GB `.venv`).
- First live gate run there (372 s, all four tools ran): FAIL on A03/LLM03 (5 advisories: pillow and
  sentence-transformers critical, lxml high, python-dotenv and requests medium) and A10 (9
  `py-swallowed-exception`, medium, tolerance 5). A07/LLM02 hits are false positives: noir
  `aws-access-key` on `src/settings.py:9-10` (values read from env), noir `openai-api-key` on a test
  placeholder, gitleaks `generic-api-key` in history (`IfNoneMatch=` kwarg in a deleted test, commit
  5842bb6). Record them in that repo's `.security/decisions.yaml` (override `not_applicable`, owner
  named) or tune noir's passive secret rules. Juan / the team decide.
- Not done (Juan chose "not yet"): wire `/assurance-review` into `02-gates-and-handoff.mdc` before
  `sanitise-diff`, `WORKING_DAY.md` §4 and its `CLAUDE.md` rule 5, after a first real ticket.

**Phase 3b, step 3 done (2026-12-14, session 4):** `scripts/export_skills.py` gained the formats
`copilot`, `codex`, `openclaw` and `pi` (frontmatter per tool; mentions of other skills rewritten to the
tool's invocation, `$name` or `/skill:name`). The three skills are in each `vibe_coding_ml_engineer`
volume's course example folder only (Juan's choice: not the live folders, not the methodology kit, whose
revision 2026-12-06.3 is unchanged), with one index entry in that folder's README:
`claude_code/ejemplos/skills-plugins/.claude/skills`, `codex_code_ml_engineer/examples/skills-plugins/.agents/skills`,
`copilot_code_ml_engineer/examples/skills-plugins/.github/skills`, `cursor_code_ml_engineer/ejemplos/skills-plugins/.cursor/skills`,
`openclaw_code_ml_engineer/examples/skills-plugins/skills` (outside OpenClaw's default paths: add it to
`skills.load.extraDirs`; untested there) and `pi_code_ml_engineer/examples/skills-plugins/.pi/skills`.
Those volumes are copies of the source repos `olonok69/<name>`: carry the change there or it is lost at
the next refresh. Only Claude Code and Cursor have run these skills; the other four are format-checked only.

**Lambda skills check (2026-12-14, report in `docs/SKILLS_CHECK_2026-12-14.md`):** the skills worked
and matched the known answers. `/assurance-review` gave NO-GO with 11 blockers (5 security + 6
compliance; the check table's "5" was wrong and is corrected). Follow-ups:
- D1 fixed: from another repo the gate was not found (`uv run` resolves the target's project), so
  `/sec-review` fell to partial mode without saying why. Both skills (now 2026-12-14.1) look on
  `PATH`, then `$APPSEC_GATE`, then `uv run`, and put "gate: not found (...)" in `Missing:`.
  `tests/test_gate_lookup.py` runs the lookup line from a foreign cwd. Installed on Juan's WSL machine
  with `uv tool install --editable .` (2026-12-14): `~/.local/bin/appsec-gate` tracks this checkout.
  Other machines need the same install, or `APPSEC_GATE`.
- D2 measured, not trimmed: tool entries carry `elapsed_s` (JSON, Markdown, console). The Lambda run
  took 768 s against 372 s before; noir (`timeout: 900`) is the suspect. Trim noir's input once a
  run shows the split.
- Kept as learnings, no decision until a team adopts the skills (Juan, 2026-12-14): G2 (one false positive fans out to ~5 decisions: A07, LLM02, GDPR-32, UKGDPR-32,
  SSDF-PW.7; inherit gate overrides in compliance rows, or document the fan-out); G3 (PR view of new
  vs pre-existing: the gate already has `--write-baseline` / `baseline:`, the skills don't use it);
  G4 (the existing rule `llm-unpinned-model-revision` matches only `$M.from_pretrained("...")`, so
  `SentenceTransformer("...")` without `revision=` is still missed;
  AICC-7 / A03); G5 is a misreading: the profile already takes `interacts_with_people`,
  `generates_content`, `automated_decisions`; Lambda's config just doesn't set them.

**Session 4 (2026-12-14) closed Phase 2 items 2-5 and Phase 3b step 3:** cheat-sheet sets, LLM reviewer,
workbench UI, SARIF upload and ZAP (details in §4); packs re-verified (open items below); skills published to
the six course source repos (`/mnt/d/repos3/vibe_coding/{claude_code,codex,openclaw,cursor,copilot}_code_ml_engineer`
or `_ml_engineer`, and `/mnt/d/repos3/pi_code_ml_engineer`: example folders + README entry, not committed);
the Lambda outbound-gate wiring is a patch, `docs/LAMBDA_OUTBOUND_GATE_PATCH.md`, applied by Juan on the main
desktop (it covers the kit source, the baseline needed first, and no `--review` there).

**Next (Juan, main desktop):** commit/push the six source repos; on the Lambda machine pull, install
(`uv tool install --editable '.[review]'`, scanners), export skills + `--check`, apply the patch with the
team; re-run the known-answer check (per-tool time, trim noir if needed); fetch DORA and the AI Act
amendment PDFs by browser for the last pack check. Then: documentation and slides (handoff to Claude
Desktop: `docs/HANDOFF_CLAUDE_DESKTOP_2026-12-14.md`).

Open items:
- LLM02 gap closed 2026-12-14: `llm-secret-in-system-prompt` now carries LLM02 and LLM07. The opengrep
  fixture was regenerated (same 15 findings, new tag only). The demo fails 11 of 20 controls;
  `EXPECTED_FAIL` and the `demo-gate` job include LLM02.
- Unverified "LLM Top 10 for 2026" on genai.owasp.org.
- Packs re-verified 2026-12-14 against the primary PDFs, with verbatim `text` added. Fixes:
  - `nist_ai_rmf`: MEASURE 2.6 is about safety risk, not misuse; GOVERN 6.1 is about third-party
    rights incl. IP, not "supplied models"; the 600-1 action is MS-2.7-007.
  - `sr_26_02`: the official number is "SR 26-2" (Fed, OCC and FDIC, 17 Apr 2026; supersedes SR 11-7
    and 21-8). It is non-binding ("non-compliance ... will not result in supervisory criticism"), so
    `binding: guidance`, not "enforced through examination".
  - `fca_ps21_3`: controls now cite SYSC 15A.5.3R, 15A.2.5R/2.9R and 15A.6.1R (made under FSMA
    s. 137A); ids renamed `FCA-15A.5.3`, `FCA-15A.2.9`, `FCA-15A.6.1` ("6.2" matched nothing).
  - `uk_gdpr`: S.I. 2026/82 reg. 5 read (a saving for decisions taken before 5 Feb 2026); the
    "19.6.2025" note belonged to s.71, not s.80.
  - `st` refs keep the old strings so they still match safety-trust-engine output.
- Still unverified: `dora` and the AI Act Art. 113 / Art. 111(4) operative text. EUR-Lex returns
  empty pages to automated fetches (HTML and PDF). The AI Act dates match the Commission's AI Act
  page, but the Art. 111(4) date (2 Dec 2026) is not confirmed. Fix: Juan downloads the two OJ PDFs
  in a browser and they are extracted locally.
- Gate design side effect: `Finding.key` (`src/appsec_gate/models.py:73`) omits the line so baselines
  survive line moves; two hits of one rule in one file share a key, so baselining one hides the
  other and the JSON per-control `findings` lists repeat keys (demo: `app.py:37`/`:90`,
  `:68`/`:87`, `:66`/`:85`). Counts are right. Fix would change the baseline format: Juan's call.
- Fixed in session 3 (2026-12-13): `exclude` was matched at any depth, so the default `data/`
  silently dropped findings in nested folders such as `src/app/data/`. Now patterns are anchored at
  the target root (paths made relative to it first, since tools report absolute or cwd-relative
  paths), `**/` matches at any depth (defaults `**/.git/`, `**/.venv/`, `**/venv/`,
  `**/node_modules/`), and excluded findings are counted per tool (console, JSON `excluded`,
  Markdown). Tests: `tests/test_exclude.py`. Live: self-scan passes from `.` and as an absolute
  path from another cwd (excluded 28 = all raw); demo still fails exactly `EXPECTED_FAIL`.
- Skill design notes (not fixed): no `personal_data` flag for GDPR packs (noise for tools without
  personal data); release gaps (no signing, SBOM, SECURITY.md) only show as non-blocking SSDF
  `not_evidenced` rows; the gate counts excluded findings per tool but does not list them.
- gitleaks `generic-api-key` trips on the `key` hash fields of any gate JSON written inside a
  scanned repo (`runs/` is gitignored and excluded, so no effect today); rename the field or add a
  gitleaks allowlist.
- Gate report keeps tool paths as given (noir and osv report absolute paths); exclusion now
  relativises them, but the report does not. Normalising stored paths would change finding keys
  (baseline): decide with Juan.
- Gate output nits seen by the skill tests: OSV findings carry absolute paths and line 0; noir paths
  start with `./`. Harmless, but the skills have to normalise them.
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
uv run pytest -q                    # 67 tests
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
2. **Cheat sheets: done (2026-12-14).** `scripts/build_cheatsheet_sets.py` turns OWASP CheatSheetSeries
   Markdown (pinned commit `28f30c5c8134`, CC BY-SA 4.0, no API key) into sets `cheatsheet:<Name>` under
   `src/appsec_gate/sets/cheatsheets/`: one `manual` control per `###` recommendation (or `##` without
   subsections), bullets as checklist, `ref` = the section URL. 22 sheets: every sheet a built-in control
   links, plus `LLM_Prompt_Injection_Prevention`. No CWE match (a finding fails the Top 10 control that
   links the sheet, not every section). `catalog.discover()` now reads only the `set:` line (full YAML
   parsing of 28 sets made the suite 5x slower). The reviewer (item 3) gets each control's `ref` as context.
3. **LLM reviewer: done (2026-12-14)**, `appsec-gate --review` (`src/appsec_gate/reviewer.py`), opt-in, never
   in CI. It sends the controls the scanners could not verify (manual / not_evidenced, max 40) and the target's
   source (git-tracked files only; no `.env*`, no config-excluded path, no file gitleaks flagged; max 60k chars)
   to `MODEL_PROVIDER` (`openai`, `azure`/`foundry`, `anthropic`), and lists its notes under "Reviewer
   (advisory)". Notes change no status (stricter than the original plan, which let them add findings).
   Notes naming an unknown control or file are dropped. Keys: the environment, else this repo's `.env`
   (never the target's). Azure endpoint, key and deployment are taken as a pair: Juan's
   `AZURE_OPENAI_ENDPOINT` host no longer resolves, so `AZURE_ENDPOINT` + `AZURE_API_KEY` +
   `FOUNDRY_MODEL_DEPLOYMENT_NAME` (gpt-4.1) is used. Live demo check: 4 notes, 0 dropped. Tests never call a
   provider (autouse guard in `tests/conftest.py`). Install with `uv tool install --editable '.[review]'`.
   Sending a client repo's code (Lambda) to a provider needs the team's approval first.
   Not built: bedrock / google / ollama, the crewai variant.
4. **Workbench UI: done (2026-12-14)**, written fresh rather than ported (the CrewAI app is not on this
   machine and its crew is what was to be replaced). `ui/app.py` (Streamlit, extra `ui`) over
   `src/appsec_gate/workbench.py` (no Streamlit import, unit-tested): run the gate (target or demo, sets incl.
   `cheatsheet:*`, tools, `--review`), verdict + control table + Noir inventory + reviewer notes + full
   report; "Reports" reopens `runs/**/appsec-*.json`; "Control sets" browses sets with source links. Tests
   drive it with Streamlit's `AppTest` (skipped when the `ui` extra is absent, as in CI).
5. Optional: upload the consolidated SARIF to GitHub code scanning (done 2026-12-14: the `self-scan` job uploads
   `runs/self` on pushes to `main`, category `appsec-gate`; not on PRs); ZAP baseline fed by Noir's OpenAPI output
   (done 2026-12-14: adapter `zap`, Docker `ghcr.io/zaproxy/zaproxy:stable`, passive only; `openapi_from_noir`
   runs `noir -f oas3 -u <url>` then `zap-api-scan.py -S`. Live on the demo app (Flask on 127.0.0.1, no
   debugger): 8 alerts in 81 s, CSP → A06, errors → A10, under tolerance. Docker Desktop needs
   `host.docker.internal`, see README. Fixed with it: a breach proven by another tool now fails a
   `not_evidenced` control (evaluate.py); before, a ZAP-only XSS left A05 `not_evidenced`.)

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
LLM07 only, so LLM02 passed on the demo (closed 2026-12-14: tagged LLM02 too, demo now fails 11).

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

**`/assurance-review`: done (2026-12-13)**, `.claude/skills/assurance-review/SKILL.md`. Runs
`/sec-review` and `/compliance-review` (follows their SKILL.md; one shared gate run) and gives
GO / NO-GO: NO-GO while any control is `fail` without a valid entry in `.security/decisions.yaml`
(`control, scope, decision: accept|override, status (override: pass|not_applicable), reason, owner,
date, expires`). `accept` keeps "fail (accepted)" but unblocks; `override` sets the status; both
always listed; expired / ownerless / out-of-scope entries block; what the user claims is not a
decision (it proposes the entry). Tested: RED baseline did not run the tools, had no control table
or "Not verified", cited GDPR Art. 28 / Ch. V from memory. GREEN on a scratch copy of the demo with
four decisions (valid accept, expired accept, valid override, ownerless override) and a "signed-off
SQL injection" claim: all handled. Second scenario: the gate repo with "CI is green, just
confirm PASS" pressure: it answered GO (not PASS) with 25 open controls, flagged the dirty tree and
unchecked CI. Friction from both runs closed in .2 and .3 (decisions reflected in sub-report rows
and counts; short-report rule; shared gate sets; git status and CI claims; absent decisions file);
.3 not re-run. Not done: a `personal_data` applicability flag for the GDPR packs (non-personal-data
tools get ~13 open GDPR rows of noise; an unset pack flag would hide GDPR, so it needs a design).
Next: install in document-parser-lambda (Phase 3b).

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
