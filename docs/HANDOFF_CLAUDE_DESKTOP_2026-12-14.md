# Handoff to Claude Desktop: write the documentation and the slides for owasp-security-workbench-gate

Written 2026-12-14 at the end of build session 4. The build is finished. What remains is **documentation
and a slide deck**. Everything below was checked against the repository on that date. When a number
matters, the command that reproduces it is given next to it.

Read first, in this order: `README.md` (EN) / `README_es.md` (ES), `docs/HANDOVER.md` §0 and §4,
`docs/SKILLS_CHECK_2026-12-14.md`. Repository: `github.com/olonok69/owasp-security-workbench-gate`
(`main`). Author for every artifact: **Juan Huertas**.

## 1. Rules for what you write

- **No AI attribution** in any file, slide, speaker note or commit, and no "generated with". Juan is the
  author.
- **No client names, ticket ids or internal infrastructure names.** The real-world test target is "an
  internal document-parsing service (Python, AWS Lambda, LLM-backed)". Do not name the company, its
  clients or its tickets. Never use anything from that repo's `data/` folder.
- **No secret values**, not even fake ones that look real. GitGuardian runs on the repo.
- **Bilingual.** Every document comes in EN and ES, kept in step. The deck can be EN with ES speaker
  notes, unless Juan asks for two decks.
- **Evidence over claims.** Every number on a slide must come from §6 (or a command Juan runs). Say
  what is verified and what is not (§7). "Not legal advice" goes on every compliance slide.

## 2. What the project is (the one-paragraph story)

**appsec-gate** is an open, configurable application-security gate for AI/LLM applications. It runs
open-source scanners and maps every finding to the controls of chosen standards. Its main rule is
**no silent green**:

- a control passes only when a tool that can verify it ran and found nothing over tolerance;
- a control whose tool did not run is `not_evidenced`;
- a control no tool can verify is `manual`;
- a tool that proves a breach fails the control.

Around the gate sit four other parts:

- **Three editor skills** for Claude Code and five other AI coding tools: a security review, a regulatory
  compliance review and a single go/no-go with recorded human decisions.
- **An opt-in, advisory LLM reviewer.** It never changes a status.
- **A Streamlit workbench.**
- **A deliberately vulnerable demo app** that fails exactly the controls it was built to fail.

## 3. Architecture (for a diagram)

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
  cfg[security-compliance.yaml sets, tools, tolerances, exclude, baseline]
  cat[Control sets 28: Top 10, LLM Top 10, Agentic, CWE Top 25, ASVS L1/L2, 22 cheat sheets]
  ev[evaluate: pass / fail / not_evidenced / manual]
  rep[Reports JSON / Markdown / SARIF]
  rev[LLM reviewer advisory, opt-in]
  ui[Streamlit workbench]
  ci[CI: lint+tests, demo-gate, self-scan, SARIF to code scanning]
  skills[Editor skills /sec-review /compliance-review /assurance-review]
  dec[.security/decisions.yaml accept / override, owner, expiry]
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

Code map (from `docs/HANDOVER.md` §3):

| Path | Role |
| --- | --- |
| `src/appsec_gate/cli.py` | The CLI: `appsec-gate [target] --sets --tools --demo --review --write-baseline` |
| `src/appsec_gate/evaluate.py` | Findings to verdicts, with tolerances, baseline and exclude |
| `src/appsec_gate/catalog.py`, `sets/` | Control sets as YAML. `sets/cheatsheets/` holds the 22 generated cheat-sheet sets |
| `src/appsec_gate/adapters/` | `opengrep`, `noir`, `gitleaks`, `osv`, `zap`, `sarif` |
| `src/appsec_gate/rules/` | Bundled Opengrep rules: 12 OWASP + 7 LLM (Python) |
| `src/appsec_gate/reviewer.py` | Advisory LLM reviewer (`--review`) |
| `src/appsec_gate/workbench.py`, `ui/app.py` | Workbench UI (Streamlit) |
| `.claude/skills/{sec-review,compliance-review,assurance-review}` | Editor skills (source of truth) |
| `scripts/export_skills.py` | Exports the skills in 6 tool formats, with a drift check |
| `scripts/build_asvs_sets.py`, `scripts/build_cheatsheet_sets.py` | Generate sets from OWASP's own files |
| `examples/vulnerable_app/` | The demo app (Flask + LLM). Never deploy it |

## 4. Key messages (one per slide or section)

1. **The problem.** "Is this AI app safe to ship?" usually gets a scanner dump or a vibe. Neither tells
   you which standard is met, which is not checked, and who accepted the rest.
2. **No silent green.** There are four statuses, and only evidence gives `pass`. A missing tool shows as
   `not_evidenced`, never as a pass.
3. **Standards as data.** Control sets are YAML files. Adding a standard means adding a file. Today
   there are 28 sets (§6). The ASVS and cheat-sheet sets are generated from OWASP's own files, at a
   pinned version.
4. **Vendors are pluggable.** Six adapters cover SAST, endpoints, secrets, dependencies and DAST, plus
   any SARIF tool. Switching vendor is a config change.
5. **The demo proves the gate can say no.** The vulnerable app fails exactly 11 of 20 controls, and CI
   asserts that exact set.
6. **Compliance as evidence, not opinion.** There are 9 regulatory packs across the EU, the UK and the US,
   each control quoted from its primary text with a retrieval date and a `binding` (statute, guidance or
   supervisory). Legal classifications are never inferred. Not legal advice.
7. **One go/no-go with accountability.** `/assurance-review` says NO-GO while any control fails without a
   recorded human decision (`accept` / `override`, with owner, reason and expiry). A GO is not a pass:
   it always lists what was accepted, overridden and not verified.
8. **AI helps, but cannot pass anything.** The LLM reviewer adds advisory notes about the controls the
   scanners cannot verify. Its notes change no status. It sends only git-tracked, secret-free source,
   and only when asked.
9. **It works on a real service.** On an internal LLM-backed document-parsing service, the skills found
   real dependency advisories and real error-handling debt, and flagged credential false positives for
   human decision (§5).
10. **It meets developers where they work.** The same skills are exported to Claude Code, Cursor,
    Copilot, Codex, OpenClaw and Pi, with a drift check that keeps every copy identical.

## 5. Demos and evidence to capture (Juan runs these; screenshots go in the deck)

| # | Command (from the gate repo) | What it shows | Expected |
| --- | --- | --- | --- |
| D1 | `uv run appsec-gate --demo` | The gate on recorded scans of the demo app, no tools needed | `20 controls: 5 pass, 11 fail, 0 not_evidenced, 4 manual`, `Overall: FAIL`, exit 1 |
| D2 | `uv run appsec-gate .` (scanners installed) | The gate passes on its own code | `16 pass, 0 fail, 0 not_evidenced, 4 manual`, PASS |
| D3 | `uv run appsec-gate --demo --sets owasp_top10_2025,cheatsheet:Secrets_Management` | Cheat-sheet controls are manual checklists | 44 controls, 35 manual |
| D4 | `uv run --extra ui streamlit run ui/app.py --server.address localhost`, then "Run appsec-gate" (demo ticked) | The workbench: verdict, control table, Noir inventory, report | Same numbers as D1 |
| D5 | `uv run appsec-gate --demo --review` (needs `.env`, §8) | Advisory notes under "Reviewer (advisory)" | 3-4 notes, statuses unchanged |
| D6 | ZAP on a running demo app copy (commands in `docs/HANDOVER.md` §4 item 5) | DAST seeded by Noir's OpenAPI | 8 alerts in about 80 s, all under tolerance |
| D7 | `/assurance-review` in Claude Code on the demo app | One go/no-go | NO-GO, with blockers listed |

Real-world run (anonymise it as in §1; figures from `docs/SKILLS_CHECK_2026-12-14.md`):

- **Gate result:** FAIL. 11 pass, 5 fail, 4 manual. All four scanners ran in 768 s.
- **Real findings:**
  - dependency advisories: 2 critical, 1 high, 2 medium;
  - 9 swallowed-exception findings, over a tolerance of 5.
- **False positives:** 4 credential hits, sent for human decision (environment reads, a test
  placeholder, a mock argument in history).
- **`/assurance-review`:** NO-GO with 11 blockers (5 security + 6 compliance) and 37 not verified.
- **Lessons:**
  - one false positive fans out to about 5 decisions;
  - pull requests need a "new vs pre-existing" view, which the gate's baseline provides;
  - a model loaded without a pinned revision is visible to review but not yet to a rule.

## 6. Numbers (as of 2026-12-14; reproduce with the command)

| Fact | Value | Reproduce |
| --- | --- | --- |
| Control sets | 28: `owasp_top10_2025` (10), `owasp_llm_2025` (10), `owasp_agentic_2026` (10), `cwe_top25` (25), `asvs_5_l1` (70), `asvs_5_l2` (253), plus 22 cheat-sheet sets with 382 controls | `uv run appsec-gate --list-sets` |
| Adapters | 6: opengrep, noir, gitleaks, osv, zap, sarif | `src/appsec_gate/adapters/__init__.py` |
| Bundled rules | 19: 12 OWASP + 7 LLM (Python) | `src/appsec_gate/rules/*.yaml` |
| Demo | 11 of 20 controls fail: A01, A03, A05, A07, A08, LLM01, LLM02, LLM03, LLM05, LLM06, LLM07 | `uv run appsec-gate --demo` |
| Tests | 124 passing; Streamlit tests skip in CI | `uv run pytest -q` |
| Regulatory packs | 9, with 48 controls (table below) | `.claude/skills/compliance-review/references/packs/` |
| Skill versions | sec-review 2026-12-14.2, compliance-review 2026-12-14.2, assurance-review 2026-12-13.3 | `grep ^version .claude/skills/*/SKILL.md` |
| Tool formats for skills | 6: claude, cursor, copilot, codex, openclaw, pi | `scripts/export_skills.py --help` |

| Pack | Region | Binding | Controls | Primary text checked |
| --- | --- | --- | --- | --- |
| ai_act | EU | statute | 8 | Yes (amended by Reg. 2026/1744). The Art. 113 / 111(4) operative text is still unread; main dates confirmed via the Commission page |
| gdpr | EU | statute | 8 | Yes |
| dora | EU | statute | 3 | **No.** EUR-Lex blocks automated fetches; as cited by safety-trust-engine |
| uk_gdpr | UK | statute | 5 | Yes, incl. S.I. 2026/82 reg. 5 |
| ai_cyber_code | UK | guidance | 4 | Yes |
| fca_ps21_3 | UK | statute (FCA rules, SYSC 15A) | 3 | Yes, 2026-12-14 |
| nist_ai_rmf | US | guidance | 5 | Yes, 2026-12-14 (two paraphrases corrected) |
| nist_ssdf | US | guidance | 8 | Yes |
| sr_26_02 | US | guidance (non-binding, per its own text) | 4 | Yes, 2026-12-14 ("SR 26-2"; generative/agentic AI out of scope) |

## 7. What is verified and what is not (say this in the docs and on a slide)

- **Verified live:**
  - the demo (D1);
  - the self-scan (D2);
  - ZAP against the running demo app (D6);
  - the LLM reviewer against an Azure AI Foundry deployment (D5);
  - the skills in Claude Code and Cursor on a real service.
- **Format-checked only:** the skill copies for Copilot, Codex, OpenClaw and Pi. No tool has loaded
  them yet.
- **Not verified:**
  - DORA and the AI Act's Art. 113 / 111(4) operative text, until the PDFs are read;
  - the "LLM Top 10 2026" (no set exists).
- **By design, never a pass:**
  - `manual` controls (ASVS, cheat sheets, Agentic);
  - the LLM reviewer's notes;
  - anything whose tool did not run.

## 8. Facts about setup (for the "how to use it" docs)

- **Install:** `uv sync` (add `--extra review` for the reviewer, `--extra ui` for the workbench). To use
  the gate from other repos, run `uv tool install --editable '.[review]'`, or set `APPSEC_GATE`.
- **Scanners:** `bash scripts/install-tools.sh ~/.local/bin` installs pinned, checksum-verified binaries.
  ZAP needs Docker.
- **Reviewer keys:** read from the environment or the gate repo's gitignored `.env` (template in
  `.env.example`). `MODEL_PROVIDER` is `openai`, `azure`/`foundry` or `anthropic`. For Azure, the
  endpoint, key and deployment are used as a matching set.
- **Skills:** `uv run python scripts/export_skills.py DEST --format FMT`, then the same with `--check`
  to confirm the copy is in step.
- **CI** (`.github/workflows/appsec-gate.yml`):
  - lint and tests;
  - `demo-gate`, which asserts the exact 11 failures;
  - `self-scan`, which must pass and uploads SARIF to GitHub code scanning on `main`.

## 9. Deliverables requested

1. **Documentation (EN + ES):**
   - a user guide: install, run, config, statuses, reading a report, decisions file, reviewer, ZAP, UI;
   - an architecture note: §3 and the evaluate rules;
   - a "standards and sources" page: sets and packs with sources and retrieval dates, and the §7
     verified/not-verified split;
   - a short "adopting it in a team" page: baseline first, decisions with owners, outbound gate step.
     Base it on `docs/LAMBDA_OUTBOUND_GATE_PATCH.md`, without any internal names.

   Keep the READMEs as they are; the new docs link to them.
2. **Slide deck**, about 15 slides, following §4 in order:
   - title;
   - the problem;
   - no silent green: a four-status diagram;
   - architecture: §3;
   - control sets;
   - adapters;
   - the demo: D1 screenshot and the 11-control list;
   - compliance packs: the table and "not legal advice";
   - assurance and decisions: a NO-GO example and a decisions.yaml snippet;
   - the LLM reviewer: advisory only, what is sent;
   - the workbench: D4 screenshot;
   - the real-world run: anonymised;
   - developer tools: 6 formats;
   - verified vs not: §7;
   - roadmap and open items: §10.

   Speaker notes in EN, with ES if asked.

## 10. Open items (for the roadmap slide)

- Read DORA and the AI Act amendment (Reg. 2026/1744) from the Official Journal PDFs.
- Re-run the real-service check with per-tool timing, and trim Noir's input if it is near its timeout.
- Learnings kept for adoption, not built yet:
  - inheriting a gate override into its compliance rows;
  - using the baseline in `/assurance-review` for pull requests;
  - a rule for `SentenceTransformer(...)` without `revision=`.
- Phase 4: an ML/AML set (`owasp_ml_top10`) with ModelScan / picklescan / fickling adapters.
- Wire `/assurance-review` into a team's outbound gate. The patch is ready; adoption is the team's call.
