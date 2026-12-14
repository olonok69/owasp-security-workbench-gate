# Skills check: /sec-review, /compliance-review, /assurance-review on a real repo

For the Claude Code session working in this repository (`/mnt/d/repos3/owasp-security-workbench-gate`).
Written 2026-12-14 by a separate session that **used** the three skills, after the HANDOVER.md state
of 2026-12-13 (session 3). Read it with `docs/HANDOVER.md`.

The check followed `document-parser-lambda/data/skills-check-2026-12-14.md`, steps 1–4. Step 5 (a
temporary `.security/decisions.yaml`) was **not** run: Juan has not authorised it yet.

## 1. Verdict

**The skills work. Their output matched the known answers in every finding, with two defects and
two gaps to fix.**

| Area | Result |
| --- | --- |
| Skills installed and visible (`~/.claude/skills/`, Lambda `.cursor/skills/`) | ✅ `export_skills.py --check` in step for both copies |
| Static checks (YAML packs, frontmatter) | ✅ |
| Scratch sample (`/assurance-review` on a throwaway repo) | ✅ NO-GO as expected; scoped override honoured; expired `accept` rejected with its reason; LLM02 still blocked when only A07 was overridden |
| Known-answer run on `document-parser-lambda` | ✅ findings identical to the table; ⚠️ mode and blocker count differ (below) |
| Gate run once, shared by both reviews | ✅ |
| No secret value printed; `data/`, `.env*` never opened | ✅ |

## 2. Known-answer run: what came out

Target: `/mnt/d/repos3/ILS_2/document-parser-lambda`, HEAD `b4dcb62`, tracked files clean (untracked
`security-compliance.yaml` as written in session 3). Gate called once:

```
/mnt/d/repos3/owasp-security-workbench-gate/.venv/bin/appsec-gate  (config picked up from the target)
```

- Elapsed **768 s** (session 3 measured 372 s). All four tools ran: opengrep 11, noir 417 (414 dropped by
  `exclude`), gitleaks 1, osv 5.
- Controls: 11 pass, 5 fail, 0 not_evidenced, 4 manual (A06, LLM04, LLM08, LLM09). Overall FAIL.
- Fail: **A03, LLM03** (pillow + sentence-transformers critical, lxml high, python-dotenv + requests
  medium, all `requirements.txt`); **A07, LLM02** (noir `src/settings.py:9,10`,
  `tests/test_sst_4743_title_boundary.py:30`; gitleaks history `tests/test_sst_4627_config_delivery.py:269`
  in commit `5842bb6`, an `IfNoneMatch=` mock argument — all false positives); **A10** (9 medium
  `py-swallowed-exception`, tolerance 5).
- LLM10 pass with 2 medium (`openai_compatible_provider.py:262,342`), under tolerance.

`/compliance-review`: DORA "not rated" (`eu_financial_entity: false`), FCA and SR 26-02 rated, **0 pass**
anywhere — as expected. Fails: GDPR-32, UKGDPR-32, AICC-7, SSDF-PS.1, SSDF-PW.4.4, SSDF-PW.7.

`/assurance-review`: **NO-GO**, "Decisions: none (.security/decisions.yaml absent)", 11 blockers
(security 5 + compliance 6), 37 not verified.

The same flow was also used on a PR branch (feature PR in that repo): the PR added no findings; NO-GO
came only from the pre-existing ones above. The skill handled "is this PR safe" well once the reviewer
separated *new* from *pre-existing* findings by hand — see gap G3.

## 3. Defects (fix these)

### D1. The gate is not found from another repo → `/sec-review` silently drops to Partial mode

The tool check in `sec-review/SKILL.md` tries `command -v appsec-gate` and `uv run appsec-gate`. From
the Lambda repo both fail: `appsec-gate` is not on PATH, and `uv run` resolves against the *target's*
project, not this one. Result: Partial mode, no `pass` possible, and nothing says why beyond "no gate".
Tool mode was only reached by calling `.venv/bin/appsec-gate` by absolute path.

Fix options (any one):
1. Install it as a tool: `uv tool install --editable /mnt/d/repos3/owasp-security-workbench-gate`
   (puts `appsec-gate` in `~/.local/bin`, already on the scanners' PATH). Simplest; document it in
   HANDOVER §setup.
2. Add a fallback to the skill's tool check: `$APPSEC_GATE` env var, then
   `uv run --project <gate repo> appsec-gate`.
3. Either way, make Partial mode **say which lookups failed** on line 3 of the report, so a reader
   knows it was a discovery problem, not a missing tool.

Juan decides whether to install; the check file says not to reinstall on his behalf.

### D2. noir runtime is close to its timeout

The whole run took 768 s, twice session 3's 372 s. The gate JSON records no per-tool timing, so the
split is not measured; noir is the likely cost (session 3 measured ~4 min for it on the 5.6 GB
`.venv`; it has no exclude flag, and the config then drops 414 of its 417 findings). If noir's share
grew in proportion, `noir.timeout: 900` has little headroom left and a slower run will time out and
degrade. First, record per-tool elapsed time in the gate JSON (`tools[].elapsed_s`), then trim. Options: run noir on a temp copy/symlink tree without `.venv`, or pass only `src/` as its
base path, or raise the timeout and say so.

## 4. Gaps (design questions for Juan)

### G1. The check table undercounts blockers

`skills-check-2026-12-14.md` expects "NO-GO with 5 blockers". The skill correctly reports 11, because
`assurance-review/SKILL.md` §4 counts a control failing in both reviews as two blockers and compliance
fails block too. **The skill is right; the table should say "5 security + 6 compliance".**

### G2. One false positive cascades into several decisions

The A07/LLM02 false positive at `src/settings.py:9-10` (environment reads) fails A07, LLM02, GDPR-32,
UKGDPR-32 and SSDF-PW.7. With "one decision per control id", clearing one false positive needs ~5
entries in `decisions.yaml`. Options: let a compliance row derived from a `gate:` control inherit that
control's override (and list it as inherited), or keep it strict and document the fan-out with an
example. Also: the test placeholder at `tests/test_sst_4743_title_boundary.py:30` fails SSDF-PS.1 by
the "real or fake" rule; worth a sentence in the pack on how to scope test fixtures.

### G3. No "new vs pre-existing" view for PRs

On a PR the useful question is "did this change add a fail?". Today the reviewer has to diff the
gate JSON against the base by hand (or run opengrep/gitleaks on the changed files only). A
`--baseline <gate.json>` (or `--changed-only <base ref>`) with a "new findings" column would make
`/assurance-review` usable as a PR gate on repos that carry legacy findings.

### G4. Findings the gate misses that a pack names

Reading the code found `src/data_extractors/doc_table_extractor.py:101`: `SentenceTransformer(...)`
loaded with no pinned `revision=` — exactly AICC-7's fail signal, reported as a "(review)" finding.
A small opengrep rule (`SentenceTransformer(...)` / `from_pretrained(...)` without `revision=`) would
make it a gate finding under A03/LLM03.

### G5. Profile flags the packs ask about but the config cannot set

AIA-50.1/50.2, GDPR-22/13.2f and UKGDPR-22C ask about `interacts_with_people`, `generates_content` and
`automated_decisions`; the config profile has no such keys, so they always land on "manual — applies
only if". Either add the flags to the `compliance.profile` schema or say in the pack that these are
always manual.

## 5. Minor observations

- `gh` was not authenticated on that machine, so CI status was "not checked", which the skill handles
  correctly (line 3).
- The target checkout was on a branch deleted upstream; the skill reports the working tree, not the
  base branch. Worth one line in the report showing the branch and whether it still exists upstream.
- Report shapes (line 2 one-liner, Blockers, "Not verified" lines, sources) were easy to produce from
  the SKILL.md alone; no ambiguity there.

## 6. Artifacts

Gate output of the known-answer run (session scratchpad, may be cleared on reboot):
`/tmp/claude-1000/s/686950948999/scratchpad/gate_repo.rw0m/appsec-20261214T150709Z.{json,md,sarif}`.
Nothing was committed or written in the Lambda repo.

## 7. Suggested next steps for this repo

1. D1: pick a discovery fix; add a test that the tool check finds the gate from a foreign cwd.
2. Update the check table (G1) and re-run step 4; then step 5 once Juan agrees.
3. D2: trim noir's input; record the new elapsed time.
4. Discuss G2/G3 with Juan before implementing — both change the decisions model.
