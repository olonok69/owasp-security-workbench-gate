# Handoff: the skills-check session closes, this session takes over

For the Claude Code session working in this repository. Written 2026-12-14 by the session that ran the
skills check from the Lambda repo (`document-parser-lambda`). That session is ending: **you own
everything from here.** Juan will then move to the main desktop and update the skills there.

Read with `docs/HANDOVER.md` and `docs/SKILLS_CHECK_2026-12-14.md` (committed in `9a6af57`).

## 1. State of this repo when this note was written (after `git fetch`)

- `main` is level with `origin/main` (HEAD `bdfb95c`, merge of PR #3).
- Committed and pushed: `/sec-review` and `/compliance-review` at **2026-12-14.1**,
  `/assurance-review` at **2026-12-13.3**, the skills-check report.
- **Not committed (your work in progress):** 23 modified files (+263 / −151) and 3 untracked:
  - skills: `sec-review` and `compliance-review` `SKILL.md` at **2026-12-14.2**; packs ai_act, dora,
    fca_ps21_3, nist_ai_rmf, sr_26_02, uk_gdpr; matching Cursor copies in `examples/skills/cursor/`
  - gate: `catalog.py`, `rules/python-llm.yaml`, `demo/opengrep.sarif`, `tests/test_evaluate.py`,
    `.github/workflows/appsec-gate.yml`; README, README_es, HANDOVER
  - untracked: `scripts/build_cheatsheet_sets.py`, `src/appsec_gate/sets/cheatsheets/`,
    `tests/test_cheatsheet_sets.py`

⚠️ **Until those are committed and pushed, the main desktop can only get the .1 skills.** Do not lose
the untracked files: `git add` them explicitly.

## 2. Where the skills-check findings stand (checked against the working tree)

| Item in SKILLS_CHECK_2026-12-14.md | Status |
| --- | --- |
| D1 gate not found from another repo | ✅ Fixed: the tool check now tries PATH, then `$APPSEC_GATE`, then `uv run`, and says which failed. `appsec-gate` is now on PATH here (`~/.local/bin`). |
| D2 noir near its timeout, no per-tool time | ◐ Partly: `elapsed_s` per tool is now recorded (`cli.py:132`, `models.py:96`). Not yet re-measured on the Lambda repo; noir's input not trimmed. |
| G1 check table says 5 blockers, skill says 11 | ⬜ Open: the table is in the Lambda repo's `data/skills-check-2026-12-14.md` (shared record), not here. Update it there. |
| G2 one false positive needs ~5 decisions | ⬜ Open: nothing in the assurance or compliance skill about inheriting a gate override. Needs Juan's decision. |
| G3 no new-vs-pre-existing view | ◐ The gate has `--write-baseline` / `.security/baseline.json`. The skills don't yet say how to use it for a PR. |
| G4 unpinned model revision not caught | ✅ Rule `llm-unpinned-model-revision` in `rules/python-llm.yaml`. Re-run on the Lambda repo should report `doc_table_extractor.py:101`. |
| G5 profile flags missing | ✅ `interacts_with_people` (and the other flags) are now in the compliance profile. Lambda's `security-compliance.yaml` (untracked there) does not set them yet. |

The check's step 5 (a temporary `.security/decisions.yaml` in the Lambda repo) was **never run**; Juan
has not authorised it.

## 3. To do before Juan moves to the main desktop

1. `uv run pytest -q` and `ruff check` pass.
2. `scripts/export_skills.py --check` against `~/.claude/skills/` and the Lambda
   `.cursor/skills/`; re-export if they drift (the installed copies on this machine may be older than .2).
3. Juan commits and pushes, including the 3 untracked paths. (You don't commit; Juan does, as before.)
4. On the main desktop: pull, `uv tool install --editable .` (or set `APPSEC_GATE`), install the
   scanners in `~/.local/bin`, export the skills, `--check`.
5. Optional: re-run the known-answer check on the Lambda repo to confirm D2's timing and G4's new
   finding, then update the expected table there (G1).

## 4. Left behind by the closing session (not in this repo)

- A scratch worktree of a Lambda PR at `/tmp/claude-1000/s/686950948999/scratchpad/pr305` and local
  branch `pr-305` in the Lambda repo. Juan may remove them:
  `git worktree remove /tmp/claude-1000/s/686950948999/scratchpad/pr305 && git branch -D pr-305`.
- Nothing was pushed to the shared record (`/day end` skipped on purpose) and nothing committed in the
  Lambda repo.
