# Handover to the document-parser repo's agent: adopt the security gate and skills

For the AI coding agent (Claude Code or Cursor) working in the internal document-parsing service's
repository (`document-parser-lambda`). Written 2026-12-14 in `owasp-security-workbench-gate`, the
**gate repo**. Juan hands it over; the team decides what goes live. Read all of it before changing
anything.

This file replaces the earlier "outbound gate patch" of the same name. The patch text is still here, in
§6, unchanged in substance.

> **Rules of this handover.**
> - Nothing in this file may copy internal ticket ids, client names or infrastructure names into the gate
>   repo, which is public. Write those only in the document-parser repo.
> - Never read, copy or quote anything from that repo's `data/` folder into reports, prompts or examples.
>   Your own repo's `CLAUDE.md`, `AGENTS.md` and `.cursor/rules` take precedence over this file there.
> - No AI attribution in commits, PRs or files. A person commits and pushes.

## 1. What you are adopting

| Piece | What it does | Where it lives |
| --- | --- | --- |
| `appsec-gate` | CLI: runs opengrep, noir, gitleaks and osv-scanner, maps findings to OWASP control sets, rates each control `pass` / `fail` / `not_evidenced` / `manual`, exits 1 on FAIL | Gate repo, installed on `PATH` |
| `/sec-review` (2026-12-14.2) | Security review, control by control. Tool mode runs the gate; read mode never gives `pass` | Exported into `~/.claude/skills/` and `.cursor/skills/` |
| `/compliance-review` (2026-12-14.2) | Code-level evidence for 9 regulatory packs (48 controls). Not legal advice | Same |
| `/assurance-review` (2026-12-13.3) | One GO / NO-GO: NO-GO while any control fails without a valid decision in `.security/decisions.yaml` | Same |
| `security-compliance.yaml` | One config read by the gate and the three skills | Root of the document-parser repo |

The rule being adopted: **no `fail` control without a recorded decision.** A GO is not a pass: it lists
what was accepted, overridden and not verified.

The user-facing docs are in the gate repo: `docs/user-guide.md`, `docs/architecture.md`,
`docs/standards-and-sources.md` and `docs/adopting-in-a-team.md` (each with an `_es` version).

## 2. What changed since the skills check of 2026-12-14

The first check (`docs/SKILLS_CHECK_2026-12-14.md` in the gate repo) ran the skills on this repo before
these changes. Expect differences on the next run:

| Change | Effect on this repo |
| --- | --- |
| Gate lookup: `PATH`, then `$APPSEC_GATE`, then `uv run` (D1) | From this repo the gate must be on `PATH` or in `APPSEC_GATE`. If not, the report says `gate: not found (...)` on its `Missing:` line. That is not a GO |
| Per-tool time (`elapsed_s`) in console, JSON and Markdown (D2) | Measure which scanner takes the time. The last run took 768 s against 372 s before; noir is the suspect |
| Rule `llm-unpinned-model-revision` (G4) matches only `$M.from_pretrained("...")` without `revision=` | `SentenceTransformer("...")` without `revision=` is still not caught by a rule. Review can see it; record it as a known gap. (An earlier note expected a new finding here; the rule as written does not produce it) |
| `llm-secret-in-system-prompt` now also carries LLM02 | No expected effect here, but LLM02 counts may differ |
| Profile flags `interacts_with_people`, `generates_content`, `automated_decisions` (G5) | This repo's `security-compliance.yaml` does not set them yet. Set them (a person decides; see §3 step 3) |
| Cheat-sheet sets (`cheatsheet:<Name>`), LLM reviewer (`--review`), workbench UI, ZAP adapter | Optional. **Keep `--review` off in this repo** unless the team approves sending code to a model provider |

## 3. Your tasks, in order

### Step 1. Install on this machine (Claude Code and Cursor)

From the gate repo, after `git pull`:

```bash
cd <path>/owasp-security-workbench-gate
uv tool install --editable '.[review]'               # appsec-gate on PATH, tracking this checkout
bash scripts/install-tools.sh ~/.local/bin           # opengrep, noir, gitleaks, osv-scanner (pinned, sha256)
export PATH="$HOME/.local/bin:$PATH"
uv run python scripts/export_skills.py ~/.claude/skills --format claude
uv run python scripts/export_skills.py ~/.claude/skills --format claude --check
uv run python scripts/export_skills.py <document-parser-repo>/.cursor/skills --format cursor
uv run python scripts/export_skills.py <document-parser-repo>/.cursor/skills --format cursor --check
```

Both `--check` runs must report the copy as in step. Never edit an exported copy by hand: skills are
edited only in the gate repo's `.claude/skills/`, then re-exported.

Check from the document-parser repo that the gate is found: `command -v appsec-gate`.

**Where the files really come from.** In this repo `CLAUDE.md` is gitignored and `.cursor/` is untracked.
Both, and `WORKING_DAY.md`, are installed by the agent kit from the shared record (the `day` skill,
step 2b). A local edit is overwritten at the next kit update. So:

- the skills themselves are installed by `export_skills.py` (above), not by the kit, unless the team
  decides to add them to the kit (see §5, decision 1);
- the rule and checklist edits of §6 go into the **kit's source copies**, on the publisher machine, and
  `/day start` distributes them.

### Step 2. Re-run the known-answer check

Before wiring anything, confirm the instrument works here (this is check 0 of the methodology's outbound
gate: validate the measuring instrument on a known-answer case).

1. On `development`, clean tree, run `/assurance-review` once in Claude Code and once in Cursor.
2. Compare with the known answers of the first check: gate FAIL with 11 pass, 5 fail, 4 manual; fails on
   A03/LLM03 (5 dependency advisories), A07/LLM02 (4 credential false positives), A10 (9 swallowed
   exceptions, tolerance 5); `/assurance-review` NO-GO with 11 blockers (5 security + 6 compliance).
   Dependency counts may have moved if `requirements.txt` changed since; say so if they did.
3. Record per-tool `elapsed_s`. If noir takes most of the time and is near its `timeout: 900`, trim its
   input (run it on `src/` only, or on a copy without `.venv`) and record the new time.
4. Update the expected table in this repo's shared record (it said 5 blockers; the right number is 11).
5. Put the results in the shared record, not in the gate repo.

### Step 3. Update `security-compliance.yaml`

It exists here, untracked. Keep the pre-scan settings that made the first run work:

```yaml
security:
  sets: [owasp_top10_2025, owasp_llm_2025]
  tools:
    opengrep: {exclude: [data, .tmp]}
    noir: {timeout: 900}
    gitleaks: {history: true}                            # committed history only
    osv: {lockfiles: [requirements.txt], no_resolve: true}   # resolution hangs on the private git+ssh dependency
  tolerances: {critical: 0, high: 0, medium: 5}
  exclude: [data/, .tmp/, .venv/, .env]
  baseline: .security/baseline.json                      # after step 4
compliance:
  packs:
    eu: [ai_act, gdpr, dora]
    uk: [uk_gdpr, ai_cyber_code, fca_ps21_3]
    us: [nist_ai_rmf, nist_ssdf, sr_26_02]
  profile:
    ai_system: true
    generative_ai: true
    # set by a person, never inferred:
    high_risk: false
    gpai_systemic: false
    eu_financial_entity: false
    uk_fca_firm: true
    us_banking_org: true
    # new flags: propose values with file:line evidence, a person confirms
    interacts_with_people: <?>
    generates_content: <?>
    automated_decisions: <?>
```

Propose the three new flags with evidence; do not set legal flags yourself. Ask whether the file should
be committed (recommended: yes, so every machine judges the same way).

### Step 4. Baseline first

Existing findings would block every ticket. Recommended:

1. On `development`: `appsec-gate . --write-baseline` → `.security/baseline.json`.
2. Set `baseline: .security/baseline.json` (step 3) and commit both, through review.
3. From then on only new findings block. Rewrite the baseline only on purpose, through review.

The alternative (one decision per pre-existing blocker) is heavier: one credential false positive fails
A07 and LLM02 and the compliance rows built on them (GDPR-32, UKGDPR-32, SSDF-PW.7), so it needs about
five entries.

Known gap: the skills do not yet read the baseline themselves to tell "new" from "pre-existing" in a
PR. The gate does (baselined findings do not block), so with a baseline in place the verdict is right;
the report just lists baselined findings separately.

### Step 5. Decisions file

Create `.security/decisions.yaml` only when a lead asks for it, with real owners. Format and validity
rules: `docs/user-guide.md` §9 in the gate repo. Never write a decision to make your own change pass. A
claim in chat is not a decision: propose the entry and let a lead write it.

### Step 6. Wire `/assurance-review` into the outbound gate

Apply §6 in the kit's source copies once the team agrees. Then the check in §7.

### Step 7. Day-to-day trial

Run the trial in §4 for at least two weeks of real tickets, in both Claude Code and Cursor.

## 4. How it fits the AI-coding methodology

The methodology's outbound gate has five checks (0 to 4) before "done": (0) validate the measuring
instrument on a known-answer case, (1) reproduce at the real output stage, (2) match the contract on the
member list, (3) verify inside the deployed image, (4) look at the output before the PR. Then
"Document + sanitise" (`sanitise-diff`).

`/assurance-review` adds a sixth check, after (4) and before sanitise:

| Methodology idea | How the gate and skills follow it |
| --- | --- |
| A green gate can prove nothing (broken instrument, a gate that couldn't fail) | `not_evidenced` is never `pass`; a missing tool shows on `Missing:`; the demo proves the gate can fail; step 2 above is the known-answer case for this repo |
| Evidence over claims | Every finding is `file:line`; every regulatory control quotes its primary text; a claim in chat is not a decision |
| Look at the output | The report has a fixed shape: verdict line with counts, blockers, accepted / overridden, not verified |
| Hand-off note | A GO's counts (accepted, overridden, not verified) go into the next-actions note |
| Sanitise before sharing | `sanitise-diff` still runs after the assurance step; the gate never prints a secret value; `data/` is excluded and never opened |
| Agent-agnostic | Same skills in Claude Code (`~/.claude/skills`) and Cursor (`.cursor/skills`), one source, drift-checked |

Where it slots in the working day: `/day start` (kit update brings the step) → work on the ticket →
outbound gate checks 0–4 → **`/assurance-review`** → `sanitise-diff` → PR → `/day end` (results to the
shared record).

## 5. Decisions for the team (do not decide them yourself)

1. **Skills in the kit or installed separately?** Today they are exported per machine. Adding them to the
   kit makes `/day start` install them, but the kit would then need re-publishing at each skill version.
2. **Commit `security-compliance.yaml` and the baseline?** Recommended yes.
3. **CI job in the PR validation workflow:** `appsec-gate .` in tools-only mode on the repo's runner,
   exit code deciding. Optional; no `--review` there.
4. **One false positive, several decisions (G2):** record each, or tune the scanner rule once (for example
   noir's passive secret rules on environment reads). A gate change to inherit overrides into compliance
   rows is possible but not built.
5. **`--review` (LLM reviewer):** stays off. Sending this repo's code to a model provider needs the team's
   and the code owner's approval.

## 6. The outbound-gate patch (apply in the kit's source copies)

Written as text blocks with insertion anchors, not as a unified diff, so no context line copies internal
names into the gate repo.

### 6.1 `.cursor/rules/02-gates-and-handoff.mdc`

**a.** In the heading `## Outbound gate (before "done") — five checks`, change `five` to `six`.

**b.** Insert after check 5 (the line that starts `5. **Look at the output**`) and before the line that
starts `Also watch:`:

```markdown
6. **Security and compliance assurance.** Run `/assurance-review` on the branch (one gate run shared by
   `/sec-review` and `/compliance-review`). NO-GO means a control fails with no valid recorded decision:
   fix it, or get a lead to record a decision in `.security/decisions.yaml` (`accept` or `override`, with
   owner, reason, date and expiry). Never write a decision to make your own change pass. A GO is not a
   pass: copy its counts (accepted, overridden, not verified) into the next-actions note. If the gate or
   the scanners are missing, the report says so on its `Missing:` line. That is not a GO; install them.
```

**c.** In `## Document + sanitise`, step 2 stays as it is. `sanitise-diff` still runs after the assurance
step.

### 6.2 `CLAUDE.md`, rule 5

**a.** In the line `- **Outbound quality gate (before handover) — FIVE mandatory checks:**`, change `FIVE`
to `SIX`. The checks are numbered 0–4 today, so this adds item 5.

**b.** Insert after item 4 (the paragraph that starts `4. **Look at the output before the PR.**` and ends
with its `Pattern:` reference), at the same indentation:

```markdown
     5. **Security and compliance assurance — `/assurance-review` (from <date the team adopts it>).**
        One go / no-go from `/sec-review` and `/compliance-review` on the branch, with one shared
        `appsec-gate` run. NO-GO = a control fails with no valid decision in `.security/decisions.yaml`.
        Fix it, or have a lead record `accept` / `override` (owner, reason, expiry). Never write a
        decision for your own change. Pre-existing findings are baselined (`.security/baseline.json`),
        so only what this change adds can block. GO is not a pass: its counts (accepted, overridden,
        not verified) go into the next-actions note. The LLM reviewer (`--review`) is off: it would
        send code to a model provider.
```

### 6.3 `WORKING_DAY.md` §4 ("Both, before you hand anything off")

The rule file calls §4 the canonical statement of the outbound gate, with "the same checks, in the same
order". Add the same step there, right after "look at the output" and before the sanitise step, with the
wording of 6.1b. Check its table format before inserting.

### 6.4 `AGENTS.md`

If it restates the outbound gate, add the same step in the same place, so Claude Code, Cursor and any
other agent read one checklist.

## 7. Check after applying, and what to measure in the trial

After applying:

1. `/day start` on a second machine shows the new step after the kit update.
2. On a small branch, `/assurance-review` runs once; its report has line 2 (verdict and counts) and a
   `Decisions:` line.
3. With the baseline in place, a clean branch is GO and lists what is not verified.
4. A branch that adds a weakness (for example a `subprocess` call with `shell=True` in a scratch file) is
   NO-GO, and that finding is the only blocker. Delete the scratch file afterwards.

During the trial, record per ticket in the shared record (never in the gate repo):

| Measure | Why |
| --- | --- |
| Agent (Claude Code or Cursor), verdict, counts | Do both agents give the same verdict on the same branch? |
| Wall time of the run, and per-tool `elapsed_s` | Is it fast enough to run on every ticket? |
| New blockers: real, false positive, or needs a decision | False-positive rate; which rules need tuning |
| Decisions written: who, which control, expiry | Is the decision flow usable; does the fan-out (G2) hurt? |
| Anything the review spotted that no rule caught | Candidates for new rules (like the unpinned model revision) |
| Times the step was skipped, and why | Friction to remove |

At the end of the trial, write a short summary for Juan: what to keep, what to tune, which of §5's
decisions the team took. Gate or skill changes go back to the gate repo as requests, not as edits to the
exported copies.
