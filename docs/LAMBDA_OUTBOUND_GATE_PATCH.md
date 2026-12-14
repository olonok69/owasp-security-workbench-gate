# Patch: `/assurance-review` as a step of document-parser-lambda's outbound gate

This adds one step to the Lambda repo's outbound gate. Apply it on the main desktop, on a fresh branch from
`origin/development`, after the team agrees. Written 2026-12-14 in owasp-security-workbench-gate. Nothing
in the Lambda repo was changed.

The patch is written as text blocks with insertion anchors, not as a unified diff. A diff's context lines
would copy internal ticket ids and infrastructure names into this public repo.

## 0. Before you apply it

1. **Where the files come from.** In the Lambda repo, `CLAUDE.md` is gitignored and `.cursor/` is
   untracked. Both, and `WORKING_DAY.md`, are installed by the agent kit from the shared record (the
   `day` skill, step 2b). If you edit only the local copies, the next kit update overwrites them.
   Make the same edits in the kit's source copies, on the publisher machine, and let `/day start`
   distribute them.
2. **Prerequisites on each machine:**
   - The gate is on `PATH`: `uv tool install --editable '<path>/owasp-security-workbench-gate[review]'`.
   - The four scanners are in `~/.local/bin`. Install them with `bash scripts/install-tools.sh ~/.local/bin`
     from the gate repo.
   - The skills are exported, and `--check` reports `in step` for `~/.claude/skills` and
     `.cursor/skills`.
3. **Config.** Decide whether to commit `security-compliance.yaml` (today it is untracked in Lambda). Its
   `exclude` list keeps `data/` and `.env*` out of every scan.
4. **Existing findings would block every ticket.** On 2026-12-14 `/assurance-review` said NO-GO with 11
   blockers on code that predates any ticket. Pick one approach before the step goes live:
   - **Baseline (recommended):**
     1. On `development`, run `appsec-gate . --write-baseline`. It writes `.security/baseline.json`.
     2. Set `baseline: .security/baseline.json` in `security-compliance.yaml`.
     3. The gate then judges only new findings, and pre-existing ones stay listed as baselined.
     4. Rewrite the baseline only on purpose, through review.
   - **Recorded decisions:** a lead writes one entry in `.security/decisions.yaml` for each pre-existing
     blocker, with an owner, a reason and an expiry. One false positive can need several entries,
     because it fails a security control and the compliance rows that use it.
5. **No code to a model provider.** `appsec-gate --review` (the advisory LLM reviewer) sends source
   code to a model provider. It stays off in this repo unless the team approves.

## 1. `.cursor/rules/02-gates-and-handoff.mdc`

**a.** In the heading `## Outbound gate (before "done") — five checks`, change `five` to `six`.

**b.** Insert this block after check 5 (the line that starts `5. **Look at the output**`) and before the
line that starts `Also watch:`:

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

## 2. `CLAUDE.md`, rule 5

**a.** In the line `- **Outbound quality gate (before handover) — FIVE mandatory checks:**`, change `FIVE`
to `SIX`. The checks are numbered 0–4 today, so this adds item 5.

**b.** Insert this item after item 4 (the paragraph that starts `4. **Look at the output before the PR.**`
and ends with its `Pattern:` reference), at the same indentation:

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

## 3. `WORKING_DAY.md` §4 ("Both, before you hand anything off")

The `02-gates-and-handoff.mdc` rule calls §4 the canonical statement of the outbound gate, with "the same
checks, in the same order". So add the same step there: a row or numbered item placed right after "look
at the output" and before the sanitise step. Use the wording of block 1b. This file was not read for this
patch (it lives under `data/`), so check its table format before inserting.

## 4. Check after applying

1. `/day start` on a second machine shows the new step after the kit update.
2. On a small branch, `/assurance-review` runs once and its report has line 2 (verdict and counts) and
   `Decisions:`.
3. With the baseline in place, a clean branch is GO and lists what is not verified. A branch that adds
   a weakness (for example a `subprocess` call with `shell=True` in a scratch file) is NO-GO, and that
   finding is the only blocker.
