# Adopting appsec-gate in a team

Author: Juan Huertas. State of the repository on 2026-12-14. Spanish version:
[adopting-in-a-team_es.md](adopting-in-a-team_es.md). Commands and file formats are in the
[user guide](user-guide.md).

This page is for a team that wants to add the gate, and `/assurance-review`, to the checks a developer
runs before handing a change over. It is based on a first adoption on an internal document-parsing
service (Python, AWS Lambda, LLM-backed). The patch for that service is ready; whether and when to adopt it
is the team's call.

## 1. The rule to adopt

> **No `fail` control without a recorded decision.**

Before a change is handed over, `/assurance-review` runs on the branch. NO-GO means some control fails
and no valid decision covers it. The developer fixes it, or a lead records a decision. A GO is not a
pass: it always lists what was accepted, overridden and not verified, and those counts go into the
handover note.

## 2. Steps

### Step 1. Install on every machine

- The gate on `PATH`: `uv tool install --editable '<path>/owasp-security-workbench-gate[review]'`
  (or set `APPSEC_GATE`).
- The scanners: `bash scripts/install-tools.sh ~/.local/bin` from the gate repository.
- The skills, in the formats the team uses, then a drift check:

  ```bash
  uv run python scripts/export_skills.py ~/.claude/skills --format claude --check
  uv run python scripts/export_skills.py <repo>/.cursor/skills --format cursor --check
  ```

  Both should report the copy as in step.

If the team distributes its agent rules from a shared kit, make every edit in the kit's source copy.
A local edit is overwritten at the next kit update.

### Step 2. Write `security-compliance.yaml`

- Start from the example in the user guide.
- Exclude every folder that holds client or production data (for example `data/`), and `.env*`. The
  exclusion keeps them out of every scan, and the skills never open them.
- On a large repository, stop scanners from reading big folders: opengrep `exclude`, gitleaks
  `history: true`, osv `lockfiles` and `no_resolve: true`, and a noir `timeout`.
- Set the `compliance.profile`. Legal flags (`high_risk`, `uk_fca_firm`, `us_banking_org`, and so on) are
  decided by a person who knows the legal position, never inferred.
- Decide whether the file is committed. Committing it makes every machine judge the same way.

### Step 3. Baseline first

Existing code usually fails before any change is made. In the first adoption, `/assurance-review` said
NO-GO with 11 blockers on code that predated any ticket. Without a baseline, every ticket would be
blocked by old findings.

**Recommended:**

1. On the main development branch, run `appsec-gate . --write-baseline`. It writes
   `.security/baseline.json`.
2. Set `baseline: .security/baseline.json` in `security-compliance.yaml` and commit both.
3. From now on the gate judges only new findings. Old ones stay listed as baselined.
4. Rewrite the baseline only on purpose, through review.

**Alternative:** a lead records one decision per pre-existing blocker in `.security/decisions.yaml`. This
makes each old finding visible and owned, but costs more: one false positive can need several entries,
because it fails a security control and every compliance row that relies on it (see section 4).

### Step 4. Decisions with owners

- Decisions live in `.security/decisions.yaml` at the repository root, reviewed like code.
- Each one names the control, the decision (`accept` or `override`), a reason, an owner, a date and an
  expiry. A `scope` limits it to a path or a `file:line`.
- Only a lead writes decisions. **Never write a decision to make your own change pass.**
- Expired, ownerless or out-of-scope entries block, and the report says why.
- Review expiring decisions on a schedule (for example each quarter).

### Step 5. Add the outbound step

Add this check to the team's handover checklist, after "look at the output" and before any final
clean-up step such as sanitising the diff:

```markdown
**Security and compliance assurance.** Run `/assurance-review` on the branch (one gate run shared by
`/sec-review` and `/compliance-review`). NO-GO means a control fails with no valid recorded decision:
fix it, or get a lead to record a decision in `.security/decisions.yaml` (`accept` or `override`, with
owner, reason, date and expiry). Never write a decision to make your own change pass. A GO is not a
pass: copy its counts (accepted, overridden, not verified) into the next-actions note. If the gate or
the scanners are missing, the report says so on its `Missing:` line. That is not a GO; install them.
```

Write the same step, in the same order, in every place the team states its handover checklist (agent
rules, contributor guide, working-day notes), so they do not drift.

### Step 6. Optional CI job

A job that installs the scanners and runs `appsec-gate .` in tools-only mode, with the exit code
deciding. Keep `--review` out of CI.

### Step 7. Check it works

1. A second machine picks up the new step after the kit update.
2. On a small branch, `/assurance-review` runs once, and its report has the verdict line with counts and a
   `Decisions:` line.
3. With the baseline in place, a clean branch is GO and lists what is not verified.
4. A branch that adds a weakness (for example a `subprocess` call with `shell=True` in a scratch file) is
   NO-GO, and that finding is the only blocker.

## 3. Sending code to a model provider

`appsec-gate --review` sends source code to a model provider. Keep it **off** in a team repository
unless the team, and the owner of the code, approve it. The gate and the three skills work without it.

## 4. What the first adoption taught

From a run of the three skills on the internal document-parsing service, before adoption:

- **Gate result:** FAIL. 11 pass, 5 fail, 4 manual. All four scanners ran, in 768 seconds.
- **Real findings:** dependency advisories (2 critical, 1 high, 2 medium), and 9 swallowed-exception
  findings against a tolerance of 5.
- **False positives:** 4 credential hits (environment reads, a test placeholder, a mock argument in git
  history), sent for a human decision.
- **`/assurance-review`:** NO-GO with 11 blockers (5 security + 6 compliance) and 37 controls not verified.

Lessons:

1. **One false positive fans out to about five decisions.** A credential false positive fails A07 and
   LLM02, and the compliance rows that rely on them (GDPR Art. 32, UK GDPR Art. 32, SSDF PW.7). Either
   record each, or tune the scanner rule once. Inheriting a gate override into its compliance rows is a
   possible improvement, not built yet.
2. **Pull requests need a "new vs pre-existing" view.** The gate's baseline gives it. Using the baseline
   inside `/assurance-review` for pull requests is a possible improvement, not built yet.
3. **Some risks are visible to review but not yet to a rule.** A model loaded without a pinned revision
   (`SentenceTransformer("...")` without `revision=`) was spotted in review; the existing rule only
   covers `from_pretrained(...)`.
4. **Measure before trimming.** The run took twice as long as the first one. Per-tool timing is now in the
   report (`elapsed_s`); trim the slowest tool's input once a run shows the split.

## 5. Checklist

- [ ] Gate, scanners and skills installed on every machine; `--check` in step
- [ ] `security-compliance.yaml` written, data folders and `.env*` excluded, profile set by a person
- [ ] Baseline written on the main branch and committed
- [ ] Decision owners named; expiry review scheduled
- [ ] Outbound step added everywhere the checklist is stated
- [ ] `--review` off unless approved
- [ ] Verification steps (section 2, step 7) passed
