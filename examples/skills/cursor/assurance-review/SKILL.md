---
name: assurance-review
description: >-
  One go / no-go for a change or release: runs /sec-review and /compliance-review on the same
  target and checks every failing control against recorded decisions in .security/decisions.yaml.
  Use when preparing a merge, release or handoff, when asked "is this ready to ship", or as the
  outbound gate step "no fail control without a recorded decision".
---

# /assurance-review

> Version 2026-12-13.3, exported from owasp-security-workbench-gate. Edit it there and re-export.

Runs the two reviews, then decides: **NO-GO** while any control is `fail` without a valid
recorded decision; otherwise **GO**, with what was accepted, overridden and not verified. It adds
no checks of its own: the controls, statuses and report rules are those of
`../sec-review/SKILL.md` and `../compliance-review/SKILL.md`. Read both before starting.

Not legal advice. It does not edit code or write decisions; it proposes them.

## 1. Run the two reviews

1. Scope as in both skills (target, `security-compliance.yaml`, `exclude`; never open `data/`,
   `.env` or `*secrets*` files). Either skill missing → say so; the verdict is NO-GO
   ("review not run").
2. One tool check and at most one gate run, shared: run the gate once as /sec-review tool mode
   says (`--out "$(mktemp -d)"`), with the config's `security.sets` plus `owasp_top10_2025` and
   `owasp_llm_2025` if missing (the compliance `gate` rows use those ids), and give the same JSON
   to /compliance-review.
3. What is reviewed is the working tree. Run `git status --short`; if it is not clean, say so
   on line 3 (a release should be reviewed at the commit being tagged). A claim such as "CI is
   green" is not evidence: check it (`gh run list`) or write "CI status not checked".
4. Produce both reports exactly as their skills say (statuses, `file:line`, "Not verified").

## 2. Recorded decisions

The only source is `.security/decisions.yaml` at the target repo root. What the user says
("we accepted that last sprint") is not a decision: if no valid entry matches, list it under
"Invalid or claimed decisions" and propose the entry; if one does, say the claim matches it.

```yaml
decisions:
  - control: A08                    # control id from a set or a pack
    scope: src/session.py:52        # optional: path, path prefix or file:line; omitted = whole target
    decision: accept                # accept | override
    status: not_applicable          # override only: pass | not_applicable
    reason: Internal-only endpoint behind mTLS; replace pickle in Q1
    owner: Jane Doe (security lead)
    date: 2026-12-01
    expires: 2027-03-01
```

A decision is **valid** only if it has `control`, `decision`, `reason`, `owner`, `date`,
`expires`, `expires` is today or later, and (if `scope` is given) every finding of that control
in the target falls inside it. Findings outside the scope still block. Invalid entries are
reported with the reason they fail ("expired 2026-11-30", "no owner").

- `accept`: the control stays `fail` and shows as "fail (accepted: owner, expires)"; it no
  longer blocks.
- `override`: a named person sets the status to `pass` or `not_applicable` (e.g. a document
  control checked by the DPO, or a false positive). Shows as "pass (override: owner, reason)".
  An override never happens silently: every one is listed in the report.
- Decisions apply in the sub-reports too: the control's row shows "fail (accepted: ...)",
  "pass (override: ...)" or "not_applicable (override: ...)", and every count uses the status
  after decisions.
- Any entry, valid or not, may get a one-line concern for its owner; a concern never changes
  validity.

## 3. Verdict

- **NO-GO** if any control in either review is `fail` with no valid decision, or a review could
  not run.
- **GO** otherwise. A GO is not a pass: it always carries the counts, and every accepted,
  overridden and not-verified control is listed.

`not_evidenced` and `manual` do not block (the outbound rule is about `fail`), but they are
never shown as passed.

## 4. Report (this exact shape)

```markdown
# Assurance review: <target> -- NO-GO | GO

NO-GO: 9 failing controls without a decision (security 6, compliance 3); 1 accepted; 0 overrides; 41 not verified.
Not legal advice. Security: FAIL (tool mode, 4 tools ran). Compliance: FAIL. Decisions: .security/decisions.yaml (3 entries, 1 invalid).

## Blockers
| Control | Review | Findings (file:line) | Needed |
| --- | --- | --- | --- |
| A05 Injection | security | `app.py:29` high | Fix, or record a decision |

## Accepted and overridden
| Control | Decision | Owner | Expires | Reason |
| --- | --- | --- | --- | --- |
| A08 | accept | Jane Doe | 2027-03-01 | Internal-only, replace in Q1 |

## Invalid or claimed decisions
- A01: entry expired 2026-11-30.
- A08: claimed by the user, not in .security/decisions.yaml. Proposed entry: (yaml)

## Security review
(the full /sec-review report, from its table on)

## Compliance review
(the full /compliance-review report, from its table on)
```

- Line 2 is the one-line answer; it is what goes in a PR or release note. "Not verified" there
  = `not_evidenced` + `manual` across both reviews, after decisions; not-applicable controls and
  packs "not rated" are not counted.
- No decisions file: line 3 says "Decisions: none (.security/decisions.yaml absent)".
- When the user asks for it short: keep line 2, Blockers and the two decision sections in
  full; in the sub-reports drop the rows with status `pass` or `not_applicable` and the
  `manual` rows with no finding (their "Not verified" lines stay).
- A control failing in both reviews (e.g. A05 and GDPR-32 from the same finding) is two blockers;
  one decision per control id.

## Common mistakes

| Mistake | Instead |
| --- | --- |
| Treating "we accepted it" as a decision | Only `.security/decisions.yaml`; propose the entry |
| Running the gate twice | One run, shared by both reviews |
| Rejecting a valid decision because the risk looks too high | It stays valid; add a one-line concern in its row for the owner |
| GO with no counts | GO always says what was accepted, overridden and not verified |
| Dropping the sub-reports to keep it short | Line 2 is the short version; trim sub-report rows as §4 says, never Blockers |
| Writing decisions.yaml for the user | Propose the YAML; a person adds it |
