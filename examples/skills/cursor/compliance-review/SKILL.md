---
name: compliance-review
description: >-
  Read-only review of code-level evidence for regulatory obligations (EU AI Act, GDPR, DORA, UK
  GDPR, UK AI Cyber Code, FCA PS21/3, NIST AI RMF, NIST SSDF, SR 26-02), control by control. Use
  when asked whether a repo, service or release is compliant, for a compliance report or release
  attestation, or when security-compliance.yaml has a compliance section.
---

# /compliance-review

> Version 2026-12-14.1, exported from owasp-security-workbench-gate. Edit it there and re-export.

Maps a codebase to regulatory controls and gives each control a status backed by `file:line`
or by a run artifact. The controls are `references/packs/<pack>.yaml`: each has `ref`,
`binding` (statute / guidance / supervisory), `evidence` (code / run / document), `signals`,
`checklist`, and may carry `requires` (applicability; a pack may carry it too), `gate` (security controls whose
failure is a finding here) and `st` (its entry in safety-trust-engine output).

It is **not legal advice** and never says a system "is compliant". It reports technical
evidence. It does not edit code; it proposes fixes.

## 1. Scope

- Target: the path the user names, else the repo root, minus the config's `security.exclude`
  (a path the user names wins over `exclude`). Never open `data/`, `.env` or any
  `*secrets*` file. A secret is reported by `file:line` and rule, never by value.
- Packs: `compliance.packs` in `security-compliance.yaml` at the repo root. No config:
  `eu: [ai_act, gdpr, dora]`, `uk: [uk_gdpr, ai_cyber_code, fca_ps21_3]`,
  `us: [nist_ai_rmf, nist_ssdf, sr_26_02]`. If the user names packs or regimes, use only
  those: a named pack ("GDPR") selects that pack; a named regime ("UK rules") selects all of
  that regime's packs. Order: eu, uk, us; packs in the order listed.
- Profile (applicability): each flag is `true`, `false` or unset. The user's words win, then
  `compliance.profile` in the config (it describes the config's `project`; ignore it when the
  target is a separate app inside the repo).
  - Legal classifications: set only by the user or the config, never inferred. A plain
    statement counts ("we're a UK bank" sets `uk_fca_firm`); if it is unclear, ask; if you
    cannot ask, leave it unset and put the question under "Not verified".
    `high_risk` (AI Act Art. 6), `gpai_systemic`, `eu_financial_entity` (DORA),
    `uk_fca_firm` (a firm in scope of PS21/3; which important business service the target
    supports is a checklist item, not part of the flag),
    `us_banking_org` (Fed / OCC supervised).
  - Technical flags: may be inferred from code, citing `file:line` and "(inferred)":
    `ai_system` (the code calls, loads or serves a model), `generative_ai`,
    `interacts_with_people` (model output reaches a person: UI, chat, message, or an HTTP
    response a client shows), `generates_content`, `automated_decisions` (a decision about a
    person applied with no human step). Inferred only as true; absence leaves a flag unset.
- Repo CI and config count as evidence for a subfolder target only if they build, test or
  scan that target; say which.
- If the target says it is not for deployment (demo, fixture, "never deploy"), say so in the
  report header, and still review it.

## 2. Evidence: look for artifacts first

```bash
ls runs/st-*.json st-*.json 2>/dev/null; command -v opengrep noir gitleaks osv-scanner
G=$(command -v appsec-gate || echo "${APPSEC_GATE:-}"); if [ -n "$G" ] && [ -x "$G" ]; then echo "gate: $G"; elif uv run appsec-gate --help >/dev/null 2>&1; then echo "gate: uv run appsec-gate"; else echo "gate: not found (not on PATH, APPSEC_GATE unset or not executable, not inside the gate's uv project)"; fi
```

The gate is found on `PATH`, else at `$APPSEC_GATE` (the path to the binary), else by `uv run`, which
works only inside the gate's own repo. Run it as `$G` below (`uv run appsec-gate` in the last case).
If it is not found, put the `gate: not found (...)` text in the report's `Missing:` line, so the
reader sees a lookup failure rather than a missing tool, and suggest
`uv tool install --editable <path to owasp-security-workbench-gate>` (installs `appsec-gate` into
`~/.local/bin`) or setting `APPSEC_GATE`. Do not install it yourself.

- `st-*.json` (safety-trust-engine): a path the user gives (e.g. a downloaded CI artifact),
  else the newest found above; for each control with `st`, find the
  `compliance[]` entry with the same `regulation` and `ref` and use its `status`. Cite the file.
- Security controls (`gate`): use the /sec-review or gate result from this session if there is
  one. Else, if the gate and at least one scanner are present, run
  `$G <target> --sets owasp_top10_2025,owasp_llm_2025 --out "$(mktemp -d)"` (plus the
  config's `security.sets`) and read the JSON.
  Else read the code at the model and personal-data paths for those weaknesses. A failing gate
  control counts for a row only if one of its findings fits that row's `signals.fail`; it is
  one finding ("gate A05 fail: `app.py:29`, `app.py:37`"); do not re-list every security
  finding, point to /sec-review.
- If the code shows a weakness the gate missed, add it as a finding marked "(review)". It can
  turn a gate `pass` into `fail`; review never turns `fail` into `pass`.
- A credential literal in code fails `SSDF-PS.1`, real or fake (report `file:line`, never the value).

## 3. Status of each control (in this order)

0. The pack `requires` a flag that is `false` or unset → no rows: one line under "Not
   verified": "dora: not rated, eu_financial_entity unset (3 controls)".
1. The control `requires` a flag that is `false` → no row; one line "Not applicable per
   profile (<flag> false): <ids>". Unset and not inferable → `manual`, reason "applies only if
   <flag>"; it keeps its table row and is also listed under "Not verified". If a fail signal
   is seen, the row says "fails if <flag>: `file:line`".
2. A `signals.fail` pattern seen at `file:line`, a failing `gate` control, or `st` status
   `fail` → `fail`.
3. `st` entry `pass` from an `st-*.json` of this target → `pass`. **The only way to `pass`.**
4. `evidence: run`, no `st` artifact → `not_evidenced`: "no run artifact", or "gate ran, no
   failure" if only the gate supplied evidence (a clean gate run is never a `pass`).
5. `evidence: code`, nothing found → `not_evidenced` ("reviewed, nothing seen"); a
   `signals.present` item seen → still `not_evidenced`, cite it ("control present at file:line,
   effectiveness not tested").
6. `evidence: document` → `manual` (a person checks the `checklist`).

Controls without `st` cannot reach `pass`: the best a clean repo gets is NOT VERIFIED. That
is intended; never round it up.

Absence of a disclosure, log or review path is not a `fail` (it may exist outside the repo):
it is `not_evidenced`, "reviewed, nothing seen (expected at `file:line`)". A fail signal that
depends on facts the code does not show (what the data contains, what the purpose needs) is
also `not_evidenced`, with the condition written in the row. Gate passes under tolerance stay
passes: tolerances are the owner's choice.

## 4. Report (this exact shape)

```markdown
# Compliance review: <target> -- FAIL | NOT VERIFIED | PASS

3 controls fail; 21 open (12 not evidenced, 9 manual).
Not legal advice: technical evidence only, not a conformity or legal opinion.
Packs: gdpr (statute), ai_act (statute), nist_ssdf (guidance), ... Profile: interacts_with_people
(inferred, `app.py:66`); high_risk not stated. Evidence: st-*.json none; gate run (10 fail).

| Control | Binding | Status | Findings (file:line) | Remediation |
| --- | --- | --- | --- | --- |
| GDPR-32 Art. 5(1)(f), 32(1) Security of processing | statute | fail | gate A05 fail `app.py:29`; A01 fail `app.py:41` | Fix the /sec-review findings on personal-data paths |

## Not verified
- Fails if high_risk: AIA-14 (`app.py:90`), AIA-15.5 (`app.py:65`).
- Applies only if high_risk: AIA-12.1, AIA-15.1, AIA-15.4.
- dora: not rated, eu_financial_entity unset (3 controls).
- No run artifact: RMF-MS2.6, RMF-600-1.
- Reviewed, nothing seen: GDPR-5.1e (`app.py:22`), AIA-50.1 (expected at `app.py:78`).
- Document check (checklist in the pack): GDPR-25, GDPR-30, GDPR-33.

## Outside the packs
- (obligations noticed that no selected pack covers: name only, "not in the reference packs; verify against the primary text before relying on it")

## Sources
- gdpr: Regulation (EU) 2016/679, https://eur-lex.europa.eu/eli/reg/2016/679/oj, retrieved 2026-12-13
```

- One row per control of every rated pack, pack by pack, in file order. Every row has a status.
- Line 2 (under the title) is the one-line summary, also the answer to "give me a headline":
  "N controls fail; M open (x not evidenced, y manual)" or "No failing control found; M open
  (...)". Never "compliant".
- Verdict: `FAIL` if any control fails; else `NOT VERIFIED` if any is `not_evidenced`; `PASS`
  only if every applicable control passed from an artifact. `manual` alone does not block.
- "Not verified" holds every `not_evidenced` and `manual` control, one line per reason listing
  the ids; "fails if <flag>" lines come first.
- Sources: one line per selected pack from its YAML `instrument`, `source`, `retrieved`.
- Dates come from the pack YAML header (application dates, transitions); if a date there is
  marked as not re-fetched and matters to the answer, say so.

## Common mistakes

| Mistake | Instead |
| --- | --- |
| A verdict per regime ("GDPR: non-compliant") | One row per control, with status and `file:line` |
| Citing a law, article or date from memory (CRA, CCPA, PSTI...) | Only pack controls get a status; anything else goes under "Outside the packs", unrated |
| "Compliant" / `pass` because nothing bad was seen | Only an `st-*.json` gives `pass`; code review gives `fail` or `not_evidenced` |
| Rating DORA / FCA / SR 26-02 rows for a firm not known to be in scope | One "not rated" line unless its flag is set; a UK bank is not `us_banking_org` |
| A "compliant" headline because the user or auditor wants one | The line-2 summary; offer it as the quotable line |
| Deciding the system is high-risk, or that it is not | Ask, or use `compliance.profile`; otherwise `manual` with "applies only if" |
| Repeating the whole security review | Cite failing gate controls in one line; point to /sec-review |
| Missing disclosure counted as `fail` | `not_evidenced`, with the `file:line` where it was expected |
| Writing release text that claims conformity | The report is the attachment; it says what was and was not evidenced |
