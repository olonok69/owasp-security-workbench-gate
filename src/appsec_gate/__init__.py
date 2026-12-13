"""appsec-gate: an open, configurable application-security gate.

Scanners (Opengrep, Noir, gitleaks, OSV-Scanner, or anything that writes SARIF)
produce findings; a YAML catalogue maps them to controls from selectable sets
(OWASP Top 10 2025, OWASP LLM Top 10 2025, ...); severity tolerances decide
pass/fail; the run writes JSON + Markdown + SARIF evidence and exits non-zero on
a breach, so it drops into CI as a blocking step.

The design mirrors safety-trust-engine: a control is ``pass`` only when the
tools that evidence it ran and stayed within tolerance; otherwise it is
``fail`` or ``not_evidenced``, never a silent green.
"""

__version__ = "0.1.0"
