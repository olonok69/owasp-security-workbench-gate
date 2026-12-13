# owasp-security-workbench-gate

Open, configurable application-security gate (`appsec-gate`) plus, later, the editor skills that share its
config. Start with `docs/HANDOVER.md`: goal, conventions, current state, roadmap and skill specs.

Related local repos (WSL): the target repo for the skills is `/mnt/d/repos3/ILS_2/document-parser-lambda`
(its `CLAUDE.md`, `.cursor/skills` and `.cursor/rules` are current; never touch its `data/`), and
`/mnt/d/repos3/vibe_coding_ml_engineer` holds the methodology in six AI-tool flavours. See HANDOVER §2b.

Rules that always apply:

- No AI attribution in commits, PRs or files. Commit as `Juan Huertas <olonok@gmail.com>`; Juan pushes.
- Never commit a secret, fake or not (GitGuardian runs on PRs). The demo secret lives in the gitignored
  `examples/vulnerable_app/local_secrets.py`.
- `not_evidenced` is never `pass`; tools that did not run must show.
- Before claiming done: `uv run ruff check .` and `uv run pytest -q`. If the demo changes, regenerate
  fixtures and update `EXPECTED_FAIL` in `tests/test_evaluate.py` and in the `demo-gate` CI job.
- Keep `README.md` and `README_es.md` in step.
