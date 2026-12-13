# vulnerable_app

Deliberately insecure Flask + LLM app used as the demo target of the gate. Every
weakness is commented with the control it should trip. Do not run it outside a
sandbox and never deploy it.

## Planting a secret locally (gitleaks, A07 / LLM02)

The repository carries no credential, not even a fake one, so secret scanners on
GitHub stay quiet. To show the gitleaks adapter at work, create a throwaway value
on your machine. The file is listed in `.gitignore` and must never be committed.

```bash
python -c "import secrets; print(f'SERVICE_API_KEY = \"svc_{secrets.token_urlsafe(24)}\"')" \
  > examples/vulnerable_app/local_secrets.py
uv run appsec-gate examples/vulnerable_app
```

gitleaks scans the working tree, ignored files included, so it reports the value
as CWE-798 and LLM02 (Sensitive Information Disclosure) turns to `fail`. The
report shows the rule and file, never the value. Delete the file when you are
done. `--demo` uses recorded output without this file, so LLM02 passes there.
