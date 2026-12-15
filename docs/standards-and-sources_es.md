# Estándares y fuentes

Autor: Juan Huertas. Estado del repositorio a 2026-12-14. Versión en inglés:
[standards-and-sources.md](standards-and-sources.md).

Esta página lista todos los estándares que usan el gate y las skills, de dónde sale cada uno, cuándo se
consultó y qué se ha comprobado, y qué no, frente a su texto primario.

**No es asesoramiento legal.** Los packs regulatorios señalan evidencia a nivel de código para
obligaciones concretas. No dicen que un sistema cumpla, y nunca infieren una clasificación legal.

## 1. Conjuntos de controles del gate

28 conjuntos en total (`uv run appsec-gate --list-sets`). Cada fichero nombra su fuente en la cabecera.

| Conjunto | Controles | Fuente | Consultado o fijado | Cómo se evalúa |
| --- | --- | --- | --- | --- |
| `owasp_top10_2025` | 10 | [OWASP Top 10:2025](https://top10.owasp.org/2025/), con la lista de CWE que OWASP publica para cada categoría | 2026-12-13 | Automático por CWE y código OWASP; A06 manual |
| `owasp_llm_2025` | 10 | [OWASP Top 10 for LLM Applications 2025](https://genai.owasp.org/llm-top-10/) | No consta en la cabecera del conjunto (pendiente de añadir) | Automático por los códigos OWASP LLM de las reglas incluidas, más secretos y dependencias por herramienta; LLM04, LLM08, LLM09 manuales |
| `owasp_agentic_2026` | 10 | [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) (PDF, dic. 2025) | 2026-12-13 | Todo manual, con los encabezados de mitigación de cada entrada como checklist. Las reglas LLM incluidas pueden hacer fallar ASI01, ASI02, ASI04, ASI05 |
| `cwe_top25` | 25 | [MITRE CWE Top 25 (2025)](https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html) | 2026-12-13 | Automático en los 10 CWE que reporta alguna herramienta incluida; el resto manual |
| `asvs_5_l1` | 70 | [OWASP ASVS 5.0.0](https://github.com/OWASP/ASVS/releases/tag/v5.0.0_release), cruce CWE de la exportación CWE retirada de OWASP para la v5.0 | Release `v5.0.0_release`; exportación en el commit `817d521a418c` | Todo manual. Generado por `scripts/build_asvs_sets.py` |
| `asvs_5_l2` | 253 | Igual que el anterior (los niveles son acumulativos) | Igual | Todo manual |
| `cheatsheet:<Name>` | 22 conjuntos, 382 controles | [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/), CC BY-SA 4.0 | Commit `28f30c5c8134` | Todo manual: un control por recomendación, sus viñetas como checklist. Generado por `scripts/build_cheatsheet_sets.py` |

Las 22 cheat sheets son todas las que enlaza algún control incluido, más `LLM_Prompt_Injection_Prevention`:
Authentication, Authorization, Cryptographic Storage, Deserialization, Error Handling, Infrastructure as
Code Security, Input Validation, Insecure Direct Object Reference Prevention, LLM Prompt Injection
Prevention, Logging, Logging Vocabulary, OS Command Injection Defense, SQL Injection Prevention, Secrets
Management, Secure Product Design, Server Side Request Forgery Prevention, Session Management, Software
Supply Chain Security, Threat Modeling, Transport Layer Security, Vulnerable Dependency Management y XML
External Entity Prevention.

Notas sobre las fuentes:

- Cuando una fuente tiene un error, el conjunto conserva lo que dice la fuente y lo anota (ver la nota de
  CWE en A03).
- OWASP quitó la exportación CWE de ASVS del texto de la 5.0, y en algunos puntos es gruesa (por ejemplo
  CWE-770 cae en V4.3.1, límites de GraphQL). Trata un `fail` de ASVS como un puntero y lee el hallazgo.
- En el menú de genai.owasp.org aparece un "LLM Top 10 for 2026". Su texto primario no se ha comprobado,
  así que no existe conjunto para él.

## 2. Escáneres

| Herramienta | Versión que instala `scripts/install-tools.sh` | Fuente |
| --- | --- | --- |
| Opengrep | 1.12.1 | https://github.com/opengrep/opengrep |
| OWASP Noir | 1.6.0 | https://owasp-noir.github.io/noir/ |
| gitleaks | 8.28.0 | https://github.com/gitleaks/gitleaks |
| OSV-Scanner | 2.2.4 | https://github.com/google/osv-scanner |
| OWASP ZAP | `ghcr.io/zaproxy/zaproxy:stable` (Docker) | https://www.zaproxy.org/ |

Los binarios se fijan por versión y SHA-256.

Las reglas Opengrep incluidas (12 OWASP + 7 LLM, Python) están en `src/appsec_gate/rules/`. Sus metadatos
llevan los códigos CWE y OWASP que guían el mapeo.

## 3. Packs regulatorios de `/compliance-review`

9 packs, 48 controles, en `.claude/skills/compliance-review/references/packs/`. Cada control cita
literalmente su texto primario (`text`) y lleva un `binding`:

- **statute:** ley o normas dictadas en virtud de una ley;
- **guidance:** códigos, marcos y guías supervisoras que no obligan por sí mismos;
- **supervisory:** expectativas que se exigen mediante la supervisión.

| Pack | Región | Instrumento | Binding | Controles | Consultado | Texto primario comprobado |
| --- | --- | --- | --- | --- | --- | --- |
| `ai_act` | UE | Reglamento (UE) 2024/1689, modificado por el Reglamento (UE) 2026/1744 | statute | 8 | 2026-12-13 | Sí. El texto operativo de los art. 113 / 111(4) sigue sin leerse; las fechas principales se confirmaron en la página del AI Act de la Comisión Europea |
| `gdpr` | UE | Reglamento (UE) 2016/679 | statute | 8 | 2026-12-13 | Sí |
| `dora` | UE | Reglamento (UE) 2022/2554 | statute | 3 | 2026-12-13 | **No.** EUR-Lex bloquea las descargas automáticas; contenido según lo cita safety-trust-engine |
| `uk_gdpr` | Reino Unido | UK GDPR modificado por la Data (Use and Access) Act 2025 | statute | 5 | 2026-12-13 | Sí, incluido S.I. 2026/82 reg. 5 |
| `ai_cyber_code` | Reino Unido | DSIT Code of Practice for the Cyber Security of AI (2025) | guidance | 4 | 2026-12-13 | Sí |
| `fca_ps21_3` | Reino Unido | FCA PS21/3 y PRA SS1/21 (normas FCA en SYSC 15A, dictadas en virtud de FSMA s. 137A) | statute | 3 | 2026-12-14 | Sí |
| `nist_ai_rmf` | EE. UU. | NIST AI 100-1 y NIST AI 600-1 | guidance | 5 | 2026-12-14 | Sí (dos paráfrasis corregidas) |
| `nist_ssdf` | EE. UU. | NIST SP 800-218 v1.1 | guidance | 8 | 2026-12-13 | Sí |
| `sr_26_02` | EE. UU. | Federal Reserve SR 26-2 / OCC Bulletin 2026-13 | guidance (no vinculante, según su propio texto) | 4 | 2026-12-14 | Sí. La IA generativa y agéntica queda fuera de su alcance |

Fuentes:

- AI Act: https://eur-lex.europa.eu/eli/reg/2024/1689/oj y https://eur-lex.europa.eu/eli/reg/2026/1744/oj
- GDPR: https://eur-lex.europa.eu/eli/reg/2016/679/oj
- DORA: https://eur-lex.europa.eu/eli/reg/2022/2554/oj
- UK GDPR: https://www.legislation.gov.uk/eur/2016/679/contents
- UK AI Cyber Code: https://www.gov.uk/government/publications/ai-cyber-security-code-of-practice
- FCA PS21/3: https://www.fca.org.uk/publications/policy-statements/ps21-3-building-operational-resilience
- NIST AI RMF: https://www.nist.gov/itl/ai-risk-management-framework
- NIST SSDF: https://doi.org/10.6028/NIST.SP.800-218
- SR 26-2: https://www.federalreserve.gov/supervisionreg/srletters/SR2602.htm

Cómo se aplican los packs:

- **Aplicabilidad.** El `compliance.profile` de `security-compliance.yaml` decide qué packs y controles
  aplican. Las clasificaciones legales (`high_risk`, `gpai_systemic`, `eu_financial_entity`,
  `uk_fca_firm`, `us_banking_org`) nunca se infieren: las fija una persona. Los indicadores técnicos
  (`ai_system`, `generative_ai`, `interacts_with_people`, `generates_content`, `automated_decisions`) se
  pueden inferir, con `fichero:línea`.
- **Estados.** `pass` solo a partir de una ejecución de safety-trust-engine (`st-*.json`). Una señal de
  fallo en `fichero:línea`, o un control del gate en `fail` que encaje con la señal, da `fail`. La
  ausencia de evidencia da `not_evidenced`. Los controles que requieren un documento dan `manual`.
- **Las fechas de aplicación cambian.** Compruébalas cada vez que un pack se use para una decisión.

## 4. Qué está verificado y qué no

**Verificado en vivo:**

- la demo (`uv run appsec-gate --demo`: 20 controles, 5 pass, 11 fail, 4 manual);
- el autoescaneo (`uv run appsec-gate .`: 16 pass, 0 fail, 0 not_evidenced, 4 manual);
- ZAP contra una copia en ejecución de la app de demo (8 alertas en unos 80 s, todas bajo tolerancia);
- el revisor LLM contra un despliegue de Azure AI Foundry (notas listadas, estados sin cambios);
- las skills en Claude Code y Cursor sobre un servicio interno real basado en LLM.

**Solo comprobado el formato:** las copias de las skills para GitHub Copilot, Codex, OpenClaw y Pi.
Ninguna herramienta las ha cargado todavía.

**No verificado:**

- DORA, y el texto operativo de los art. 113 / 111(4) del AI Act, hasta leer los PDF del Diario Oficial;
- el "LLM Top 10 2026" (no existe conjunto).

**Por diseño, nunca un pass:**

- los controles `manual` (ASVS, cheat sheets, Agentic, A06, LLM04, LLM08, LLM09);
- las notas del revisor LLM;
- todo aquello cuya herramienta no se ejecutó.

## 5. Reproducir las cifras

| Dato | Valor | Comando |
| --- | --- | --- |
| Conjuntos de controles | 28 | `uv run appsec-gate --list-sets` |
| Adaptadores | 6 | `src/appsec_gate/adapters/__init__.py` |
| Reglas incluidas | 19 (12 OWASP + 7 LLM) | `ls src/appsec_gate/rules/` |
| Demo | Fallan 11 de 20 controles | `uv run appsec-gate --demo` |
| Tests | 124 (122 pasan y 2 de Streamlit se saltan sin el extra `ui`) | `uv run pytest -q` |
| Packs regulatorios | 9 packs, 48 controles | `.claude/skills/compliance-review/references/packs/` |
| Formatos de skills | 6 (claude, cursor, copilot, codex, openclaw, pi) | `uv run python scripts/export_skills.py --help` |
