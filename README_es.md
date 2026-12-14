# OWASP Security Workbench Gate

Un **gate de seguridad de aplicaciones** abierto y configurable. Eliges el foco
(OWASP Top 10 2025, OWASP LLM Top 10 2025 o un conjunto propio), enchufas los
escáneres que uses y obtienes un veredicto auditable por control y un código de
salida para CI.

Es el compañero a nivel de código de
[safety-trust-engine](https://github.com/olonok69/safety-trust-engine): aquel
ataca el modelo en ejecución; este lee el código que lo rodea. Los dos escriben
la evidencia con la misma forma (`overall`, `compliance[]`, `status`, `binding`).

## Arranque rápido (sin herramientas ni claves)

```bash
uv sync
uv run appsec-gate --demo
```

`--demo` evalúa la salida grabada de los cuatro escáneres sobre
[`examples/vulnerable_app`](examples/vulnerable_app), una app Flask con LLM con
una debilidad plantada por control. **Sale con 1** a propósito: fallan 11 de 20
controles.

El repositorio no guarda ninguna credencial. Para ver el detector de secretos en
acción, crea una clave desechable en local como explica el
[README de la app de demo](examples/vulnerable_app/README.md#planting-a-secret-locally-gitleaks-a07--llm02):
el fichero `examples/vulnerable_app/local_secrets.py` está en `.gitignore` y no se
sube nunca.

## Escanear un repositorio

```bash
scripts/install-tools.sh            # opengrep, noir, gitleaks, osv-scanner en ~/.local/bin (Linux / WSL)
uv run appsec-gate ruta/al/repo     # lee ruta/al/repo/security-compliance.yaml si existe
```

Opciones: `--sets` (foco), `--tools`, `--report TOOL=PATH` (ingerir un informe
ya generado), `--fail-under high=0 medium=10`, `--write-baseline` (bloquear solo
hallazgos nuevos), `--lenient`, `--catalog-dir`. Detalle en el
[README en inglés](README.md).

Las rutas de `exclude` se anclan en la raíz del objetivo: `data/` descarta `data/x` pero no
`src/app/data/x`. Un `**/` al principio vale a cualquier profundidad. Por defecto: `**/.git/`,
`**/.venv/`, `**/venv/`, `**/node_modules/`, `data/` y `runs/`. Lo excluido nunca es silencioso:
la consola, el JSON (`excluded`) y el informe Markdown lo cuentan por herramienta.

`exclude` filtra hallazgos después del escaneo; no impide que un escáner lea una carpeta. En
repositorios grandes (un `.venv` de varios GB, una carpeta `data/`) sáltalas antes: `exclude` de
opengrep, `history: true` de gitleaks (solo historial confirmado), `lockfiles` de osv (escanea esos
ficheros en vez de recorrer el árbol) y `no_resolve: true` (sin resolución transitiva, que se cuelga
con dependencias privadas `git+ssh`).

## Estados de un control

| Estado | Significado |
| --- | --- |
| `pass` | Las herramientas que lo evidencian corrieron y sus hallazgos están dentro de tolerancia |
| `fail` | Hallazgos por encima de tolerancia en alguna severidad |
| `not_evidenced` | La herramienta que lo evidencia no corrió. Nunca sale como `pass`; hace fallar la ejecución salvo con `--lenient` |
| `manual` | Ningún escáner puede verificarlo (A06, LLM04, LLM08, LLM09, casi todo ASVS). Queda para revisión humana con su checklist. Un hallazgo por encima de la tolerancia lo convierte en `fail`: las herramientas pueden demostrar que un control falla, nunca que se cumple |

## Proveedores de seguridad

Opengrep (o Semgrep CE), OWASP Noir, gitleaks, OSV-Scanner y cualquier herramienta
que escriba SARIF. Cambiar de proveedor es cambiar la configuración; una
herramienta nueva es un adaptador, o nada si ya emite SARIF.

**ZAP (DAST pasivo, opcional).** El adaptador `zap` ejecuta OWASP ZAP en Docker contra una copia **en
marcha** de la app (nunca producción): spider y reglas pasivas, sin ataques. Con
`openapi_from_noir: true`, el inventario de rutas de Noir (OpenAPI 3) alimenta a ZAP
(`zap-api-scan.py -S`, modo seguro). Una finding por alerta, con el CWE de ZAP. Apagado salvo que se
configure `url`, que es la dirección **tal como la ve el contenedor**: en Linux
`http://127.0.0.1:<puerto>` (red del host por defecto); con Docker Desktop (Windows/WSL, macOS)
`http://host.docker.internal:<puerto>` y `docker_args: ["--add-host=host.docker.internal:host-gateway"]`.
Una herramienta que prueba una brecha hace fallar el control al que mapea aunque no corriera la
herramienta que lo evidencia (una ejecución solo con ZAP que encuentra XSS reflejado falla A05); un
control sin hallazgos sigue `not_evidenced`.

**Workbench (opcional).** `uv run --extra ui streamlit run ui/app.py --server.address localhost` abre una interfaz Streamlit
local sobre la misma CLI: eliges objetivo (o la demo), conjuntos (incluidos `cheatsheet:<Nombre>`),
herramientas y la revisión consultiva, ejecutas el gate y lees el veredicto, la tabla de controles, el
inventario de Noir, las notas del revisor y el informe completo. "Reports" reabre cualquier
`runs/**/appsec-*.json`; "Control sets" recorre todos los conjuntos con enlace a la fuente. Los estados
vienen del gate, nunca de la interfaz.

## Revisor LLM (opcional, consultivo)

`appsec-gate --review` pregunta a un modelo por los controles que los escáneres no pudieron verificar
y lista sus notas en "Reviewer (advisory)" del informe. **Las notas no cambian ningún estado**: son
consejo para leer, no evidencia, así que nada de lo que diga el modelo aprueba (ni suspende) un
control. Apagado salvo con `--review`; nunca en CI.

- Qué se envía: solo el código fuente versionado en git del objetivo (sin `.env*`, nada de `exclude`,
  ningún fichero que un escáner de secretos marcó), como máximo 60.000 caracteres, y los controles
  sin verificar. La consola dice cuánto va a qué proveedor. Pide aprobación antes de enviar código
  de un cliente.
- Proveedor, como en safety-trust-engine: `MODEL_PROVIDER` = `openai` (`OPENAI_API_KEY`,
  `OPENAI_CHAT_MODEL`), `azure` / `foundry` (`AZURE_OPENAI_ENDPOINT` + `AZURE_OPENAI_API_KEY` +
  `AZURE_OPENAI_CHAT_MODEL`, o `AZURE_ENDPOINT` + `AZURE_API_KEY` + `FOUNDRY_MODEL_DEPLOYMENT_NAME`;
  cada juego se usa como par) o `anthropic` (`ANTHROPIC_API_KEY`, `ANTHROPIC_CHAT_MODEL`). Se leen del
  entorno, si no del `.env` de este repo (ignorado por git), nunca del repo escaneado.
- SDKs: `uv sync --extra review`, o `uv tool install --editable '.[review]'`.

## Conjuntos de controles

Cada conjunto es un YAML en [`src/appsec_gate/sets/`](src/appsec_gate/sets).
Añadir un estándar interno es añadir un fichero.

| Conjunto | Controles | Mapeo |
| --- | --- | --- |
| `owasp_top10_2025` | A01–A10 | Lista de CWE que OWASP publica por categoría y código OWASP de las reglas |
| `owasp_llm_2025` | LLM01–LLM10 | Códigos LLM de las reglas incluidas; secretos y dependencias por herramienta |
| `owasp_agentic_2026` | ASI01–ASI10 | Todos manual, con los títulos de mitigación de cada entrada como checklist; las reglas LLM incluidas hacen fallar ASI01, ASI02, ASI04 y ASI05 cuando saltan |
| `cwe_top25` | CWE Top 25 de MITRE (2025) | Su propio CWE. Automático solo donde una herramienta incluida lo reporta (10 de 25); memoria y CWE sin regla quedan manual |
| `asvs_5_l1` / `asvs_5_l2` | ASVS 5.0.0, 70 / 253 requisitos (niveles acumulativos) | Todos manual; CWE del export v5.0.be que OWASP retiró. Generados con `scripts/build_asvs_sets.py` |
| `cheatsheet:<Nombre>` | OWASP Cheat Sheets, 22 hojas (todas las que enlaza algún control incluido, más `LLM_Prompt_Injection_Prevention`) | Todos manual: un control por recomendación (subsección `###`), sus viñetas como checklist y `ref` enlazando la sección. Checklist y contexto para el revisor, nunca `pass`. Generados con `scripts/build_cheatsheet_sets.py` desde un commit fijado de CheatSheetSeries (CC BY-SA 4.0); `uv run python scripts/build_cheatsheet_sets.py <Nombre>` añade otra hoja |

OWASP quitó los CWE del texto de ASVS 5.0 y el export que conserva es grueso en algunos
puntos (por ejemplo CWE-770 cae en V4.3.1, límites de GraphQL): un `fail` de ASVS señala el
hallazgo, y hay que leer el hallazgo.

## Skills del editor (Claude Code)

Las copias de referencia están en [`.claude/skills/`](.claude/skills), probadas contra la app
de demo. Las mismas skills en formato Cursor, tal como se instalan en otros repos, están en
[`examples/skills/cursor/`](examples/skills/cursor). Edita solo `.claude/skills/` y actualiza las
copias con `uv run python scripts/export_skills.py DEST [--format FMT]` (`--check` informa de
diferencias; un test falla si `examples/skills/cursor` está desactualizada). `FMT` es `claude` (por
defecto), `cursor`, `copilot`, `codex`, `openclaw` o `pi`: cada uno escribe el frontmatter de esa
herramienta y reescribe las menciones entre skills a su forma de invocar (`$sec-review` en Codex y
OpenClaw, `/skill:sec-review` en Pi). Las dos son de solo lectura y proponen arreglos; ninguna da `pass` a lo que no puede
evidenciar. Leen el mismo `security-compliance.yaml` que el gate.

Para usarlas en otro repo, pon el gate en el `PATH` una vez por máquina con
`uv tool install --editable /ruta/a/owasp-security-workbench-gate`, o define `APPSEC_GATE` con la ruta
del binario. `uv run appsec-gate` solo funciona dentro de este repo. Sin el gate, las skills pasan al
modo parcial o de lectura y lo dicen en la línea `Missing:` del informe.

| Skill | Lee | Hace |
| --- | --- | --- |
| `/assurance-review` | `security` + `compliance` + `.security/decisions.yaml` | Ejecuta las dos de abajo sobre el mismo objetivo (una sola ejecución del gate) y da un único GO / NO-GO: NO-GO mientras algún control falle sin una decisión registrada válida. Un GO siempre lista lo aceptado, lo anulado (override) y lo no verificado |
| `/sec-review` | `security` | Ejecuta el gate si están instalados el gate y algún escáner (modo herramientas); si no, revisa el código control a control (modo lectura, nunca `pass`). Una fila por control, hallazgos como `fichero:línea` |
| `/compliance-review` | `compliance` | Evidencia en el código de controles regulatorios en nueve paquetes (EU AI Act, RGPD, DORA, UK GDPR, UK AI Cyber Code, FCA PS21/3, NIST AI RMF, NIST SSDF, SR 26-2), cada uno citado a su texto primario con fecha de consulta y `binding` (statute / guidance / supervisory). No es asesoramiento jurídico. `pass` solo desde un `st-*.json` de safety-trust-engine |

```yaml
compliance:
  packs:
    eu: [ai_act, gdpr, dora]
    uk: [uk_gdpr, ai_cyber_code, fca_ps21_3]
    us: [nist_ai_rmf, nist_ssdf, sr_26_02]
  # Aplicabilidad. las clasificaciones legales (high_risk, gpai_systemic, eu_financial_entity,
  # uk_fca_firm, us_banking_org) nunca se infieren.
  profile: {ai_system: true, high_risk: false, uk_fca_firm: true, interacts_with_people: true}
```

Las decisiones que lee `/assurance-review` las escribe una persona en `.security/decisions.yaml`
(`accept` deja el control en `fail (accepted)` pero deja de bloquear; `override` lo pone en `pass`
o `not_applicable`; las dos necesitan responsable, motivo y caducidad, y siempre se listan):

```yaml
decisions:
  - {control: A08, scope: src/session.py:52, decision: accept, reason: "Solo interno; sustituir en Q1",
     owner: Responsable de seguridad, date: 2026-12-01, expires: 2027-03-01}
```

## CI

[`.github/workflows/appsec-gate.yml`](.github/workflows/appsec-gate.yml):

| Job | Qué demuestra |
| --- | --- |
| `lint-and-test` | Ruff y los tests unitarios (los parsers corren sobre salida grabada de las herramientas) |
| `demo-gate` | La demo bloquea, y exactamente en los 11 controles esperados |
| `self-scan` | El gate instala los escáneres fijados y pasa sobre su propio código. En los push a `main` sube el SARIF del gate a GitHub code scanning (pestaña Security); no en pull requests, donde el token de un fork no puede escribir |

Un contenedor con el gate y las cuatro herramientas: `docker build -f docker/Dockerfile -t appsec-gate .`
