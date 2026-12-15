# Guía de uso de appsec-gate

Autor: Juan Huertas. Estado del repositorio a 2026-12-14. Versión en inglés:
[user-guide.md](user-guide.md). La referencia corta es el [README_es](../README_es.md); esta guía recorre
las mismas funciones en el orden en que se usan.

Contenido:

1. [Qué hace el gate](#1-qué-hace-el-gate)
2. [Instalación](#2-instalación)
3. [Primera ejecución: la demo](#3-primera-ejecución-la-demo)
4. [Escanear un repositorio real](#4-escanear-un-repositorio-real)
5. [Configuración](#5-configuración-security-complianceyaml)
6. [Los cuatro estados](#6-los-cuatro-estados)
7. [Leer un informe](#7-leer-un-informe)
8. [Baseline: juzgar solo lo nuevo](#8-baseline-juzgar-solo-lo-nuevo)
9. [Decisiones registradas](#9-decisiones-registradas-securitydecisionsyaml)
10. [Las skills del editor](#10-las-skills-del-editor)
11. [El revisor LLM (consultivo)](#11-el-revisor-llm-consultivo)
12. [DAST con OWASP ZAP](#12-dast-con-owasp-zap)
13. [El workbench](#13-el-workbench)
14. [CI](#14-ci)
15. [Problemas frecuentes](#15-problemas-frecuentes)

## 1. Qué hace el gate

`appsec-gate` ejecuta escáneres de código abierto sobre un repositorio, asigna cada hallazgo a los
controles de los estándares que elijas (OWASP Top 10, OWASP LLM Top 10, ASVS, cheat sheets o los tuyos) y
da un veredicto por control y un código de salida para CI. Su regla principal es **nada de verde
silencioso**: un control solo pasa cuando una herramienta capaz de verificarlo se ejecutó y no encontró
nada por encima de la tolerancia.

## 2. Instalación

Requisitos: Python 3.11 o superior y [uv](https://docs.astral.sh/uv/). Linux o WSL para el instalador de
escáneres. Docker solo para ZAP.

```bash
git clone https://github.com/olonok69/owasp-security-workbench-gate
cd owasp-security-workbench-gate
uv sync                      # solo el gate
uv sync --extra review       # + los SDK del revisor LLM (openai, anthropic)
uv sync --extra ui           # + el workbench de Streamlit
```

Escáneres (versiones fijadas, binarios verificados por checksum):

```bash
bash scripts/install-tools.sh ~/.local/bin   # opengrep, noir, gitleaks, osv-scanner
export PATH="$HOME/.local/bin:$PATH"
```

`uv run appsec-gate` solo funciona dentro de este repositorio. Para llamar al gate desde cualquier otro
repositorio (lo necesitan las skills del editor), instálalo una vez por máquina:

```bash
uv tool install --editable '.[review]'      # pone appsec-gate en el PATH, siguiendo este checkout
# o bien: export APPSEC_GATE=/ruta/a/appsec-gate
```

Un contenedor con el gate y los cuatro escáneres: `docker build -f docker/Dockerfile -t appsec-gate .`

## 3. Primera ejecución: la demo

```bash
uv run appsec-gate --demo
```

No hacen falta escáneres ni claves. `--demo` evalúa la salida grabada de los escáneres sobre
`examples/vulnerable_app`, una pequeña app Flask con LLM con una debilidad plantada por control. Termina
con:

```text
20 controls: 5 pass, 11 fail, 0 not_evidenced, 4 manual
Overall: FAIL
```

y sale con 1 a propósito. Los 11 controles que fallan son A01, A03, A05, A07, A08, LLM01, LLM02, LLM03,
LLM05, LLM06 y LLM07. La CI comprueba exactamente ese conjunto.

La app de demo es insegura a propósito. No la despliegues nunca. El repositorio no guarda ninguna
credencial, ni siquiera falsa; para ver saltar el detector de secretos, planta un valor desechable en
local como explica el [README de la app de demo](../examples/vulnerable_app/README.md).

## 4. Escanear un repositorio real

```bash
uv run appsec-gate ruta/al/repo
```

El gate lee `ruta/al/repo/security-compliance.yaml` si existe (sección 5), ejecuta los escáneres
configurados y escribe tres ficheros en `runs/`: `appsec-<timestamp>.json`, `.md` y `.sarif`.

Opciones útiles:

| Opción | Efecto |
| --- | --- |
| `--list-sets` | Muestra todos los conjuntos de controles y su tamaño |
| `--sets owasp_llm_2025,cheatsheet:Secrets_Management` | Se centra en esos conjuntos (prevalece sobre la configuración) |
| `--tools opengrep,gitleaks` | Ejecuta solo esos escáneres |
| `--report gitleaks=leaks.sarif` | Ingiere un informe que la herramienta ya escribió en vez de ejecutarla |
| `--fail-under high=0 medium=10` | Tolerancia por severidad (`none` = sin límite) |
| `--write-baseline` | Acepta los hallazgos de hoy; las siguientes ejecuciones bloquean solo los nuevos (sección 8) |
| `--lenient` | `not_evidenced` deja de hacer fallar la ejecución |
| `--catalog-dir DIR` | Carga conjuntos de controles propios desde ficheros YAML |
| `--config FICHERO` | Usa esta configuración en vez de la del objetivo |
| `--out DIR` | Dónde escribir los informes (por defecto `runs/`) |
| `--review` | Añade notas consultivas de un LLM (sección 11) |

Código de salida: 0 cuando el veredicto global es PASS, 1 cuando es FAIL.

## 5. Configuración (`security-compliance.yaml`)

Un fichero en la raíz del repositorio escaneado. El gate lee la sección `security`; las skills del editor
leen también `compliance`.

```yaml
version: 1
project: mi-servicio

security:
  sets: [owasp_top10_2025, owasp_llm_2025]
  tools:
    opengrep: {configs: [], exclude: []}   # packs de reglas extra; carpetas a saltar antes del escaneo
    noir: {passive_severity: medium}
    gitleaks: {history: false}             # true = solo el historial confirmado
    osv: {}                                # o {lockfiles: [requirements.txt], no_resolve: true}
  tolerances: {critical: 0, high: 0, medium: 5}
  exclude: [data/, "**/node_modules/"]
  baseline: .security/baseline.json
  strict: true

compliance:                                # solo lo lee /compliance-review
  packs:
    eu: [ai_act, gdpr, dora]
    uk: [uk_gdpr, ai_cyber_code, fca_ps21_3]
    us: [nist_ai_rmf, nist_ssdf, sr_26_02]
  profile: {ai_system: true, high_risk: false, interacts_with_people: true}
```

Lo que conviene saber:

- **Las tolerancias** son el número máximo de hallazgos por control para cada severidad. Por defecto: 0
  critical, 0 high, 5 medium, low e info sin límite.
- **`exclude`** se ancla en la raíz del objetivo: `data/` descarta `data/x` pero no `src/app/data/x`. Un
  `**/` inicial casa a cualquier profundidad. Por defecto: `**/.git/`, `**/.venv/`, `**/venv/`,
  `**/node_modules/`, `data/`, `runs/`. Los hallazgos excluidos nunca son silenciosos: la consola, el JSON
  (`excluded`) y el Markdown los cuentan por herramienta.
- **`exclude` filtra después del escaneo.** En repositorios grandes, evita también que los escáneres lean
  carpetas enormes: `exclude` de opengrep, `history: true` de gitleaks, `lockfiles` y `no_resolve: true`
  de osv (sin resolución transitiva, que se puede colgar con dependencias privadas `git+ssh`).
- **`profile`** fija la aplicabilidad de los packs regulatorios. Las clasificaciones legales
  (`high_risk`, `gpai_systemic`, `eu_financial_entity`, `uk_fca_firm`, `us_banking_org`) nunca se
  infieren; las fija una persona.

## 6. Los cuatro estados

| Estado | Cuándo | ¿Bloquea la ejecución? |
| --- | --- | --- |
| `pass` | Todas las herramientas que necesita el control se ejecutaron y sus hallazgos están dentro de la tolerancia | No |
| `fail` | Hallazgos por encima de la tolerancia en al menos una severidad | Sí |
| `not_evidenced` | La herramienta que evidencia el control no se ejecutó (binario ausente, red, error, no seleccionada) | Sí, salvo con `--lenient` |
| `manual` | Ningún escáner puede verificar el control (por ejemplo A06 Insecure Design, LLM09 Misinformation, casi todo ASVS, todos los controles de cheat sheets) | No. Se lista con su checklist para una persona |

Dos reglas completan la tabla:

- Una herramienta puede demostrar que un control está **roto**, nunca que se **cumple**. Un control
  `manual` con hallazgos por encima de la tolerancia pasa a `fail`.
- Una herramienta que demuestra una brecha hace fallar el control aunque la herramienta que lo evidencia
  no se haya ejecutado. Por ejemplo, una ejecución solo con ZAP que encuentra XSS reflejado hace fallar
  A05.

## 7. Leer un informe

Cada ejecución escribe tres ficheros con el mismo contenido:

| Fichero | Para |
| --- | --- |
| `appsec-<ts>.md` | Personas: veredicto, herramientas, una tabla por conjunto, remediación con enlaces a cheat sheets, notas del revisor |
| `appsec-<ts>.json` | Máquinas y skills. Esquema `appsec-gate/1`: `overall`, `compliance[]` (una entrada por control con `status`, `binding`, `counts`, `breaches`, `findings`, `baselined`, `checklist`), `findings`, `unmapped`, `excluded`, `tools[]` con `elapsed_s`, `review` |
| `appsec-<ts>.sarif` | GitHub code scanning y cualquier visor SARIF |

El Markdown se lee de arriba abajo:

1. **Cabecera.** Veredicto (PASS o FAIL), id de la ejecución, objetivo, conjuntos, tolerancias y política
   (strict o lenient).
2. **Herramientas.** Qué escáneres se ejecutaron, cuántos hallazgos dio cada uno, cuánto tardó y si hubo
   error. Una herramienta que no se ejecutó aparece aquí, y sus controles salen `not_evidenced`.
3. **Una tabla por conjunto.** Control, estado, hallazgos por severidad y cuánto superan la tolerancia.
4. **Remediación necesaria.** Para cada control que falla: los hallazgos como `fichero:línea`, la regla
   que saltó y enlaces a las cheat sheets de OWASP para corregirlo.
5. **Controles manuales.** Sus checklists, para una persona.
6. **Revisor (consultivo).** Solo con `--review`.

El JSON mantiene la misma forma que los otros gates de la familia (`overall`, `compliance[]`, `status`,
`binding`), para poder combinar informes más adelante.

## 8. Baseline: juzgar solo lo nuevo

En un código existente, la primera ejecución suele fallar por hallazgos anteriores a cualquier cambio.
Para adoptar el gate sin bloquear cada pull request:

```bash
appsec-gate . --write-baseline        # escribe .security/baseline.json
```

Después pon `baseline: .security/baseline.json` en la configuración y confirma ambos ficheros. Las
siguientes ejecuciones juzgan solo los hallazgos nuevos; los antiguos siguen listados como `baselined` en
el informe. Reescribe la baseline solo a propósito y con revisión.

Limitación conocida: la clave de un hallazgo no incluye el número de línea, así que la baseline
sobrevive a que el código se mueva. Dos aciertos de la misma regla en el mismo fichero comparten clave,
así que meter uno en la baseline oculta también el otro.

## 9. Decisiones registradas (`.security/decisions.yaml`)

El gate nunca acepta un fallo por sí mismo. Aceptar un riesgo es una decisión humana, registrada en un
fichero en la raíz del objetivo y leída por `/assurance-review`:

```yaml
decisions:
  - control: A08                    # id de control de un conjunto o de un pack
    scope: src/session.py:52        # opcional: ruta, prefijo de ruta o fichero:línea; sin él = todo el objetivo
    decision: accept                # accept | override
    reason: Endpoint solo interno tras mTLS; sustituir pickle en el T1
    owner: Responsable de seguridad
    date: 2026-12-01
    expires: 2027-03-01
  - control: A07
    scope: src/settings.py
    decision: override
    status: not_applicable          # solo override: pass | not_applicable
    reason: Los valores se leen del entorno; falso positivo del escáner
    owner: Responsable de seguridad
    date: 2026-12-01
    expires: 2027-06-01
```

- `accept`: el control sigue en `fail`, se muestra como "fail (accepted: responsable, caducidad)" y deja
  de bloquear.
- `override`: una persona con nombre fija el estado en `pass` o `not_applicable`, por ejemplo ante un
  falso positivo.
- Una decisión solo es válida con `control`, `decision`, `reason`, `owner`, `date` y una fecha `expires`
  que no haya pasado. Con `scope`, los hallazgos fuera de él siguen bloqueando.
- Toda decisión, válida o no, aparece en el informe. Nada se acepta en silencio.
- Lo que alguien diga en un chat ("eso lo aceptamos el sprint pasado") no es una decisión. La skill
  propone la entrada; la escribe una persona.

## 10. Las skills del editor

Tres skills para herramientas de programación con IA leen el mismo `security-compliance.yaml`. Son de
solo lectura: proponen correcciones y entradas de decisión, y nunca editan código ni escriben decisiones.

| Skill | Hace |
| --- | --- |
| `/sec-review` | Ejecuta el gate cuando están instalados el gate y algún escáner (modo herramienta); si no, revisa el código control a control (modo lectura, que nunca da `pass`). Una fila por control, hallazgos como `fichero:línea` |
| `/compliance-review` | Evidencia a nivel de código para 48 controles en 9 packs regulatorios (UE, Reino Unido, EE. UU.), cada uno citado de su texto primario con fecha de consulta y `binding`. No es asesoramiento legal |
| `/assurance-review` | Ejecuta las dos sobre una sola ejecución del gate y da un único GO / NO-GO. NO-GO mientras algún control falle sin una decisión registrada válida. Un GO siempre lista lo aceptado, lo anulado y lo no verificado |

La fuente de las skills es `.claude/skills/` en este repositorio. Para exportarlas a otro repositorio u
otra herramienta:

```bash
uv run python scripts/export_skills.py DEST --format FMT          # FMT: claude, cursor, copilot, codex, openclaw, pi
uv run python scripts/export_skills.py DEST --format FMT --check  # confirma que la copia está al día
```

Cada formato escribe el frontmatter de esa herramienta y reescribe las menciones entre skills a su forma
de invocación (`$sec-review` en Codex y OpenClaw, `/skill:sec-review` en Pi). Las skills buscan el gate
en el `PATH`, luego en `$APPSEC_GATE` y luego con `uv run`. Si nada funciona, el informe lo dice en su
línea `Missing:`.

## 11. El revisor LLM (consultivo)

```bash
uv sync --extra review
uv run appsec-gate --demo --review
```

El revisor pregunta a un modelo por los controles que los escáneres no pudieron verificar (`manual` y
`not_evidenced`, hasta 40) y lista sus notas bajo "Reviewer (advisory)". **Sus notas no cambian ningún
estado.** Está desactivado salvo que pases `--review`, y nunca se ejecuta en CI.

Qué se envía: solo el código fuente del objetivo bajo control de git, sin `.env*`, sin nada de
`exclude` y sin ningún fichero que haya marcado un escáner de secretos; como máximo 60.000 caracteres. La
consola dice cuánto se envía y a qué proveedor. Pide aprobación antes de enviar código que no sea tuyo.

Las claves salen del entorno o, si no, del `.env` del repositorio del gate (ignorado por git; plantilla en
`.env.example`), nunca del repositorio escaneado:

| `MODEL_PROVIDER` | Variables |
| --- | --- |
| `openai` | `OPENAI_API_KEY`, `OPENAI_CHAT_MODEL` |
| `azure` / `foundry` | `AZURE_OPENAI_ENDPOINT` + `AZURE_OPENAI_API_KEY` + `AZURE_OPENAI_CHAT_MODEL`, o `AZURE_ENDPOINT` + `AZURE_API_KEY` + `FOUNDRY_MODEL_DEPLOYMENT_NAME`. Cada grupo se usa completo |
| `anthropic` | `ANTHROPIC_API_KEY`, `ANTHROPIC_CHAT_MODEL` |

Las notas que nombran un control o un fichero desconocido se descartan, y el informe las cuenta.

## 12. DAST con OWASP ZAP

El adaptador `zap` ejecuta una línea base **pasiva** (spider y reglas pasivas, sin ataques) contra una
**copia en ejecución** de la aplicación, en Docker (`ghcr.io/zaproxy/zaproxy:stable`). No lo apuntes
nunca a producción. Está desactivado salvo que se fije `url`.

```yaml
security:
  tools:
    zap: {url: "http://127.0.0.1:5000", openapi_from_noir: true}   # Linux: --network host (por defecto)
    # Docker Desktop (Windows/WSL, macOS):
    # zap: {url: "http://host.docker.internal:5000", openapi_from_noir: true,
    #       docker_args: ["--add-host=host.docker.internal:host-gateway"]}
```

`url` es la dirección tal como la ve el contenedor. Con `openapi_from_noir: true`, Noir escribe primero el
inventario de rutas como OpenAPI 3, y el escaneo de API de ZAP en modo seguro lo usa como semilla, así que
visita todas las rutas que Noir encontró en el código, no solo las que alcanza un spider.

Para probarlo con la app de demo, ejecútala en un entorno aislado con su propio entorno virtual, en
127.0.0.1 y con el depurador desactivado:

```bash
python -m venv /tmp/demo-venv
/tmp/demo-venv/bin/pip install -r examples/vulnerable_app/requirements.txt
cd examples/vulnerable_app && /tmp/demo-venv/bin/flask --app app run --host 127.0.0.1 --port 5000
```

Después, desde otra terminal, ejecuta el gate con una configuración que fije `tools.zap.url`. El
2026-12-14 dio 8 alertas en unos 80 segundos, todas por debajo de la tolerancia (falta de CSP asignada a
A06, revelación de errores a A10).

## 13. El workbench

```bash
uv run --extra ui streamlit run ui/app.py --server.address localhost
```

Una página local de Streamlit sobre la misma CLI:

- **Run.** Eliges un objetivo o la demo, conjuntos de controles (incluido `cheatsheet:<Name>`),
  herramientas y la revisión consultiva, y pulsas "Run appsec-gate". Muestra el veredicto, la tabla de
  controles, el inventario de endpoints de Noir, las notas del revisor y el informe completo.
- **Reports.** Reabre cualquier `runs/**/appsec-*.json`.
- **Control sets.** Recorre todos los conjuntos, con enlaces a la fuente.

Los estados siempre vienen del gate, nunca de la interfaz.

## 14. CI

`.github/workflows/appsec-gate.yml` tiene tres jobs:

| Job | Qué demuestra |
| --- | --- |
| `lint-and-test` | Ruff y los tests unitarios (los de Streamlit se saltan sin el extra `ui`) |
| `demo-gate` | La demo bloquea, y exactamente en los 11 controles esperados |
| `self-scan` | El gate instala los escáneres fijados y pasa sobre su propio código (16 pass, 4 manual). En los push a `main` sube su SARIF a GitHub code scanning |

Para poner el gate en la CI de otro repositorio, instala los escáneres y el gate, ejecuta
`appsec-gate .` y deja que decida el código de salida. No uses `--review` en CI.

## 15. Problemas frecuentes

| Síntoma | Causa y solución |
| --- | --- |
| Un control sale `not_evidenced` | Su herramienta no se ejecutó. La tabla de herramientas da el motivo. Instala el binario o corrige su configuración; no uses `--lenient` para ocultarlo |
| Una skill dice "gate: not found" en `Missing:` | El gate no está en el `PATH` para ese repositorio. `uv tool install --editable '.[review]'` o fija `APPSEC_GATE` |
| Un escaneo es lento o agota el tiempo | Se está leyendo un `.venv` o un `data/` grande. Usa `exclude` de opengrep, `lockfiles` de osv, `history: true` de gitleaks; sube el `timeout` de noir y dilo |
| OSV se cuelga | Resolución transitiva de una dependencia privada. Pon `no_resolve: true` |
| Un hallazgo de secreto es un falso positivo | Registra un `override` con responsable en `.security/decisions.yaml`, o ajusta el escáner. Un falso positivo puede afectar a varios controles (A07, LLM02 y las filas de compliance que dependen de ellos) |
| Muchos hallazgos antiguos bloquean cada PR | Escribe una baseline (sección 8) |
