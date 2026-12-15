# Arquitectura de appsec-gate

Autor: Juan Huertas. Estado del repositorio a 2026-12-14. Versión en inglés:
[architecture.md](architecture.md). Cómo usarlo: [user-guide_es.md](user-guide_es.md).

## 1. La idea en un párrafo

**appsec-gate** es un gate de seguridad de aplicaciones abierto y configurable para aplicaciones de IA y
LLM. Ejecuta escáneres de código abierto y asigna cada hallazgo a los controles de los estándares que
elijas. Los estándares son datos (ficheros YAML), los escáneres son piezas enchufables (adaptadores) y el
veredicto sigue una regla: **nada de verde silencioso**. Alrededor del gate hay tres skills de editor,
un revisor LLM consultivo y opcional, un workbench de Streamlit y una app de demo vulnerable a propósito.

Es uno de tres gates que comparten la misma forma de evidencia (`overall`, `compliance[]` con `status` y
`binding`):

| Gate | Juzga |
| --- | --- |
| [safety-trust-engine](https://github.com/olonok69/safety-trust-engine) | Un modelo o agente en ejecución, atacándolo (red teaming) |
| appsec-gate (este repositorio) | El código que lo rodea, frente a conjuntos de controles OWASP |
| Gate de compliance de [graimatter_ML](https://github.com/olonok69/graimatter_ML) | Modelos de ML clásico (privacidad, evasión, envenenamiento, cadena de suministro) |

## 2. Componentes

```mermaid
flowchart LR
  subgraph Target["Repo objetivo (o app en ejecución)"]
    code[Código + lockfiles]
    app[App en ejecución - solo DAST]
  end
  subgraph Scanners["Escáneres (adaptadores)"]
    og[Opengrep SAST + reglas incluidas]
    noir[OWASP Noir endpoints + pasivo]
    gl[gitleaks secretos]
    osv[OSV-Scanner dependencias]
    zap[OWASP ZAP DAST pasivo, Docker]
    sarif[Cualquier herramienta SARIF]
  end
  cfg[security-compliance.yaml: sets, tools, tolerancias, exclude, baseline]
  cat[Conjuntos de controles, 28: Top 10, LLM Top 10, Agentic, CWE Top 25, ASVS L1/L2, 22 cheat sheets]
  ev[evaluate: pass / fail / not_evidenced / manual]
  rep[Informes: JSON / Markdown / SARIF]
  rev[Revisor LLM: consultivo, opcional]
  ui[Workbench Streamlit]
  ci[CI: lint+tests, demo-gate, self-scan, SARIF a code scanning]
  skills[Skills del editor: /sec-review /compliance-review /assurance-review]
  dec[.security/decisions.yaml: accept / override, responsable, caducidad]
  code --> og & noir & gl & osv
  noir -- OpenAPI --> zap
  app --> zap
  og & noir & gl & osv & zap & sarif --> ev
  cfg --> ev
  cat --> ev
  ev --> rep
  rev -. solo notas .-> rep
  rep --> ui & ci & skills
  dec --> skills
```

El flujo de una ejecución:

1. La CLI lee `security-compliance.yaml` (o las opciones) para saber qué conjuntos, herramientas,
   tolerancias, exclusiones y baseline usar.
2. Cada adaptador seleccionado ejecuta su escáner, o ingiere un informe que el escáner ya escribió, y
   devuelve un `ToolRun`: si se ejecutó, su error si lo hubo, su tiempo y una lista de `Finding`
   normalizados (fichero, línea, regla, severidad, CWE, códigos OWASP, etiquetas).
3. `evaluate` descarta los hallazgos excluidos (y los cuenta), cruza el resto con cada control, los separa
   en nuevos y en baseline, y decide un estado por control.
4. `report` escribe JSON, Markdown y SARIF. Con `--review`, el revisor añade notas consultivas al
   informe, después de que los estados estén fijados.
5. El código de salida es 1 si el veredicto global es FAIL.

## 3. Mapa del código

| Ruta | Función |
| --- | --- |
| `src/appsec_gate/cli.py` | La CLI: `appsec-gate [target] --sets --tools --demo --review --write-baseline` |
| `src/appsec_gate/models.py` | `Finding`, `ToolRun`, normalizadores de severidad y CWE |
| `src/appsec_gate/catalog.py`, `sets/` | Conjuntos de controles en YAML. `sets/cheatsheets/` guarda los 22 conjuntos generados de cheat sheets |
| `src/appsec_gate/evaluate.py` | De hallazgos a veredictos, con tolerancias, baseline y exclude |
| `src/appsec_gate/report.py` | JSON (`schema: appsec-gate/1`), Markdown, SARIF |
| `src/appsec_gate/adapters/` | `opengrep`, `noir`, `gitleaks`, `osv`, `zap`, `sarif` |
| `src/appsec_gate/rules/` | Reglas Opengrep incluidas: 12 OWASP + 7 LLM (Python) |
| `src/appsec_gate/reviewer.py` | Revisor LLM consultivo (`--review`) |
| `src/appsec_gate/workbench.py`, `ui/app.py` | Workbench (Streamlit). `workbench.py` no importa Streamlit y tiene tests unitarios |
| `src/appsec_gate/demo/` | Salida grabada de los escáneres para `--demo` |
| `.claude/skills/{sec-review,compliance-review,assurance-review}` | Skills del editor (fuente de verdad) |
| `scripts/export_skills.py` | Exporta las skills en 6 formatos de herramienta, con comprobación de deriva |
| `scripts/build_asvs_sets.py`, `scripts/build_cheatsheet_sets.py` | Generan conjuntos a partir de los ficheros de OWASP |
| `scripts/install-tools.sh` | Instala los escáneres en versiones fijadas, verificadas por checksum |
| `examples/vulnerable_app/` | La app de demo (Flask + LLM). No desplegar nunca |

## 4. Conjuntos de controles: los estándares como datos

Un conjunto de controles es un fichero YAML. Cada control dice qué herramientas pueden evidenciarlo y qué
hallazgos lo hacen fallar:

```yaml
set: internal_baseline
framework: Internal secure-coding baseline
controls:
  - id: SEC-1
    ref: "SEC-1"
    title: No hard-coded secrets
    evidence: {any_of: [gitleaks, noir]}   # qué herramientas deben ejecutarse para que el control cuente
    match: {cwe: [798], tags: [secret]}    # qué hallazgos lo hacen fallar
    cheatsheets: [Secrets_Management]
```

- `evidence` usa `any_of` o `all_of`. Un control sin herramienta que lo evidencie es `mode: manual`.
- `match` puede usar CWE, códigos OWASP de los metadatos de la regla, etiquetas e ids de regla.
- `checklist` (opcional) lista lo que una persona comprueba en un control manual.
- Añadir un estándar es añadir un fichero (`--catalog-dir` carga ficheros de fuera del paquete).
- Los conjuntos de ASVS y de cheat sheets se generan a partir de los ficheros de OWASP en una versión
  fijada, así que se pueden regenerar y comparar.

## 5. Adaptadores: los proveedores son enchufables

Un adaptador es un módulo con un `NAME` y `run(target, options) -> ToolRun`, registrado en
`adapters/__init__.py`. Todos pueden además ingerir un informe existente (`--report tool=ruta`).

| Adaptador | Herramienta | Aporta |
| --- | --- | --- |
| `opengrep` | Opengrep (o Semgrep CE) | SAST con las 19 reglas incluidas más cualquier pack de reglas que añadas |
| `noir` | OWASP Noir | Inventario de endpoints, reglas pasivas y señales de `--ai-context`: un endpoint que cambia estado sin protección pasa a CWE-862 |
| `gitleaks` | gitleaks | Secretos (CWE-798). El valor del secreto nunca llega al informe |
| `osv` | OSV-Scanner | Dependencias con vulnerabilidades conocidas (CWE-1395) |
| `zap` | OWASP ZAP en Docker | DAST pasivo de una copia en ejecución de la app, opcionalmente sembrado con el inventario OpenAPI de Noir |
| `sarif` | Cualquier herramienta que escriba SARIF (CodeQL, Bandit, Trivy, herramientas comerciales) | Ingesta genérica: CWE y códigos OWASP de las etiquetas de la regla, severidad de `security-severity` |

Cambiar de proveedor es un cambio de configuración. Una herramienta que escribe SARIF no necesita código.

## 6. Las reglas de evaluación

Para cada control, `evaluate` (en `src/appsec_gate/evaluate.py`) hace esto:

1. **Recoger.** Toma los hallazgos de las herramientas que se ejecutaron. Descarta los que están bajo una
   ruta de `exclude` (anclada en la raíz del objetivo; `**/` casa a cualquier profundidad) y los cuenta
   por herramienta.
2. **Cruzar.** Se queda con los hallazgos que casan con el control (CWE, código OWASP, etiqueta o id de
   regla).
3. **Separar.** Los hallazgos cuya clave está en la baseline son `baselined`: se listan, no se juzgan.
4. **Decidir.**

   | Control | Condición | Estado |
   | --- | --- | --- |
   | `manual` | Hallazgos nuevos por encima de la tolerancia | `fail` |
   | `manual` | En otro caso | `manual` |
   | Automático, su herramienta no se ejecutó | Hallazgos nuevos por encima de la tolerancia (de otra herramienta) | `fail` |
   | Automático, su herramienta no se ejecutó | En otro caso | `not_evidenced` |
   | Automático, su herramienta se ejecutó | Hallazgos nuevos por encima de la tolerancia | `fail` |
   | Automático, su herramienta se ejecutó | En otro caso | `pass` |

   La tolerancia es por severidad: por defecto 0 critical, 0 high, 5 medium, low e info sin límite.
5. **Global.** FAIL si algún control está en `fail` o, con la política strict por defecto, si alguno está
   en `not_evidenced`. `manual` nunca hace fallar la ejecución por sí solo.

Los hallazgos que no casan con ningún control se guardan como `unmapped` en el JSON, así que nada se
descarta en silencio.

## 7. Más allá del gate

- **Skills del editor.** `/sec-review` explica una ejecución del gate control a control (o revisa leyendo
  si no hay herramientas, sin dar nunca `pass`). `/compliance-review` relaciona la evidencia del código con
  48 controles regulatorios. `/assurance-review` ejecuta las dos sobre una sola ejecución del gate y da
  GO / NO-GO frente a `.security/decisions.yaml`. Fuente en `.claude/skills/`, exportada a seis
  herramientas de programación con IA.
- **Revisor LLM.** Lee los controles que los escáneres no pudieron verificar y el código bajo git, y
  escribe notas. Se ejecuta después de decidir los estados y no puede cambiarlos.
- **Workbench.** Una página de Streamlit que llama a la misma CLI y muestra su informe.
- **CI.** Lint y tests, la demo que debe fallar exactamente en 11 controles y un autoescaneo que debe
  pasar.

## 8. Decisiones de diseño y límites conocidos

- **Evidencia antes que opinión.** Una herramienta ausente se ve (`not_evidenced`), y la salida de una IA
  nunca es evidencia.
- **Las reglas estáticas ven cómo el código conecta un LLM.** Si el modelo resiste un ataque se mide en
  ejecución con safety-trust-engine.
- **Clave de baseline sin número de línea.** Las baselines sobreviven a que el código se mueva, pero dos
  aciertos de una regla en un fichero comparten clave.
- **Rutas tal como las dan las herramientas.** Noir y OSV dan rutas absolutas, y el informe las muestra
  así. Normalizarlas cambiaría las claves de los hallazgos y el formato de la baseline.
- **El mapeo CWE de ASVS es grueso.** Viene de la exportación CWE retirada de OWASP para la v5.0. Trata un
  `fail` de ASVS como un puntero al hallazgo y lee el hallazgo.
