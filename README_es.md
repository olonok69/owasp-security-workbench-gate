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
una debilidad plantada por control. **Sale con 1** a propósito: fallan 10 de 20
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

## Estados de un control

| Estado | Significado |
| --- | --- |
| `pass` | Las herramientas que lo evidencian corrieron y sus hallazgos están dentro de tolerancia |
| `fail` | Hallazgos por encima de tolerancia en alguna severidad |
| `not_evidenced` | La herramienta que lo evidencia no corrió. Nunca sale como `pass`; hace fallar la ejecución salvo con `--lenient` |
| `manual` | Ningún escáner puede verificarlo (A06, LLM04, LLM08, LLM09). Queda para revisión humana |

## Proveedores de seguridad

Opengrep (o Semgrep CE), OWASP Noir, gitleaks, OSV-Scanner y cualquier herramienta
que escriba SARIF. Cambiar de proveedor es cambiar la configuración; una
herramienta nueva es un adaptador, o nada si ya emite SARIF.

## Conjuntos de controles

Cada conjunto es un YAML en [`src/appsec_gate/sets/`](src/appsec_gate/sets).
Añadir ASVS, el Agentic Top 10 o un estándar interno es añadir un fichero.
