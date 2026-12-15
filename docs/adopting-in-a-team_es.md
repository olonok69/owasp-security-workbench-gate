# Adoptar appsec-gate en un equipo

Autor: Juan Huertas. Estado del repositorio a 2026-12-14. Versión en inglés:
[adopting-in-a-team.md](adopting-in-a-team.md). Los comandos y formatos de fichero están en la
[guía de uso](user-guide_es.md).

Esta página es para un equipo que quiere añadir el gate, y `/assurance-review`, a las comprobaciones que
hace un desarrollador antes de entregar un cambio. Se basa en una primera adopción en un servicio interno
de procesado de documentos (Python, AWS Lambda, basado en LLM). El parche para ese servicio está listo; si
se adopta y cuándo lo decide el equipo.

## 1. La regla que se adopta

> **Ningún control en `fail` sin una decisión registrada.**

Antes de entregar un cambio, `/assurance-review` se ejecuta sobre la rama. NO-GO significa que algún
control falla y ninguna decisión válida lo cubre. El desarrollador lo corrige, o un responsable registra
una decisión. Un GO no es un pass: siempre lista lo aceptado, lo anulado y lo no verificado, y esas cifras
van a la nota de entrega.

## 2. Pasos

### Paso 1. Instalar en cada máquina

- El gate en el `PATH`: `uv tool install --editable '<ruta>/owasp-security-workbench-gate[review]'`
  (o fijar `APPSEC_GATE`).
- Los escáneres: `bash scripts/install-tools.sh ~/.local/bin` desde el repositorio del gate.
- Las skills, en los formatos que use el equipo, y después una comprobación de deriva:

  ```bash
  uv run python scripts/export_skills.py ~/.claude/skills --format claude --check
  uv run python scripts/export_skills.py <repo>/.cursor/skills --format cursor --check
  ```

  Las dos deben indicar que la copia está al día.

Si el equipo reparte sus reglas de agente desde un kit compartido, haz cada cambio en la copia fuente del
kit. Un cambio local se sobrescribe en la siguiente actualización del kit.

### Paso 2. Escribir `security-compliance.yaml`

- Parte del ejemplo de la guía de uso.
- Excluye toda carpeta con datos de clientes o de producción (por ejemplo `data/`) y `.env*`. La
  exclusión las deja fuera de todo escaneo, y las skills nunca las abren.
- En un repositorio grande, evita que los escáneres lean carpetas enormes: `exclude` de opengrep,
  `history: true` de gitleaks, `lockfiles` y `no_resolve: true` de osv, y un `timeout` para noir.
- Fija el `compliance.profile`. Los indicadores legales (`high_risk`, `uk_fca_firm`, `us_banking_org`,
  etc.) los decide una persona que conozca la situación legal; nunca se infieren.
- Decide si el fichero se confirma en el repositorio. Si se confirma, todas las máquinas juzgan igual.

### Paso 3. Primero, la baseline

El código existente suele fallar antes de cualquier cambio. En la primera adopción, `/assurance-review`
dio NO-GO con 11 bloqueos sobre código anterior a cualquier ticket. Sin baseline, los hallazgos antiguos
bloquearían todos los tickets.

**Recomendado:**

1. En la rama principal de desarrollo, ejecuta `appsec-gate . --write-baseline`. Escribe
   `.security/baseline.json`.
2. Pon `baseline: .security/baseline.json` en `security-compliance.yaml` y confirma los dos ficheros.
3. A partir de ahí el gate juzga solo los hallazgos nuevos. Los antiguos siguen listados como baseline.
4. Reescribe la baseline solo a propósito y con revisión.

**Alternativa:** un responsable registra una decisión por cada bloqueo anterior en
`.security/decisions.yaml`. Así cada hallazgo antiguo queda visible y con dueño, pero cuesta más: un
falso positivo puede necesitar varias entradas, porque hace fallar un control de seguridad y todas las
filas de compliance que dependen de él (ver sección 4).

### Paso 4. Decisiones con responsable

- Las decisiones viven en `.security/decisions.yaml` en la raíz del repositorio y se revisan como el
  código.
- Cada una nombra el control, la decisión (`accept` u `override`), un motivo, un responsable, una fecha y
  una caducidad. Un `scope` la limita a una ruta o a un `fichero:línea`.
- Solo un responsable escribe decisiones. **Nunca escribas una decisión para que pase tu propio cambio.**
- Las entradas caducadas, sin responsable o fuera de su alcance bloquean, y el informe dice por qué.
- Revisa periódicamente las decisiones que caducan (por ejemplo cada trimestre).

### Paso 5. Añadir el paso de salida

Añade esta comprobación al checklist de entrega del equipo, después de "mirar la salida" y antes de
cualquier paso final de limpieza, como sanear el diff:

```markdown
**Garantía de seguridad y compliance.** Ejecuta `/assurance-review` sobre la rama (una ejecución del gate
compartida por `/sec-review` y `/compliance-review`). NO-GO significa que un control falla sin una
decisión registrada válida: corrígelo, o pide a un responsable que registre una decisión en
`.security/decisions.yaml` (`accept` u `override`, con responsable, motivo, fecha y caducidad). Nunca
escribas una decisión para que pase tu propio cambio. Un GO no es un pass: copia sus cifras (aceptados,
anulados, no verificados) en la nota de siguientes pasos. Si faltan el gate o los escáneres, el informe lo
dice en su línea `Missing:`. Eso no es un GO; instálalos.
```

Escribe el mismo paso, en el mismo orden, en todos los sitios donde el equipo describa su checklist de
entrega (reglas de agente, guía de contribución, notas de trabajo diario), para que no se desincronicen.

### Paso 6. Job de CI opcional

Un job que instala los escáneres y ejecuta `appsec-gate .` solo con herramientas, y deja que decida el
código de salida. No uses `--review` en CI.

### Paso 7. Comprobar que funciona

1. Una segunda máquina recibe el paso nuevo tras actualizar el kit.
2. En una rama pequeña, `/assurance-review` se ejecuta una vez, y su informe tiene la línea de veredicto
   con las cifras y una línea `Decisions:`.
3. Con la baseline puesta, una rama limpia da GO y lista lo no verificado.
4. Una rama que añade una debilidad (por ejemplo una llamada `subprocess` con `shell=True` en un fichero
   de prueba) da NO-GO, y ese hallazgo es el único bloqueo.

## 3. Enviar código a un proveedor de modelos

`appsec-gate --review` envía código fuente a un proveedor de modelos. Mantenlo **desactivado** en un
repositorio de equipo salvo que el equipo, y el dueño del código, lo aprueben. El gate y las tres skills
funcionan sin él.

## 4. Lo que enseñó la primera adopción

De una ejecución de las tres skills sobre el servicio interno de procesado de documentos, antes de
adoptarlas:

- **Resultado del gate:** FAIL. 11 pass, 5 fail, 4 manual. Los cuatro escáneres se ejecutaron, en 768
  segundos.
- **Hallazgos reales:** avisos de dependencias (2 critical, 1 high, 2 medium) y 9 hallazgos de
  excepciones silenciadas frente a una tolerancia de 5.
- **Falsos positivos:** 4 detecciones de credenciales (lecturas del entorno, un valor de relleno en un
  test, un argumento de un mock en el historial de git), enviadas a decisión humana.
- **`/assurance-review`:** NO-GO con 11 bloqueos (5 de seguridad + 6 de compliance) y 37 controles no
  verificados.

Lecciones:

1. **Un falso positivo se multiplica en unas cinco decisiones.** Un falso positivo de credencial hace
   fallar A07 y LLM02, y las filas de compliance que dependen de ellos (GDPR art. 32, UK GDPR art. 32,
   SSDF PW.7). O se registra cada una, o se ajusta una vez la regla del escáner. Heredar el override del
   gate en sus filas de compliance es una mejora posible, aún no construida.
2. **Las pull requests necesitan ver lo nuevo frente a lo anterior.** La baseline del gate lo da. Usar la
   baseline dentro de `/assurance-review` para pull requests es una mejora posible, aún no construida.
3. **Algunos riesgos los ve la revisión pero todavía no una regla.** Un modelo cargado sin revisión fijada
   (`SentenceTransformer("...")` sin `revision=`) se detectó en revisión; la regla actual solo cubre
   `from_pretrained(...)`.
4. **Medir antes de recortar.** La ejecución tardó el doble que la primera. El tiempo por herramienta ya
   está en el informe (`elapsed_s`); recorta la entrada de la herramienta más lenta cuando una ejecución
   muestre el reparto.

## 5. Checklist

- [ ] Gate, escáneres y skills instalados en todas las máquinas; `--check` al día
- [ ] `security-compliance.yaml` escrito, carpetas de datos y `.env*` excluidas, perfil fijado por una persona
- [ ] Baseline escrita en la rama principal y confirmada
- [ ] Responsables de decisiones nombrados; revisión de caducidades programada
- [ ] Paso de salida añadido en todos los sitios donde se describe el checklist
- [ ] `--review` desactivado salvo aprobación
- [ ] Pasos de verificación (sección 2, paso 7) superados
