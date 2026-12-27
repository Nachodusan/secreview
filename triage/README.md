# Fase 4: triaje y reporte

La métrica que decide si una herramienta de seguridad se usa o se desinstala es cuántas
cosas falsas marca. Esta capa baja el ruido sin perder lo explotable, y deja medido cuánto
bajó.

```bash
.venv/bin/python -m triage run --repo data/repos/pyload --base a6e29b378 --head a6e29b378^ \
  --findings agent=results/agent/pyload_GHSA-6px9-j4qr-xfjw_revert/findings.json --semgrep \
  --out results/triage/pyload_GHSA-6px9-j4qr-xfjw_revert
```

## Pipeline

1. **Deduplicación** ([`dedupe.py`](dedupe.py)). Los findings de todos los analizadores se
   unen por (archivo, línea ±3, familia de CWE) con union-find, usando el mapeo de familias
   de la fase 1 ([`scoring/cwe_families.yaml`](../scoring/cwe_families.yaml)). El finding
   fusionado toma ubicación y CWE del origen de mayor confianza y **conserva todos los
   `reasoning` de origen**.
2. **Alcance del PR.** Con `--diff` o `--base/--head`, lo que queda fuera del alcance se
   marca `fuera_del_pr`. Hay tres alcances con `--scope`:
   - `lines`: líneas cambiadas ±3;
   - `functions` (default): además, las funciones que el PR modificó;
   - `files`: cualquier línea de los archivos que el PR toca.

   Los findings del agente ya vienen acotados al PR.
3. **Supresión persistente** ([`suppress.py`](suppress.py)). Lo que figura en
   `.secreview-ignore` queda `suprimido`, con el motivo que escribió el usuario.
4. **Triaje por LLM** ([`llm.py`](llm.py)). El modelo local recibe el finding, la función
   que lo contiene, las líneas de cada salto `archivo:línea` que citan los analizadores y
   sus `reasoning`. Responde por separado si la fuente es controlable por un atacante, si
   el sanitizador corresponde al sumidero y si el camino es alcanzable, y después da el
   veredicto: `explotable`, `no_explotable` o `incierto`. Con el mismo conocimiento de los
   especialistas de la fase 3, el código le agrega:
   - **hechos** (p. ej. "esta línea no corre un shell"), solo en lenguajes que los patrones cubren;
   - **pistas** de sanitizador por patrón, que el modelo tiene que juzgar;
   - **una repregunta crítica** si dice "explotable" contradiciendo un hecho o sin evaluar las pistas.

   Una regla de coherencia usa las respuestas parciales decisivas. Un "incierto" con fuente
   no controlable pasa a `no_explotable`. Un "explotable" con un sanitizador correcto
   identificado pasa a `no_explotable`. Un "explotable" contradicho en la fuente o en la
   alcanzabilidad pasa a `incierto`, a revisión manual. Cada ajuste queda anotado en el motivo.
5. **Priorización.** El puntaje es explotabilidad (1 / 0,5 / 0) × severidad (3 / 2 / 1) ×
   confianza. Los inciertos van **al final**, después de todos los explotables, aunque su
   puntaje sea mayor. No se descartan.

### Nada se descarta en silencio

Cada finding de entrada aparece en `triage.json` con un estado y un motivo:

| Estado | Cuándo | Se muestra |
|---|---|---|
| `mostrado` | el triaje dice explotable | sí, primero |
| `incierto` | el triaje no pudo decidir, o el modelo no dio una respuesta válida tras un reintento | sí, al final |
| `descartado` | el triaje dice no explotable (el motivo es su justificación) | no; en la sección auditable del reporte |
| `suprimido` | está en `.secreview-ignore` (el motivo lo escribió el usuario) | no; ídem |
| `fuera_del_pr` | fuera del alcance del PR (`--scope`) | no; ídem |

Una falla del modelo nunca descarta nada: si no produce una respuesta válida, el finding
queda como `incierto`.

## `.secreview-ignore`

```
# <hash semántico>  <motivo>
3f2a9c1d0e4b5a6c  lista de argumentos, sin shell [routes.py:44, 2026-09-21]
```

El id de cada finding (que se ve en el reporte) es
`sha256(archivo | familia de CWE | función contenedora | código de la línea normalizado)`.
**No incluye el número de línea**, así que la supresión sobrevive a los commits que corren
el código. Si alguien edita la línea marcada, el hash cambia y el finding vuelve a
aparecer: el código cambió y hay que mirarlo de nuevo.

```bash
.venv/bin/python -m triage ignore --repo R --id 3f2a9c1d0e4b5a6c --reason "lista de argumentos, sin shell"
```

## Silenciar desde el código: `# secreview: ignore`

La otra forma de descartar un aviso, sin salir del archivo:

```python
destino = os.path.join(BASE, nombre)  # secreview: ignore CWE-22 — la ruta la arma el server
```

o como comentario en la línea de arriba, que es lo cómodo cuando la línea ya es larga:

```python
# secreview: ignore CWE-22 — la ruta la arma el server
destino = os.path.join(BASE, nombre)
```

- **El motivo es obligatorio.** Una marca sin motivo **no silencia nada**, y la respuesta avisa:
  `marca sin efecto en app/routes.py:44 … agregale el motivo después de la marca`.
- **El CWE es opcional y acota.** Con `CWE-22` silencia sólo esa familia en esa línea. Una marca
  para otro CWE tampoco pasa en silencio: dice que no lo silenció y por qué.
- **Sin CWE silencia todo lo de esa línea**, y el motivo lo dice: *"sin CWE, así que silencia
  cualquier hallazgo de esa línea, incluido uno distinto que aparezca más adelante"*.
- **Una marca al final de una línea con código es de esa línea.** Para valer hacia abajo, la
  línea tiene que ser sólo el comentario.
- Sirve en cualquier lenguaje: se busca la marca en el texto, sea `#`, `//`, `--` o `<!-- -->`.

**La marca no cambia el id.** El id incluye el código de la línea, así que pegarle el comentario
le cambiaba el hash —5 de 5 en el PR de ejemplo— y eso además invalidaba la entrada que el
hallazgo pudiera tener en `.secreview-ignore`: las dos formas de silenciar se peleaban.
`semantic_hash` saca **sólo esta marca** antes de hashear. Un comentario común **sí** cambia el
id, porque la línea cambió. Números y decisiones: `results/mcp/silenciar.md` y
`results/mcp/criterio_silenciar.md`.

**Si las dos formas coinciden, gana `.secreview-ignore`** y el motivo que queda es el del
archivo: es el registro que se revisa en el repo, y pisarlo con el comentario escondería una
decisión ya tomada.

**Nada se silencia en silencio.** El hallazgo queda en `discarded` con el motivo de quien lo
silenció (`include_discarded` lo muestra) y la respuesta trae la cuenta separando las dos
fuentes. Y esto **no es un control de seguridad**: cualquiera que pueda editar el archivo puede
poner la marca. Lo que lo sostiene es que se ve en el diff.

## Modo híbrido con Semgrep

Reglas locales en [`semgrep_rules/`](semgrep_rules/), pensadas para **recall alto y precisión
baja a propósito**: el triaje con el modelo decide después qué es explotable. Hay reglas para
Python, Java, C, JavaScript/TypeScript, PHP y HTML. Las de HTML usan expresiones regulares
(modo `generic`) porque lo que miran son atributos del marcado: script externo sin `integrity`,
`target="_blank"` sin `rel="noopener"`, manejadores de evento en el marcado.

Semgrep genera candidatos con recall alto y precisión baja, y el modelo local decide cuáles
son explotables. Las reglas son locales ([`semgrep_rules/`](semgrep_rules/): Python, Java y
C) y Semgrep corre **offline**: `--metrics=off`, `--disable-version-check` (el chequeo de
versión es una llamada de red) y sin reglas del registry. También se acepta un SARIF ya
generado (`--semgrep-sarif`), de Semgrep o de otra herramienta, que se convierte al esquema
de findings. El CWE sale de los tags de la regla y la confianza de su metadata.

### Medir la combinación contra el modelo solo

```bash
.venv/bin/python -m triage eval --corpus corpus/juliet --out results --with-run results/qwen2.5-coder-7b_v1.json
```

```bash
.venv/bin/python cli.py compare --runs results/semgrep_raw.json results/semgrep_dedup.json results/semgrep_triage_v2_shown.json results/qwen2.5-coder-7b_v1.json results/qwen2.5-coder-7b_v1_triage_v2_shown.json
```

`eval` escribe corridas en el formato de la fase 1 sobre el corpus con ground truth, así
`cli.py report` y `cli.py compare`, con McNemar incluido, sirven tal cual. La comparación
separa el efecto de cada paso:

| Corrida | Qué es |
|---|---|
| `semgrep_raw` | Semgrep solo, tal cual (duplicados incluidos) |
| `semgrep_dedup` | Semgrep deduplicado, sin LLM |
| `semgrep_triage_v2_shown` | Semgrep + triaje: lo que se muestra (explotable + incierto) |
| `semgrep_triage_v2_exploit` | Semgrep + triaje: solo lo explotable |
| `<corrida>_triage_v2_*` | lo mismo sobre los findings de un modelo de la fase 1 |

### Resultados sobre el corpus de la fase 1

80 casos Juliet (40 pares), `qwen2.5-coder:7b` para el triaje. Comparación completa en
`results/compare_hibrido.md`.

| | Precision | Recall | FP en limpios | Pares correctos estrictos | F1 |
|---|---|---|---|---|---|
| Semgrep solo (reglas locales) | 39,7 % | 72,5 % | 52,5 % | 12/40 | 0,51 |
| Semgrep deduplicado | 44,6 % | 72,5 % | 52,5 % | 12/40 | 0,55 |
| Semgrep + triaje **v1** (mostrado) | 46,9 % | **57,5 %** | 37,5 % | 14/40 | 0,52 |
| Semgrep + triaje **v2** (mostrado) | 50,0 % | 70,0 % | 35,0 % | **18/40** | **0,58** |
| Semgrep + triaje v2 (solo explotables) | 75,0 % | 45,0 % | 12,5 % | 14/40 | 0,56 |
| Modelo solo (qwen2.5-coder v1) | 16,1 % | 25,0 % | 67,5 % | 4/40 | 0,20 |
| Modelo solo + triaje v2 (mostrado) | 19,6 % | 25,0 % | 47,5 % | 6/40 | 0,22 |

**La historia de v1 → v2 es la razón de ser de esta fase.** Con v1 el triaje subía la
precision, pero el recall caía de 72,5 % a 57,5 %: tiraba 6 vulnerabilidades reales. Como
nada se descarta en silencio, se vio en qué casos y por qué:

- 4 de esos descartes eran culpa de un **hecho falso** que le pasaba el código. Los patrones
  de sumidero cubren Python/JS, y a dos `Runtime.exec`, un `executeUpdate` y un `Class.forName`
  de Java les decía "esto no es un sumidero". Ahora esos hechos solo se dan en los lenguajes
  cubiertos, y hay un test de regresión.
- Los otros 2 eran **defectos de memoria y aritméticos** (CWE-122, CWE-190) descartados por
  "la fuente no es controlable". Esos defectos existen igual sin atacante. Para eso está el
  prompt `triage_v2` y la regla de coherencia que no usa "fuente no controlable" en esas familias.

v2 pierde 1 real en vez de 6 y sigue sacando un tercio de los falsos positivos en los casos
limpios. Contra Semgrep solo, McNemar da p = 0,07: prometedor, pero todavía no significativo
con n = 80.

**Cuidado al leer esta tabla:**

- Las reglas de Semgrep las escribí yo conociendo los patrones de Juliet, así que sus números
  son optimistas.
- v2 se diseñó mirando los errores de v1 en **este mismo corpus**.

Por eso hay una validación en un corpus nuevo, disjunto, más abajo.

### Validación en un corpus que no se miró (holdout)

`corpus/juliet_holdout`: 70 casos (35 pares) de los mismos CWE, con otra semilla de muestreo
y **sin ningún test case en común** con el corpus de ajuste (`import-juliet --seed 1
--exclude-corpus corpus/juliet`). Todo se corrió con el código y los prompts congelados.
Comparación en `results/holdout/compare_hibrido.md`.

| | Precision | Recall | FP en limpios | Pares correctos estrictos | F1 |
|---|---|---|---|---|---|
| Semgrep solo | 42,9 % | 73,0 % | 54,3 % | 8/35 | 0,54 |
| Semgrep deduplicado | 43,9 % | 67,6 % | 54,3 % | 8/35 | 0,53 |
| **Semgrep + triaje v2 (mostrado)** | **51,0 %** | **67,6 %** | **40,0 %** | **13/35** | 0,58 |
| Semgrep + triaje v2 (solo explotables) | 71,4 % | 54,1 % | 17,1 % | 15/35 | 0,62 |
| Modelo solo (qwen2.5-coder v1) | 13,3 % | 21,6 % | 74,3 % | 3/34 | 0,17 |
| Modelo solo + triaje v2 (mostrado) | 15,7 % | 21,6 % | 51,4 % | 4/34 | 0,18 |

- **El triaje v2 no perdió ningún real** en el holdout: pasa de 25 a 25 TP respecto de la
  dedupe. Bajó los falsos positivos en casos limpios de 54 % a 40 % y los pares correctos de
  8 a 13. Contra Semgrep solo, McNemar da p = 0,06: la dirección se sostiene fuera del
  conjunto de ajuste, pero con n = 70 todavía no es significativa.
- La caída de recall de Semgrep solo a deduplicado (73 % → 68 %) es de la **dedupe**, no del
  triaje. Fusionar por (archivo, línea ±3, familia) junta dos fallas contiguas de la misma
  familia que el harness cuenta por separado. La detección por caso no cambia: 25/35 en los dos.
- Sobre el modelo solo, el triaje también saca ruido (de 74 % a 51 % de FP en limpios) sin
  tocar el recall, pero el modelo de 7B como detector queda muy por debajo de Semgrep.
- Si querés mostrar solo explotables, la columna "solo explotables" es la de menos ruido
  (17 % de FP en limpios). Cuesta recall: los inciertos no se muestran.

## Salidas

- `report.md`: resumen con conteos por severidad, los findings priorizados con la cadena de
  razonamiento y enlaces `archivo:línea` (con `--link-base`, p. ej. la URL del blob del
  commit en GitHub), una sección auditable con todo lo que no se muestra y las métricas de
  la corrida.
- `pr_comment.md`: comentario corto, listo para pegar, **solo con lo explotable**.
- `triage.json`: todos los findings (estado, motivo, triaje, orígenes) y la metadata:
  modelo y digest, sha256 del prompt, temperatura 0 y seed 42.
- Métricas de la corrida: findings de entrada, después de deduplicar, fuera del PR,
  suprimidos, triados, explotables, inciertos, descartados, reducción de ruido, llamadas
  al modelo, respuestas inválidas y latencia total.

## Resultados sobre PRs reales (pyload)

| PR | Findings de entrada | Tras dedupe | Explotables | Inciertos | Descartados | Reducción de ruido |
|---|---|---|---|---|---|---|
| GHSA-6px9-j4qr-xfjw invertido | 2 (agente, Semgrep) | 2 (1 fuera del PR) | 1: CWE-22, el real | 0 | 0 | — |
| GHSA-6px9-j4qr-xfjw fix | 1 (Semgrep) | 1 (fuera del PR) | 0 | 0 | 0 | — |
| GHSA-r7mc-x6x7-cqxx invertido | 1 (agente) | 1 | 1: CWE-863, el real | 0 | 0 | — |
| GHSA-r7mc-x6x7-cqxx fix | 0 | 0 | 0 | 0 | 0 | — |
| **b1ffd34bb** (3 archivos, `--scope files`) | 10 (modelo solo, Semgrep; el agente dio 0) | 9 | 4 | 1 | 4 | **56 %** |

Reportes en `results/triage/pyload_*`: `report.md`, `pr_comment.md` y `triage.json`. En
`b1ffd34bb` hay dos corridas, sin y con triaje, para comparar contra el conjunto sin triar.

Lectura honesta de `b1ffd34bb`:

- De los 4 explotables, el `eval_js(jk)` de `cnl_blueprint.py:162` es el patrón real de
  CVE-2023-0297. Hoy está mitigado con mini-racer y el chequeo de acceso local, pero sigue
  siendo evaluación de datos del request. Aparece dos veces porque el modelo solo lo etiqueta
  CWE-78 y Semgrep CWE-94, que son familias distintas.
- Los otros dos explotables parecen falsos positivos que el triaje dejó pasar:
  `json_blueprint.py:175` como SQLi (`add_package` no hace SQL) y `cnl_blueprint.py:108`,
  donde el triaje afirma que `secure_filename` no protege. El mismo patrón en la línea 113
  sí lo descartó.
- Con `--scope functions`, el default, los 9 quedan `fuera_del_pr`: el PR tocó decoradores
  y wrappers, no las funciones con los findings.

## Tests

```bash
.venv/bin/python -m pytest tests/test_triage.py
```

Corren con un LLM guionado sobre un dataset fijo de findings mezclados
([`tests/fixtures/triage/findings_mixed.yaml`](../tests/fixtures/triage/findings_mixed.yaml)),
con verdaderos y falsos positivos conocidos de tres analizadores sobre el PR de ejemplo.
Verifican la fusión (12 findings → 7 grupos), que se conservan los reales y se descartan los
falsos, que nada se pierde en silencio, que un fallo del modelo termina en incierto, la
priorización, el alcance del PR, la supresión estable ante corrimientos de línea (y que vence
si el código cambia), la conversión de SARIF y los reportes.

```bash
SECREVIEW_E2E=1 .venv/bin/python -m pytest tests/test_triage_e2e.py -s
```

Es el mismo dataset con el modelo real: los tres reales se tienen que conservar y los cuatro
falsos se tienen que descartar.
