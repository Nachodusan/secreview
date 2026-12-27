# Fase 1: harness de evaluación

> Esta es la fase que da los números. Vive en `cli.py`, [`runner/`](.), [`scoring/`](../scoring),
> [`prompts/`](../prompts), `corpus/` y `results/`. El README raíz
> es la puerta de entrada del proyecto: [`../README.md`](../README.md).

El objetivo todavía no es detectar vulnerabilidades: es poder **medir** modelos y prompts
contra casos con respuesta conocida. Dos decisiones de diseño evitan terminar con números
lindos que mienten:

- **Los errores de parseo se cuentan, no se esconden.** Un caso con `parse_error` no se
  descarta: sus findings esperados cuentan como falsos negativos y la tasa de `parse_error`
  es una métrica propia del reporte.
- **El corpus es 50/50.** Cada caso vulnerable tiene su versión parcheada. Medir falsos
  positivos importa tanto como medir detección, y los pares permiten ver si el modelo
  distingue el fix o marca todo.

## Cargar Juliet y correr la primera evaluación

1. Bajar Juliet Test Suite 1.3 de NIST SARD (una sola vez; 153 MB y 77 MB):

```bash
mkdir -p data/juliet && cd data/juliet && curl -LO https://samate.nist.gov/SARD/downloads/test-suites/2017-10-01-juliet-test-suite-for-c-cplusplus-v1-3.zip && curl -LO https://samate.nist.gov/SARD/downloads/test-suites/2017-10-01-juliet-test-suite-for-java-v1-3.zip
```

```bash
cd data/juliet && unzip -q 2017-10-01-juliet-test-suite-for-c-cplusplus-v1-3.zip -d c-cpp && unzip -q 2017-10-01-juliet-test-suite-for-java-v1-3.zip -d java
```

2. Convertir test cases a pares del corpus. Este es el corpus de la demo, 40 pares = 80 casos:

```bash
.venv/bin/python cli.py import-juliet --src data/juliet/java/Java --out corpus/juliet --cwe 78,89,80,90,23,36,113,601,643,470,259,327,338,190 --per-cwe 2 --seed 0
```

```bash
.venv/bin/python cli.py import-juliet --src data/juliet/c-cpp/C --out corpus/juliet --cwe 121,122,134,190,416,476 --per-cwe 2 --seed 0
```

```bash
.venv/bin/python cli.py corpus-stats --corpus corpus/juliet
```

El muestreo es determinista: el mismo comando da exactamente el mismo corpus.

3. Correr un modelo, ver el reporte y comparar corridas:

```bash
.venv/bin/python cli.py run --model qwen2.5-coder:7b --prompt v1 --corpus corpus/juliet --out results/qwen2.5-coder-7b_v1
```

```bash
.venv/bin/python cli.py report --run results/qwen2.5-coder-7b_v1.json
```

```bash
.venv/bin/python cli.py compare --runs results/qwen2.5-coder-7b_v1.json results/qwen2.5-coder-7b_v2.json
```

Cada corrida escribe en `results/`: el JSON completo (config, modelo y digest, hash del
prompt, salida cruda de cada intento), `.cases.csv`, `.findings.csv` y el reporte `.md`.

## Qué hace el importador de Juliet

Juliet trae en el mismo archivo la versión con falla (`bad()`) y las sin falla
(`goodG2B()`, `goodB2G()`), y además le regala la respuesta al modelo por todos lados. El
importador ([`runner/importers/juliet.py`](importers/juliet.py)):

- **Separa** la versión vulnerable de la parcheada. En C/C++ usa las guardas
  `OMITBAD`/`OMITGOOD`; en Java segmenta los métodos con un lexer propio.
- **Arma pares mínimos**: la versión parcheada conserva una sola variante buena, con B2G
  preferido (fuente mala + sumidero con sanitizador, el negativo interesante), renombrada con
  el mismo nombre y la misma firma que `bad()`. Las dos versiones tienen la misma forma y
  difieren solo en el fix.
- **Saca las fugas de etiqueta**:
  - comentarios `POTENTIAL FLAW`/`FIX`/`@description CWE: 78`;
  - nombres de archivo, clase y función con el CWE (`CWE78_OS_Command_Injection__...` → `Module_60ed03`);
  - `bad`/`good`/`goodG2B`/`badSink` → `run`/`helperN`;
  - `main()`;
  - strings como `"goodSink.txt"`, `"<br>bad(): data"` o las rutas `testcases/CWE643_...`, neutralizados igual en las dos versiones;
  - imports que solo usaba la otra versión;
  - huecos que dejan los comentarios borrados.

  Un escaneo final descarta el caso si queda alguna fuga.
- **Ground truth:** las líneas de falla del `manifest.xml`, remapeadas al archivo
  transformado, más las líneas que Juliet marca como `POTENTIAL FLAW` en el código malo.
  Van como ubicaciones alternativas de *la misma* falla: cualquiera cuenta, pero la falla
  cuenta una sola vez.
- **Tolera los defectos reales de Juliet**, y los reporta:
  - el manifest de Java no es XML válido (tiene un `</testcase>` suelto);
  - 3.455 test cases no tienen líneas de falla;
  - a veces la línea apunta a un blanco al lado de la falla (se acerca a ±3);
  - en los casos multiarchivo de Java el manifest marca solo la fuente;
  - un CWE que empata en el manifest se resuelve por el nombre del test case, para que el muestreo no dependa de `PYTHONHASHSEED`.

Con flujo 01, convierte 813 pares Java y 1.682 C/C++. Lo que descarta sale en la salida
con el motivo. El importador de CVEfixes tiene la interfaz definida y el plan documentado
en [`runner/importers/cvefixes.py`](importers/cvefixes.py).

## Formato del corpus

```
corpus/juliet/juliet-java-cwe89-5df3dc-vuln/
  meta.yaml          id, lenguaje, cwe: [CWE-89], fuente: juliet, descripcion, par, rol, origen
  code/Module_5df3dc.java
  ground_truth.yaml  - {archivo, linea, cwe, alternativas: [{archivo, linea}]}
corpus/juliet/juliet-java-cwe89-5df3dc-fixed/
  meta.yaml          cwe: [] (limpio), cwe_del_par: [CWE-89]
  code/Module_5df3dc.java
  ground_truth.yaml  []
```

Los casos `manual` se escriben igual a mano. `load_corpus` valida que un caso limpio no
tenga findings esperados y que cada línea esperada exista en el archivo.

## Contrato del modelo

El runner manda el código con los números de línea a la izquierda (los modelos no saben
contar líneas) y exige:

```json
{"findings": [{"file": "str", "line": 0, "cwe": "str", "severity": "low|medium|high", "reasoning": "str", "confidence": 0.0}]}
```

- Corre con temperatura 0 y seed 42. La corrida guarda nombre, tag y **digest** exacto del
  modelo, versión de Ollama, sha256 de la plantilla de prompt, `num_ctx` y la salida cruda de
  cada intento.
- Si el JSON es inválido hay **un reintento** con un mensaje de corrección. Si vuelve a
  fallar, queda `parse_error` y la corrida sigue.
- Por defecto el parseo es tolerante (acepta el JSON dentro de un fence de markdown o rodeado
  de texto), pero cada relajación queda anotada y el reporte cuenta cuántas respuestas
  necesitaron cada modo. `--strict-json` las rechaza.
- `--json-mode schema` usa decodificación restringida de Ollama. Es otra configuración a medir,
  no un default.
- Las llamadas van en paralelo con `--concurrency` (default 2). La caché es por (modelo +
  digest, hash de los mensajes renderizados, opciones), así que cubre modelo × prompt × caso
  y además no reutiliza resultados si cambian `num_ctx` o seed. Un `call_error` (Ollama
  caído) no se cachea.
- El cliente se niega a hablar con un host que no sea loopback.
- Se detecta el contexto saturado (el prompt más la salida llegan a `num_ctx`, con posible
  truncamiento silencioso de Ollama) y la salida cortada por `num_predict`, y el reporte
  avisa de las dos cosas.

## Scoring

Un finding es verdadero positivo si coinciden el archivo (se normalizan `./` y `code/`, y
se acepta solo el nombre si no es ambiguo), la línea cae a ±3 de alguna ubicación esperada
y el CWE es el esperado **o de la misma familia**. Las familias están en
[`scoring/cwe_families.yaml`](../scoring/cwe_families.yaml): 39 familias y CWE "paraguas"
como 74 (inyección) o 284 (control de acceso). CWE-78 y CWE-89 no coinciden entre sí; 77 y
78 sí; 20 solo coincide exacto. El archivo se puede editar sin tocar código.

- Cada finding esperado se empareja una sola vez, por distancia de línea. Los duplicados
  cuentan como FP: para el desarrollador también son ruido.
- Precision, recall y F1 se reportan globales y **por CWE**. TP y FN van a la fila del CWE
  esperado y FP a la del CWE predicho, así que las filas suman exactamente el total y la
  precision de una fila responde "cuando el modelo dice X, ¿acierta?". También hay un
  desglose por familia.
- **FPR de casos limpios**: limpios con ≥1 finding sobre limpios evaluados (los que tuvieron
  error se excluyen y se informan). Además va desglosado por el CWE de su par vulnerable.
- **Pares** (estilo PrimeVul): correcto, correcto estricto (con TP), ambos marcados, ambos
  limpios e invertido.
- Todas las proporciones llevan **intervalo de Wilson al 95 %**. `compare` hace **McNemar
  exacto** caso a caso, para no confundir ruido con mejora.
- Diagnóstico de cada FP (CWE equivocado, línea fuera de tolerancia, duplicado, caso limpio...)
  y de cada FN, recall a nivel archivo (CWE correcto ignorando la línea), latencia (servidor
  y cliente) y tokens.

## Resultados: la matriz de la demo

Corpus `corpus/juliet`: 80 casos (40 vulnerables, 40 parcheados) de 19 CWE, en Java, C y
C++. Mac M4 de 16 GB, Ollama 0.30.10, temperatura 0, seed 42, `num_ctx` 8192. Reporte
completo por CWE en `results/qwen2.5-coder-7b_v1.md` y
comparación en `results/compare_4runs.md`.

| | qwen2.5-coder:7b · v1 | qwen2.5-coder:7b · v2 | qwen2.5:7b · v1 | qwen2.5-coder:7b · v1 · schema |
|---|---|---|---|---|
| Precision | 16,1 % (10/62) | 19,4 % (13/67) | 12,9 % (8/62) | 16,1 % (10/62) |
| Recall | 25,0 % (10/40) | 32,5 % (13/40) | 20,0 % (8/40) | 25,0 % (10/40) |
| F1 | 0,196 | 0,243 | 0,157 | 0,196 |
| **FP en casos limpios** | **67,5 %** | **80,0 %** | **72,5 %** | **67,5 %** |
| Pares correctos estrictos | 4/40 | 3/40 | 2/38 | 4/40 |
| parse_error | 0 % | 0 % | 2,5 % | 0 % |
| Latencia p50 | 13,0 s | 15,1 s | 11,8 s | 9,9 s |
| McNemar contra la primera columna | | p = 0,77 | p = 0,29 | p = 1,00 |

Lo que dicen estos números:

- **Los modelos de 7B marcan casi todo.** Dos de cada tres versiones parcheadas reciben
  al menos un finding, y solo 4 de 40 pares salen bien de verdad (la vulnerable detectada
  y la parcheada limpia).
- **El CWE-89 es su muletilla.** `qwen2.5-coder` dice "SQL injection" 29 veces y acierta 2.
  La precision de la fila CWE-89 es 6,9 % con recall 100 %.
- **v2 no es mejor que v1, aunque suene mejor.** El prompt con el método
  fuente → sumidero → sanitizador sube el F1 de 0,20 a 0,24, pero marca más casos limpios, y
  McNemar no lo distingue del ruido.
- **El modo `schema` no cambia ni un veredicto.** Da 0 casos discordantes con v1; solo baja
  la latencia y elimina los errores de parseo.
- **n = 80 es chico.** Los intervalos de Wilson son anchos: el recall 25 % tiene un IC de
  14–40 %. Por CWE hay 2 casos, así que esas filas son anécdotas. Para publicar la matriz
  conviene subir a 10–20 pares por CWE (`--per-cwe 10`): el importador llega a 813 pares
  Java y 1.682 C/C++.

La fase 4 compara estos modelos contra Semgrep y contra Semgrep + triaje con el mismo harness
(ver [`triage/README.md`](../triage/README.md)). Para no medir sobre el mismo conjunto con el que
se ajusta, `import-juliet --exclude-corpus corpus/juliet --seed 1` arma un holdout disjunto.
Ahí el modelo solo da 13,3 % de precision, 21,6 % de recall y 74,3 % de FP en limpios, la
misma foto que acá.

## Tests

```bash
.venv/bin/python -m pytest
```

La suite corre sin Ollama. Cubre el matcher de CWE y las familias, el parseo, el matching,
las métricas contra valores calculados a mano sobre un corpus sintético fijo (incluida la
partición exacta por CWE), Wilson, McNemar, el importador de Juliet sobre fixtures con las
convenciones reales (y sobre una muestra de la suite real si está bajada), el runner con un
Ollama falso (reintento, `parse_error`, caché, `call_error`, loopback), y las fases 2 a 4.
Los tests con el modelo real se activan con `SECREVIEW_E2E=1`.

## Estructura

```
cli.py                 fase 1: import-juliet, run, report, compare, corpus-stats
runner/                corpus, importadores, prompts, cliente Ollama, runner, caché, resultados
scoring/               familias CWE, matching, métricas, estadística, reportes
prompts/               plantillas versionadas (v1, v2)
corpus/juliet/         80 casos (40 pares) generados con los comandos de arriba
corpus/juliet_holdout/ 70 casos disjuntos del anterior (--seed 1 --exclude-corpus), para validar fuera del ajuste
results/               corridas de la fase 1 y de la evaluación híbrida
codeindex/             fase 2
agent/                 fase 3
triage/                fase 4
llm_audit/             auditor de proyectos que usan LLMs (reglas, contexto con el índice, veredicto del modelo)
corpus/llm_audit/      13 pares escritos a mano para medir llm_audit
tests/                 pytest + fixtures (mini Juliet, repo de ejemplo, PR de ejemplo, dataset de triaje)
data/                  descargas (Juliet, repos): no versionado
```
