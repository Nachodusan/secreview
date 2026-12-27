# Fase 3: agente de análisis de pull requests

El agente es local: corre con Ollama y consulta el código a través del índice de la
[fase 2](../codeindex/README.md) en vez de cargar el repo en contexto. Emite findings en el
esquema exacto del harness de la [fase 1](../runner/README.md), así que se puede medir, y guarda
una traza JSON con cada paso.

```bash
.venv/bin/python -m agent review --repo data/repos/pyload --base a6e29b378 --head a6e29b378^ --out results/agent/pyload_revert
```

Con `--base`/`--head` arma un worktree del commit `head` y el diff `base..head`. Si el repo
ya está en el commit del PR, se puede pasar un diff directamente con `--diff pr.diff`.

## Cómo razona: fuente → sumidero → sanitizador

Hay vulnerabilidad si existe un camino **fuente → sumidero sin el sanitizador correcto
para ese sumidero**. Escapar comillas no protege un shell, y sacar `../` una sola vez no
protege una ruta. Cada especialista trae su tabla de sanitizadores válidos por sumidero.

El bucle por PR:

1. **Triaje barato, sin LLM** ([`candidates.py`](candidates.py)). Por especialista, un hunk
   pasa a candidato si agrega un sumidero, si toca una función que contiene uno, si agrega
   una fuente (`list_entrypoints`) o si **borra** un sanitizador. Lo que no toca nada de eso
   se descarta y el motivo queda en la traza. Un candidato que solo tiene una fuente se
   descarta también si ningún sumidero del especialista es alcanzable a 2 niveles de
   llamadas.
2. **Contexto sin gastar pasos del modelo.** El orquestador junta el código de la función,
   sus llamadores, las fuentes cercanas, `trace_dataflow` de cada fuente a cada sumidero y
   las líneas que *parecen* sanitizadores por patrón. Esto último no decide nada: el
   modelo tiene que juzgarlas.
3. **El modelo tira de la cuerda** con las seis herramientas, una por turno. El formato es
   `{thought, action, args}` con decodificación restringida, así que nunca hay salida
   imparseable que tumbe el bucle. El presupuesto es de 15 pasos por candidato, configurable.
4. **Cierra con un veredicto estructurado:** fuente, saltos, sumidero,
   `attacker_controlled`, `reaches_sink`, y cada sanitizador con `correct_for_sink`. La
   regla "vulnerable" se aplica en código, no la decide el modelo.
5. **Crítico, una vez:** si el modelo concluye "vulnerable" sin evaluar alguna de las
   líneas con pinta de sanitizador, recibe un turno extra que se las nombra.
6. **Auditoría determinista** ([`evidence.py`](evidence.py)). Cada salto, y cada
   sanitizador citado, se verifica contra el código real. Una cita alucinada no cuenta como
   evaluada y dispara las reglas de confianza.

### Política de confianza

Se aplica sobre la confianza que declara el modelo, y el `reasoning` dice cuál regla se usó:

| Situación | Efecto |
|---|---|
| Algún salto o sanitizador citado no coincide con el código | tope 0,5 |
| El modelo declara un tramo faltante | tope 0,5 |
| `trace_dataflow` concluyente **sin** camino entre la fuente y el sumidero declarados | tope 0,3 |
| Un salto de la cadena salió de una respuesta `complete=false`, truncada o con timeout | ×0,75, y se dice cuál |
| Presupuesto de pasos agotado | tope 0,25; se emite lo observado, sin inventar el tramo que falta |
| La línea citada como sumidero no es un sumidero del especialista | tope 0,2 |

Las respuestas `complete=false` que no aportan ningún salto se mencionan igual en el
`reasoning`, sin efecto en la confianza. Por ejemplo, "sin llamadores" de un handler
decorado, al que invoca el framework.

### El `reasoning` lista la cadena concreta

```
Cadena: fuente app/routes.py:35 `request.form["name"]` → sumidero app/routes.py:36
`os.system("tar czf /tmp/export.tgz '" + name + "'")`. Sanitizadores: app/routes.py:35
`.replace("'", "\\'")` (NO sirve para este sumidero: ...). Evidencia: camino confirmado por
trace_dataflow (codeql). Verificación: 3/3 saltos coinciden con el código.
```

## Especialistas

Cada uno es un YAML en [`specialists/`](specialists/) con su prompt, sus sumideros (patrones,
CWE y severidad), los sanitizadores válidos para cada sumidero y su presupuesto. Para agregar
uno nuevo se deja un YAML nuevo, sin tocar código; para apagar uno, `por_default: false` en
su YAML.

| Especialista | Sumideros | CWE |
|---|---|---|
| `injection` | SQL, shell (solo lo que pasa por un shell), plantillas, eval/exec/eval_js | 89, 78, 1336, 94 |
| `path_traversal` **(apagado)** | apertura/escritura/borrado por ruta, `send_file`, extracción de archivos, valores guardados como carpeta | 22 |
| `path_traversal_narrow` **(apagado y descartado)** | composición de rutas (`os.path.join`, `Path(x) / var`, f-strings, `path.join`), miembros de comprimidos, ruta tomada derecho de la petición | 22 |
| `deserialization` | pickle, `yaml.load`, marshal, jsonpickle, `torch.load` | 502 |
| `secrets` | credenciales en el código, secretos en logs | 798, 532 |
| `authz` **(apagado)** | operaciones privilegiadas (config, usuarios, roles) y chequeos de permisos borrados por el diff | 862, 863, 306 |
| `frontend` | XSS del DOM (`innerHTML`, `insertAdjacentHTML`, `document.write`), evaluación de strings, navegación controlada, `postMessage` sin verificar origen, datos guardados en el navegador | 79, 95, 601, 346, 922 |
| `business_logic` | precios, montos y cantidades que llegan en la petición; identidad y roles tomados del cuerpo; pago dado por hecho sin confirmación del servidor | 602, 20, 639, 840 |

`business_logic` es distinto de los demás y conviene entender por qué. Sus "sumideros" no son
funciones peligrosas: son **campos de confianza**. `unit_price` no hace nada malo por sí mismo;
el problema es que el servidor lo trate como propio cuando llegó del navegador. La pregunta que
guía al especialista no es "¿qué se interpreta acá?" sino "si quien ataca cambia este valor en
la petición, ¿el servidor se da cuenta?". Un `curl` puede mandar cualquier cuerpo: que la página
mande el precio correcto no es una defensa, y ninguna validación hecha en el navegador cuenta
como sanitizador.

### `path_traversal` está apagado por default, en sus dos formas

Dos mediciones independientes, dos diseños de sumidero, el mismo resultado (D-047):

| | hallazgos | aciertos | precisión | minutos |
|---|---|---|---|---|
| ancho (D-043, 18 pares) | 56 | 1 | 1,8 % | 105,5 de 195,9 (**54 %**) |
| angosto (epílogo de D-045, 35 pares) | 67 | 1 | 1,5 % | 123,1 de 237,0 (**52 %**) |

La mitad de la corrida para un acierto. El problema no era que el sumidero fuera ancho —esa era
la hipótesis del angosto y se probó— era el especialista. **Path traversal queda cubierto por el
tier de reglas y el triaje**, que lo encuentran órdenes de magnitud más barato; lo que se pierde
es la investigación fuente→sumidero sobre esa clase, que en dos mediciones no aportó nada que el
triaje no aportara.

### `path_traversal_narrow`: se midió y se descartó

El ancho dispara con que se **toque** un archivo (`open(`, `.read_text(`, `os.remove(`...), y eso
no es ninguna de las tres cosas que pide la definición de CWE-22: una base de la que la ruta no
debería salir, una composición con dato externo, y la falta de contención verificada después de
resolver. `open(p)` no dice nada sobre de dónde salió `p`. El angosto dispara donde **se arma**
la ruta, que es el elemento distintivo.

**Medido sobre los 35 pares prerregistrados de `dev`, perdió** (epílogo de D-045,
`resultado.md`):

| | aciertos | falsos | precisión | minutos |
|---|---|---|---|---|
| verificado | **0** | 10 | **0,0 %** | 123,1 de 237,0 |
| todo | 1 | 70 | 1,4 % | — |

La vara era el 15,2 % del triaje sobre esos mismos casos, calculada y commiteada antes de la
corrida. Se comió el **52 %** de la corrida y **sacarlo sube** la precisión del agente de 29,5 %
a 34,2 %. Contra el ancho bajó el volumen 40 % por par y no mejoró la precisión (1,5 % contra
1,8 %).

Queda **apagado y descartado**, con los números arriba de su YAML. No se borra: es el registro
de que se escribió desde la definición, se midió contra una vara fijada antes, y perdió.

**Las dos cosas que hay que leer de esto antes de volver a tocarlo:**

- Su único acierto (`ghsa-rgp8-pm28-3759-vuln`, `storage/file_system.py:74`, **con CWE-22
  correcto**, reportado solo por él) salió con confianza **0,2** y su propia política de
  confianza lo descartó contra el umbral de 0,5. El sumidero no es el problema: la cadena
  sumidero → investigación → confianza no convierte el hallazgo en algo mostrable. Ahí está el
  punto a atacar.
- La verificación previa no sirvió de nada. Sobre 26 líneas escritas por mí desde la definición
  daba "más angosto *y* más sensible" (15 de 15 composiciones contra 6 de 15, y 0 de 11 falsos
  contra 10 de 11). **No predijo el comportamiento sobre código real.** Probar una regla contra
  ejemplos propios mide si la regla hace lo que uno creía, no si lo que uno creía pasa en el
  código. Misma lección que D-042.

```bash
# para volver a medirlo (los que ganan + el angosto en lugar del ancho)
.venv/bin/python -m agent bench --corpus corpus/real_llm/cases/dev \
    --out results/agent/real_llm_dev_resto \
    --pares results/agent/real_llm_dev_resto/pares.txt \
    --specialists deserialization,frontend,injection,path_traversal_narrow
```

### `authz` está apagado por default

Sobre los 18 pares de la muestra de `dev` puso **17 hallazgos y cero aciertos**, y se comió 56
de los 196 minutos de la corrida. Apagarlo no costó un solo hallazgo de recall y bajó el ruido
en las mitades corregidas de 33,3 % a 11,1 % (D-044).

No está borrado: el YAML queda, con el número que lo apagó escrito arriba, y se lo puede volver
a correr y medir sin editar nada:

```bash
.venv/bin/python -m agent review <repo> --specialists authz
```

Un especialista apagado tampoco cuenta para el techo de recall, porque no puede reportar nada.
La familia de autorización igual sigue cubierta: `business_logic` la matchea por familia.

Los especialistas corren por separado sobre el mismo diff. Sus findings se unen
deduplicando por (archivo, línea, familia de CWE), con el mapeo de familias de la fase 1.

## Revisar un repo entero, sin PR

El agente está construido alrededor de un diff. Para revisar algo que no tiene PR —una página
ya publicada, un proyecto que nunca se revisó— `--all` arma un diff sintético donde cada
archivo es nuevo y cada línea cuenta como agregada:

```bash
python -m agent review --repo ~/mi-sitio --all --out results/agent/mi-sitio
python -m agent review --repo ~/mi-sitio --all --include 'api/*' --out results/agent/api
python -m agent review --repo ~/mi-sitio --all --include-ignored --out results/agent/todo
```

`--include-ignored` agrega lo que `.gitignore` excluye. Hace falta más seguido de lo que parece:
es habitual que el endpoint que maneja la clave esté ignorado justamente por manejar la clave,
y suele ser el archivo que más importa revisar.

Lo que se pierde hay que decirlo: **sin diff no hay prioridad**. En un PR el agente concentra el
presupuesto en lo que se tocó; acá tiene que mirar todo, así que el mismo presupuesto rinde
menos. Los archivos que quedan afuera (minificados, más grandes que 400 KB, vacíos) se listan
con su motivo en la salida y en la traza, nunca se recortan en silencio.

## Archivos web: HTML y PHP

- **HTML:** se analiza el JavaScript embebido en los `<script>`. El resto del archivo se
  reemplaza por espacios antes de parsear, así los números de línea siguen siendo los del HTML.
  Quedan fuera, y el índice lo declara: los `<script src=...>` externos, los scripts que no son
  JavaScript, y los manejadores de evento escritos en el marcado (`onclick="..."`).
- **PHP:** no hay parser. Los sumideros se detectan igual por patrón y el modelo lee la fuente,
  pero sin estructura no hay función contenedora ni grafo de llamadas: el candidato pasa a ser
  un **bloque de 60 líneas** en vez de una función, y no se puede seguir el dato a otra función.
  Los patrones de PHP que comparten nombre con funciones de C (`system`, `fopen`, `unlink`,
  `include`) van anclados a `$` o a un carácter que C no usa, para no mover los resultados ya
  medidos sobre el corpus de Juliet; hay un test que lo verifica.

## Medirlo sobre un corpus de pares

```bash
# la muestra registrada del set dev de advisories (18 pares, 36 casos)
.venv/bin/python -m agent bench --corpus corpus/real_llm/cases/dev \
    --out results/agent/real_llm_dev_muestra \
    --pares results/agent/real_llm_dev_muestra/pares.txt
```

[`evaluate.py`](evaluate.py) corre el agente sobre un corpus de pares y escribe **dos corridas
en el formato de la fase 1**, así `cli.py compare` las cruza con las de los otros tiers
—McNemar e intervalos de Wilson incluidos— sin código nuevo:

| Corrida | Qué cuenta |
|---|---|
| `agent_todo` | todo lo que el agente reporta |
| `agent_verificado` | solo confianza **> 0,5** |

El corte de 0,5 no es un número elegido mirando resultados: toda regla de la política de
confianza de acá arriba topea en 0,5 o menos, así que por encima de 0,5 significa que **no se
disparó ninguna** y la cadena quedó verificada contra el código.

La entrada de cada caso es el diff sintético de archivo completo (el modo `--all`), que es lo
que hace los números comparables con lo ya medido y **no** es el caso de uso del agente: en un
PR concentra el presupuesto en lo que se tocó. Acá un archivo completo genera entre 30 y 45
candidatos y agota el presupuesto de 60 llamadas en 11 de cada 36 casos. Eso se midió, no se
supone: D-043.

Es reanudable. Cada caso terminado queda en `casos/<id>.json` y una corrida nueva sobre el
mismo `--out` saltea lo hecho; `--rehacer` lo fuerza. Una medición de horas no puede perderse
por un corte. Y se niega a tocar un set congelado antes de levantar el cliente del modelo.

### El techo, antes de los números

Un especialista solo puede reportar los CWE de sus sumideros, así que conviene calcular la
recall máxima posible antes de leer la medida:

```bash
.venv/bin/python -m corpus_tools.agente.techo
```

Sobre el set dev de advisories da **77,4 %**: ningún especialista cubre SSRF (CWE-918) y son 12
de los 53 pares. No es el modelo fallando, es cobertura que falta.

La medición lo confirmó de la manera más literal: en 2 de los 4 pares de SSRF de la muestra el
agente hizo **0 llamadas al modelo y terminó en 0,1 s** —abrió el código, no reconoció ningún
sumidero y se fue—, y en los otros 2 gastó el presupuesto entero investigando otros sumideros
del mismo código para no verificar ninguno. El fracaso barato y el fracaso caro. Las reglas, en
cambio, encuentran 3 de esos 4.

## Resultados

Todo con `qwen2.5-coder:7b` y el índice CodeQL, en un M4 de 16 GB.

### Sobre corpus: pierde contra los dos tiers más baratos

18 pares de `dev` elegidos por hash y registrados antes de medir, 36 casos, 3,27 h de máquina,
**0 errores y 0 `parse_error`**, índice `codeql` en los 36.

> Estos números se midieron **con `authz` prendido**, que era el default de entonces; el
> `agent_specialists` sha256 del record lo registra. Desde D-044 `authz` está apagado, así que
> el default de hoy no es el que produjo esta tabla: la lectura por especialista está en
> escenarios_del_agente.md.

| | reglas | triaje | agente todo | agente verificado |
|---|---|---|---|---|
| Recall (18 pares) | **77,8 %** | 55,6 % | 38,9 % | 27,8 % |
| Precision | 13,5 % | **18,5 %** | 8,0 % | 10,6 % |
| F1 | 0,230 | **0,278** | 0,132 | 0,154 |
| FP en limpios | 83,3 % | 55,6 % | 72,2 % | **50,0 %** |
| Pares correctos estrictos | 1/18 | **3/18** | 2/18 | **3/18** |
| Segundos por hallazgo verdadero | **7** | 92 | 1683 | 2357 |

Con 18 pares nada de eso es estadísticamente distinguible (McNemar contra las reglas:
p = 0,27 para `agent_todo`, p = 0,63 para el verificado). Lo que sí se puede decir:

- **El agujero de SSRF explica una parte, no el todo.** Restringido a los 14 pares que sus
  especialistas podían ver, saca 7/14 = 50,0 %, que empata con el triaje y queda lejos de los
  11/14 de las reglas.
- **Donde el especialista funciona, es preciso.** En `code_injection`: 66,7 % de precisión y
  **cero** falsas alarmas en los limpios, contra 16 falsos positivos de las reglas en esa
  familia. Es la única señal a favor del diseño.
- **Las falsas alarmas son de un solo especialista.** `path_traversal` pone 55 de los 88
  findings, con 1,8 % de precisión.
- **El corte de 0,5 compra precisión con recall**, que es para lo que está: baja la recall de
  38,9 % a 27,8 % y las falsas alarmas en limpios de 72,2 % a 50,0 %.

Corrida completa en `results/agent/real_llm_dev_muestra/`,
comparación en `comparaciones/tres_tiers.md`, y el porqué de cada decisión del método en D-043.

### El agente recortado a los tres que ganan, medido fuera del conjunto que los eligió

`injection`, `frontend` y `deserialization` pasaron la regla de D-044 sobre los 18 pares de la
muestra, y ese documento avisaba que el escenario era **optimista por construcción**: elegía
sobre los mismos casos en los que después se puntuaba. Recalculado sobre los **35 pares del
resto**, que no se usaron para elegirlos, sin volver a llamar al modelo
(`tres_que_ganan.md`):

| | Precisión | Recall de pares | Minutos | s/acierto |
|---|---|---|---|---|
| triaje, la vara sobre estos casos | 15,2 % (24/158) | **68,6 %** (24/35) | — | — |
| los tres, todos los hallazgos | 18,4 % (14/76) | 40,0 % (14/35) | 106,4 | 456 |
| los tres, verificados | **34,2 %** (13/38) | 37,1 % (13/35) | 106,4 | 491 |
| el agente completo, como corrió | 10,1 % (15/148) | 42,9 % (15/35) | 237,0 | 948 |

**El escenario optimista era optimista por dos:** 40,0 % de precisión en la muestra contra
18,4 % acá. La recall se sostuvo (33,3 % → 40,0 %), así que el sesgo estaba todo en la cantidad
por la que se habían elegido los tres. Se habían elegido sobre **15 hallazgos en total**, con
denominadores de 2, 8 y 5:

| Especialista | en la muestra | en el resto |
|---|---|---|
| `injection` | 50,0 % (1/2) | 18,6 % (8/43) |
| `deserialization` | 25,0 % (2/8) | 17,4 % (4/23) |
| `frontend` | 60,0 % (3/5) | 40,0 % (4/10) |

**Solo `frontend` sigue claramente arriba de la vara.** Recortar el agente a los tres igual lo
mejora de verdad —precisión de 10,1 % a 18,4 %, costo de 237 a 106 minutos, recall casi igual—
pero sigue perdiendo contra el triaje donde más duele: 40,0 % de recall contra 68,6 %. D-047.

### Sobre PRs de ejemplo: anécdotas útiles

Lo de abajo son dos PRs reales y un fixture sembrado. Sirven para ver el bucle funcionando; no
son una medición.

**PR de ejemplo** (`tests/fixtures/pr_repo`). Encuentra las 3 vulnerabilidades sembradas y
no marca ninguno de los 3 equivalentes limpios: 9 llamadas al modelo, 26 a herramientas,
unos 3 minutos. Los 5 especialistas corren sobre el mismo diff; 19 candidatos se descartan
sin LLM por alcanzabilidad y 5 hunks por no tocar nada de cada especialista.

**PRs reales de pyload.** Dos fixes de advisories publicados, cada uno en dos sentidos: el PR
tal cual y el diff invertido, que vuelve a la versión vulnerable.

| Diff | Esperado | Resultado | Llamadas al modelo | Tiempo |
|---|---|---|---|---|
| GHSA-6px9-j4qr-xfjw invertido (vuelve el `.replace("../", "")` de una pasada) | CWE-22 | **CWE-22 en `json_blueprint.py:178`**, confianza 1,0, cadena `request.form['pack_folder']` → sanitizador marcado como insuficiente | 2 | 82 s |
| GHSA-6px9-j4qr-xfjw, el fix real (`secure_filename`) | nada | nada | 1 | 69 s |
| GHSA-r7mc-x6x7-cqxx invertido (borra el chequeo de rol admin en `set_config_value`) | CWE-862/863 | **CWE-863 en `api/__init__.py:234`** (`config.set`), confianza 0,5 | 3 | 63 s |
| GHSA-r7mc-x6x7-cqxx, el fix real | nada | nada | 19 | 214 s |
| b1ffd34bb, "refactor CNL security checks" (PR sin advisory) | — | nada; los candidatos se descartan por alcanzabilidad | 0 | 38 s |

Salidas completas (findings, traza y diff) en `results/agent/pyload_*`.

Limitaciones que dejan ver estas corridas:

- **El modelo de 7B necesita andamiaje.** Sin las pistas de sanitizador, el crítico y la
  definición estructural de "shell", marcaba `subprocess.run([...])` y `realpath` +
  `startswith` como vulnerables. Con ese andamiaje dejó de hacerlo.
- **El caso de autorización salió con confianza 0,5.** El modelo citó el decorador una línea
  corrido y la verificación lo penalizó. Además explica mal el porqué: dice "no hay chequeos",
  cuando sí hay un `@permission(SETTINGS)` que no es de admin. La ubicación y el CWE son
  correctos.
- **Autorización se apoya en ver el chequeo borrado en el diff.** Un endpoint nuevo sin
  chequeo, sin operación privilegiada reconocible, no dispara el especialista.

## Salidas

- `findings.json`: `{"findings": [{file, line, cwe, severity, reasoning, confidence}]}`, el esquema del harness.
- `trace.json`: `meta` (modelo y digest, opciones, hash de cada especialista y de su prompt
  de sistema, backend del índice, hash del diff) y `events` en orden. Los eventos son
  `hunk_discarded`, `candidate_discarded`, `candidate_start`, `conversation_start` (system
  y mensaje inicial completos), `llm_call` (salida cruda, tokens, duración), `tool_call`
  (actor `model` u `orchestrator`, argumentos, respuesta completa), `observation`,
  `critic`, `verdict` (con las verificaciones de cada salto y las reglas aplicadas),
  `partial_finding`, `cost_limit` y `done`. Con la traza se reconstruye cada conversación.
- `summary.json`: llamadas al modelo, tokens, llamadas a herramientas y estado de cada investigación.

## Reproducibilidad y costo

- Corre con `temperature=0` y seed fija (42). El modelo y su digest exacto quedan en la traza.
- `--max-llm-calls` (default 60) es el cortocircuito global de costo por PR. Al alcanzarlo se
  emite el finding parcial del candidato en curso y los que faltan quedan en la traza como
  `candidate_skipped`.
- `--max-steps` pisa el presupuesto de cada especialista.
- **Medido**: en modo de archivo completo, 5,1 minutos de máquina por caso de mediana (p95
  13,1 min, peor caso 14,8 min) y 135 mil tokens de prompt de media. Los 36 casos de la muestra fueron
  3,27 h; los 106 de `dev` serían ~9,6 h. El reloj de pared puede ser bastante mayor: el
  acumulado de `reloj.json` es tiempo de máquina trabajando y no cuenta lo que durmió.

## Tests

```bash
.venv/bin/python -m pytest tests/test_agent.py tests/test_agent_bench.py
```

Estos corren con un LLM guionado y cubren diff, triaje, verificación, cada regla de confianza,
presupuesto, cortocircuito de costo, crítico, salida inválida, deduplicación y traza.

Los de `test_agent_bench.py` cubren el benchmark sin modelo: que las dos corridas las lea el
harness, que el corte de 0,5 excluya el 0,5 exacto, que un caso que explota no tumbe una
medición de horas ni cuente como limpio acertado, que se reanude, que la reja de sets
congelados corte antes de cargar el corpus, y que el record declare el motor que de verdad
corrió (num_ctx, num_predict, concurrencia) y no pierda el reloj al regenerarse.

```bash
.venv/bin/python -m pytest tests/test_agent_bench.py
```

El benchmark, también sin modelo: las dos corridas, el corte de confianza, que un caso que
explota no tumbe una corrida de horas y no cuente como limpio acertado, que se reanude, la
muestra estratificada y la reja de los sets congelados.

```bash
SECREVIEW_E2E=1 .venv/bin/python -m pytest tests/test_agent_e2e.py -s
```

Este es el test de punta a punta con el modelo real sobre
[`tests/fixtures/pr_repo`](../tests/fixtures/pr_repo): un PR que agrega tres vulnerabilidades
sembradas (SQLi entre dos archivos, inyección de comandos con un sanitizador equivocado y path
traversal) y tres equivalentes limpios (consulta parametrizada, lista de argumentos sin shell,
`realpath` + chequeo de prefijo). El agente tiene que encontrar las tres y no marcar ninguna limpia.
