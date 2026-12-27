# llm_audit: vulnerabilidades en proyectos que usan LLMs

Audita un repo local que integra LLMs (RAG, agentes, tool-calling, chatbots). Igual que las fases
anteriores, todo corre en la máquina: Semgrep offline, CodeQL sobre bases locales y Ollama en loopback.

```bash
.venv/bin/python -m llm_audit data/repos/mi-app --out results/llm_audit/mi-app
```

```bash
ollama pull qwen2.5-coder:14b
```

Opciones:

| Opción | Qué hace |
|---|---|
| `--model` | modelo de Ollama (default `qwen2.5-coder:14b`) |
| `--backend` | índice de la fase 2 para armar el contexto: `auto` (default: CodeQL y, si no puede, tree-sitter), `codeql`, `treesitter` o `none` |
| `--max-ctx-tokens` | presupuesto del código que ve el modelo (default 5000) |
| `--num-ctx` | ventana de Ollama (default 8192) |
| `--no-llm` | solo candidatos; todo queda `NEEDS_REVIEW` |

## Pipeline

1. **Candidatos** ([`candidates.py`](candidates.py)). Las reglas Semgrep de [`rules/`](rules) para
   Python y JS/TS buscan recall alto con precisión baja, a propósito. Si el índice es CodeQL, se
   suma además [`ql/<lenguaje>/llm_output_flow.ql`](ql): taint global desde la respuesta del LLM hasta
   los `Concepts` de CodeQL (ejecución de código, comandos, SQL, rutas, requests HTTP, deserialización, XSS).
   Todo se deduplica con la dedupe de la fase 4 (archivo, línea ±3 y familia de CWE), y cada
   candidato recibe el hash semántico de `.secreview-ignore`.
2. **Contexto** ([`context.py`](context.py)). Cada candidato lleva:
   - la regla que disparó;
   - la función del sumidero, con sus decoradores, que dicen de dónde vienen los datos;
   - la función de la llamada al LLM, si CodeQL dio la fuente y está en otra función;
   - los imports y constantes del módulo (allowlists, directorios base);
   - los llamadores y las funciones del repo que llama, según el índice.

   Se corta por prioridad hasta el presupuesto de tokens. Lo que queda afuera, y cada respuesta del
   índice que no es concluyente (`complete=false`), se le avisa al modelo.
3. **Modelo** ([`llm.py`](llm.py), [`prompt.py`](prompt.py)). Usa el system prompt del auditor con
   temperatura 0.1, seed 42 y `format: json`.
4. **Validación** ([`schema.py`](schema.py)). El modelo pydantic `AuditVerdict` tiene los 13 campos del
   prompt. Las relajaciones (`"High"` → `high`, `85%` → `0.85`, `"2. Insecure output"` →
   `insecure_output_handling`) quedan anotadas en `notes`. Si la respuesta no valida, hay
   **2 reintentos** con un mensaje de corrección; si sigue fallando, o si Ollama no responde, queda
   `NEEDS_REVIEW`. Si el modelo dice `VULNERABLE` citando un `location` que no estaba en el input,
   el veredicto baja a `NEEDS_REVIEW`.
5. **Salida** ([`report.py`](report.py)):
   - `findings.json`: todos los candidatos, incluidos los `NOT_VULNERABLE`, con su justificación, la
     salida cruda de cada intento, el contexto usado y la metadata (modelo y digest, sha256 del prompt
     y de las reglas, versión de Semgrep, backend del índice);
   - `findings.md`: solo `VULNERABLE` y `NEEDS_REVIEW`, ordenado por severidad y después por confianza.

## Qué cubren las reglas

Las reglas reconocen llamadas de openai, anthropic, langchain, llama_index, ollama y transformers (y el ai-sdk en JS).

| Clase | Python | JS/TS |
|---|---|---|
| Input no confiable al prompt | request (Flask, parámetros de rutas FastAPI, `input()`) → system prompt, `SystemMessage`, `ChatPromptTemplate`, o un prompt único armado con f-string o concatenación | `req.body/query/params` → `role: "system"`, `system:`, `SystemMessage`, prompt armado con template |
| Salida del LLM → sumidero | `eval/exec/compile`, `subprocess`/`os.system`, `execute`/`text()`, `open`/`Path`/`shutil`, `Markup`/`render_template_string`/`HTMLResponse`/Streamlit/Gradio, `requests`/`httpx`/`urlopen`, `pickle.loads`/`yaml.load` | `eval`/`new Function`/`vm`, `child_process`, `query`/`raw`/`$queryRawUnsafe`, `fs`/`sendFile`, `res.send`/`innerHTML`/`dangerouslySetInnerHTML`, `fetch`/`axios`/`got` |
| Tools con acciones destructivas | `@tool`, `@function_tool`, `@mcp.tool`, `BaseTool._run` y `FunctionTool.from_defaults` que borran, escriben, ejecutan, mandan mails, hacen POST/DELETE, cobran o corren DML | `tool(...)`, `DynamicTool`, `server.tool`/`registerTool` con `fs.rm/unlink/write`, `exec`, `sendMail`, `axios.post/delete`, `fetch` con método o `stripe` |
| Secretos | API keys literales (`api_key=`, prefijos `sk-`, `sk-ant-`, `hf_`, `AIza`, `gsk_`, `xai-`) y variables de entorno con KEY/SECRET/TOKEN/PASSWORD que terminan en el prompt | lo mismo con `apiKey:` y `process.env` |
| Carga de modelos | `torch.load` sin `weights_only=True`, `pickle`/`joblib`/`dill`/`cloudpickle`, `np.load(allow_pickle=True)`, `read_pickle`, `trust_remote_code=True` | — |

Las tools destructivas disparan siempre, haya o no confirmación: decidir si el chequeo alcanza es
trabajo del modelo.

## Evaluación

```bash
.venv/bin/python -m llm_audit eval --corpus corpus/llm_audit --out results/llm_audit
```

`corpus/llm_audit` tiene 13 pares escritos a mano (13 vulnerables y 13
parcheados) en Python, JavaScript y TypeScript, con el formato de la fase 1. Los pares cubren:

- prompt injection, en Python y en TS con un email en el system prompt de un asistente con tools;
- salida del LLM hacia `eval`, shell, SQL, rutas, HTML, SSRF y `new Function`;
- una tool que borra sin confirmación;
- una API key en el código;
- `torch.load` de un archivo subido;
- `trust_remote_code=True` con un modelo elegido por el usuario.

Algunos fixes dejan el sumidero con una validación delante (allowlist, `commonpath`, confirmación
humana, allowlist de hosts). Semgrep los sigue marcando y el que tiene que distinguir es el modelo.

`eval` escribe tres corridas en el formato de la fase 1, así que `cli.py report` y `cli.py compare`
sirven tal cual:

| Corrida | Qué cuenta |
|---|---|
| `llm_audit_candidates` | Semgrep + CodeQL deduplicado, sin modelo |
| `llm_audit_<modelo>_vulnerable` | solo lo que el modelo marca `VULNERABLE` |
| `llm_audit_<modelo>_shown` | `VULNERABLE` + `NEEDS_REVIEW` (lo que muestra `findings.md`) |

El CWE que se puntúa es el del candidato, el de la regla: el modelo decide si es real, no reclasifica.

### Resultados

Índice `auto` (CodeQL), Mac M4 de 16 GB. Las corridas están en `results/llm_audit/` y los logs en
`results/llm_audit_eval_{7b,14b}.log`.

| | Precision | Recall | FP en limpios |
|---|---|---|---|
| Candidatos (Semgrep + CodeQL, sin modelo) | 68,4 % (13/19) | 100 % (13/13) | 30,8 % (4/13) |
| **14b**, solo `VULNERABLE` | 76,9 % (10/13) | 76,9 % (10/13) | **7,7 % (1/13)** |
| **14b**, `VULNERABLE` + `NEEDS_REVIEW` | 72,2 % (13/18) | 100 % (13/13) | 23,1 % (3/13) |
| 7b, solo `VULNERABLE` | 75,0 % (12/16) | 92,3 % (12/13) | 23,1 % (3/13) |
| 7b, `VULNERABLE` + `NEEDS_REVIEW` | 68,4 % (13/19) | 100 % (13/13) | 30,8 % (4/13) |

Lectura honesta:

- **El 14b sí distingue validaciones, a medias.**
  - Descartó la allowlist de comandos (`NOT_VULNERABLE`, el único de las dos corridas).
  - Mandó a `NEEDS_REVIEW` la allowlist de hosts y la tool con confirmación humana.
  - El 7b había marcado todo eso `VULNERABLE`. Por eso la columna "solo VULNERABLE" baja de 23 % a 7,7 % de FP en limpios.
- **Lo paga en recall.** Mandó a `NEEDS_REVIEW` tres reales: el SSRF, la tool que borra sin
  confirmar y `torch.load` de un archivo subido. No se pierden, porque `findings.md` muestra los
  NEEDS_REVIEW, pero no salen como confirmados. Es lo que pide el system prompt: preferir falsos
  negativos a falsos positivos.
- **El caso que falla en los dos modelos es `commonpath`** (`notes.py` parcheado): igual lo marcan
  `VULNERABLE`. Además el candidato de prompt injection de `notes.py:13` sale `VULNERABLE` en los dos
  casos del par, aunque la pregunta solo afecta al propio usuario.
- **Todo el recall sale de las reglas, y estas cifras son optimistas.** Las reglas y el corpus los
  escribí yo, juntos. Con n = 13 pares, los intervalos de Wilson son muy anchos: 1/13 de FP es un IC de
  ~1 % a ~33 %. Ninguna diferencia entre 7b y 14b es significativa con este n
  (McNemar caso a caso, solo VULNERABLE: 3 y 3 discordantes, p = 1,00). Falta un corpus disjunto (holdout).

### Holdout con vulnerabilidades reales: `corpus/real_llm`

53 pares sacados de advisories publicados (GHSA) de langchain, llama_index, vllm, transformers,
litellm, gradio, haystack, semantic-kernel, agno y los SDK de anthropic. Cómo se armó y qué se
descartó está en `corpus/real_llm/README.md`. Las reglas y el prompt
**no se tocaron**.

```bash
.venv/bin/python -m llm_audit eval --corpus corpus/real_llm/cases --out results/llm_audit/real_llm --model qwen2.5-coder:14b
```

El desglose por clase y por corte de entrenamiento, con intervalos de Wilson al 95 %, está en
`results/llm_audit/real_llm/breakdown.md`.

| `qwen2.5-coder:14b` | Precisión | Recall | FP en corregidos |
|---|---|---|---|
| **real_llm**, candidatos sin modelo | 17,0 % (8/47) [9–30] | 15,1 % (8/53) [8–27] | 15,1 % (8/53) |
| **real_llm**, solo `VULNERABLE` | 15,4 % (4/26) [6–34] | **7,5 % (4/53) [3–18]** | 11,3 % (6/53) |
| **real_llm**, `VULNERABLE` + `NEEDS_REVIEW` | 17,5 % (7/40) [9–32] | 13,2 % (7/53) [7–25] | 13,2 % (7/53) |
| corpus propio, solo `VULNERABLE` | 76,9 % (10/13) | 76,9 % (10/13) | 7,7 % (1/13) |
| corpus propio, `VULNERABLE` + `NEEDS_REVIEW` | 72,2 % (13/18) | 100 % (13/13) | 23,1 % (3/13) |

Recall por clase (`VULNERABLE` + `NEEDS_REVIEW`):

| Clase | Recall |
|---|---|
| deserialización | 6/10 |
| SSRF | 1/12 |
| inyección de código | 0/20 |
| path traversal | 0/10 |
| secretos | 0/1 |

Separado por el corte de entrenamiento: 4/20 antes y 3/33 después. Los intervalos se superponen:
con este n no se ve un efecto de contaminación.

Lectura honesta:

- **El 100 % de recall del corpus propio no se sostiene.** En vulnerabilidades reales llm_audit
  encuentra 7 de 53, y solo 4 las confirma como `VULNERABLE`. El techo lo ponen las reglas: en 88 de
  los 106 casos no hay ni un candidato.
- **Falla por diseño en la inyección de código.** Los `exec`/`eval` de estos advisories reciben
  código de un usuario o de un archivo de configuración, no la respuesta de un LLM: el `PythonREPL`
  de langchain, los `safe_exec` de llama_index, las plantillas jinja2 de haystack y litellm. Las
  reglas solo miran *salida del LLM → sumidero*, así que ninguno es candidato. Lo mismo pasa con
  path traversal y SSRF: el input viene de la API del framework.
- **La deserialización es lo único que funciona**, porque `torch.load`/`pickle` disparan sin mirar
  la fuente. Pero marca casi todos los pickle del archivo: precisión de 19 % y 40 % de FP en los
  corregidos, que dejan otros `pickle.load` en el mismo archivo.
- **Qué falta medir.** El corpus real mide otra cosa que aquello para lo que se escribieron las reglas
  (apps que usan LLMs contra internos de frameworks LLM). Para medir llm_audit en su terreno haría
  falta un holdout de *aplicaciones*, por ejemplo issues de seguridad en apps open source con
  RAG o agentes, que casi no tienen advisories con commit.

## Tests

```bash
.venv/bin/python -m pytest tests/test_llm_audit_parse.py tests/test_llm_audit_rules.py
```

- **Parser**: JSON válido, fenced y rodeado de texto, normalizaciones anotadas, campos fuera del enum
  o faltantes, los 2 reintentos y la caída a `NEEDS_REVIEW`, un error de Ollama y una ubicación
  inventada. Usan un Ollama falso.
- **Reglas**: cada caso vulnerable del corpus es candidato con el CWE correcto, los fixes que sacan
  el sumidero no disparan, y hay un fragmento por librería y por clase. También verifican la
  agrupación y que `findings.md` oculte `NOT_VULNERABLE` y respete el orden. Necesitan Semgrep;
  sin él se saltean.

### Flujo clásico y holdout congelado (mlflow, bentoml)

Reglas de flujo clásico (`rules/gen_classic.py`, `ql/*/classic_flow.ql`), contexto con el origen de
lo que se deserializa y prompt v2 (atacante distinto de la víctima). Todo se ajustó **solo** sobre
`corpus/real_llm/cases/dev` (53 pares). Una v3 (chequeos previos en el contexto y criterio de path
traversal) empeoró dev (FP en corregidos de 40 % a 62 %) y se descartó. El holdout (18 pares de
mlflow y bentoml) se etiquetó y congeló antes de escribir reglas, y se corrió **una sola vez** con
v2. Esa corrida quedó registrada en `corpus/real_llm/holdout.lock`.

| `qwen2.5-coder:14b`, solo `VULNERABLE` | Precisión | Recall | FP en corregidos |
|---|---|---|---|
| real_llm, reglas originales (53 pares) | 15,4 % [6–34] | 7,5 % (4/53) [3–18] | 11,3 % |
| dev, v2 (ajustado acá) | 23,7 % [16–33] | 41,5 % (22/53) [29–55] | 39,6 % [28–53] |
| **holdout, v2** | **22,7 % [10–43]** | **27,8 % (5/18) [12–51]** | **50,0 % [29–71]** |
| holdout, candidatos sin modelo | 4,1 % | 55,6 % (10/18) [34–75] | 100 % |

- La precisión se sostiene y el recall baja: dev sobreestimaba. Con n = 18 los intervalos son muy
  anchos y se superponen con dev.
- XSS (3 pares) da 0: las reglas de flujo clásico no tienen sumideros de HTML. Solo cubren salida
  del LLM a HTML.
- En el holdout no se ve el efecto de contaminación de dev: 2/9 antes del corte, 3/9 después.
