# Fase 2: índice de código consultable

Esta capa no busca vulnerabilidades. Expone el código como algo que un agente LLM chico
(7-8B, con contexto corto) puede consultar de a pedazos. En vez de cargar el repo entero,
el agente pide la definición de un símbolo, sus llamadores o un camino de datos, y recibe
respuestas cortas y tipadas.

Hay dos backends detrás de la misma interfaz:

| | CodeQL (principal) | tree-sitter (fallback) |
|---|---|---|
| `find_symbol` | exacto | exacto (definiciones sintácticas) |
| `get_source` | exacto | exacto |
| `find_callers` | exacto¹ | **aproximado**: resolución por nombre |
| `find_callees` | exacto | **aproximado** |
| `trace_dataflow` | exacto² (taint tracking global) | **aproximado**, solo intraprocedural |
| `list_entrypoints` | aproximado (patrones + modelos de CodeQL) | aproximado (patrones) |

¹ `complete=false` si la función está decorada o se usa como valor: un framework
(`@app.route`) o un callback la puede invocar sin que el call graph lo vea.
² "Sin camino" es concluyente dentro del modelo de CodeQL, que no sigue datos a través de
persistencia (base de datos, archivos), reflexión ni librerías sin modelo.

## `complete`: la distinción que hace honesto al sistema

Toda respuesta trae `backend`, `complete`, `truncated`, `timed_out`, `notes` y un
`conclusive` derivado:

```json
{"tool": "find_callers", "backend": "treesitter", "complete": false, "truncated": false,
 "timed_out": false, "total": 0, "notes": ["resolución por nombre..."], "conclusive": false,
 "results": []}
```

- Con `complete=true`, una lista vacía significa **"no hay"**.
- Con `complete=false`, una lista vacía significa **"no encontré"**, que no es lo mismo.
- `truncated=true` indica que el presupuesto de tokens cortó la lista. `total` dice cuántos había.
- `timed_out=true` indica que la consulta superó su timeout. Se devuelve así, explícito, en vez de lanzar una excepción.
- `conclusive = complete ∧ ¬truncated ∧ ¬timed_out ∧ sin error`. Es lo único que el agente puede tratar como hecho.

Cada backend declara también sus capacidades (`python -m codeindex capabilities`), para que
el agente sepa de antemano dónde no puede confiar en una respuesta negativa.

## Instalación

```bash
brew install --cask codeql
```

Las librerías de queries (`codeql/python-all`, `codeql/javascript-all`) se bajan **una sola
vez** y después todo corre offline. Los packs de este proyecto ya traen su lockfile:

```bash
cd codeindex/ql/python && codeql pack install
```

```bash
cd codeindex/ql/javascript && codeql pack install
```

tree-sitter viene con las dependencias Python (`uv sync`).

## Indexar un repo y tirar la primera consulta

```bash
.venv/bin/python -m codeindex index --repo data/repos/pyload --backend both
```

```bash
.venv/bin/python -m codeindex query --repo data/repos/pyload --backend codeql find_callers --function-id 'src/pyload/core/utils/misc.py::eval_js'
```

```bash
.venv/bin/python -m codeindex query --repo data/repos/pyload --backend codeql trace_dataflow --from src/pyload/webui/app/blueprints/cnl_blueprint.py:155 --to 'src/pyload/core/utils/misc.py::eval_js'
```

La demo corre las seis herramientas con los dos backends, lado a lado:

```bash
.venv/bin/python -m codeindex demo --repo data/repos/pyload --symbol eval_js --from src/pyload/webui/app/blueprints/cnl_blueprint.py:155 --to src/pyload/core/utils/misc.py::eval_js --entrypoint-kind api_web --out docs/demos/fase2_pyload.md
```

### Resultado sobre pyload (repo real, 569 archivos Python, 64k líneas)

Índice CodeQL construido en 53 s en frío y 2,6 s desde caché; tree-sitter en 3 s. La consulta
es el flujo de CVE-2023-0297: `request.form["jk"]` termina en `eval_js`.

| Herramienta | CodeQL | tree-sitter |
|---|---|---|
| `find_symbol eval_js` | 1 · complete=true | 1 · complete=true |
| `get_source` | 16 líneas | 16 líneas |
| `find_callers eval_js` | 9 · **complete=true** | 9 · **complete=false** |
| `find_callees eval_js` | 9 · complete=true | 9 · complete=false |
| `trace_dataflow cnl_blueprint.py:155 → misc.py::eval_js` | **1 camino** · complete=true (4-7 s) | **0** · complete=false |
| `list_entrypoints api_web` | 97 · complete=false | 64 · complete=false |

El camino que devuelve CodeQL, con la expresión de cada salto:
`cnl_blueprint.py:155 flask.request` → `cnl_blueprint.py:163 f"{jk} f()"` → `misc.py:32 script`.
Con el mismo pedido, tree-sitter no encuentra nada y responde `complete=false`. La nota explica
que origen y destino están en archivos distintos, así que el agente sabe que ese vacío no prueba nada.
Detalle completo en `docs/demos/fase2_pyload.md`.

## Las seis herramientas

| Herramienta | Argumentos | Devuelve |
|---|---|---|
| `find_symbol(name, kind=None)` | nombre simple o calificado (`UserRepo.by_id`); kind: function/method/class/variable | `[{id, file, line, kind, signature}]` |
| `get_source(file, start, end)` | | texto con líneas numeradas (`12 \| código`) |
| `find_callers(function_id)` | `archivo::nombre.calificado` | `[{file, line, caller_id}]` |
| `find_callees(function_id)` | | `[{file, line, callee_id, resolved}]`; lo no resuelto va como `external::os.system` |
| `trace_dataflow(from_node, to_node)` | `archivo:línea` (cualquier expresión de esa línea) o `archivo::función` (sus parámetros) | `[{steps: [{file, line, expr}]}]` |
| `list_entrypoints(kind)` | perfil (`api_web`), tipo (`api_web.query_params`) o nada | `[{file, line, entry_type, expr}]` |

Los ids tienen el mismo formato en los dos backends: `app/db.py::UserRepo.by_id`,
`app/util.py::make_counter.increment`, `web/server.js::<anonymous@11>`.

Desde Python:

```python
from codeindex import open_index
from codeindex.tools import TOOL_SPECS, call_tool

idx = open_index(Path("repo"), backend="auto")   # CodeQL; si no puede, tree-sitter (ver idx.fallback_reason)
call_tool(idx, "find_callers", {"function_id": "app/db.py::run_query"}, max_tokens=800)
```

`TOOL_SPECS` trae nombre, descripción y parámetros en JSON Schema de cada herramienta, listos
para darle al modelo. Las descripciones le explican qué significa `complete`.

## Puntos de entrada configurables

[`entrypoints.yaml`](entrypoints.yaml) trae perfiles para API web, bot (Telegram/Discord),
CI (GitHub Actions), CLI, navegador (`frontend`: URL, `localStorage`, `postMessage`, lo que
escribe la persona), PHP (`php_web`: `$_GET`, `$_POST`, `php://input`, `$_FILES`) y fuentes
genéricas (archivos, APIs de terceros). Cada perfil
define, por lenguaje, tipos de entrada con patrones:

```yaml
profiles:
  api_web:
    python:
      query_params:
        - attribute: request.args      # acceso cuyo nombre con puntos termina en request.args
      path_params:
        - route_param: true            # parámetros de @app.route("/x/<id>")
    javascript:
      headers:
        - call: req.get
  ci:
    files: [".github/workflows/*.yml"]
    text:
      pr_title: ["github.event.pull_request.title"]
```

Para agregar un perfil no hace falta tocar código. Se puede poner un archivo propio en
`<repo>/.secreview/entrypoints.yaml` o pasarlo con `--entrypoints perfiles.yaml`; un perfil
con el mismo nombre reemplaza al de fábrica.

### HTML

Los archivos `.html` se indexan por su JavaScript embebido: el contenido de cada `<script>` se
conserva y todo lo demás se reemplaza por espacios, manteniendo los saltos de línea, así cada
hecho extraído apunta a la línea real del HTML. Se ignoran los `<script src=...>` (el código no
está en el archivo) y los que declaran un tipo que no es JavaScript. Los manejadores de evento
del marcado (`onclick="..."`) quedan fuera del análisis y el índice lo dice en `error`.

## Caché, timeouts y presupuesto

- **CodeQL:** una base por lenguaje en `.cache/codeindex/codeql/<repo>/<clave>/`. La clave es
  `git-<commit>` si el árbol está limpio y `tree-<hash de contenido>` si no. CodeQL no
  actualiza bases de forma incremental, así que un commit nuevo reconstruye la base. Se
  conservan las últimas 3 por repo.
- **tree-sitter:** un JSON por (contenido del archivo, versión del extractor). Reindexar
  después de un commit solo reparsea los archivos que cambiaron.
- **Timeouts:** cada consulta de CodeQL tiene uno (`--query-timeout`, default 180 s). Al
  vencer se mata el grupo de procesos entero, JVM incluido, y la respuesta vuelve con
  `timed_out=true`.
- **Presupuesto:** `get_source` y las listas se cortan a `max_tokens` (aproximado:
  caracteres / 3,5) con `truncated=true`.

## Tests

```bash
.venv/bin/python -m pytest tests/test_codeindex.py
```

Corren sobre [`tests/fixtures/sample_repo`](../tests/fixtures/sample_repo), un repo chico
y fijo con Flask, Express/TypeScript, un bot, un CLI y un workflow de GitHub Actions. Cada
herramienta está cubierta con los dos backends. Con `CODEINDEX_TEST_FRESH=1` se reconstruye
todo desde cero, lo que agrega unos 60 s de compilación de CodeQL.

## Limitaciones conocidas

- Los patrones de entrypoints son sintácticos. Un `request` renombrado (`r = flask.request;
  r.args`) no matchea. Las fuentes de CodeQL cubren parte de eso, pero lo marcan en el import.
- El flujo de datos de tree-sitter ignora sanitizadores, alias y control de flujo, y nunca
  cruza funciones. Por eso siempre responde `complete=false`.
- Cada `trace_dataflow` de CodeQL levanta un JVM, así que tarda entre 4 y 40 s, más en la
  primera compilación de cada lenguaje. Un query server persistente lo bajaría a menos de 1 s.
- Los archivos con errores de sintaxis (p. ej. `.js` con plantillas Jinja) se reportan en
  `notes`. Una definición en ellos puede faltar.
