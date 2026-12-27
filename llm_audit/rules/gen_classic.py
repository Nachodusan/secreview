"""Genera python_classic.yaml y javascript_classic.yaml: reglas taint de Semgrep de flujo clásico
(fuente no LLM → sumidero) para internos de frameworks LLM.

Una regla por (tipo de fuente × clase de sumidero), así cada candidato sabe qué fuente lo originó:
metadata.source_kind ∈ {http_param, api_arg, upload, config, model_path}. Las reglas de
"salida del LLM → sumidero" (python.yaml, javascript.yaml) quedan como están (source_kind llm_output).

    .venv/bin/python llm_audit/rules/gen_classic.py
"""

from __future__ import annotations

import argparse
import copy
import shutil
from pathlib import Path

import yaml

HERE = Path(__file__).parent

class _SinAnclas(yaml.SafeDumper):
    """Vuelca YAML sin anclas ni alias (`&id001` / `*id001`).

    `yaml.safe_dump` emite un alias cuando el mismo objeto de Python aparece dos veces en el
    árbol, y acá pasa siempre: `languages`, `pattern-sources`, `pattern-sinks` y
    `pattern-sanitizers` son la MISMA lista reusada por todas las reglas. El resultado es YAML
    válido que el parser de Python resuelve y **el motor rápido de Semgrep (OCaml) no**: rechaza
    el config entero con código 7 ("Expected a list for languages") o, peor, descarta regla por
    regla y sigue informando éxito. Ver D-022.
    """

    def ignore_aliases(self, data) -> bool:  # noqa: D102
        return True


# Nombres de parámetro que, en una función pública, suelen traer datos del usuario de la librería
# hacia un sumidero. Sin este filtro cualquier argumento de cualquier función sería fuente.
API_PARAM = (r"(?i)^(path|paths|file|files|filename|file_name|filepath|file_path|fname|dir|dirname|directory|"
             r"folder|root|root_path|local_path|dst|dst_path|dest|destination|src|source|archive|url|urls|uri|"
             r"link|href|endpoint|base_url|api_base|api_url|resource|image_url|image_source|code|command|cmd|"
             r"script|expr|expression|formula|template|query|statement|serialized|payload|blob|module|"
             r"module_name|module_path|cls_name|class_name|key|keys|name|field_type|type_str|item|value|data)$")
MODEL_PARAM = (r"(?i)^(model|model_name|model_id|model_path|model_uri|repo_id|repo|pretrained_model_name_or_path|"
               r"revision|checkpoint|checkpoint_path|ckpt|adapter|adapter_path|lora_path|weights|weights_path|"
               r"bin_file|pt_filename|dataset|dataset_name|tokenizer_name)$")
SECRETISH = r"(?i).*(key|secret|token|passw|credential).*"

PY_ROUTE = r"^(get|post|put|patch|delete|route|websocket|api_route)$"


def py_param(name_regex: str, *, public: bool = True) -> dict:
    pats = [{"pattern-either": [{"pattern-inside": "def $F(..., $P, ...):\n  ..."},
                                {"pattern-inside": "async def $F(..., $P, ...):\n  ..."}]}]
    if public:
        pats.append({"metavariable-regex": {"metavariable": "$F", "regex": r"^[^_]"}})
    pats += [{"metavariable-regex": {"metavariable": "$P", "regex": name_regex}}, {"focus-metavariable": "$P"}]
    return {"patterns": pats}


PY_SOURCES = {
    "http_param": [{"pattern-either": [
        {"pattern": "flask.request.$ATTR"}, {"pattern": "flask.request.$ATTR.get(...)"},
        {"pattern": "flask.request.get_json(...)"}, {"pattern": "request.args"}, {"pattern": "request.form"},
        {"pattern": "request.values"}, {"pattern": "request.json"}, {"pattern": "request.get_json(...)"},
        {"pattern": "request.args.get(...)"}, {"pattern": "request.form.get(...)"},
        {"pattern": "$REQ.query_params"}, {"pattern": "$REQ.path_params"}, {"pattern": "$REQ.match_info"},
        {"pattern": "await $REQ.json()"}, {"pattern": "await $REQ.form()"}, {"pattern": "await $REQ.post()"},
        {"pattern": "await $REQ.body()"}, {"pattern": "$REQ.headers"},
        {"patterns": [
            {"pattern-inside": "@$APP.$METHOD(...)\ndef $F(..., $P, ...): ..."},
            {"metavariable-regex": {"metavariable": "$METHOD", "regex": PY_ROUTE}},
            {"focus-metavariable": "$P"}]},
        {"patterns": [
            {"pattern-inside": "@$APP.$METHOD(...)\nasync def $F(..., $P, ...): ..."},
            {"metavariable-regex": {"metavariable": "$METHOD", "regex": PY_ROUTE}},
            {"focus-metavariable": "$P"}]},
    ]}],
    "upload": [{"pattern-either": [
        {"pattern": "request.files"}, {"pattern": "request.files[$K]"}, {"pattern": "request.files.get(...)"},
        {"pattern": "await $F.read()"}, {"pattern": "$F.filename"}, {"pattern": "$F.file"},
        {"patterns": [{"pattern-inside": "def $X(..., $P: UploadFile, ...): ..."}, {"focus-metavariable": "$P"}]},
        {"patterns": [{"pattern-inside": "async def $X(..., $P: UploadFile, ...): ..."}, {"focus-metavariable": "$P"}]},
    ]}],
    # Configuración que puede venir de otra persona: archivos de config o de modelo cargados (auto_map,
    # JSON/YAML de un repo). Las variables de entorno NO: las define el mismo operador que corre el código.
    "config": [{"pattern-either": [
        {"pattern": "json.load(...)"}, {"pattern": "yaml.safe_load(...)"}, {"pattern": "yaml.load(...)"},
        {"pattern": "toml.load(...)"}, {"pattern": "tomllib.load(...)"}, {"pattern": "$CFG.auto_map"},
        {"pattern": "$CFG[\"auto_map\"]"}, {"pattern": "$CONFIG.pop(...)"},
    ]}],
    "model_path": [{"pattern-either": [
        py_param(MODEL_PARAM, public=False),
        {"pattern": "hf_hub_download(...)"}, {"pattern": "huggingface_hub.hf_hub_download(...)"},
        {"pattern": "snapshot_download(...)"}, {"pattern": "cached_file(...)"},
    ]}],
    # Sin filtro de función pública: en los frameworks, los métodos privados (_run, _fetch_image)
    # son los que reciben la URL o la ruta que llegó por la API pública.
    "api_arg": [py_param(API_PARAM, public=False)],
}

# --- El `.get` genérico de SSRF: cuenta sólo si quien lo recibe parece un cliente HTTP ----------
# Hasta D-074 era `$CLIENT.get($U, ...)` a secas, que tomaba `cache.get(clave)` como un GET de HTTP:
# 49 hallazgos en la prueba de campo (D-068). Medido como candidata en D-073, prendido en D-074.
#
# El último tramo del receptor nombra un cliente HTTP. `request.form` no pasa (el último tramo es
# `form`); `self.requests_wrapper` sí. Admite una llamada al final: `aiohttp.ClientSession()`.
DICT_GET_REGEX = (r"(?i)^(.*\.)?\w*(client|session|request|http|urllib|fetch|download|browser|scrap|crawl|"
                  r"spider|curl)\w*(\(.*\))?$")
# Constructores de cliente: para `s = requests.Session()` / `s.get(url)`, donde el nombre no dice nada.
CONSTRUCTORES_DE_CLIENTE = ("requests.Session", "httpx.Client", "httpx.AsyncClient", "aiohttp.ClientSession")
GET_GENERICO = {"pattern": "$CLIENT.get($U, ...)"}


def get_de_cliente() -> list[dict]:
    """Las dos maneras de parecer un cliente: por el nombre, o por cómo se creó en la misma función."""
    creado = []
    for c in CONSTRUCTORES_DE_CLIENTE:
        creado += [{"pattern-inside": f"$CLIENT = {c}(...)\n..."},
                   {"pattern-inside": f"with {c}(...) as $CLIENT:\n    ..."},
                   {"pattern-inside": f"async with {c}(...) as $CLIENT:\n    ..."}]
    return [
        {"patterns": [dict(GET_GENERICO),
                      {"metavariable-regex": {"metavariable": "$CLIENT", "regex": DICT_GET_REGEX}}]},
        {"patterns": [dict(GET_GENERICO), {"pattern-either": creado}]},
    ]


PY_SINKS = {
    "code": ("CWE-94", "code_injection", "ERROR", [{"pattern-either": [
        {"pattern": "eval(...)"}, {"pattern": "exec(...)"}, {"pattern": "compile(...)"},
        {"pattern": "importlib.import_module(...)"}, {"pattern": "importlib.util.spec_from_file_location(...)"},
        {"pattern": "__import__(...)"}, {"pattern": "get_class_from_dynamic_module(...)"},
        {"pattern": "try_get_class_from_dynamic_module(...)"},
        {"pattern": "jinja2.Template(...)"}, {"pattern": "Template(...)"},
        {"pattern": "jinja2.Environment(...).from_string(...)"}, {"pattern": "Environment(...).from_string(...)"},
        {"patterns": [{"pattern": "$ENV.from_string(...)"},
                      {"pattern-not-inside": "SandboxedEnvironment(...).from_string(...)"},
                      {"pattern-not-inside": "ImmutableSandboxedEnvironment(...).from_string(...)"}]},
        {"pattern": "$REPL.run(...)"},
    ]}]),
    "cmd": ("CWE-78", "code_injection", "ERROR", [{"pattern-either": [
        {"pattern": "subprocess.$F(...)"}, {"pattern": "os.system(...)"}, {"pattern": "os.popen(...)"},
        {"pattern": "Popen(...)"}, {"pattern": "check_call(...)"}, {"pattern": "check_output(...)"},
        {"pattern": "asyncio.create_subprocess_shell(...)"}, {"pattern": "asyncio.create_subprocess_exec(...)"},
    ]}]),
    "path": ("CWE-22", "path_traversal", "WARNING", [{"pattern-either": [
        {"pattern": "open(...)"}, {"pattern": "io.open(...)"}, {"pattern": "$P.open(...)"},
        {"pattern": "$P.read_bytes()"}, {"pattern": "$P.read_text(...)"}, {"pattern": "$P.write_bytes(...)"},
        {"pattern": "$P.write_text(...)"}, {"pattern": "$P.glob(...)"}, {"pattern": "$P.rglob(...)"},
        {"pattern": "send_file(...)"}, {"pattern": "send_from_directory(...)"}, {"pattern": "FileResponse(...)"},
        {"pattern": "shutil.$F(...)"}, {"pattern": "os.remove(...)"}, {"pattern": "os.unlink(...)"},
        {"pattern": "os.rename(...)"}, {"pattern": "os.makedirs(...)"}, {"pattern": "os.listdir(...)"},
        {"pattern": "glob.glob(...)"}, {"pattern": "$I.save(...)"},
    ]}]),
    "ssrf": ("CWE-918", "ssrf", "WARNING", [{"patterns": [
        {"pattern-either": [
            {"pattern": "requests.$M($U, ...)"}, {"pattern": "requests.request($METHOD, $U, ...)"},
            {"pattern": "httpx.$M($U, ...)"}, {"pattern": "urllib.request.urlopen($U, ...)"},
            {"pattern": "urlopen($U, ...)"}, {"pattern": "urlretrieve($U, ...)"},
            *get_de_cliente(), {"pattern": "$CLIENT.post($U, ...)"},
            {"pattern": "$CLIENT.request($METHOD, $U, ...)"}, {"pattern": "$CLIENT.stream($METHOD, $U, ...)"},
            {"pattern": "$WRAPPER.aget($U, ...)"}, {"pattern": "AsyncHtmlLoader($U, ...)"},
            {"pattern": "WebBaseLoader($U, ...)"},
        ]},
        # `$CLIENT.get($U, ...)` matcheaba CUALQUIER método llamado `get`, y eso incluye
        # `dict.get(clave, default)`. Medido: era la forma dominante del ruido de esta regla —
        # `model_specific_rpm_limit.get(model, 0)`, `label_to_output.get(key, key)` — y no es una
        # URL ni se parece a una.
        #
        # La exclusión pide **dos argumentos posicionales**, que es la firma de un mapa. Los
        # clientes HTTP pasan la URL sola y el resto con nombre, así que los 9 aciertos del
        # criterio quedan intactos: se verificó uno por uno, incluidos los dos multilínea
        # (`client.get(url, headers=..., stream=..., timeout=...)`). D-055. Desde D-074 el receptor
        # además tiene que parecer un cliente (arriba); esta exclusión queda igual.
        {"pattern-not": "$D.get($K, $V)"},
        {"focus-metavariable": "$U"}]}]),
    "deser": ("CWE-502", "deserialization", "ERROR", [{"patterns": [
        {"pattern-either": [
            {"pattern": "pickle.load($X, ...)"}, {"pattern": "pickle.loads($X, ...)"},
            {"pattern": "cloudpickle.load($X, ...)"}, {"pattern": "cloudpickle.loads($X, ...)"},
            {"pattern": "dill.load($X, ...)"}, {"pattern": "joblib.load($X, ...)"},
            {"pattern": "torch.load($X, ...)"}, {"pattern": "numpy.load($X, ..., allow_pickle=True, ...)"},
            {"pattern": "np.load($X, ..., allow_pickle=True, ...)"}, {"pattern": "pandas.read_pickle($X, ...)"},
            {"pattern": "pd.read_pickle($X, ...)"}, {"pattern": "yaml.load($X, ...)"},
            {"pattern": "yaml.unsafe_load($X, ...)"}, {"pattern": "marshal.loads($X, ...)"},
        ]},
        {"pattern-not": "torch.load(..., weights_only=True, ...)"},
        {"pattern-not": "yaml.load(..., Loader=yaml.SafeLoader, ...)"},
        {"pattern-not": "yaml.load(..., Loader=SafeLoader, ...)"},
        {"focus-metavariable": "$X"}]}]),
}

PY_SANITIZERS = [{"pattern-either": [
    {"pattern": "secure_filename(...)"}, {"pattern": "werkzeug.utils.secure_filename(...)"},
    {"pattern": "os.path.basename(...)"}, {"pattern": "shlex.quote(...)"}, {"pattern": "int(...)"},
    {"pattern": "float(...)"}, {"pattern": "bool(...)"}, {"pattern": "len(...)"},
]}]

# Sanitizadores que valen para UN sumidero y no para los demás. `PY_SANITIZERS` se reusa en todas
# las reglas, y esto no se puede meter ahí: un f-string con host literal sanea SSRF y **no** sanea
# path traversal, donde `f"/var/datos/{x}"` sigue siendo un agujero.
#
# SSRF (D-055): si el valor controlado cae en un **segmento de ruta** de una URL cuyo esquema y
# host son literales, el request no se puede redirigir a otro host. Puede haber traversal sobre
# esa API, que es otra clase. La condición es que el literal traiga `esquema://host/` **antes** del
# primer `{`: así `f"https://api.interna/v1/{id}"` se sanea y `f"{base}/x"` o `f"{esq}://host/x"`
# no, porque ahí el host sí lo elige quien llama.
#
# Es seguro para los aciertos medidos: los 8 aciertos de SSRF del criterio pasan la URL **entera
# en una variable** (`requests.get(url)`, `httpx.get(image_source)`), ninguno es un f-string.
PY_SANITIZERS_POR_SUMIDERO = {
    "ssrf": [{"patterns": [
        {"pattern": "$URL"},
        {"metavariable-regex": {
            "metavariable": "$URL",
            "regex": r"""^f?['"][A-Za-z][A-Za-z0-9+.\-]*://[^{'"]+/"""}},
    ]}],
}

# ---------------------------------------------------------------- JavaScript / TypeScript

JS_API_PARAM = API_PARAM


def js_param(name_regex: str) -> dict:
    return {"patterns": [
        {"pattern-either": [
            {"pattern-inside": "function $F(..., $P, ...) { ... }"},
            {"pattern-inside": "async function $F(..., $P, ...) { ... }"},
            {"pattern-inside": "class $C { ... $F(..., $P, ...) { ... } ... }"},
            {"pattern-inside": "class $C { ... async $F(..., $P, ...) { ... } ... }"},
            {"pattern-inside": "($P, ...) => { ... }"},
        ]},
        {"metavariable-regex": {"metavariable": "$P", "regex": name_regex}},
        {"focus-metavariable": "$P"}]}


JS_SOURCES = {
    "http_param": [{"pattern-either": [
        {"pattern": "$REQ.body"}, {"pattern": "$REQ.query"}, {"pattern": "$REQ.params"}, {"pattern": "$REQ.headers"},
        {"pattern": "await $REQ.json()"}, {"pattern": "await $REQ.formData()"}, {"pattern": "await $REQ.text()"},
        {"pattern": "new URL($REQ.url).searchParams"},
    ]}],
    "upload": [{"pattern-either": [{"pattern": "$REQ.file"}, {"pattern": "$REQ.files"}]}],
    "config": [{"pattern-either": [{"pattern": "JSON.parse(fs.readFileSync(...))"},
                                   {"pattern": "JSON.parse(await fs.promises.readFile(...))"},
                                   {"pattern": "yaml.load(...)"}, {"pattern": "YAML.parse(...)"}]}],
    "model_path": [js_param(MODEL_PARAM)],
    "api_arg": [js_param(JS_API_PARAM)],
}

# Nombres de método que parecen un pedido de red (D-071, prendido en D-072).
THIS_METODO_REGEX = r"(?i).*(fetch|request|http|download|axios|ajax).*"

JS_SINKS = {
    "code": ("CWE-94", "code_injection", "ERROR", [{"pattern-either": [
        {"pattern": "eval(...)"}, {"pattern": "new Function(...)"}, {"pattern": "Function(...)"},
        {"pattern": "vm.runInNewContext(...)"}, {"pattern": "vm.runInThisContext(...)"}, {"pattern": "new vm.Script(...)"},
        {"pattern": "import($X)"}, {"pattern": "require($X)"},
    ]}]),
    "cmd": ("CWE-78", "code_injection", "ERROR", [{"pattern-either": [
        {"pattern": "$CP.exec(...)"}, {"pattern": "$CP.execSync(...)"}, {"pattern": "$CP.spawn(...)"},
        {"pattern": "$CP.spawnSync(...)"}, {"pattern": "$CP.execFile(...)"}, {"pattern": "exec(...)"},
        {"pattern": "execSync(...)"}, {"pattern": "spawn(...)"}, {"pattern": "execa(...)"},
    ]}]),
    "path": ("CWE-22", "path_traversal", "WARNING", [{"pattern-either": [
        {"pattern": "fs.$F(...)"}, {"pattern": "fsp.$F(...)"}, {"pattern": "$RES.sendFile(...)"},
        {"pattern": "$RES.download(...)"}, {"pattern": "readFile(...)"}, {"pattern": "writeFile(...)"},
        {"pattern": "unlink(...)"}, {"pattern": "rm(...)"}, {"pattern": "createReadStream(...)"},
        {"pattern": "createWriteStream(...)"},
    ]}]),
    "ssrf": ("CWE-918", "ssrf", "WARNING", [{"patterns": [
        {"pattern-either": [
            {"pattern": "fetch($U, ...)"}, {"pattern": "axios($U, ...)"}, {"pattern": "axios.$M($U, ...)"},
            {"pattern": "got($U, ...)"}, {"pattern": "http.get($U, ...)"}, {"pattern": "https.get($U, ...)"},
            {"pattern": "http.request($U, ...)"}, {"pattern": "https.request($U, ...)"},
            # Un método propio cuenta como pedido de red sólo si su nombre lo parece. Hasta D-072 era
            # `this.$FETCH($U, ...)` a secas, que tomaba cualquier `this.metodo(x)`: 39 de los 51
            # hallazgos de SSRF de JS de la prueba de campo (D-068). `get` no entra a propósito.
            {"patterns": [{"pattern": "this.$FETCH($U, ...)"},
                          {"metavariable-regex": {"metavariable": "$FETCH", "regex": THIS_METODO_REGEX}}]},
        ]},
        {"focus-metavariable": "$U"}]}]),
}

JS_SANITIZERS = [{"pattern-either": [{"pattern": "path.basename(...)"}, {"pattern": "parseInt(...)"},
                                     {"pattern": "Number(...)"}]}]

CONFIDENCE = {"http_param": "MEDIUM", "upload": "MEDIUM", "model_path": "LOW", "config": "LOW", "api_arg": "LOW"}
SOURCE_TEXT = {"http_param": "un parámetro HTTP", "upload": "un archivo subido", "config": "configuración o entorno",
               "model_path": "un nombre/ruta de modelo recibido desde afuera",
               "api_arg": "un argumento de una función pública"}
SINK_TEXT = {"code": "ejecución de código o plantillas", "cmd": "un comando del sistema", "path": "una ruta de archivo",
             "ssrf": "la URL de un request del servidor", "deser": "un deserializador inseguro"}


# Sumideros donde el riesgo no depende de ver la fuente: ejecutar código, plantillas sin sandbox,
# cargar módulos dinámicamente o deserializar con pickle. Marcan con cualquier argumento no literal
# (source_kind "pattern"); el modelo decide si el dato puede venir de afuera.
PY_SINK_ONLY = {
    "dynamic-code": ("CWE-94", "code_injection", [
        {"pattern-either": [{"pattern": "eval($X, ...)"}, {"pattern": "exec($X, ...)"}, {"pattern": "compile($X, ...)"}]},
        {"pattern-not": 'eval("...", ...)'}, {"pattern-not": 'exec("...", ...)'}, {"pattern-not": 'compile("...", ...)'}]),
    "template-from-string": ("CWE-1336", "code_injection", [
        {"pattern-either": [{"pattern": "$ENV.from_string($T, ...)"}, {"pattern": "jinja2.Template($T, ...)"},
                            {"pattern": "Template($T, ...)"}]},
        {"pattern-not": '$ENV.from_string("...", ...)'}, {"pattern-not": 'Template("...", ...)'},
        {"pattern-not": 'jinja2.Template("...", ...)'}]),
    "dynamic-import": ("CWE-94", "code_injection", [
        {"pattern-either": [{"pattern": "importlib.import_module($X, ...)"},
                            {"pattern": "importlib.util.spec_from_file_location(...)"},
                            {"pattern": "importlib.util.module_from_spec(...)"}, {"pattern": "__import__($X, ...)"},
                            {"pattern": "get_class_from_dynamic_module(...)"},
                            {"pattern": "try_get_class_from_dynamic_module(...)"}]},
        {"pattern-not": 'importlib.import_module("...", ...)'}, {"pattern-not": '__import__("...", ...)'}]),
    "pickle-socket": ("CWE-502", "deserialization", [
        {"pattern-either": [{"pattern": "$SOCK.recv_pyobj(...)"}, {"pattern": "pickle.loads($SOCK.recv(...))"},
                            {"pattern": "pickle.loads($STORE.get(...))"}]}]),
}

JS_SINK_ONLY = {
    "dynamic-code": ("CWE-94", "code_injection", [
        {"pattern-either": [{"pattern": "eval($X)"}, {"pattern": "new Function(...)"},
                            {"pattern": "vm.runInNewContext($X, ...)"}, {"pattern": "vm.runInThisContext($X, ...)"}]},
        {"pattern-not": 'eval("...")'}]),
}


def build_sink_only(prefix: str, sinks: dict, languages: list[str]) -> list[dict]:
    return [{"id": f"{prefix}-sink-{name}", "languages": languages, "severity": "WARNING",
             "message": f"Sumidero peligroso con un argumento no literal ({name}); revisar de dónde viene el dato",
             "metadata": {"cwe": [cwe], "llm_class": cls, "source_kind": "pattern", "confidence": "LOW",
                          "family": "classic"},
             "patterns": pats} for name, (cwe, cls, pats) in sinks.items()]


def build(lang: str, prefix: str, sources: dict, sinks: dict, sanitizers: list, languages: list[str],
          por_sumidero: dict[str, list] | None = None) -> dict:
    rules = []
    for skind, src in sources.items():
        for sink_name, (cwe, cls, sev, sink) in sinks.items():
            rules.append({
                "id": f"{prefix}-{skind.replace('_', '-')}-to-{sink_name}",
                "languages": languages,
                "severity": sev if CONFIDENCE[skind] != "LOW" else "WARNING",
                "message": f"Dato de {SOURCE_TEXT[skind]} llega a {SINK_TEXT[sink_name]}",
                "metadata": {"cwe": [cwe], "llm_class": cls, "source_kind": skind, "confidence": CONFIDENCE[skind],
                             "family": "classic"},
                "mode": "taint",
                "pattern-sources": src,
                "pattern-sinks": sink,
                # Los compartidos más los que valen sólo para este sumidero.
                "pattern-sanitizers": sanitizers + (por_sumidero or {}).get(sink_name, []),
            })
    return {"rules": rules}


# --- Variantes: otra versión de una regla, para medirla contra la de producción -----------------
# No las carga el motor. Se generan a un directorio aparte, que sirve de reemplazo de LLM_RULES_DIR
# sólo para medir (results/reglas_prendidas/). Cambiar la de producción es decisión del usuario.
#
# `this-metodo-ancho` es la regla de SSRF de JS como era ANTES de D-072, con `this.$FETCH($U, ...)`
# sin filtro de nombre. Queda para poder repetir la comparación de D-071 y para que un test fije
# que el defecto no vuelve.

#
# `dict-get-ancho` es lo mismo para las reglas de SSRF de Python ANTES de D-074: el `.get` genérico
# sin mirar quién lo recibe (results/reglas_prendidas/criterio_dict_get.md, D-073).
VARIANTES = ("this-metodo-ancho", "dict-get-ancho")


def js_sinks(variante: str | None = None) -> dict:
    """JS_SINKS tal cual, o con el sumidero de una variante cambiado. Nunca toca el original."""
    if variante != "this-metodo-ancho":
        return JS_SINKS
    sinks = copy.deepcopy(JS_SINKS)
    alternativas = sinks["ssrf"][3][0]["patterns"][0]["pattern-either"]
    idx = next(i for i, a in enumerate(alternativas) if "patterns" in a)
    alternativas[idx] = {"pattern": "this.$FETCH($U, ...)"}
    return sinks


def py_sinks(variante: str | None = None) -> dict:
    """PY_SINKS tal cual, o con el `.get` genérico sin filtro, como antes de D-074. Nunca toca el original."""
    if variante != "dict-get-ancho":
        return PY_SINKS
    sinks = copy.deepcopy(PY_SINKS)
    alternativas = sinks["ssrf"][3][0]["patterns"][0]["pattern-either"]
    angostas = get_de_cliente()
    idx = alternativas.index(angostas[0])
    assert alternativas[idx:idx + len(angostas)] == angostas
    alternativas[idx:idx + len(angostas)] = [dict(GET_GENERICO)]
    return sinks


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--variante", choices=VARIANTES,
                    help="genera la variante en --out en vez de las reglas de producción")
    ap.add_argument("--out", type=Path, help="directorio de salida de la variante (obligatorio con --variante)")
    args = ap.parse_args(argv)
    if bool(args.variante) != bool(args.out):
        ap.error("--variante y --out van juntos")
    if args.out and args.out.resolve() == HERE.resolve():
        ap.error("--out no puede ser el directorio de las reglas de producción")
    header = ("# GENERADO por gen_classic.py: no editar a mano. Flujo clásico (fuente no LLM -> sumidero).\n"
              "# Recall alto y precisión baja a propósito: el modelo decide después.\n")
    py = build("python", "classic-py", PY_SOURCES, py_sinks(args.variante), PY_SANITIZERS, ["python"],
               PY_SANITIZERS_POR_SUMIDERO)
    py["rules"] += build_sink_only("classic-py", PY_SINK_ONLY, ["python"])
    js = build("js", "classic-js", JS_SOURCES, js_sinks(args.variante), JS_SANITIZERS,
               ["javascript", "typescript"])
    js["rules"] += build_sink_only("classic-js", JS_SINK_ONLY, ["javascript", "typescript"])
    destino = args.out or HERE
    if args.out:
        # Un reemplazo completo de LLM_RULES_DIR: las reglas que no se generan se copian tal cual.
        destino.mkdir(parents=True, exist_ok=True)
        for otro in sorted(HERE.glob("*.yaml")):
            if otro.name not in ("python_classic.yaml", "javascript_classic.yaml"):
                shutil.copyfile(otro, destino / otro.name)
        header = f"# VARIANTE {args.variante}: NO la carga el motor. " + header.lstrip("# ")
    for name, data in (("python_classic.yaml", py), ("javascript_classic.yaml", js)):
        (destino / name).write_text(header + yaml.dump(data, Dumper=_SinAnclas, sort_keys=False, allow_unicode=True, width=120),
                                 encoding="utf-8")
        print(f"{name}: {len(data['rules'])} reglas")


if __name__ == "__main__":
    main()
