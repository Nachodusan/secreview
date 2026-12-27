"""Genera v4_python.yaml y v4_javascript.yaml: lo que v4 agrega sobre las reglas de v2 (llm_audit/rules).
Ajustado solo mirando corpus/real_llm/cases/dev y dev_js.

  Python  XSS clásico (fuente HTTP / argumento / upload -> HTML sin escape) y sumideros de
          deserialización insegura que v2 no tenía (yaml.load sin SafeLoader, marshal, shelve, ...).
  JS/TS   XSS (innerHTML, dangerouslySetInnerHTML, document.write, href con datos) desde props,
          parámetros HTTP o argumentos.

    .venv/bin/python llm_audit/configs/v4/rules/gen_v4.py
"""

from __future__ import annotations

import sys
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

sys.path.insert(0, str(HERE.parents[2] / "rules"))
from gen_classic import API_PARAM, JS_SOURCES, PY_SANITIZERS, PY_SOURCES, SOURCE_TEXT, js_param  # noqa: E402

PY_XSS_SINKS = [{"pattern-either": [
    {"pattern": "Markup(...)"}, {"pattern": "markupsafe.Markup(...)"}, {"pattern": "flask.Markup(...)"},
    {"pattern": "render_template_string(...)"}, {"pattern": "flask.render_template_string(...)"},
    {"pattern": "HTMLResponse(...)"}, {"pattern": "mark_safe(...)"}, {"pattern": "SafeString(...)"},
    {"pattern": 'Response($X, ..., mimetype="text/html", ...)'}, {"pattern": 'Response($X, ..., media_type="text/html", ...)'},
    {"pattern": 'make_response(...)'},
]}]
PY_XSS_SANITIZERS = [{"pattern-either": [
    *PY_SANITIZERS[0]["pattern-either"],
    {"pattern": "html.escape(...)"}, {"pattern": "markupsafe.escape(...)"}, {"pattern": "escape(...)"},
    {"pattern": "bleach.clean(...)"}, {"pattern": "nh3.clean(...)"},
]}]

JS_XSS_SINKS = [{"pattern-either": [
    {"pattern": "$EL.innerHTML = $X"}, {"pattern": "$EL.outerHTML = $X"}, {"pattern": "$EL.insertAdjacentHTML($P, $X)"},
    {"pattern": "document.write(...)"}, {"pattern": "<$T dangerouslySetInnerHTML={{__html: $X}} />"},
    {"pattern": "<$T innerHTML={$X} />"}, {"pattern": "<$T href={$X} />"}, {"pattern": "<$T src={$X} />"},
    {"pattern": "$RES.send(...)"}, {"pattern": "$RES.write(...)"},
]}]
JS_XSS_SANITIZERS = [{"pattern-either": [
    {"pattern": "DOMPurify.sanitize(...)"}, {"pattern": "sanitizeHtml(...)"}, {"pattern": "escapeHtml(...)"},
    {"pattern": "escape(...)"}, {"pattern": "he.encode(...)"}, {"pattern": "xss(...)"},
    {"pattern": "isSafeUrl(...)"}, {"pattern": "sanitizeUrl(...)"},
]}]
# Nombres de parámetro que suelen traer contenido que termina en el DOM (además de los de API_PARAM).
XSS_PARAM = r"(?i)^(html|content|markup|message|text|body|description|label|title|url|href|src|link|icon|svg)$"
JS_PROPS = [{"pattern-either": [{"pattern": "props.$X"}, {"pattern": "props.$X.$Y"}, {"pattern": "props.$X.$Y.$Z"}]}]


def taint(rid: str, lang: list[str], kind: str, src, sinks, sans, cwe: str, cls: str, msg: str) -> dict:
    return {"id": rid, "languages": lang, "severity": "WARNING", "message": msg,
            "metadata": {"cwe": [cwe], "llm_class": cls, "source_kind": kind,
                         "confidence": "MEDIUM" if kind in ("http_param", "upload") else "LOW", "family": "v4"},
            "mode": "taint", "pattern-sources": src, "pattern-sinks": sinks, "pattern-sanitizers": sans}


def main() -> None:
    py = [taint(f"v4-py-{k.replace('_', '-')}-to-xss", ["python"], k, PY_SOURCES[k], PY_XSS_SINKS, PY_XSS_SANITIZERS,
                "CWE-79", "xss", f"Dato de {SOURCE_TEXT[k]} llega a HTML sin escapar") for k in ("http_param", "upload", "api_arg")]
    py.append({
        "id": "v4-py-sink-unsafe-deser", "languages": ["python"], "severity": "WARNING",
        "message": "Deserialización insegura (pickle/yaml/marshal/shelve) de un dato no literal; revisar de dónde viene",
        "metadata": {"cwe": ["CWE-502"], "llm_class": "deserialization", "source_kind": "pattern", "confidence": "LOW",
                     "family": "v4"},
        "patterns": [
            {"pattern-either": [
                {"pattern": "yaml.load($X, Loader=yaml.UnsafeLoader)"}, {"pattern": "yaml.load($X, Loader=yaml.Loader)"},
                {"pattern": "yaml.load($X, Loader=yaml.FullLoader)"}, {"pattern": "yaml.load($X)"},
                {"pattern": "yaml.unsafe_load($X, ...)"}, {"pattern": "yaml.full_load($X, ...)"},
                {"pattern": "marshal.loads($X, ...)"}, {"pattern": "marshal.load($X, ...)"},
                {"pattern": "shelve.open($X, ...)"}, {"pattern": "cloudpickle.loads($X, ...)"},
                {"pattern": "cloudpickle.load($X, ...)"}, {"pattern": "dill.loads($X, ...)"},
                {"pattern": "pickle.Unpickler($X, ...)"}, {"pattern": "smio.load_pickle($X, ...)"},
            ]}]})
    js = [taint(f"v4-js-{k.replace('_', '-')}-to-xss", ["javascript", "typescript"], k, src, JS_XSS_SINKS,
                JS_XSS_SANITIZERS, "CWE-79", "xss", f"Dato de {SOURCE_TEXT.get(k, 'props de un componente')} llega a HTML o a un enlace")
          for k, src in (("http_param", JS_SOURCES["http_param"]), ("api_arg", [js_param(API_PARAM), js_param(XSS_PARAM)]), ("api_arg_props", JS_PROPS))]
    js[-1]["metadata"]["source_kind"] = "api_arg"
    header = "# GENERADO por gen_v4.py: no editar a mano. Reglas que v4 agrega sobre llm_audit/rules (v2).\n"
    for name, rules in (("v4_python.yaml", py), ("v4_javascript.yaml", js)):
        (HERE / name).write_text(header + yaml.dump({"rules": rules}, Dumper=_SinAnclas, sort_keys=False, allow_unicode=True, width=120),
                                 encoding="utf-8")
        print(f"{name}: {len(rules)} reglas")


if __name__ == "__main__":
    main()
