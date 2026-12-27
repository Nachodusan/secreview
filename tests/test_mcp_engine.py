"""El tier de reglas del MCP: qué escanea, cómo traduce y cómo se degrada cuando algo falla.

La regla que gobierna este tier: **nunca puede dar verde ni rojo.** Verde no, porque los tiers
profundos no corrieron; rojo tampoco, porque Semgrep solo acierta 4 de cada 10. Sobre el PR de
ejemplo se ve en vivo: encuentra las 3 vulnerabilidades sembradas y marca además 2 de los
equivalentes limpios (`subprocess.run` con lista y `realpath` + chequeo de prefijo).
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
from pr_fixture import make_pr_repo, pr_diff  # noqa: E402

from mcp_server.contract import ReviewRequest  # noqa: E402
from mcp_server.engine import (  # noqa: E402
    RULE_LANGUAGES,
    RULE_SETS,
    SUPPORTED_EXTS,
    RulesConfig,
    _chain_steps,
    _chains_by_location,
    _severity,
    _title,
    changed_targets,
    review,
    run_rules_tier,
)
from agent.diff import parse_unified_diff  # noqa: E402

necesita_semgrep = pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep no está instalado")

# Un cambio chico y lejos de todo: toca solo health(), que no tiene nada marcable.
DIFF_INOCUO = """--- a/app/routes.py
+++ b/app/routes.py
@@ -14,2 +14,3 @@
 def health():
+    # health check para el balanceador
     return {"ok": True, "products": db.count_products()}
"""

DIFF_BORRADO = """--- a/app/legacy.py
+++ /dev/null
@@ -1,2 +0,0 @@
-import os
-os.system("rm -rf /tmp/cache")
"""

DIFF_SIN_REGLAS = """--- a/lib/deploy.rb
+++ b/lib/deploy.rb
@@ -1,1 +1,2 @@
 task :deploy
+  system("ssh prod 'bash -s'")
"""

DIFF_ARCHIVO_INEXISTENTE = """--- a/app/no_existe.py
+++ b/app/no_existe.py
@@ -1,1 +1,2 @@
 x = 1
+import os
"""

DIFF_SIN_ARCHIVOS = "comentario suelto, sin encabezados de diff\n"

# SARIF con camino de datos, como el que da CodeQL (el de Semgrep no trae caminos).
SARIF_CON_CAMINO = {
    "runs": [{
        "tool": {"driver": {"name": "codeql", "rules": [
            {"id": "py/path-injection", "properties": {"tags": ["external/cwe/cwe-022"]}}]}},
        "results": [{
            "ruleId": "py/path-injection",
            "message": {"text": "Ruta construida con datos del request"},
            "level": "error",
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": "./app/routes.py"},
                                                "region": {"startLine": 51}}}],
            "codeFlows": [{"threadFlows": [{"locations": [
                {"location": {"physicalLocation": {"artifactLocation": {"uri": "app/routes.py"},
                                                   "region": {"startLine": 49}}}},
                {"location": {"physicalLocation": {"artifactLocation": {"uri": "app/routes.py"},
                                                   "region": {"startLine": 50}}}},
                {"location": {"physicalLocation": {"artifactLocation": {"uri": "app/routes.py"},
                                                   "region": {"startLine": 51}}}},
            ]}]}],
        }],
    }],
}


@pytest.fixture(scope="module")
def repo(tmp_path_factory) -> Path:
    return make_pr_repo(tmp_path_factory.mktemp("mcp") / "pr")


def revisar(repo, diff, **ctx):
    """Revisión acotada al tier de reglas, con el conjunto **clásico** de reglas.

    Dos cosas explícitas a propósito: `depth="rules"` porque este módulo mide ese tier y no el
    de triaje (que tiene su archivo y necesita modelo), y el conjunto clásico porque estas
    aserciones se escribieron contra esas reglas. El default del producto es "all" y lo cubren
    `test_el_default_son_los_dos_conjuntos_de_reglas` y el que compara los dos conjuntos."""
    return review(ReviewRequest(diff=diff, context={"repo": str(repo), "depth": "rules", **ctx}),
                  config=RulesConfig(rules=RULE_SETS["classic"]))


@pytest.fixture(scope="module")
def revision(repo):
    """La revisión del PR de ejemplo, una sola vez para todo el módulo."""
    return revisar(repo, pr_diff(repo))


# --- Qué encuentra -----------------------------------------------------------------------


@necesita_semgrep
def test_encuentra_las_tres_vulnerabilidades_sembradas(revision):
    hallados = {(f.file, f.line, f.cwe) for f in revision.findings}
    assert ("app/db.py", 18, "CWE-89") in hallados          # SQL armado con string
    assert ("app/routes.py", 36, "CWE-78") in hallados       # os.system con replace de comillas
    assert ("app/routes.py", 51, "CWE-22") in hallados       # open(os.path.join(dir, name))


@necesita_semgrep
def test_tambien_marca_limpios_y_por_eso_el_tier_no_confirma(revision):
    """Los equivalentes corregidos: subprocess.run con lista y realpath + prefijo. Semgrep los
    marca igual. Es la evidencia de por qué este tier no puede decir "explotable"."""
    hallados = {(f.file, f.line) for f in revision.findings}
    assert ("app/routes.py", 44) in hallados
    assert ("app/routes.py", 58) in hallados


@necesita_semgrep
def test_todo_sale_como_incierto_y_del_tier_de_reglas(revision):
    assert revision.findings
    assert {f.verdict for f in revision.findings} == {"uncertain"}
    assert {f.tier for f in revision.findings} == {"rules"}


@necesita_semgrep
def test_el_semaforo_nunca_da_verde_con_hallazgos(revision):
    assert revision.gate.decision == "review"
    assert revision.status == "partial"
    # El pedido trae depth="rules": los tiers profundos no corrieron Y nadie los va a correr.
    # El semáforo no da verde igual (D-012), pero `pending` queda en None, porque `pending`
    # promete que algo viene y acá no viene nada. El motivo va en gate.why (D-031).
    assert revision.pending is None
    assert "no se pidió" in revision.gate.why
    assert revision.tiers["triage"].state == "skipped"
    assert revision.tiers["agent"].state == "skipped"


@necesita_semgrep
def test_el_semaforo_nunca_da_verde_tampoco_sin_hallazgos(repo):
    """Un cambio inocuo no habilita verde: el análisis profundo sigue sin correr."""
    r = revisar(repo, DIFF_INOCUO, scope="lines")
    assert r.findings == []
    assert r.gate.decision == "review"
    assert "profundo" in r.gate.why


@necesita_semgrep
def test_lo_que_queda_fuera_del_alcance_se_cuenta_en_las_notas(repo):
    r = revisar(repo, DIFF_INOCUO, scope="lines")
    assert any("fuera del alcance" in n for n in r.notes)


@necesita_semgrep
def test_el_id_es_el_mismo_entre_corridas(repo):
    """El id es el hash semántico de la fase 4: sin él, la supresión no serviría."""
    a = revisar(repo, pr_diff(repo))
    b = revisar(repo, pr_diff(repo))
    assert [f.id for f in a.findings] == [f.id for f in b.findings]
    assert a.review_id != b.review_id       # el id de la revisión sí cambia


@necesita_semgrep
def test_un_hallazgo_suprimido_sale_de_findings(repo, revision):
    objetivo = revision.findings[0]
    (repo / ".secreview-ignore").write_text(
        f"{objetivo.id}  revisado a mano, no es explotable\n", encoding="utf-8")
    try:
        r = revisar(repo, pr_diff(repo), include_discarded=True)
        assert objetivo.id not in {f.id for f in r.findings}
        suprimido = next(f for f in r.discarded if f.id == objetivo.id)
        assert suprimido.verdict == "not_exploitable"
        assert "revisado a mano" in suprimido.motive
        oculto = revisar(repo, pr_diff(repo))
        assert oculto.discarded == []       # por default no se muestran
    finally:
        (repo / ".secreview-ignore").unlink()


@necesita_semgrep
def test_una_marca_en_el_codigo_silencia_y_la_respuesta_lo_dice(repo, revision):
    """Paso 8: silenciar sin salir del archivo, y sin que nada se vaya en silencio.

    Criterio y números de antes: `results/mcp/criterio_silenciar.md`.
    """
    objetivo = revision.findings[0]
    archivo = repo / objetivo.file
    original = archivo.read_text()
    lineas = original.splitlines()
    lineas[objetivo.line - 1] += "  # secreview: ignore — revisado a mano, no es explotable"
    archivo.write_text("\n".join(lineas) + "\n")
    try:
        r = revisar(repo, pr_diff(repo), include_discarded=True)
        silenciado = next(f for f in r.discarded if f.id == objetivo.id)
        assert silenciado.id == objetivo.id, "la marca no puede cambiar el id estable"
        assert silenciado.verdict == "not_exploitable"
        assert "revisado a mano" in silenciado.motive
        assert objetivo.id not in {f.id for f in r.findings}
        assert any("marca `secreview: ignore`" in n for n in r.notes), r.notes
    finally:
        archivo.write_text(original)


@necesita_semgrep
def test_la_guia_de_arreglo_sale_de_los_especialistas(revision):
    shell = next(f for f in revision.findings if f.cwe == "CWE-78")
    assert shell.fix.kind == "guidance_only"
    assert "shlex.quote" in shell.fix.guidance
    assert shell.fix.patch is None           # las plantillas llegan en el paso 7
    assert all(f.fix.guidance for f in revision.findings)


@necesita_semgrep
def test_los_dos_motores_de_semgrep_dan_lo_mismo(repo):
    """Si esto falla, el motor rápido dejó de ser equivalente y hay que volver al legacy."""
    diff = pr_diff(repo)
    def clave(cfg):
        return {(f.id, f.file, f.line, f.cwe, f.severity, f.rule_id)
                for f in run_rules_tier(repo, diff, cfg).findings}
    assert clave(RulesConfig(fast=True)) == clave(RulesConfig(fast=False))


# --- Degradación -------------------------------------------------------------------------


def test_un_diff_que_no_declara_archivos_no_rompe(repo):
    r = revisar(repo, DIFF_SIN_ARCHIVOS)
    assert r.tiers["rules"].state == "skipped"
    assert r.findings == []
    assert r.gate.decision == "review"
    assert any("ningún archivo" in n for n in r.notes)


def test_un_archivo_borrado_no_se_escanea(repo):
    r = revisar(repo, DIFF_BORRADO)
    assert r.tiers["rules"].state == "skipped"
    assert any("borrado" in n for n in r.notes)


def test_un_lenguaje_sin_reglas_se_saltea_y_se_dice(repo):
    r = revisar(repo, DIFF_SIN_REGLAS)
    assert r.tiers["rules"].state == "skipped"
    assert any(".rb" in n for n in r.notes)


def test_un_archivo_del_diff_que_no_esta_en_disco_se_dice(repo):
    r = revisar(repo, DIFF_ARCHIVO_INEXISTENTE)
    assert r.tiers["rules"].state == "skipped"
    assert any("no están en disco" in n for n in r.notes)


def test_semgrep_caido_devuelve_respuesta_degradada(repo, monkeypatch):
    """Sin semgrep la respuesta tiene que seguir sirviendo, y decir que no se pudo revisar."""
    monkeypatch.setattr("triage.semgrep.shutil.which", lambda _: None)
    r = revisar(repo, pr_diff(repo))
    assert r.tiers["rules"].state == "error"
    assert "semgrep" in r.tiers["rules"].note
    assert r.findings == []
    assert r.gate.decision == "review"
    assert any("no se pudo revisar" in n for n in r.notes)


@necesita_semgrep
def test_semgrep_colgado_devuelve_respuesta_degradada(repo):
    out = run_rules_tier(repo, pr_diff(repo), RulesConfig(semgrep_timeout=0.001))
    assert out.report.state == "error"
    assert "superó" in out.report.note
    assert out.findings == []


# --- Qué se escanea ---------------------------------------------------------------------


def test_changed_targets_descarta_borrados_binarios_y_sin_reglas():
    diff = parse_unified_diff(DIFF_INOCUO + DIFF_BORRADO + DIFF_SIN_REGLAS)
    targets, notas = changed_targets(diff)
    assert targets == ["app/routes.py"]
    assert any("borrado" in n for n in notas)
    assert any(".rb" in n for n in notas)


def test_las_extensiones_cubren_todos_los_lenguajes_de_las_reglas():
    """Si se agrega un lenguaje a las reglas de Semgrep y no entra en RULE_LANGUAGES, el tier
    lo saltea en silencio. Este test lo evita."""
    import yaml
    from triage.semgrep import RULES_DIR

    declarados = set()
    for f in sorted(RULES_DIR.glob("*.yaml")):
        for regla in (yaml.safe_load(f.read_text(encoding="utf-8")) or {}).get("rules") or []:
            declarados.update(regla.get("languages") or [])
    faltan = declarados - set(RULE_LANGUAGES)
    assert not faltan, f"lenguajes de reglas sin extensiones en RULE_LANGUAGES: {sorted(faltan)}"
    assert ".py" in SUPPORTED_EXTS and ".rb" not in SUPPORTED_EXTS


# --- Traducción al contrato -------------------------------------------------------------


def test_la_cadena_se_arma_cuando_el_sarif_la_trae(repo):
    """El SARIF de Semgrep no trae caminos, pero el de CodeQL sí y el armado tiene que andar."""
    chains = _chains_by_location(SARIF_CON_CAMINO)
    assert ("app/routes.py", 51) in chains          # la ruta se normaliza: ./app -> app
    pasos = _chain_steps(repo, chains[("app/routes.py", 51)])
    assert [p.role for p in pasos] == ["source", "hop", "sink"]
    assert [p.line for p in pasos] == [49, 50, 51]
    assert all(p.expr for p in pasos)               # la expresión se lee del archivo real
    assert "os.path.join" in pasos[-1].expr


def test_sin_camino_la_cadena_queda_vacia_y_no_se_inventa(repo):
    assert _chains_by_location({"runs": []}) == {}
    assert _chain_steps(repo, []) == []


@pytest.mark.parametrize("entrada,esperado", [
    ("low", "low"), ("medium", "medium"), ("high", "high"),
    ("critical", "medium"), ("", "medium"), ("ERROR", "medium"),
])
def test_una_severidad_fuera_del_contrato_queda_en_medium(entrada, esperado):
    assert _severity(entrada) == esperado


@pytest.mark.parametrize("entrada,esperado", [
    ("Semgrep py-shell-command: Comando ejecutado por un shell.", "Comando ejecutado por un shell"),
    ("Semgrep r: Ruta del request. Camino: a.py:1 → b.py:2", "Ruta del request"),
    ("sin prefijo ni punto", "sin prefijo ni punto"),
    ("", "Patrón sospechoso"),
])
def test_el_titulo_saca_el_prefijo_del_analizador_y_el_camino(entrada, esperado):
    assert _title(entrada) == esperado


def test_un_titulo_largo_se_recorta_al_tope_del_contrato():
    from mcp_server.contract import MAX_TITLE
    assert len(_title("Semgrep r: " + "x" * 500)) == MAX_TITLE


def test_el_default_son_los_dos_conjuntos_de_reglas():
    """El default del producto es correr las reglas de la fase 4 **y** las de llm_audit.

    Lo decidió el benchmark del paso 5, no una intuición. Sobre `corpus/real_llm/cases/dev`
    (53 pares de advisories reales) el recall pasa de 43,4 % a 79,2 % al sumar el segundo
    conjunto; sobre el corpus propio de llm_audit, de 30,8 % a 100 %. El precio es ruido
    (FP en corregidos de 36 % a 83 % en dev), y bajar ruido es exactamente lo que hace el
    tier de triaje. Es la misma apuesta de la fase 4: candidatos con recall alto y precisión
    baja a propósito. Ver D-021.
    """
    from mcp_server.engine import LLM_RULES_DIR, RULE_SETS
    from triage.semgrep import RULES_DIR

    assert RulesConfig().rules == RULE_SETS["all"] == (RULES_DIR, LLM_RULES_DIR)
    assert RULE_SETS["classic"] == (RULES_DIR,)


def test_las_reglas_de_llm_audit_existen_donde_el_tier_las_busca():
    """Si alguien mueve llm_audit/rules/, el tier perdería la mitad de su recall en silencio."""
    from mcp_server.engine import LLM_RULES_DIR

    assert LLM_RULES_DIR.is_dir()
    assert sorted(p.name for p in LLM_RULES_DIR.glob("*.yaml")) == [
        "javascript.yaml", "javascript_classic.yaml", "python.yaml", "python_classic.yaml"]


@necesita_semgrep
def test_el_segundo_conjunto_suma_hallazgos_reales_y_tambien_ruido(repo):
    """Qué cambia el default sobre el PR de ejemplo.

    Suma inyección de código en la 44, que el conjunto clásico no ve.

    **Antes también sumaba dos SSRF (21 y 28), y eran ruido.** Las dos líneas son
    `request.args.get("q", "")`: un `dict.get(clave, default)` sobre los argumentos de Flask, que
    no es un request a ninguna URL —es una **fuente** de entrada, no un sumidero—. El sumidero de
    la regla era `$CLIENT.get($U, ...)`, que matchea cualquier método llamado `get`. Angostado en
    **D-055**, y estas dos líneas son la demostración más limpia de que el defecto era real: el
    docstring de este test ya decía que eran ruido.

    Así que ahora el conjunto grande suma **sólo** el hallazgo real. Si alguien vuelve a ver un
    `CWE-918` acá, la regla se volvió a ensanchar.

    También se ve la dedupe trabajando: el hallazgo de ruta de la 58 se fusiona con el de la 61
    (misma familia, ±3 líneas) y queda el de mayor confianza. Por eso un test que fije números
    de línea exactos tiene que decir con qué conjunto de reglas corre.
    """
    diff = pr_diff(repo)
    def hallar(nombre):
        r = review(ReviewRequest(diff=diff, context={"repo": str(repo), "depth": "rules"}),
                   config=RulesConfig(rules=RULE_SETS[nombre]))
        return {(f.file, f.line, f.cwe) for f in r.findings}

    clasico, todo = hallar("classic"), hallar("all")
    assert len(todo) > len(clasico)
    # Las tres sembradas siguen apareciendo con el default (la ruta, fusionada, en la 61).
    assert ("app/db.py", 18, "CWE-89") in todo
    assert ("app/routes.py", 36, "CWE-78") in todo
    assert any(f == "app/routes.py" and ln in (51, 58, 61) and cwe == "CWE-22"
               for f, ln, cwe in todo)
    # Y aparece una clase que el conjunto clásico no cubre: la inyección de código de la 44.
    assert ("app/routes.py", 44, "CWE-94") in todo
    assert not any(cwe == "CWE-94" for _, _, cwe in clasico)
    # Lo que YA NO aparece: los dos SSRF de `request.args.get("q", "")`, que eran ruido (D-055).
    assert not any(cwe == "CWE-918" for _, _, cwe in todo), (
        "volvió el falso positivo de SSRF sobre dict.get: la regla se ensanchó otra vez")
