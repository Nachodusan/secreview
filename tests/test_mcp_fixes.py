"""Parches sugeridos: lo único de la fase 5 que el motor no sabía hacer.

Dos tests valen más que el resto:

- `test_el_parche_saca_el_hallazgo`: aplica el parche y vuelve a correr la regla. Es lo que
  separa "un parche que aplica" de "un parche que sirve".
- `test_cada_plantilla_apunta_a_un_cwe_que_alguna_regla_emite`: si una plantilla apunta a un CWE
  que ninguna regla reporta, nunca va a dispararse y es código muerto que parece cobertura.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).parent))

from mcp_server.contract import ReviewRequest  # noqa: E402
from mcp_server.engine import RULE_SETS, RulesConfig, review  # noqa: E402
from mcp_server.fixes import (  # noqa: E402
    FIXES_DIR,
    applies_clean,
    load_templates,
    match_template,
    removes_finding,
    suggest,
    unified_patch,
)
from triage.semgrep import RULES_DIR  # noqa: E402

CARGA_PY = '''import yaml
import torch


def cargar_config(ruta):
    with open(ruta) as fh:
        return yaml.load(fh)


def cargar_modelo(ruta):
    return torch.load(ruta, map_location="cpu")
'''


@pytest.fixture
def repo(tmp_path) -> Path:
    d = tmp_path / "app"
    d.mkdir()
    (d / "carga.py").write_text(CARGA_PY, encoding="utf-8")
    subprocess.run(["git", "init", "-q"], cwd=d, check=True)
    subprocess.run(["git", "add", "-A"], cwd=d, check=True)
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "base"],
                   cwd=d, check=True)
    return d


# --- Las plantillas ---------------------------------------------------------------------


def test_todas_las_plantillas_validan_y_sus_regex_compilan():
    plantillas = load_templates()
    assert plantillas, "no se cargó ninguna plantilla"
    assert len({t.id for t in plantillas}) == len(plantillas), "hay ids repetidos"
    for t in plantillas:
        re.compile(t.find)
        if t.skip_if:
            re.compile(t.skip_if)
        assert t.why.strip() and t.cwe and t.languages


def test_cada_plantilla_apunta_a_un_cwe_que_alguna_regla_emite():
    """Una plantilla para un CWE que nadie reporta no se dispara nunca: parece cobertura y no es."""
    emitidos = set()
    for d in (RULES_DIR, Path(__file__).resolve().parent.parent / "llm_audit" / "rules"):
        for f in d.glob("*.yaml"):
            for r in (yaml.safe_load(f.read_text(encoding="utf-8")) or {}).get("rules") or []:
                cwes = (r.get("metadata") or {}).get("cwe") or []
                emitidos.update(str(c).split(":")[0].strip()
                                for c in ([cwes] if isinstance(cwes, str) else cwes))
    for t in load_templates():
        assert set(t.cwe) & emitidos, f"la plantilla {t.id} apunta a {t.cwe}, que nadie emite"


@pytest.mark.parametrize("cwe,rel,linea,esperado", [
    ("CWE-502", "a.py", "    cfg = yaml.load(fh)", "    cfg = yaml.safe_load(fh)"),
    ("CWE-502", "a.py", "cfg = yaml.load(fh, Loader=yaml.FullLoader)", "cfg = yaml.safe_load(fh)"),
    ("CWE-502", "a.py", "m = torch.load(p)", "m = torch.load(p, weights_only=True)"),
    ("CWE-502", "a.py", "a = np.load(f, allow_pickle=True)", "a = np.load(f, allow_pickle=False)"),
    ("CWE-494", "a.py", "m = AutoModel.from_pretrained(n, trust_remote_code=True)",
     "m = AutoModel.from_pretrained(n, trust_remote_code=False)"),
    ("CWE-79", "a.js", "  el.innerHTML = u + '!'", "  el.textContent = u + '!'"),
    ("CWE-79", "a.ts", "node.innerHTML = x", "node.textContent = x"),
    ("CWE-1022", "i.html", '<a href="/x" target="_blank">ir</a>',
     '<a href="/x" target="_blank" rel="noopener noreferrer">ir</a>'),
    ("CWE-327", "A.java", 'MessageDigest.getInstance("MD5")',
     'MessageDigest.getInstance("SHA-256")'),
])
def test_cada_plantilla_reescribe_lo_que_promete(cwe, rel, linea, esperado):
    hallada = match_template(cwe, rel, linea)
    assert hallada is not None, f"ninguna plantilla matcheó {linea!r}"
    assert hallada[1] == esperado


@pytest.mark.parametrize("cwe,rel,linea,motivo", [
    ("CWE-502", "a.py", "m = torch.load(p, weights_only=True)", "ya está arreglado"),
    ("CWE-502", "a.py", "cfg = yaml.safe_load(fh)", "ya usa safe_load"),
    ("CWE-502", "a.py", "cfg = yaml.load(fh, Loader=yaml.SafeLoader)", "el Loader ya es seguro"),
    ("CWE-89", "a.py", 'cur.execute("select " + x)', "parametrizar no es mecánico"),
    ("CWE-78", "a.py", 'os.system("tar " + x)', "armar la lista de argumentos no es mecánico"),
    ("CWE-22", "a.py", "open(os.path.join(BASE, name))", "elegir el sanitizador no es mecánico"),
    ("CWE-1022", "i.html", '<a target="_blank" rel="noopener">ir</a>', "ya tiene rel"),
    ("CWE-502", "a.rb", "YAML.load(f)", "no hay plantillas de ruby"),
    ("CWE-79", "a.py", "el.innerHTML = x", "la plantilla es de js/ts, no de python"),
])
def test_donde_no_hay_arreglo_mecanico_no_se_inventa_uno(cwe, rel, linea, motivo):
    assert match_template(cwe, rel, linea) is None, motivo


# --- El parche ---------------------------------------------------------------------------


def test_el_parche_tiene_formato_de_diff_unificado():
    lineas = [f"l{i}" for i in range(1, 11)]
    p = unified_patch("a/b.py", lineas, 5, "NUEVA")
    assert p.startswith("--- a/a/b.py\n+++ b/a/b.py\n@@ -2,7 +2,7 @@\n")
    assert "-l5\n+NUEVA\n" in p
    # Solo el cuerpo del hunk: las dos primeras líneas son el encabezado (--- / +++).
    cuerpo = p.splitlines()[3:]
    assert sum(1 for l in cuerpo if l.startswith("+")) == 1
    assert sum(1 for l in cuerpo if l.startswith("-")) == 1
    assert sum(1 for l in cuerpo if l.startswith(" ")) == 6   # 3 de contexto a cada lado
    assert p.endswith("\n")


def test_el_parche_marca_cuando_el_archivo_no_termina_en_salto():
    p = unified_patch("a.py", ["x = 1", "y = 2"], 2, "y = 3", ends_nl=False)
    assert "\\ No newline at end of file" in p


def test_un_parche_cerca_del_borde_no_se_pasa_del_archivo():
    p = unified_patch("a.py", ["uno", "dos"], 1, "UNO")
    assert "@@ -1,2 +1,2 @@" in p


def test_el_parche_aplica_con_git_apply_de_verdad(repo):
    fix = suggest("CWE-502", repo=repo, rel="carga.py", line=7, guidance="g",
                  rules=(RULES_DIR,), rule_id="py-insecure-deserialization", verify=False)
    assert fix.kind == "template" and fix.patch
    r = subprocess.run(["git", "apply", "--check", "-"], cwd=repo, input=fix.patch,
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert fix.applies_clean is True


def test_si_la_linea_cambio_el_parche_ya_no_aplica(repo):
    fix = suggest("CWE-502", repo=repo, rel="carga.py", line=7, guidance="g", verify=False)
    (repo / "carga.py").write_text(CARGA_PY.replace("yaml.load(fh)", "yaml.load(fh)  # tocado"),
                                   encoding="utf-8")
    assert applies_clean(repo, fix.patch or "") is False


def test_sin_git_el_chequeo_cae_a_comparar_la_linea(tmp_path):
    """Un repo que no es git igual tiene que poder decir si el parche aplica."""
    d = tmp_path / "suelto"
    d.mkdir()
    (d / "carga.py").write_text(CARGA_PY, encoding="utf-8")
    fix = suggest("CWE-502", repo=d, rel="carga.py", line=7, guidance="g", verify=False)
    assert fix.kind == "template" and fix.applies_clean is True


# --- La verificación que importa ---------------------------------------------------------


@pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep no está instalado")
def test_el_parche_saca_el_hallazgo(repo):
    """Se aplica el parche en una copia y se vuelve a correr la regla. Si sigue disparando, el
    parche no sirve, aunque aplique."""
    lineas = CARGA_PY.splitlines()
    assert removes_finding(repo, "carga.py", lineas, 7, "        return yaml.safe_load(fh)",
                           rules=(RULES_DIR,), rule_id="py-insecure-deserialization") is True


@pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep no está instalado")
def test_si_la_regla_sigue_disparando_lo_dice(repo, tmp_path):
    """Con una regla que matchea igual después del cambio, la respuesta tiene que ser False."""
    reglas = tmp_path / "reglas_tercas"
    reglas.mkdir()
    (reglas / "terca.yaml").write_text(yaml.safe_dump({"rules": [{
        "id": "regla-terca", "languages": ["python"], "severity": "WARNING",
        "message": "menciona yaml", "pattern-regex": "yaml\\.",
        "metadata": {"cwe": ["CWE-502"]}}]}), encoding="utf-8")
    lineas = CARGA_PY.splitlines()
    assert removes_finding(repo, "carga.py", lineas, 7, "        return yaml.safe_load(fh)",
                           rules=(reglas,), rule_id="regla-terca") is False


def test_sin_rule_id_no_se_afirma_que_arregla(repo):
    lineas = CARGA_PY.splitlines()
    assert removes_finding(repo, "carga.py", lineas, 7, "x", rules=(RULES_DIR,), rule_id=None) is None
    assert removes_finding(repo, "carga.py", lineas, 7, "x", rules=(RULES_DIR,),
                           rule_id="regla-que-no-existe") is None


# --- Lo que ve el agente que llama -------------------------------------------------------


def test_sin_plantilla_queda_la_indicacion_de_los_especialistas(repo):
    fix = suggest("CWE-89", repo=repo, rel="carga.py", line=7,
                  guidance="Structural separation: parameterized query with placeholders.",
                  verify=False)
    assert fix.kind == "guidance_only"
    assert fix.patch is None and fix.removes_finding is None
    assert "parameterized" in fix.guidance


def test_un_archivo_que_no_existe_no_tumba_nada(repo):
    fix = suggest("CWE-502", repo=repo, rel="no_existe.py", line=7, guidance="g", verify=False)
    assert fix.kind == "guidance_only" and fix.patch is None


def test_una_linea_fuera_del_archivo_no_tumba_nada(repo):
    fix = suggest("CWE-502", repo=repo, rel="carga.py", line=9999, guidance="g", verify=False)
    assert fix.kind == "guidance_only"


def test_las_plantillas_que_cambian_el_comportamiento_lo_avisan(repo):
    fix = suggest("CWE-494", repo=repo, rel="carga.py", line=7, guidance="g", verify=False,
                  directory=FIXES_DIR)
    # La línea 7 es yaml.load, así que CWE-494 no matchea; se prueba el aviso directo:
    plantilla, _ = match_template("CWE-79", "a.js", "el.innerHTML = x")
    assert plantilla.changes_behavior is True
    fix2 = suggest("CWE-79", repo=repo, rel="carga.py", line=1, guidance="g", verify=False)
    assert fix2.kind == "guidance_only"      # carga.py:1 es un import, no hay innerHTML


# --- Integrado en el engine --------------------------------------------------------------


@pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep no está instalado")
def test_el_engine_devuelve_parches_verificados(repo):
    from agent.whole import synthetic_diff

    r = review(ReviewRequest(diff=synthetic_diff(repo, ["carga.py"]),
                             context={"repo": str(repo), "depth": "rules", "scope": "files"}),
               config=RulesConfig(rules=RULE_SETS["classic"]))
    assert r.findings
    con_plantilla = [f for f in r.findings if f.fix.kind == "template"]
    assert con_plantilla, "ningún hallazgo de yaml.load/torch.load recibió plantilla"
    for f in con_plantilla:
        assert f.fix.patch and f.fix.applies_clean is True
        assert f.fix.removes_finding is True, f"el parche de {f.cwe} no saca el hallazgo"


@pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep no está instalado")
def test_se_puede_apagar_la_verificacion(repo):
    from agent.whole import synthetic_diff

    r = review(ReviewRequest(diff=synthetic_diff(repo, ["carga.py"]),
                             context={"repo": str(repo), "depth": "rules", "scope": "files"}),
               config=RulesConfig(rules=RULE_SETS["classic"], verify_fixes=False))
    con_plantilla = [f for f in r.findings if f.fix.kind == "template"]
    assert con_plantilla
    assert all(f.fix.removes_finding is None for f in con_plantilla)
    assert all(f.fix.applies_clean is True for f in con_plantilla)   # esto sí se sigue chequeando
