"""El script que comenta en un pull request: el parseo del diff y la idempotencia.

Lo que se cuida acá es lo que duele en un PR de verdad:

  1. **Comentar una línea que no está en el diff tira TODA la review.** La API no rechaza ese
     comentario solo: rechaza la llamada entera. Así que las líneas comentables se calculan
     antes y bien, y acá se fija contra un diff con varios hunks, archivos nuevos y borrados.
  2. **Un PR se vuelve a correr en cada push.** Sin idempotencia, cinco pushes son cinco copias
     de cada comentario. El resumen se edita en su lugar y los de línea no se repiten.
  3. **El comentario tiene que decir que esto no es luz verde.** En CI no hay modelo, así que no
     hay veredicto confirmado, y eso va escrito en el cuerpo.

No se habla con GitHub: `_api` se reemplaza por un doble que registra las llamadas.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

RAIZ = Path(__file__).resolve().parent.parent


def _modulo():
    spec = importlib.util.spec_from_file_location("pr_review", RAIZ / "scripts" / "pr_review.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


pr = _modulo()

DIFF = """\
diff --git a/app/vulnerable.py b/app/vulnerable.py
index 1111111..2222222 100644
--- a/app/vulnerable.py
+++ b/app/vulnerable.py
@@ -1,3 +1,6 @@
 import os

+def leer(nombre):
+    return open(os.path.join("/datos", nombre)).read()
+
 FIN = 1
@@ -20,2 +23,3 @@ def otra():
     pass
+    x = 1

diff --git a/borrado.py b/borrado.py
deleted file mode 100644
index 3333333..0000000
--- a/borrado.py
+++ /dev/null
@@ -1,2 +0,0 @@
-import os
-x = 1
diff --git a/nuevo.py b/nuevo.py
new file mode 100644
index 0000000..4444444
--- /dev/null
+++ b/nuevo.py
@@ -0,0 +1,2 @@
+import os
+y = 2
"""


def test_las_lineas_comentables_son_las_del_lado_nuevo():
    """Con un diff de varios hunks: las líneas agregadas y de contexto del lado nuevo, con su
    numeración del lado nuevo. Si esto se corre un número, la review entera se rechaza."""
    c = pr.lineas_comentables(DIFF)
    assert c["app/vulnerable.py"] == {1, 2, 3, 4, 5, 6, 23, 24, 25}
    assert c["nuevo.py"] == {1, 2}
    # Un archivo borrado no tiene lado nuevo: su entrada no existe o está vacía, nunca con
    # líneas, porque comentar ahí es un error de la API.
    assert not c.get("borrado.py")


def test_un_diff_sin_hunks_no_inventa_lineas():
    assert pr.lineas_comentables("") == {}
    assert pr.lineas_comentables("diff --git a/x.py b/x.py\n") == {}


def test_el_resumen_dice_que_no_es_luz_verde():
    res = {"state": "ok", "notas": [], "hallazgos": []}
    cuerpo = pr.resumen(res, 0, [])
    assert pr.MARCA in cuerpo, "sin la marca el resumen no se puede editar en su lugar"
    assert "sólo con reglas" in cuerpo
    assert "no están confirmados" in cuerpo
    assert "la ausencia tampoco" in cuerpo, "un PR sin hallazgos no es un PR limpio"


def test_el_resumen_declara_cuando_la_revision_no_pudo_correr():
    res = {"state": "error", "notas": ["semgrep: no encuentro semgrep"], "hallazgos": []}
    cuerpo = pr.resumen(res, 0, [])
    assert "no pudo correr entera" in cuerpo
    assert "no encuentro semgrep" in cuerpo


def test_los_hallazgos_fuera_del_diff_van_al_resumen():
    """Semgrep lee los archivos enteros, así que puede encontrar algo en una línea que el PR no
    tocó. Eso no se puede comentar en la línea, y perderlo sería peor: va al resumen."""
    fuera = [{"archivo": "app/viejo.py", "linea": 400, "cwe": "CWE-22",
              "titulo": "ruta sin contener", "regla": "py-path-join-sin-contencion"}]
    cuerpo = pr.resumen({"state": "ok", "notas": [], "hallazgos": fuera}, 0, fuera)
    assert "fuera de las líneas del diff" in cuerpo
    assert "app/viejo.py:400" in cuerpo


def test_el_cuerpo_de_un_comentario_lleva_la_regla_y_la_confianza():
    h = {"cwe": "CWE-22", "titulo": "Ruta sin contener", "severidad": "medium",
         "confianza": 0.3, "regla": "py-path-join-sin-contencion",
         "explicacion": "El valor llega de afuera."}
    cuerpo = pr.cuerpo_del_comentario(h)
    assert "CWE-22" in cuerpo and "py-path-join-sin-contencion" in cuerpo
    assert "0.3" in cuerpo and "sólo reglas" in cuerpo
    assert "El valor llega de afuera." in cuerpo


# --- idempotencia ----------------------------------------------------------------------------

class ApiFalsa:
    """Doble de la API: devuelve lo que se le diga y registra cada llamada."""

    def __init__(self, comentarios_linea=None, comentarios_issue=None):
        self.linea = comentarios_linea or []
        self.issue = comentarios_issue or []
        self.llamadas: list[tuple[str, str, dict | None]] = []

    def __call__(self, metodo, ruta, cuerpo=None):
        self.llamadas.append((metodo, ruta, cuerpo))
        if metodo == "GET" and "/pulls/" in ruta and "comments" in ruta:
            return self.linea
        if metodo == "GET" and "/issues/" in ruta:
            return self.issue
        return {"id": 999}


HALLAZGO = {"archivo": "app/vulnerable.py", "linea": 4, "cwe": "CWE-22",
            "titulo": "Ruta sin contener", "severidad": "medium", "confianza": 0.3,
            "regla": "py-path-join-sin-contencion", "explicacion": ""}
RES = {"state": "ok", "notas": [], "hallazgos": [HALLAZGO]}


def test_la_primera_vez_comenta_la_linea_y_crea_el_resumen(monkeypatch):
    api = ApiFalsa()
    monkeypatch.setattr(pr, "_api", api)
    out = pr.publicar("duenio/repo", 7, RES, {"app/vulnerable.py": {4}}, log=lambda s: None)
    assert out == {"linea_nuevos": 1, "linea_ya": 0, "fuera_del_diff": 0}
    metodos = [(m, r.split("?")[0]) for m, r, _ in api.llamadas]
    assert ("POST", "/repos/duenio/repo/pulls/7/reviews") in metodos
    assert ("POST", "/repos/duenio/repo/issues/7/comments") in metodos


def test_la_segunda_vez_no_repite_el_comentario_de_linea(monkeypatch):
    """El caso que importa: el mismo hallazgo ya comentado no se vuelve a comentar."""
    ya = [{"path": "app/vulnerable.py", "line": 4,
           "body": pr.cuerpo_del_comentario(HALLAZGO)}]
    api = ApiFalsa(comentarios_linea=ya)
    monkeypatch.setattr(pr, "_api", api)
    out = pr.publicar("duenio/repo", 7, RES, {"app/vulnerable.py": {4}}, log=lambda s: None)
    assert out == {"linea_nuevos": 0, "linea_ya": 1, "fuera_del_diff": 0}
    assert not any(m == "POST" and "reviews" in r for m, r, _ in api.llamadas), \
        "volvió a postear una review con un comentario que ya estaba"


def test_el_resumen_se_edita_en_su_lugar(monkeypatch):
    api = ApiFalsa(comentarios_issue=[{"id": 42, "body": f"{pr.MARCA}\nalgo viejo"}])
    monkeypatch.setattr(pr, "_api", api)
    pr.publicar("duenio/repo", 7, RES, {"app/vulnerable.py": {4}}, log=lambda s: None)
    patches = [(r, c) for m, r, c in api.llamadas if m == "PATCH"]
    assert patches, "no editó el resumen anterior: va a apilar uno por push"
    assert patches[0][0] == "/repos/duenio/repo/issues/comments/42"
    assert pr.MARCA in patches[0][1]["body"]
    assert not any(m == "POST" and "issues/7/comments" in r for m, r, _ in api.llamadas)


def test_un_hallazgo_fuera_del_diff_no_se_comenta_en_la_linea(monkeypatch):
    """Si se colara, la API rechaza la review entera y no se publica NADA."""
    api = ApiFalsa()
    monkeypatch.setattr(pr, "_api", api)
    out = pr.publicar("duenio/repo", 7, RES, {"app/vulnerable.py": {99}}, log=lambda s: None)
    assert out["fuera_del_diff"] == 1 and out["linea_nuevos"] == 0
    assert not any("reviews" in r for _, r, _ in api.llamadas)
    cuerpo = [c for m, r, c in api.llamadas if m == "POST" and "issues" in r][0]["body"]
    assert "app/vulnerable.py:4" in cuerpo


# --- la pieza que habla con el motor ----------------------------------------------------------

@pytest.mark.skipif(__import__("shutil").which("semgrep") is None,
                    reason="semgrep no está instalado")
def test_revisar_encuentra_el_agujero_en_un_repo_de_verdad(tmp_path):
    """Punta a punta sin GitHub: un archivo con un traversal, el diff sintético, y el motor."""
    import subprocess
    repo = tmp_path / "proyecto"
    (repo / "app").mkdir(parents=True)
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    (repo / "app" / "v.py").write_text(
        "import os\n\n\ndef leer(nombre):\n"
        "    return open(os.path.join('/datos', nombre)).read()\n", encoding="utf-8")
    diff = ("diff --git a/app/v.py b/app/v.py\n--- /dev/null\n+++ b/app/v.py\n"
            "@@ -0,0 +1,5 @@\n+import os\n+\n+\n+def leer(nombre):\n"
            "+    return open(os.path.join('/datos', nombre)).read()\n")
    res = pr.revisar(repo, diff)
    assert res["state"] != "error", res["notas"]
    assert res["hallazgos"], "no encontró el traversal en un caso de libro"
    assert all(h["archivo"] == "app/v.py" for h in res["hallazgos"])
    assert any("CWE-22" in (h["cwe"] or "") for h in res["hallazgos"])
    # Y lo que de verdad importa para el PR: la línea del hallazgo cae en el diff.
    comentables = pr.lineas_comentables(diff)
    assert any(h["linea"] in comentables["app/v.py"] for h in res["hallazgos"])
