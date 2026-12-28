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


# --- cuando no se puede comentar: un pull request que viene de un fork ------------------------
#
# A un `pull_request` que viene de un fork GitHub le da a los workflows un token de sólo
# lectura. La primera versión se caía ahí con un traceback: una cruz roja en cada aporte de
# afuera, que es justo a quien se quiere invitar. Se vio leyendo el código antes de abrir el
# repositorio, no en una corrida: las dos pruebas en pull requests de verdad habían sido desde
# ramas del mismo repositorio, donde el token sí escribe (D-190).

class ApiSoloLectura(ApiFalsa):
    """Deja leer y rechaza cualquier escritura, como el token que recibe un fork."""

    def __call__(self, metodo, ruta, cuerpo=None):
        if metodo != "GET":
            self.llamadas.append((metodo, ruta, cuerpo))
            raise pr.SinPermisoDeEscritura(
                f"gh api {metodo} {ruta}: gh: Resource not accessible by integration (HTTP 403)")
        return super().__call__(metodo, ruta, cuerpo)


def _evento(tmp_path, cabeza, base="duenio/repo") -> Path:
    """El evento `pull_request` que deja el runner, con lo único que se lee de él."""
    ruta = tmp_path / "evento.json"
    ruta.write_text(json.dumps({"pull_request": {
        "head": {"repo": None if cabeza is None else {"full_name": cabeza}},
        "base": {"repo": {"full_name": base}}}}), encoding="utf-8")
    return ruta


def _correr_main(monkeypatch, tmp_path, *, cabeza, res=RES, extra=()):
    """`main` entero, como corre en un runner, con el motor y la API reemplazados.

    `cabeza` es el repositorio del que viene el pull request; "sin-evento" es una corrida a
    mano, y None es el evento de un fork que ya se borró.
    """
    resumen_de_la_corrida = tmp_path / "resumen.md"
    informe = tmp_path / "informe.json"
    monkeypatch.setattr(pr, "_api", ApiSoloLectura())
    monkeypatch.setattr(pr, "diff_del_pr", lambda repo, base, head: DIFF)
    monkeypatch.setattr(pr, "revisar", lambda repo, diff: json.loads(json.dumps(res)))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(resumen_de_la_corrida))
    if cabeza == "sin-evento":
        monkeypatch.delenv("GITHUB_EVENT_PATH", raising=False)
    else:
        monkeypatch.setenv("GITHUB_EVENT_PATH", str(_evento(tmp_path, cabeza)))
    salida = pr.main(["--repo", str(tmp_path), "--base", "a", "--head", "b", "--pr", "7",
                      "--repo-slug", "duenio/repo", "--publicar", "--salida", str(informe),
                      *extra])
    return salida, resumen_de_la_corrida, informe


def test_el_error_de_permisos_tiene_nombre_propio(monkeypatch):
    """`_api` separa «el token no puede» de cualquier otro fallo. Sólo el primero se perdona, y
    sólo en un fork: un 422 por una línea mal calculada tiene que seguir explotando."""
    class Salida:
        def __init__(self, stderr, stdout=""):
            self.returncode, self.stderr, self.stdout = 1, stderr, stdout

    respuestas = iter([
        Salida("gh: Resource not accessible by integration (HTTP 403)",
               '{"message":"Resource not accessible by integration","status":"403"}'),
        Salida("gh: Validation Failed (HTTP 422)"),
    ])
    monkeypatch.setattr(pr.subprocess, "run", lambda *a, **k: next(respuestas))
    with pytest.raises(pr.SinPermisoDeEscritura):
        pr._api("POST", "/repos/duenio/repo/issues/7/comments", {"body": "x"})
    with pytest.raises(RuntimeError) as otro:
        pr._api("POST", "/repos/duenio/repo/pulls/7/reviews", {"body": "x"})
    assert not isinstance(otro.value, pr.SinPermisoDeEscritura)


def test_un_pull_request_de_un_fork_no_hace_fallar_el_check(monkeypatch, tmp_path, capsys):
    """El caso que motivó esto: no se puede comentar, y eso no es una cruz roja."""
    salida, resumen_md, informe = _correr_main(monkeypatch, tmp_path, cabeza="otra/repo")
    assert salida == 0
    # Los hallazgos no se pierden: van al resumen de la corrida y al log, con el motivo.
    texto = resumen_md.read_text(encoding="utf-8")
    assert "app/vulnerable.py:4" in texto and "py-path-join-sin-contencion" in texto
    assert "fork" in texto and "sólo lectura" in texto
    assert "no están confirmados" in texto, "sigue siendo una revisión sólo con reglas"
    log = capsys.readouterr().out
    assert "::warning" in log and "app/vulnerable.py:4" in log
    # Y el informe lo deja escrito para quien lo lea después.
    pub = json.loads(informe.read_text(encoding="utf-8"))["publicacion"]
    assert pub["publicado"] is False and pub["en_el_resumen"] == 1
    assert "Resource not accessible" in pub["motivo"]


@pytest.mark.parametrize("cabeza", ["duenio/repo", "sin-evento", None])
def test_sin_permiso_y_sin_fork_sigue_siendo_un_fallo(monkeypatch, tmp_path, cabeza):
    """Del mismo repositorio, a mano, o con un evento que no dice de dónde viene: ahí falta
    `pull-requests: write` o algo anda mal, y taparlo con un check verde sería mentir. Se
    perdona un solo caso, y ante la duda no se perdona."""
    with pytest.raises(pr.SinPermisoDeEscritura):
        _correr_main(monkeypatch, tmp_path, cabeza=cabeza)


def test_en_un_fork_fallar_si_alto_sigue_valiendo(monkeypatch, tmp_path):
    """No poder comentar no apaga lo que pidió el dueño del repositorio: con `--fallar-si alto`
    un hallazgo grave sigue poniendo el check en rojo."""
    grave = {**RES, "hallazgos": [{**HALLAZGO, "severidad": "high"}]}
    salida, _, _ = _correr_main(monkeypatch, tmp_path, cabeza="otra/repo", res=grave,
                                extra=("--fallar-si", "alto"))
    assert salida == 1


def test_en_un_fork_sin_hallazgos_igual_queda_dicho(monkeypatch, tmp_path):
    """Sin hallazgos tampoco se pudo dejar el resumen, y eso también se avisa: un resumen vacío
    en la corrida se leería como que la revisión no corrió."""
    limpio = {"state": "ok", "notas": [], "hallazgos": []}
    salida, resumen_md, _ = _correr_main(monkeypatch, tmp_path, cabeza="otra/repo", res=limpio)
    texto = resumen_md.read_text(encoding="utf-8")
    assert salida == 0
    assert "sin hallazgos" in texto and "fork" in texto and "la ausencia tampoco" in texto


# --- la base y la rama son datos, no opciones de git ------------------------------------------
#
# `git diff` recibe `base...head` en un solo argumento. Si la base empieza con `-`, git la lee
# como una opción, y `--output=…` escribe un archivo. La action pasa cada valor en su propio
# argumento y ahí lo frena el parser; esto es para quien llame al script de otra forma (D-193).

@pytest.mark.parametrize("base", ["--output=escrito.txt", "-O", "--no-index"])
def test_una_base_que_empieza_con_guion_no_llega_a_git(monkeypatch, tmp_path, base):
    llamadas = []
    monkeypatch.setattr(pr.subprocess, "run", lambda *a, **k: llamadas.append(a))
    monkeypatch.chdir(tmp_path)
    with pytest.raises(ValueError, match="--base"):
        pr.diff_del_pr(tmp_path, base, "HEAD")
    assert not llamadas, "se llamó a git con una base que es una opción"
    assert not (tmp_path / "escrito.txt").exists()


def test_una_base_pegada_con_igual_tampoco_pasa_por_main(monkeypatch, tmp_path):
    """`--base=--output=x` sí atraviesa el parser, que sólo frena el valor suelto."""
    llamadas = []
    monkeypatch.setattr(pr.subprocess, "run", lambda *a, **k: llamadas.append(a))
    monkeypatch.chdir(tmp_path)
    with pytest.raises(ValueError, match="--base"):
        pr.main(["--repo", str(tmp_path), "--base=--output=escrito.txt"])
    assert not llamadas and not (tmp_path / "escrito.txt").exists()


def test_el_parser_rechaza_un_valor_suelto_que_empieza_con_guion(capsys):
    """La forma en que la action pasa los valores: `--base "$X"`, en dos argumentos."""
    with pytest.raises(SystemExit) as salida:
        pr.main(["--base", "--output=escrito.txt"])
    assert salida.value.code == 2
    assert "--base" in capsys.readouterr().err


@pytest.mark.parametrize("base, head", [("", "HEAD"), ("abc123", "")])
def test_una_ref_vacia_no_se_convierte_en_un_diff_vacio(monkeypatch, tmp_path, base, head):
    """Sin esto, una base vacía era `git diff ...HEAD`, que no da nada: «nada que revisar» y
    salida 0, que en un check se lee como que el cambio está limpio."""
    llamadas = []
    monkeypatch.setattr(pr.subprocess, "run", lambda *a, **k: llamadas.append(a))
    with pytest.raises(ValueError):
        pr.diff_del_pr(tmp_path, base, head)
    assert not llamadas
