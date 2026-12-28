"""Con el motor rápido y una lista de archivos, Semgrep revisa una copia y no el repositorio.

Lo que se rompió: la respuesta rápida tardaba 44 s sobre un repositorio con más de un millón de
archivos en carpetas ignoradas por git, y 0,45 s sobre uno chico, con el mismo diff de un
archivo. Para decidir qué revisar, el motor rápido recorre todo lo que hay bajo la raíz del
proyecto aunque se le pase un archivo a mano; pasaba el timeout de 20 s y el tier caía al legacy.
Ninguna opción de Semgrep lo evita: lo único que lo evita es que la raíz sea chica (D-192,
`results/latencia_arbol/`).

Acá no se mide tiempo, que en una suite es ruido: se fija **qué raíz ve Semgrep**. Si la raíz es
una carpeta que contiene sólo los archivos de la lista, el recorrido no puede depender del
tamaño del proyecto. Y se fija lo otro que importa: que la copia no cambie ningún hallazgo.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

import triage.semgrep as sg
from mcp_server.engine import RulesConfig, run_rules_tier

CON_AGUJERO = "import os\n\n\ndef leer(nombre):\n    return open(os.path.join('/datos', nombre)).read()\n"
CON_SHELL = "import os\n\n\ndef listar(carpeta):\n    os.system('ls ' + carpeta)\n"


def _proyecto(tmp_path: Path) -> Path:
    """Dos archivos de código en dos carpetas, y al lado lo que tiene cualquier proyecto."""
    repo = tmp_path / "proyecto"
    for rel, texto in {"app/v.py": CON_AGUJERO, "lib/u.py": CON_SHELL,
                       "node_modules/paquete/indice.py": CON_SHELL,
                       "tests/test_algo.py": CON_AGUJERO, "ignorado.py": CON_SHELL,
                       ".semgrepignore": "ignorado.py\n"}.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(texto, encoding="utf-8")
    return repo


class Espia:
    """Reemplaza a `subprocess.run`: anota con qué se llamó a Semgrep y qué había en su raíz."""

    def __init__(self):
        self.llamadas: list[dict] = []

    def __call__(self, cmd, cwd=None, **_):
        raiz = Path(next(a.split("=", 1)[1] for a in cmd if a.startswith("--project-root=")))
        self.llamadas.append({
            "cmd": list(cmd), "cwd": Path(cwd), "raiz": raiz,
            "en_la_raiz": sorted(str(p.relative_to(raiz)) for p in raiz.rglob("*") if p.is_file()),
            "contenido": {str(p.relative_to(raiz)): p.read_text(encoding="utf-8")
                          for p in raiz.rglob("*.py")},
        })
        return subprocess.CompletedProcess(cmd, 0, stdout='{"runs": []}', stderr="")


@pytest.fixture
def espia(monkeypatch) -> Espia:
    e = Espia()
    monkeypatch.setattr(sg.subprocess, "run", e)
    monkeypatch.setattr(sg.shutil, "which", lambda _: "/bin/semgrep-de-mentira")
    monkeypatch.delenv(sg.ENV_EN_SITIO, raising=False)
    return e


def test_con_una_lista_de_archivos_semgrep_ve_una_raiz_que_solo_tiene_esos_archivos(tmp_path, espia):
    """El test del bug. La raíz no es el repositorio, y adentro no hay nada más que la lista:
    ni `node_modules/`, ni los tests, ni nada que haga crecer el recorrido."""
    repo = _proyecto(tmp_path)
    sg.run_semgrep(repo, paths=["app/v.py", "lib/u.py"], fast=True)
    (llamada,) = espia.llamadas
    assert llamada["raiz"] != repo.resolve()
    assert llamada["cwd"].resolve() == llamada["raiz"], "la raíz y el directorio de trabajo van juntos"
    assert llamada["en_la_raiz"] == ["app/v.py", "lib/u.py"]
    assert llamada["contenido"] == {"app/v.py": CON_AGUJERO, "lib/u.py": CON_SHELL}
    # Las rutas que recibe Semgrep son las mismas, relativas: así el SARIF nombra los archivos
    # igual que antes y las reglas que filtran por ruta ven la misma ruta.
    assert llamada["cmd"][-2:] == ["app/v.py", "lib/u.py"]
    assert not llamada["raiz"].exists(), "la copia se borra al terminar"


def test_la_variable_vuelve_a_la_llamada_de_siempre_argumento_por_argumento(tmp_path, espia, monkeypatch):
    """La salida de emergencia, y lo que el medidor usa como «antes»: tiene que ser exactamente
    el comando anterior, o la comparación entre los dos modos no compara nada."""
    repo = _proyecto(tmp_path)
    monkeypatch.setenv(sg.ENV_EN_SITIO, "1")
    sg.run_semgrep(repo, paths=["app/v.py"], fast=True)
    (llamada,) = espia.llamadas
    assert llamada["cwd"] == repo
    assert llamada["cmd"] == [
        "/bin/semgrep-de-mentira", "scan", "--experimental", f"--project-root={repo.resolve()}",
        "--config", str(sg.RULES_DIR.resolve()), "--sarif", "--metrics=off",
        "--disable-version-check", "--no-git-ignore", "app/v.py"]


@pytest.mark.parametrize("valor", ["0", "off", "", "no"])
def test_la_variable_apagada_no_apaga_la_copia(tmp_path, espia, monkeypatch, valor):
    repo = _proyecto(tmp_path)
    monkeypatch.setenv(sg.ENV_EN_SITIO, valor)
    sg.run_semgrep(repo, paths=["app/v.py"], fast=True)
    assert espia.llamadas[0]["raiz"] != repo.resolve()


def test_sin_lista_de_archivos_se_revisa_el_arbol_entero_en_su_lugar(tmp_path, espia):
    """Las corridas que revisan todo a propósito (fase 4, los tests de reglas) no cambian."""
    repo = _proyecto(tmp_path)
    sg.run_semgrep(repo, fast=True)
    assert espia.llamadas[0]["raiz"] == repo.resolve() and espia.llamadas[0]["cmd"][-1] == "."


def test_el_motor_legacy_no_usa_la_copia(tmp_path, monkeypatch):
    """El legacy no recorre la raíz (1,8 s contra 24,5 s en la exploración) y sus corridas ya
    medidas tienen que seguir ejecutando el mismo comando."""
    repo = _proyecto(tmp_path)
    visto: list = []
    monkeypatch.setattr(sg.shutil, "which", lambda _: "/bin/semgrep-de-mentira")
    monkeypatch.setattr(sg.subprocess, "run", lambda cmd, cwd=None, **_: (
        visto.append((list(cmd), cwd)), subprocess.CompletedProcess(cmd, 0, '{"runs": []}', ""))[1])
    sg.run_semgrep(repo, paths=["app/v.py"], fast=False)
    cmd, cwd = visto[0]
    assert cwd == repo and "--experimental" not in cmd and "--quiet" in cmd


def _afuera(tmp_path: Path) -> Path:
    afuera = tmp_path / "afuera.py"
    afuera.write_text(CON_SHELL, encoding="utf-8")
    return afuera


@pytest.mark.parametrize("caso", ["una carpeta", "sube con ..", "ruta absoluta", "enlace a un archivo de adentro",
                                  "enlace a un archivo de afuera", "carpeta enlazada hacia afuera"])
def test_ante_cualquier_cosa_rara_se_hace_la_llamada_de_siempre(tmp_path, espia, caso):
    """La copia es para archivos regulares de adentro del repositorio. Lo demás no se copia:
    copiar el destino de un enlace que apunta afuera sería revisar, y mostrar, un archivo que
    el repositorio no contiene."""
    repo = _proyecto(tmp_path)
    afuera = _afuera(tmp_path)
    if caso == "una carpeta":
        ruta = "app"
    elif caso == "sube con ..":
        ruta = "../afuera.py"
    elif caso == "ruta absoluta":
        ruta = str(afuera)
    elif caso == "enlace a un archivo de adentro":
        (repo / "enlace.py").symlink_to("app/v.py")
        ruta = "enlace.py"
    elif caso == "enlace a un archivo de afuera":
        (repo / "enlace.py").symlink_to(afuera)
        ruta = "enlace.py"
    else:
        (tmp_path / "otra").mkdir()
        (tmp_path / "otra" / "x.py").write_text(CON_SHELL, encoding="utf-8")
        (repo / "enlazada").symlink_to(tmp_path / "otra", target_is_directory=True)
        ruta = "enlazada/x.py"
    # Una sola ruta rara alcanza para que toda la llamada sea la de siempre.
    sg.run_semgrep(repo, paths=["app/v.py", ruta], fast=True)
    assert espia.llamadas[0]["raiz"] == repo.resolve()
    assert espia.llamadas[0]["cwd"] == repo


def test_si_no_se_puede_armar_la_copia_se_revisa_igual_en_su_lugar(tmp_path, espia, monkeypatch):
    """Sin espacio o sin permiso para copiar no es motivo para no revisar."""
    repo = _proyecto(tmp_path)

    def sin_espacio(*_a, **_k):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(sg.shutil, "copyfile", sin_espacio)
    sg.run_semgrep(repo, paths=["app/v.py"], fast=True)
    assert [ll["raiz"] for ll in espia.llamadas] == [repo.resolve()]


# --- con Semgrep de verdad: la copia no cambia qué se encuentra ------------------------------

con_semgrep = pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep no está instalado")


def _resultados(sarif: dict) -> list[tuple]:
    return sorted(
        (r.get("ruleId", "").split(".")[-1],
         r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
         r["locations"][0]["physicalLocation"]["region"]["startLine"],
         (r.get("message") or {}).get("text", ""))
        for run in sarif.get("runs") or [] for r in run.get("results") or [])


@con_semgrep
def test_la_copia_encuentra_lo_mismo_que_en_su_lugar_incluido_lo_que_un_filtro_ignoraria(tmp_path, monkeypatch):
    """Con archivos pasados a mano Semgrep no aplica `.semgrepignore` ni sus ignorados por
    default, así que la copia —que no lleva el `.semgrepignore`— tiene que dar lo mismo. Si un
    día Semgrep empieza a filtrar los archivos explícitos, este test es el que avisa."""
    repo = _proyecto(tmp_path)
    todos = ["app/v.py", "lib/u.py", "node_modules/paquete/indice.py", "tests/test_algo.py", "ignorado.py"]
    monkeypatch.delenv(sg.ENV_EN_SITIO, raising=False)
    copia = _resultados(sg.run_semgrep(repo, paths=todos, fast=True))
    monkeypatch.setenv(sg.ENV_EN_SITIO, "1")
    en_sitio = _resultados(sg.run_semgrep(repo, paths=todos, fast=True))
    assert copia == en_sitio
    assert {uri for _, uri, _, _ in copia} == set(todos), "cada archivo de la lista tiene su hallazgo"


@con_semgrep
def test_el_tier_de_reglas_entero_da_lo_mismo_en_los_dos_modos(tmp_path, monkeypatch):
    """Lo que ve quien usa el servidor: ids, líneas, parches y notas, iguales."""
    repo = _proyecto(tmp_path)
    diff = ("diff --git a/app/v.py b/app/v.py\n--- /dev/null\n+++ b/app/v.py\n@@ -0,0 +1,5 @@\n"
            + "".join("+" + ln + "\n" for ln in CON_AGUJERO.splitlines())
            + "diff --git a/lib/u.py b/lib/u.py\n--- /dev/null\n+++ b/lib/u.py\n@@ -0,0 +1,5 @@\n"
            + "".join("+" + ln + "\n" for ln in CON_SHELL.splitlines()))

    def tier() -> tuple:
        res = run_rules_tier(repo, diff, RulesConfig())
        return (res.report.state, [f.model_dump(mode="json") for f in res.findings],
                [f.model_dump(mode="json") for f in res.discarded], list(res.notes))

    monkeypatch.delenv(sg.ENV_EN_SITIO, raising=False)
    copia = tier()
    monkeypatch.setenv(sg.ENV_EN_SITIO, "1")
    en_sitio = tier()
    assert copia == en_sitio
    assert copia[0] != "error" and len(copia[1]) >= 2, "los dos agujeros de libro tienen que estar"
    assert not any("legacy" in nota for nota in copia[3])
