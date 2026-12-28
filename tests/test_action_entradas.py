"""La action no deja que un valor que viene de afuera se vuelva parte de un comando.

GitHub reemplaza una expresión `${{ … }}` por su valor **antes** de que exista el shell. Si la
expresión está dentro de un `run:`, el valor pasa a ser texto del script: un nombre de rama como
`x";touch algo;echo "` deja de ser un nombre y pasa a ser tres comandos. La action lo hacía con
cinco de sus entradas (D-193). Con los defaults no había por dónde —son un sha y un número—,
pero `base` y `head` aceptan una ref, y un workflow que les pase el nombre de la rama de un pull
request les está pasando un texto que elige quien lo abrió.

Acá hay tres cosas:

  1. **La regla, leyendo.** Ningún `run:` de `action.yml` ni de los workflows lleva una
     expresión, y toda variable que trae un valor de afuera se usa entre comillas.
  2. **La prueba, ejecutando.** El script del paso que revisa se corre con bash de verdad, con
     un `python` falso que anota lo que recibe y con un valor hostil en cada entrada: tienen
     que llegar enteros, cada uno en su argumento, y no ejecutarse.
  3. **El script entero contra el motor de verdad**, sobre un repositorio con un agujero de
     libro: lo mismo que corre en un runner, menos GitHub.

Y un control, porque un test de seguridad que no puede fallar no prueba nada: el mismo valor
hostil, metido como lo metía la versión anterior, **sí** se ejecuta.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

RAIZ = Path(__file__).resolve().parent.parent
BASH = shutil.which("bash")
necesita_bash = pytest.mark.skipif(BASH is None, reason="hace falta bash para ejecutar el script")

# Lo que haría cada valor si alguien lo ejecutara: crear el archivo que nombra $TESTIGO.
HOSTILES = {
    "SECREVIEW_BASE": 'main";touch "$TESTIGO";echo "',
    "SECREVIEW_HEAD": "$(touch $TESTIGO)`touch $TESTIGO`",
    "SECREVIEW_PR": "7; touch $TESTIGO",
    "SECREVIEW_REPO_SLUG": "duenio/repo' ; touch $TESTIGO ; '",
    "SECREVIEW_FALLAR_SI": 'nunca" && touch "$TESTIGO',
    "SECREVIEW_COMENTAR": 'si" ]; touch "$TESTIGO"; [ "si',
}


def _action() -> dict:
    return yaml.safe_load((RAIZ / "action.yml").read_text(encoding="utf-8"))


def _pasos_con_script() -> list[tuple[str, str, dict]]:
    """(archivo, paso, definición) de cada `run:` que se distribuye con el proyecto."""
    pasos = [("action.yml", p.get("name", "?"), p) for p in _action()["runs"]["steps"] if "run" in p]
    for ruta in sorted((RAIZ / ".github" / "workflows").glob("*.y*ml")):
        doc = yaml.safe_load(ruta.read_text(encoding="utf-8"))
        for trabajo, definicion in (doc.get("jobs") or {}).items():
            for p in definicion.get("steps") or []:
                if "run" in p:
                    pasos.append((ruta.relative_to(RAIZ).as_posix(),
                                  f"{trabajo} / {p.get('name', '?')}", p))
    return pasos


def _paso(nombre: str) -> dict:
    return next(p for p in _action()["runs"]["steps"] if p.get("name") == nombre)


# --- la regla, leyendo ------------------------------------------------------------------------

def test_ningun_run_lleva_una_expresion_de_github():
    pasos = _pasos_con_script()
    # Si la action cambia de forma y deja de tener scripts, este test no puede pasar por vacío.
    assert sum(1 for archivo, _, _ in pasos if archivo == "action.yml") >= 3
    culpables = [f"{archivo} · {nombre}" for archivo, nombre, p in pasos if "${{" in p["run"]]
    assert not culpables, (
        "una expresión dentro de un `run:` se reemplaza antes de que exista el shell, y su "
        f"valor se ejecuta: pasala por `env:` y leela como variable. En: {culpables}")


def test_las_entradas_llegan_al_script_por_env():
    """Las cinco entradas que antes se pegaban en el script, y los dos datos del runner."""
    entorno = _paso("Revisar el diff")["env"]
    assert entorno["SECREVIEW_BASE"] == "${{ inputs.base }}"
    assert entorno["SECREVIEW_HEAD"] == "${{ inputs.head }}"
    assert entorno["SECREVIEW_PR"] == "${{ inputs.pr }}"
    assert entorno["SECREVIEW_COMENTAR"] == "${{ inputs.comentar }}"
    assert entorno["SECREVIEW_FALLAR_SI"] == "${{ inputs.fallar-si }}"
    assert entorno["SECREVIEW_REPO_SLUG"] == "${{ github.repository }}"
    assert entorno["SECREVIEW_ACTION_PATH"] == "${{ github.action_path }}"


def test_toda_variable_con_un_valor_de_afuera_se_usa_entre_comillas():
    """Sin comillas bash parte el valor en palabras y expande comodines: no ejecuta nada, pero
    un `--base "a b"` se vuelve dos argumentos y el segundo lo lee el script como otra cosa."""
    usos = 0
    for archivo, nombre, p in _pasos_con_script():
        guion = p["run"]
        for hallado in re.finditer(r"\$\{?SECREVIEW_[A-Z_]+\}?", guion):
            usos += 1
            assert guion[hallado.start() - 1] == '"', (
                f"{archivo} · {nombre}: {hallado.group(0)} va sin comillas")
    assert usos >= 8, "el script dejó de usar las variables: ¿por dónde entran los valores?"


def test_cada_valor_va_en_su_propio_argumento():
    """`--base "$X"` y no `--base=$X`: separado, un valor que empieza con `-` lo rechaza el
    parser del script; pegado con `=`, pasa y le llega a git como una opción."""
    guion = _paso("Revisar el diff")["run"]
    assert not re.search(r"--[a-z-]+=\"?\$", guion), "un valor pegado a su opción con `=`"


# --- la prueba, ejecutando --------------------------------------------------------------------

def _correr(guion: str, entorno: dict[str, str], tmp_path: Path, *,
            python: str | None = None, cwd: Path | None = None):
    """Ejecuta el script de un paso como lo hace GitHub con `shell: bash`.

    `python` es lo que el script va a encontrar con ese nombre. Por default, uno falso que sólo
    anota los argumentos que recibe, separados por un byte nulo: es el único separador que un
    argumento no puede llevar adentro.
    """
    registro = tmp_path / "llamadas.bin"
    testigo = tmp_path / "testigo"
    (tmp_path / "bin").mkdir()
    falso = tmp_path / "bin" / "python"
    falso.write_text(python or ('#!/bin/sh\nfor a in "$@"; do printf \'%s\\0\' "$a"; done '
                                '>> "$SECREVIEW_PRUEBA_REGISTRO"\n'), encoding="utf-8")
    falso.chmod(0o755)
    archivo = tmp_path / "paso.sh"
    archivo.write_text(guion, encoding="utf-8")
    env = {**os.environ,
           "PATH": os.pathsep.join([str(tmp_path / "bin"), os.environ.get("PATH", "")]),
           "RUNNER_TEMP": str(tmp_path), "GITHUB_OUTPUT": str(tmp_path / "salida.txt"),
           "TESTIGO": str(testigo), "SECREVIEW_PRUEBA_REGISTRO": str(registro), **entorno}
    # Así llama GitHub a un paso `shell: bash`.
    out = subprocess.run([BASH, "--noprofile", "--norc", "-e", "-o", "pipefail", str(archivo)],
                         env=env, cwd=cwd or tmp_path, capture_output=True, text=True, timeout=120)
    recibido = ([a.decode("utf-8") for a in registro.read_bytes().split(b"\0")[:-1]]
                if registro.exists() else [])
    return out, recibido, testigo


@necesita_bash
def test_un_valor_hostil_llega_entero_y_no_se_ejecuta(tmp_path):
    entorno = {**HOSTILES, "SECREVIEW_ACTION_PATH": "/donde/vive/la action"}
    out, recibido, testigo = _correr(_paso("Revisar el diff")["run"], entorno, tmp_path)
    assert out.returncode == 0, out.stderr
    assert not testigo.exists(), "un valor de entrada se ejecutó como parte del script"
    assert recibido == [
        "/donde/vive/la action/scripts/pr_review.py",
        "--repo", ".",
        "--base", HOSTILES["SECREVIEW_BASE"],
        "--head", HOSTILES["SECREVIEW_HEAD"],
        "--pr", HOSTILES["SECREVIEW_PR"],
        "--repo-slug", HOSTILES["SECREVIEW_REPO_SLUG"],
        "--salida", f"{tmp_path}/secreview.json",
        "--fallar-si", HOSTILES["SECREVIEW_FALLAR_SI"],
        # y sin `--publicar`: el valor hostil de `comentar` no es "si", aunque lo contenga
    ]
    assert (tmp_path / "salida.txt").read_text(encoding="utf-8") == f"informe={tmp_path}/secreview.json\n"


@necesita_bash
def test_con_comentar_si_se_pide_publicar_y_con_cualquier_otra_cosa_no(tmp_path):
    comun = {"SECREVIEW_ACTION_PATH": "/a", "SECREVIEW_BASE": "abc123", "SECREVIEW_HEAD": "def456",
             "SECREVIEW_PR": "7", "SECREVIEW_REPO_SLUG": "duenio/repo",
             "SECREVIEW_FALLAR_SI": "nunca"}
    casos = (("si", True), ("no", False), ("", False), ("SI", False), ("si ", False))
    for i, (valor, publica) in enumerate(casos):
        donde = tmp_path / f"caso{i}"      # por número: en macOS «si» y «SI» son la misma carpeta
        donde.mkdir()
        out, recibido, _ = _correr(_paso("Revisar el diff")["run"],
                                   {**comun, "SECREVIEW_COMENTAR": valor}, donde)
        assert out.returncode == 0, out.stderr
        assert (recibido[-1] == "--publicar") is publica, (valor, recibido)
        assert recibido[:5] == ["/a/scripts/pr_review.py", "--repo", ".", "--base", "abc123"]


@necesita_bash
def test_control_la_forma_anterior_si_ejecutaba_el_valor(tmp_path):
    """El control: la línea como estaba antes de D-193, con el reemplazo de texto que hace
    GitHub. Si este test dejara de crear el testigo, el de arriba no estaría probando nada."""
    antes = 'python "/a/scripts/pr_review.py" --base "${{ inputs.base }}"\n'
    guion = antes.replace("${{ inputs.base }}", HOSTILES["SECREVIEW_BASE"])
    out, recibido, testigo = _correr(guion, {}, tmp_path)
    assert out.returncode == 0, out.stderr
    assert testigo.exists(), "el valor hostil ya no sirve de prueba: no ejecuta nada"
    assert recibido == ["/a/scripts/pr_review.py", "--base", "main"]


# --- el script entero, contra el motor de verdad -----------------------------------------------

def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-c", "user.name=prueba", "-c", "user.email=t@example.com",
                           "-c", "commit.gpgsign=false", *args],
                          cwd=repo, check=True, capture_output=True, text=True).stdout.strip()


@necesita_bash
@pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep no está instalado")
def test_el_script_de_la_action_revisa_un_repositorio_de_verdad(tmp_path):
    """Lo que corre en un runner, sin GitHub: dos commits, el script del paso tal cual está en
    `action.yml`, el `pr_review.py` de verdad y el motor de verdad, sin comentar."""
    repo = tmp_path / "proyecto"
    (repo / "app").mkdir(parents=True)
    _git(repo, "init", "-q")
    (repo / "LEEME.md").write_text("un proyecto\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "base")
    base = _git(repo, "rev-parse", "HEAD")
    (repo / "app" / "v.py").write_text(
        "import os\n\n\ndef leer(nombre):\n"
        "    return open(os.path.join('/datos', nombre)).read()\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "un traversal de libro")
    cabeza = _git(repo, "rev-parse", "HEAD")

    runner = tmp_path / "runner"
    runner.mkdir()
    # En el runner `python` es el que dejó setup-python; acá, el intérprete que corre los tests.
    # Va por un envoltorio y no por un enlace: un enlace fuera del entorno virtual lo pierde.
    de_verdad = f'#!/bin/sh\nexec {shlex.quote(sys.executable)} "$@"\n'
    entorno = {
        "PYTHONPATH": str(RAIZ), "SECREVIEW_ACTION_PATH": str(RAIZ),
        "SECREVIEW_BASE": base, "SECREVIEW_HEAD": cabeza, "SECREVIEW_PR": "7",
        "SECREVIEW_REPO_SLUG": "duenio/repo", "SECREVIEW_COMENTAR": "no",
        "SECREVIEW_FALLAR_SI": "nunca",
    }
    out, _, _ = _correr(_paso("Revisar el diff")["run"], entorno, runner,
                        python=de_verdad, cwd=repo)
    assert out.returncode == 0, out.stdout + out.stderr
    informe = json.loads((runner / "secreview.json").read_text(encoding="utf-8"))
    assert informe["state"] != "error", informe["notas"]
    assert any("CWE-22" in (h["cwe"] or "") and h["archivo"] == "app/v.py"
               for h in informe["hallazgos"]), informe["hallazgos"]
    assert (runner / "salida.txt").read_text(encoding="utf-8") == f"informe={runner}/secreview.json\n"


# --- las actions de GitHub que se usan ---------------------------------------------------------
#
# La primera corrida con la action de D-193 salió bien y con un aviso de GitHub: «Node.js 20 is
# deprecated», por `actions/checkout@v4` y `actions/setup-python@v5`. A quien use esta action ese
# aviso le aparece en cada pull request, a nombre de secreview (D-195).

# La primera versión mayor de cada una que corre sobre Node 24.
_MINIMO = {"actions/checkout": 5, "actions/setup-python": 6}


def _usos() -> list[tuple[str, str, int]]:
    """(archivo, action, versión mayor) de cada action de GitHub que nombra el proyecto: en
    `action.yml`, en los workflows y en el ejemplo que el README le da a copiar a quien llega."""
    archivos = [RAIZ / "action.yml", RAIZ / "README.md",
                *sorted((RAIZ / ".github" / "workflows").glob("*.y*ml"))]
    return [(a.relative_to(RAIZ).as_posix(), m.group(1), int(m.group(2)))
            for a in archivos
            for m in re.finditer(r"uses:\s*(actions/[a-z-]+)@v(\d+)", a.read_text(encoding="utf-8"))]


def test_las_actions_de_github_corren_sobre_un_runtime_vigente():
    usos = _usos()
    assert {action for _, action, _ in usos} >= set(_MINIMO), "dejó de mirarse alguna de las dos"
    viejas = [u for u in usos if u[2] < _MINIMO.get(u[1], 0)]
    assert not viejas, f"corren sobre Node 20, que GitHub ya marca como obsoleto: {viejas}"


def test_el_ejemplo_del_readme_usa_la_version_que_usa_este_repositorio():
    """El ejemplo es lo que se copia. Si queda atrás del workflow propio, quien lo copia estrena
    el aviso que acá ya se arregló."""
    por_archivo: dict[str, set[int]] = {}
    for archivo, action, version in _usos():
        if action == "actions/checkout":
            por_archivo.setdefault(archivo, set()).add(version)
    assert por_archivo["README.md"] == por_archivo[".github/workflows/secreview-pr.yml"]
