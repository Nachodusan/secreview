"""Las dos reglas de ruta del paso siguiente: prefijo sin separador y sumideros de archivo.

Los casos están escritos desde la definición del problema, no copiados del corpus.

Lo que más importa en las dos es **cuándo tienen que callarse**. Una regla de rutas que
marca todo no sirve: armar rutas y abrir archivos son cosas normales. En la del prefijo, la
diferencia entre la forma evitable y la correcta es el separador, y eso es exactamente lo
que el test fija.
"""

import shutil
import textwrap
from pathlib import Path

import pytest

from triage.semgrep import run_semgrep, sarif_to_origins

pytestmark = pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep no está instalado")

PREFIJO = "py-prefijo-de-ruta-sin-separador"
SUMIDERO = "py-sumidero-de-archivo-sin-contencion"


def correr(tmp_path: Path, codigo: str, regla: str) -> list[int]:
    (tmp_path / "caso.py").write_text(
        "import git\nimport os\nimport sqlite3\nfrom pathlib import Path\n\n"
        + textwrap.dedent(codigo).lstrip(), encoding="utf-8")
    origins = sarif_to_origins(run_semgrep(tmp_path, fast=True))
    return sorted(o.line for o in origins if o.rule_id == regla)


# --- Contención por prefijo sin separador ------------------------------------------------
#
# `/datos-ajenos` empieza con `/datos`: un directorio hermano pasa la comprobación. La forma
# correcta agrega el separador, o usa is_relative_to / commonpath.

PREFIJO_EVITABLE = {
    "startswith sobre el texto de la base": """
        def leer(base, nombre):
            f = (base / nombre).resolve()
            if str(f).startswith(str(base)):
                return f.read_text()
            raise FileNotFoundError
    """,
    "con realpath en vez de resolve": """
        def leer(base, nombre):
            f = os.path.realpath(os.path.join(base, nombre))
            if f.startswith(base):
                return open(f).read()
            raise FileNotFoundError
    """,
    "con abspath": """
        def leer(base, nombre):
            f = os.path.abspath(os.path.join(base, nombre))
            if not f.startswith(base):
                raise FileNotFoundError
            return open(f).read()
    """,
}

PREFIJO_CORRECTO = {
    "separador con os.sep": """
        def leer(base, nombre):
            f = os.path.realpath(os.path.join(base, nombre))
            if not f.startswith(base + os.sep):
                raise FileNotFoundError
            return open(f).read()
    """,
    "separador escrito a mano": """
        def leer(base, nombre):
            f = os.path.realpath(os.path.join(base, nombre))
            if not f.startswith(str(base) + "/"):
                raise FileNotFoundError
            return open(f).read()
    """,
    "is_relative_to": """
        def leer(base, nombre):
            f = (base / nombre).resolve()
            if f.is_relative_to(base):
                return f.read_text()
            raise FileNotFoundError
    """,
    "prefijo literal: no es una ruta": """
        def leer(base, loc):
            f = (base / loc).resolve()
            if loc.startswith("file://"):
                loc = loc[7:]
            return f.read_text()
    """,
    "prefijo literal con walrus": """
        def leer(base, loc):
            f = (base / loc).resolve()
            if loc.startswith(pref := "file://"):
                loc = loc[len(pref):]
            return f.read_text()
    """,
    "sin resolver ninguna ruta: no es una regla de texto": """
        def saludar(nombre, prefijo):
            if nombre.startswith(prefijo):
                return nombre
            return prefijo + nombre
    """,
}


@pytest.mark.parametrize("nombre", sorted(PREFIJO_EVITABLE))
def test_marca_el_prefijo_evitable(tmp_path: Path, nombre: str):
    assert correr(tmp_path, PREFIJO_EVITABLE[nombre], PREFIJO), f"no marcó: {nombre}"


@pytest.mark.parametrize("nombre", sorted(PREFIJO_CORRECTO))
def test_no_marca_la_contencion_correcta(tmp_path: Path, nombre: str):
    assert correr(tmp_path, PREFIJO_CORRECTO[nombre], PREFIJO) == [], f"marcó de más: {nombre}"


# --- Sumideros de archivo sin contención -------------------------------------------------

SUMIDERO_PELIGROSO = {
    "Path(x).read_bytes() de una tirada": """
        def cargar(url):
            return Path(url).read_bytes()
    """,
    "Path en una línea y la lectura en otra": """
        def cargar(url):
            p = Path(url)
            if p.is_file():
                return p.read_bytes()
            return None
    """,
    "escribir": """
        def guardar(nombre, datos):
            Path(nombre).write_bytes(datos)
    """,
    "abrir una base de datos": """
        def conectar(raiz):
            return sqlite3.connect(os.path.join(raiz, "db.sqlite"))
    """,
    "crear un repositorio": """
        def iniciar(ruta):
            return git.Repo.init(path=ruta, mkdir=True)
    """,
}

SUMIDERO_SEGURO = {
    "ruta literal": """
        def cargar():
            return Path("/etc/app/config.toml").read_bytes()
    """,
    "base literal en una línea y la lectura en otra": """
        def cargar():
            p = Path("/etc/app/config.toml")
            return p.read_bytes()
    """,
    "base de datos literal": """
        def conectar():
            return sqlite3.connect("/var/lib/app/db.sqlite")
    """,
    "con contención antes de leer": """
        def cargar(base, nombre):
            p = (base / nombre).resolve()
            if not p.is_relative_to(base):
                raise FileNotFoundError
            return p.read_bytes()
    """,
    "quedándose con el nombre del archivo": """
        def cargar(base, nombre):
            p = Path(os.path.basename(nombre))
            return p.read_bytes()
    """,
    # Abrir un repositorio que ya existe aparece en todas las funciones de un servidor de git:
    # medido sobre dev agregaba 3 falsas alarmas sin ganar nada. Solo `init`, que crea.
    "abrir un repositorio que ya existe": """
        def estado(ruta):
            return git.Repo(ruta).git.status()
    """,
}


@pytest.mark.parametrize("nombre", sorted(SUMIDERO_PELIGROSO))
def test_marca_el_sumidero_sin_contencion(tmp_path: Path, nombre: str):
    assert correr(tmp_path, SUMIDERO_PELIGROSO[nombre], SUMIDERO), f"no marcó: {nombre}"


@pytest.mark.parametrize("nombre", sorted(SUMIDERO_SEGURO))
def test_no_marca_el_sumidero_contenido(tmp_path: Path, nombre: str):
    assert correr(tmp_path, SUMIDERO_SEGURO[nombre], SUMIDERO) == [], f"marcó de más: {nombre}"
