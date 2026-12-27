"""Las dos reglas de ruta nuevas: Zip Slip y composición sin contención (D-034).

El proyecto no tenía NINGUNA regla de extracción de archivos comprimidos, y Zip Slip es una
clase de vulnerabilidad con nombre propio: un miembro con ".." o con ruta absoluta escribe
fuera del destino.

Los casos de abajo están escritos desde la definición del problema, no copiados del corpus.
Los que más importan son los que NO tienen que marcar: una regla de extracción que marque
todo no sirve, porque extraer archivos es una cosa normal.
"""

import shutil
import textwrap
from pathlib import Path

import pytest

from triage.semgrep import run_semgrep, sarif_to_origins

pytestmark = pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep no está instalado")

REGLA = "py-archive-extract-unvalidated"


def correr(tmp_path: Path, codigo: str) -> list[int]:
    (tmp_path / "caso.py").write_text(
        "import tarfile, zipfile\n\n" + textwrap.dedent(codigo).lstrip(), encoding="utf-8")
    sarif = run_semgrep(tmp_path, fast=True)
    return sorted(o.line for o in sarif_to_origins(sarif) if o.rule_id == REGLA)


PELIGROSOS = {
    "zipfile extractall": """
        def f(stream, destino):
            with zipfile.ZipFile(stream) as zf:
                zf.extractall(destino)
    """,
    "tarfile extractall": """
        def f(stream, destino):
            with tarfile.open(fileobj=stream) as tf:
                tf.extractall(path=destino)
    """,
    "extraer un miembro suelto": """
        def f(stream, destino, miembro):
            with zipfile.ZipFile(stream) as zf:
                zf.extract(miembro, destino)
    """,
    # GHSA-58pv: el filtro existía y solo sacaba el primer componente, así que el ".." pasaba.
    # Un `filter=` cualquiera NO es protección.
    "filtro propio que no protege": """
        def f(stream, destino, propio):
            with tarfile.open(fileobj=stream) as tf:
                tf.extractall(path=destino, filter=propio)
    """,
}

SEGUROS = {
    'filter="data"': """
        def f(stream, destino):
            with tarfile.open(fileobj=stream) as tf:
                tf.extractall(path=destino, filter="data")
    """,
    "filter=tarfile.data_filter": """
        def f(stream, destino):
            with tarfile.open(fileobj=stream) as tf:
                tf.extractall(path=destino, filter=tarfile.data_filter)
    """,
    'filter="tar"': """
        def f(stream, destino):
            with tarfile.open(fileobj=stream) as tf:
                tf.extractall(path=destino, filter="tar")
    """,
    "un .extract() que no es de archivos": """
        def f(df):
            return df.str.extract(r"(\\d+)")
    """,
    "abrir un archivo normal no es extraer": """
        def f(ruta):
            with open(ruta) as fh:
                return fh.read()
    """,
}


@pytest.mark.parametrize("nombre", sorted(PELIGROSOS))
def test_marca_las_extracciones_sin_validar(tmp_path, nombre):
    assert correr(tmp_path, PELIGROSOS[nombre]), f"no marcó: {nombre}"


@pytest.mark.parametrize("nombre", sorted(SEGUROS))
def test_se_calla_donde_corresponde(tmp_path, nombre):
    """Si esto se rompe, la regla pasó a marcar cualquier extracción y deja de servir."""
    assert not correr(tmp_path, SEGUROS[nombre]), f"marcó de más: {nombre}"


def test_el_cwe_es_el_de_path_traversal(tmp_path):
    (tmp_path / "caso.py").write_text(
        "import zipfile\n"
        "def f(s, d):\n"
        "    with zipfile.ZipFile(s) as zf:\n"
        "        zf.extractall(d)\n", encoding="utf-8")
    origins = [o for o in sarif_to_origins(run_semgrep(tmp_path, fast=True)) if o.rule_id == REGLA]
    assert origins and all(o.cwe == "CWE-22" for o in origins)


# --- la segunda regla: armar una ruta sin comprobar que quede adentro ------------------

CONTENCION = "py-path-join-sin-contencion"


def correr_contencion(tmp_path: Path, codigo: str) -> list[int]:
    (tmp_path / "caso.py").write_text(
        "import os\nfrom pathlib import Path\n\n" + textwrap.dedent(codigo).lstrip(),
        encoding="utf-8")
    return sorted(o.line for o in sarif_to_origins(run_semgrep(tmp_path, fast=True))
                  if o.rule_id == CONTENCION)


SIN_CONTENCION = {
    "os.path.join con una hoja no literal": """
        def f(base, nombre):
            destino = os.path.join(base, nombre)
            with open(destino) as fh:
                return fh.read()
    """,
    # `commonprefix` compara CARACTERES, no componentes: con base `/tmp/dest` un hermano
    # `/tmp/destevil` comparte el prefijo y pasa. Es el mismo defecto que `startswith` sin
    # separador, que D-036 ya había corregido en esta misma regla. Estuvo contado como contención
    # válida hasta `results/reglas/medicion_commonprefix.md`; este test fija que no lo vuelva a
    # estar. En el mundo real son cuatro proyectos: luigi, mindsdb, ragas y dbt-common.
    "contencion con commonprefix, que no contiene": """
        def f(base, nombre):
            destino = os.path.abspath(os.path.join(base, nombre))
            if os.path.commonprefix([os.path.abspath(base), destino]) != os.path.abspath(base):
                raise ValueError("fuera")
            return open(destino).read()
    """,
    "el operador / de pathlib": """
        def f(base, nombre):
            destino = Path(base) / nombre
            return destino.read_bytes()
    """,
    "joinpath": """
        def f(base, nombre):
            destino = Path(base).joinpath(nombre)
            return destino.read_bytes()
    """,
}

# Lo que NO tiene que marcar. Son las formas conocidas de contener una ruta: si la regla
# empieza a marcarlas, pasa a señalar también el código ya arreglado y deja de distinguir
# la versión vulnerable de la corregida, que es justo lo que el corpus mide.
CON_CONTENCION = {
    "startswith sobre la base": """
        def f(base, nombre):
            destino = os.path.abspath(os.path.join(base, nombre))
            if not destino.startswith(os.path.abspath(base) + os.sep):
                raise ValueError("fuera")
            return open(destino).read()
    """,
    "is_relative_to": """
        def f(base, nombre):
            destino = (Path(base) / nombre).resolve()
            if not destino.is_relative_to(Path(base).resolve()):
                raise ValueError("fuera")
            return destino.read_bytes()
    """,
    "comparar el padre con la base": """
        def f(base, nombre):
            destino = Path(base) / nombre
            if destino.parent != Path(base):
                raise ValueError("fuera")
            return destino.read_bytes()
    """,
    "quedarse con el basename": """
        def f(base, nombre):
            destino = os.path.join(base, os.path.basename(nombre))
            return open(destino).read()
    """,
    # `commonpath` sí contiene: compara componentes de ruta.
    "commonpath contra la base": """
        def f(base, nombre):
            destino = os.path.realpath(os.path.join(base, nombre))
            if os.path.commonpath([os.path.realpath(base), destino]) != os.path.realpath(base):
                raise ValueError("fuera")
            return open(destino).read()
    """,
    "la hoja es literal": """
        def f(base):
            return os.path.join(base, "config.yaml")
    """,
}


@pytest.mark.parametrize("nombre", sorted(SIN_CONTENCION))
def test_marca_la_ruta_armada_sin_contencion(tmp_path, nombre):
    assert correr_contencion(tmp_path, SIN_CONTENCION[nombre]), f"no marcó: {nombre}"


@pytest.mark.parametrize("nombre", sorted(CON_CONTENCION))
def test_no_marca_cuando_la_ruta_esta_contenida(tmp_path, nombre):
    assert not correr_contencion(tmp_path, CON_CONTENCION[nombre]), f"marcó de más: {nombre}"


def test_la_comprobacion_adentro_de_un_if_tambien_cuenta(tmp_path):
    """Sin el operador de expresión profunda de Semgrep, una comprobación dentro de un `if`
    no se ve y la regla marca código que ya está arreglado. Es el error que tuvo la primera
    versión."""
    assert not correr_contencion(tmp_path, CON_CONTENCION["startswith sobre la base"])


# En Python `/` es la división y pathlib solo lo sobrecarga. La primera versión de la regla
# marcaba aritmética como composición de rutas: 42 hallazgos en un solo archivo de
# transformers y dos pares perdidos sobre los 53 de real_llm. Se vio recién al correrla sobre
# OTRO corpus, no sobre el que la motivó. Ver D-037.
DIVISIONES = {
    "división por una potencia": """
        def f(saltados):
            return saltados / 2**20
    """,
    "división con una expresión a la derecha": """
        def f(perdida, paso):
            return perdida / (1 + paso)
    """,
    "división con una expresión a la izquierda": """
        def f(paso, total):
            return (paso + 1) / total
    """,
    "promedio entre dos variables": """
        def f(suma, cantidad):
            return suma / cantidad
    """,
}

RUTAS_CON_BARRA = {
    "nombre con dir": """
        def f(base_dir, nombre):
            return base_dir / nombre
    """,
    "nombre con path": """
        def f(root_path, nombre):
            return root_path / nombre
    """,
    "construida con Path()": """
        def f(raiz, nombre):
            return Path(raiz) / nombre
    """,
}


@pytest.mark.parametrize("nombre", sorted(DIVISIONES))
def test_la_division_no_es_una_ruta(tmp_path, nombre):
    assert not correr_contencion(tmp_path, DIVISIONES[nombre]), f"marcó aritmética: {nombre}"


@pytest.mark.parametrize("nombre", sorted(RUTAS_CON_BARRA))
def test_la_barra_sobre_algo_que_se_llama_ruta_si(tmp_path, nombre):
    assert correr_contencion(tmp_path, RUTAS_CON_BARRA[nombre]), f"no marcó: {nombre}"
