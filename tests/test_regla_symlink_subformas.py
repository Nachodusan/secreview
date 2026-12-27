"""Dos sub-formas de CWE-59 con nombre propio: nombre fijo en /tmp, y chequear y después abrir.

**Por qué estas dos y no otras, que es la lección de D-051.** El zip-slip fracasó porque su
arreglo canónico *agrega una guarda en otra función*, y una exclusión intra-función no puede
verla: la regla marcaba las mitades ya arregladas. Así que acá se eligieron sub-formas cuyo
arreglo **borra el constructo peligroso en el mismo lugar**:

* nombre fijo en `/tmp` → el arreglo lo reemplaza por `tempfile.mkstemp`;
* comprobar `islink` y después abrir por ruta → el arreglo le agrega `O_NOFOLLOW` al `open`.

Si el arreglo saca el patrón, la mitad parcheada se calla sola y la regla distingue las dos
mitades. Eso es lo que una regla de Semgrep puede medir.

**Lo que hay que declarar:** D-042 publicó el inventario de los 12 casos de
`corpus/symlink/cases/dev` (4 de nombre fijo en `/tmp`, 2 de `O_NOFOLLOW`, 3 de copiar o extraer
siguiendo el enlace, 2 de listar y servir). O sea que **dev no es una prueba ciega para estas dos
reglas**: elegí las sub-formas sabiendo cuáles aparecían. El juez ciego es el holdout de 5 pares,
y los pares nuevos si el corpus se extiende. Los casos de este archivo salen de la definición de
CWE-59, no de esos 12 casos.

Como siempre, los que más importan son los de silencio: `/tmp` aparece en código legítimo todo el
tiempo, y una regla que marque cualquier archivo temporal no sirve.
"""

from __future__ import annotations

import shutil
import textwrap
from pathlib import Path

import pytest

from mcp_server.engine import EXPERIMENTAL_RULES_DIR
from triage.semgrep import run_semgrep, sarif_to_origins

pytestmark = pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep no está instalado")

FIJO = "py-temporal-de-nombre-fijo"
TOCTOU = "py-chequeo-de-enlace-y-uso-separados"
CABECERA = "import os, tempfile\nfrom pathlib import Path\n\n"


def correr(tmp_path: Path, codigo: str, regla: str) -> list[int]:
    (tmp_path / "caso.py").write_text(CABECERA + textwrap.dedent(codigo).lstrip(), encoding="utf-8")
    origins = sarif_to_origins(run_semgrep(tmp_path, rules=EXPERIMENTAL_RULES_DIR, fast=True))
    return sorted(o.line for o in origins if o.rule_id == regla)


# --- nombre predecible en un directorio compartido ------------------------------------------

PREDECIBLE = {
    "abrir un nombre fijo en /tmp": """
        def guardar(datos):
            with open("/tmp/mi-app-cache", "w") as fh:
                fh.write(datos)
    """,
    "crear un directorio de nombre fijo": """
        def preparar():
            os.mkdir("/tmp/mi-app")
    """,
    "armar la ruta con join sobre /tmp": """
        def guardar(nombre, datos):
            destino = os.path.join("/tmp/mi-app", nombre)
            open(destino, "w").write(datos)
    """,
    "concatenar sobre /tmp": """
        def guardar(pid, datos):
            open("/tmp/mi-app-" + str(pid), "w").write(datos)
    """,
    "el gettempdir de la stdlib con hoja literal": """
        def guardar(datos):
            destino = os.path.join(tempfile.gettempdir(), "mi-app.pid")
            open(destino, "w").write(datos)
    """,
    "en /dev/shm, que es igual de compartido": """
        def guardar(datos):
            open("/dev/shm/mi-app", "wb").write(datos)
    """,
}

CON_TEMPFILE = {
    "mkstemp genera el nombre y lo crea con O_EXCL": """
        def guardar(datos):
            fd, destino = tempfile.mkstemp(prefix="mi-app-")
            with os.fdopen(fd, "w") as fh:
                fh.write(datos)
            return destino
    """,
    "mkdtemp para el directorio": """
        def preparar():
            base = tempfile.mkdtemp(prefix="mi-app-")
            return os.path.join(base, "cache")
    """,
    "NamedTemporaryFile": """
        def guardar(datos):
            with tempfile.NamedTemporaryFile("w", delete=False) as fh:
                fh.write(datos)
                return fh.name
    """,
    "TemporaryDirectory": """
        def preparar(datos):
            with tempfile.TemporaryDirectory() as base:
                open(os.path.join(base, "cache"), "w").write(datos)
    """,
    "O_NOFOLLOW sobre el nombre fijo": """
        def guardar(datos):
            fd = os.open("/tmp/mi-app", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW)
            os.write(fd, datos)
    """,
    "O_EXCL falla si ya existe": """
        def guardar(datos):
            fd = os.open("/tmp/mi-app", os.O_WRONLY | os.O_CREAT | os.O_EXCL)
            os.write(fd, datos)
    """,
    # Lo que NO tiene que marcar nunca: una ruta que no está en un directorio compartido.
    "una ruta propia de la aplicacion": """
        def guardar(datos):
            with open("/var/lib/mi-app/estado", "w") as fh:
                fh.write(datos)
    """,
    "una ruta relativa": """
        def guardar(datos):
            with open("cache/estado", "w") as fh:
                fh.write(datos)
    """,
    "un nombre que apenas empieza con tmp": """
        def guardar(datos):
            with open("/tmpfs-propio/estado", "w") as fh:
                fh.write(datos)
    """,
}


@pytest.mark.parametrize("nombre", sorted(PREDECIBLE))
def test_marca_el_nombre_predecible_en_un_temporal_compartido(tmp_path, nombre):
    assert correr(tmp_path, PREDECIBLE[nombre], FIJO), f"no marcó: {nombre}"


@pytest.mark.parametrize("nombre", sorted(CON_TEMPFILE))
def test_se_calla_con_tempfile_o_fuera_de_un_compartido(tmp_path, nombre):
    """`/tmp` aparece en código legítimo todo el tiempo. Si esto se rompe, la regla pasa a marcar
    cualquier archivo temporal y deja de servir."""
    assert not correr(tmp_path, CON_TEMPFILE[nombre], FIJO), f"marcó de más: {nombre}"


# --- comprobar y después abrir ---------------------------------------------------------------

SEPARADOS = {
    "islink y despues open": """
        def leer(ruta):
            if os.path.islink(ruta):
                raise ValueError("no se siguen enlaces")
            with open(ruta) as fh:
                return fh.read()
    """,
    "islink y despues os.open sin O_NOFOLLOW": """
        def leer(ruta):
            if os.path.islink(ruta):
                raise ValueError("no se siguen enlaces")
            fd = os.open(ruta, os.O_RDONLY)
            return os.read(fd, 1024)
    """,
    "islink y despues Path.open": """
        def leer(ruta):
            if os.path.islink(ruta):
                raise ValueError("no se siguen enlaces")
            return Path(ruta).open().read()
    """,
}

ATOMICO = {
    "O_NOFOLLOW en la apertura": """
        def leer(ruta):
            fd = os.open(ruta, os.O_RDONLY | os.O_NOFOLLOW)
            return os.read(fd, 1024)
    """,
    "lstat sobre la misma ruta": """
        def leer(ruta):
            if os.path.islink(ruta):
                raise ValueError("no se siguen enlaces")
            st = os.lstat(ruta)
            if st.st_size > 1024:
                raise ValueError("muy grande")
            fd = os.open(ruta, os.O_RDONLY | os.O_NOFOLLOW)
            return os.read(fd, 1024)
    """,
    "fstat sobre el descriptor, que es lo correcto": """
        def leer(ruta):
            if os.path.islink(ruta):
                raise ValueError("no se siguen enlaces")
            fd = os.open(ruta, os.O_RDONLY | os.O_NOFOLLOW)
            if os.fstat(fd).st_size > 1024:
                raise ValueError("muy grande")
            return os.read(fd, 1024)
    """,
    # Sin la comprobación no hay "chequeo y uso separados": es un open común, y marcarlo
    # sería marcar todos los open del programa.
    "abrir sin comprobar nada no es esta falla": """
        def leer(ruta):
            with open(ruta) as fh:
                return fh.read()
    """,
}


@pytest.mark.parametrize("nombre", sorted(SEPARADOS))
def test_marca_el_chequeo_separado_del_uso(tmp_path, nombre):
    assert correr(tmp_path, SEPARADOS[nombre], TOCTOU), f"no marcó: {nombre}"


@pytest.mark.parametrize("nombre", sorted(ATOMICO))
def test_se_calla_cuando_la_apertura_es_atomica(tmp_path, nombre):
    assert not correr(tmp_path, ATOMICO[nombre], TOCTOU), f"marcó de más: {nombre}"


# --- lo que vale para cualquier regla nueva ---------------------------------------------------

def test_las_dos_declaran_cwe_59(tmp_path):
    (tmp_path / "caso.py").write_text(
        CABECERA + textwrap.dedent(PREDECIBLE["abrir un nombre fijo en /tmp"]).lstrip(),
        encoding="utf-8")
    origins = [o for o in sarif_to_origins(run_semgrep(tmp_path, rules=EXPERIMENTAL_RULES_DIR, fast=True))
               if o.rule_id == FIJO]
    assert origins and all(o.cwe == "CWE-59" for o in origins)


def test_las_dos_estan_apagadas_por_default(tmp_path):
    codigo = (PREDECIBLE["abrir un nombre fijo en /tmp"] + SEPARADOS["islink y despues open"])
    (tmp_path / "caso.py").write_text(CABECERA + textwrap.dedent(codigo).lstrip(), encoding="utf-8")
    ids = {o.rule_id for o in sarif_to_origins(run_semgrep(tmp_path, fast=True))}
    assert FIJO not in ids and TOCTOU not in ids, f"una regla experimental corrió por default: {ids}"
