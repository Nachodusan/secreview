"""Zip Slip a mano: el nombre del miembro del comprimido llega a una ruta, sin corpus todavía.

El problema, en una línea: cuando se extrae un comprimido el valor peligroso **no es** el
argumento de ruta —ese casi siempre es un directorio constante que elige el programa— sino el
**nombre del miembro**, que viene adentro del archivo y lo eligió quien lo armó. Un miembro
llamado `../../etc/cron.d/x` escribe afuera del destino.

`py-archive-extract-unvalidated` (D-034) ya mira la extracción en un paso: `extractall()` y
`extract()`. Lo que no puede ver es la extracción **a mano**, que es recorrer `namelist()` o
`getmembers()`, armar la ruta de destino con el nombre del miembro y escribir. De los 24 bugs
reales que el motor pierde, 8 son de esa forma.

Estos casos están escritos desde esa definición, antes de leer el arreglo de un solo caso del
corpus. El orden importa y lo prueban los hashes de git: la regla y estos tests se commitean
**antes** del corpus que los va a medir, así que no pueden estar ajustados a él.

Como siempre, los que más importan son los que tienen que CALLARSE: extraer comprimidos es una
cosa normal, y una regla que marque toda extracción no sirve para nada.
"""

from __future__ import annotations

import shutil
import textwrap
from pathlib import Path

import pytest

from mcp_server.engine import EXPERIMENTAL_RULES_DIR
from triage.semgrep import run_semgrep, sarif_to_origins

pytestmark = pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep no está instalado")

MIEMBRO = "py-zipslip-miembro-a-ruta"
UNPACK = "py-unpack-archive-sin-filtro"

CABECERA = "import os, shutil, tarfile, zipfile\nfrom pathlib import Path\n\n"


def correr(tmp_path: Path, codigo: str, regla: str, *, rules: Path = EXPERIMENTAL_RULES_DIR) -> list[int]:
    (tmp_path / "caso.py").write_text(CABECERA + textwrap.dedent(codigo).lstrip(), encoding="utf-8")
    origins = sarif_to_origins(run_semgrep(tmp_path, rules=rules, fast=True))
    return sorted(o.line for o in origins if o.rule_id == regla)


# --- el nombre del miembro llega a una ruta -------------------------------------------------

A_MANO = {
    "recorrer namelist y armar la ruta": """
        def extraer(stream, destino):
            with zipfile.ZipFile(stream) as zf:
                for nombre in zf.namelist():
                    ruta = os.path.join(destino, nombre)
                    with open(ruta, "wb") as fh:
                        fh.write(zf.read(nombre))
    """,
    "el .name de un miembro de tar": """
        def extraer(stream, destino):
            with tarfile.open(fileobj=stream) as tf:
                for miembro in tf.getmembers():
                    with open(os.path.join(destino, miembro.name), "wb") as fh:
                        fh.write(b"")
    """,
    "con pathlib": """
        def extraer(stream, destino):
            with zipfile.ZipFile(stream) as zf:
                for nombre in zf.namelist():
                    (Path(destino) / nombre).write_bytes(zf.read(nombre))
    """,
    # El motivo de que la regla sea de taint y no de patrón: entre el listado y la escritura
    # hay variables intermedias, y un patrón las pierde.
    "con variables intermedias": """
        def extraer(stream, destino):
            with zipfile.ZipFile(stream) as zf:
                nombres = zf.namelist()
                for n in nombres:
                    relativo = n
                    open(os.path.join(destino, relativo), "wb").close()
    """,
    "crear el directorio del miembro": """
        def extraer(stream, destino):
            with tarfile.open(fileobj=stream) as tf:
                for miembro in tf.getnames():
                    os.makedirs(os.path.join(destino, miembro), exist_ok=True)
    """,
    # El hueco de la regla de D-034: su `extract()` solo cuenta dentro de un `with`.
    "extract de un miembro del listado, sin with": """
        def extraer(ruta, destino):
            tf = tarfile.open(ruta)
            for miembro in tf.getmembers():
                tf.extract(miembro, destino)
    """,
    "mover el archivo al nombre del miembro": """
        def extraer(stream, destino, temporal):
            with zipfile.ZipFile(stream) as zf:
                for nombre in zf.namelist():
                    shutil.move(temporal, os.path.join(destino, nombre))
    """,
}

PROTEGIDO = {
    # El arreglo canónico: aplanar el nombre.
    "basename aplana el nombre": """
        def extraer(stream, destino):
            with zipfile.ZipFile(stream) as zf:
                for nombre in zf.namelist():
                    ruta = os.path.join(destino, os.path.basename(nombre))
                    open(ruta, "wb").close()
    """,
    "el .name de pathlib tambien aplana": """
        def extraer(stream, destino):
            with zipfile.ZipFile(stream) as zf:
                for nombre in zf.namelist():
                    ruta = Path(destino) / Path(nombre).name
                    ruta.write_bytes(b"")
    """,
    "contencion con realpath y commonpath": """
        def extraer(stream, destino):
            with zipfile.ZipFile(stream) as zf:
                for nombre in zf.namelist():
                    ruta = os.path.realpath(os.path.join(destino, nombre))
                    if os.path.commonpath([os.path.realpath(destino), ruta]) != os.path.realpath(destino):
                        raise ValueError("fuera del destino")
                    open(ruta, "wb").close()
    """,
    "is_relative_to despues de resolve": """
        def extraer(stream, destino):
            with zipfile.ZipFile(stream) as zf:
                for nombre in zf.namelist():
                    ruta = (Path(destino) / nombre).resolve()
                    if not ruta.is_relative_to(Path(destino).resolve()):
                        raise ValueError("fuera del destino")
                    ruta.write_bytes(b"")
    """,
    "startswith con el separador": """
        def extraer(stream, destino):
            with zipfile.ZipFile(stream) as zf:
                for nombre in zf.namelist():
                    ruta = os.path.realpath(os.path.join(destino, nombre))
                    if not ruta.startswith(os.path.realpath(destino) + os.sep):
                        raise ValueError("fuera del destino")
                    open(ruta, "wb").close()
    """,
    # El sumidero es `extract()` y la contención está en la misma función, sobre la ruta del
    # miembro y no sobre el objeto del comprimido. La primera versión de la regla marcaba esto:
    # el receptor de `extract` se llamaba `$A` igual que el sujeto de las exclusiones, Semgrep
    # unificaba las dos cosas y la exclusión no se aplicaba nunca. Es el defecto que D-036 ya
    # había anotado para otra regla.
    "extract con contencion en la misma funcion": """
        def extraer(stream, destino):
            with zipfile.ZipFile(stream) as zf:
                resuelto = os.path.realpath(destino)
                for miembro in zf.infolist():
                    ruta = os.path.realpath(os.path.join(resuelto, miembro.filename))
                    if not ruta.startswith(resuelto + os.sep):
                        raise ValueError("fuera del destino")
                    zf.extract(miembro, destino)
    """,
    "extractall con contencion en la misma funcion": """
        def extraer(stream, destino):
            with tarfile.open(fileobj=stream) as tf:
                for miembro in tf.getmembers():
                    ruta = os.path.realpath(os.path.join(destino, miembro.name))
                    if not ruta.startswith(os.path.realpath(destino) + os.sep):
                        raise ValueError("fuera del destino")
                tf.extractall(destino)
    """,
    # La lección de D-037, aplicada antes de medir y no después: un contador no es una ruta.
    "contar los miembros no es armar una ruta": """
        def promedio(stream):
            with zipfile.ZipFile(stream) as zf:
                return len(zf.namelist()) / 2
    """,
    "listar los nombres y devolverlos": """
        def listar(stream):
            with zipfile.ZipFile(stream) as zf:
                return ", ".join(zf.namelist())
    """,
    "extraer en un paso no es extraccion a mano": """
        def extraer(stream, destino):
            with tarfile.open(fileobj=stream) as tf:
                tf.extractall(path=destino, filter="data")
    """,
    "un .extract() que no es de archivos": """
        def columnas(df):
            return df.str.extract(r"(\\d+)")
    """,
    "abrir una ruta que eligio el programa": """
        def leer(destino):
            return open(os.path.join(destino, "config.yaml")).read()
    """,
}


@pytest.mark.parametrize("nombre", sorted(A_MANO))
def test_marca_la_extraccion_a_mano(tmp_path, nombre):
    assert correr(tmp_path, A_MANO[nombre], MIEMBRO), f"no marcó: {nombre}"


@pytest.mark.parametrize("nombre", sorted(PROTEGIDO))
def test_se_calla_donde_el_miembro_esta_contenido(tmp_path, nombre):
    """Si esto se rompe, la regla marca también el código ya arreglado y deja de distinguir la
    mitad vulnerable de la corregida, que es justo lo que el corpus mide."""
    assert not correr(tmp_path, PROTEGIDO[nombre], MIEMBRO), f"marcó de más: {nombre}"


# --- la tercera API de extracción de la stdlib ----------------------------------------------

UNPACK_PELIGROSO = {
    "unpack_archive pelado": """
        def extraer(ruta, destino):
            shutil.unpack_archive(ruta, destino)
    """,
    "unpack_archive con formato": """
        def extraer(ruta, destino):
            shutil.unpack_archive(ruta, extract_dir=destino, format="tar")
    """,
}

UNPACK_SEGURO = {
    'filter="data"': """
        def extraer(ruta, destino):
            shutil.unpack_archive(ruta, destino, filter="data")
    """,
    "filter=tarfile.data_filter": """
        def extraer(ruta, destino):
            shutil.unpack_archive(ruta, destino, filter=tarfile.data_filter)
    """,
}


@pytest.mark.parametrize("nombre", sorted(UNPACK_PELIGROSO))
def test_marca_unpack_archive_sin_filtro(tmp_path, nombre):
    assert correr(tmp_path, UNPACK_PELIGROSO[nombre], UNPACK), f"no marcó: {nombre}"


@pytest.mark.parametrize("nombre", sorted(UNPACK_SEGURO))
def test_se_calla_con_el_filtro_seguro(tmp_path, nombre):
    assert not correr(tmp_path, UNPACK_SEGURO[nombre], UNPACK), f"marcó de más: {nombre}"


def test_unpack_archive_importado_suelto_tambien_cuenta(tmp_path):
    """`from shutil import unpack_archive` es la misma llamada escrita de otra forma. Semgrep
    resuelve el import; si algún día deja de hacerlo, este test lo dice."""
    (tmp_path / "caso.py").write_text(
        "from shutil import unpack_archive\n"
        "def extraer(ruta, destino):\n"
        "    unpack_archive(ruta, destino)\n", encoding="utf-8")
    origins = sarif_to_origins(run_semgrep(tmp_path, rules=EXPERIMENTAL_RULES_DIR, fast=True))
    assert [o.line for o in origins if o.rule_id == UNPACK] == [3]


# --- las dos cosas que valen para cualquier regla nueva -------------------------------------

def test_el_cwe_es_el_de_path_traversal(tmp_path):
    (tmp_path / "caso.py").write_text(
        CABECERA + "def extraer(stream, destino):\n"
                   "    with zipfile.ZipFile(stream) as zf:\n"
                   "        for nombre in zf.namelist():\n"
                   "            open(os.path.join(destino, nombre), 'wb').close()\n", encoding="utf-8")
    origins = [o for o in sarif_to_origins(run_semgrep(tmp_path, rules=EXPERIMENTAL_RULES_DIR, fast=True))
               if o.rule_id in (MIEMBRO, UNPACK)]
    assert origins and all(o.cwe == "CWE-22" for o in origins)


def test_las_dos_reglas_estan_apagadas_por_default(tmp_path):
    """El cajón experimental no entra en `all`. Si alguna de las dos aparece con el conjunto de
    producción, se colaron en los números ya medidos del proyecto."""
    codigo = A_MANO["recorrer namelist y armar la ruta"] + UNPACK_PELIGROSO["unpack_archive pelado"]
    (tmp_path / "caso.py").write_text(CABECERA + textwrap.dedent(codigo).lstrip(), encoding="utf-8")
    ids = {o.rule_id for o in sarif_to_origins(run_semgrep(tmp_path, fast=True))}
    assert MIEMBRO not in ids and UNPACK not in ids, f"una regla experimental corrió por default: {ids}"
