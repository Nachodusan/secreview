"""CWE-59, seguir un enlace: la regla escrita desde la definición, sin corpus todavía.

El problema, en una línea: `os.path.normpath` y `os.path.abspath` normalizan el **texto** de
la ruta —sacan los ".." contando componentes— sin preguntarle nada al filesystem. Así que la
comprobación de contención pasa, y un symlink plantado adentro del directorio base apunta a
donde quiera. Los que sí resuelven enlaces son `os.path.realpath` y `Path.resolve()`, porque
consultan el filesystem de verdad.

Estos casos están escritos desde esa definición. No salen de ningún corpus: el único set con
casos de symlink es el holdout de path_traversal, que ya se gastó y no se mira (D-039).

Como siempre, los que más importan son los que tienen que CALLARSE. Una regla que marque toda
comprobación de rutas no sirve para nada.
"""

from __future__ import annotations

import shutil
import textwrap
from pathlib import Path

import pytest

from mcp_server.engine import EXPERIMENTAL_RULES_DIR
from triage.semgrep import run_semgrep, sarif_to_origins

pytestmark = pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep no está instalado")

SIN_RESOLVER = "py-contencion-sin-resolver-symlink"
WALK = "py-walk-sigue-symlinks"


def correr(tmp_path: Path, codigo: str, regla: str) -> list[int]:
    (tmp_path / "caso.py").write_text(
        "import os\nfrom pathlib import Path\n\n" + textwrap.dedent(codigo).lstrip(), encoding="utf-8")
    origins = sarif_to_origins(run_semgrep(tmp_path, rules=EXPERIMENTAL_RULES_DIR, fast=True))
    return sorted(o.line for o in origins if o.rule_id == regla)


EVITABLE = {
    "normpath y startswith": """
        def leer(base, nombre):
            destino = os.path.normpath(os.path.join(base, nombre))
            if not destino.startswith(base):
                raise ValueError
            return open(destino).read()
    """,
    # El separador está bien puesto (eso lo mira otra regla) y aun así es evitable con un
    # enlace: son dos errores distintos sobre la misma línea.
    "abspath y startswith con separador": """
        def leer(base, nombre):
            destino = os.path.abspath(os.path.join(base, nombre))
            if not destino.startswith(base + os.sep):
                raise ValueError
            return open(destino).read()
    """,
    "normpath y commonpath": """
        def leer(base, nombre):
            destino = os.path.normpath(os.path.join(base, nombre))
            if os.path.commonpath([destino, base]) != base:
                raise ValueError
            return open(destino).read()
    """,
    "normpath y is_relative_to": """
        def leer(base, nombre):
            destino = os.path.normpath(os.path.join(base, nombre))
            if not Path(destino).is_relative_to(base):
                raise ValueError
            return open(destino).read()
    """,
}

SEGURO = {
    "realpath resuelve el enlace": """
        def leer(base, nombre):
            destino = os.path.realpath(os.path.join(base, nombre))
            if not destino.startswith(os.path.realpath(base) + os.sep):
                raise ValueError
            return open(destino).read()
    """,
    "Path.resolve() también": """
        def leer(base, nombre):
            destino = (Path(base) / nombre).resolve()
            if not destino.is_relative_to(Path(base).resolve()):
                raise ValueError
            return destino.read_text()
    """,
    "chequea el enlace a mano con islink": """
        def leer(base, nombre):
            destino = os.path.normpath(os.path.join(base, nombre))
            if os.path.islink(destino) or not destino.startswith(base + os.sep):
                raise ValueError
            return open(destino).read()
    """,
    "chequea con is_symlink": """
        def leer(base, nombre):
            destino = os.path.normpath(os.path.join(base, nombre))
            if Path(destino).is_symlink() or not destino.startswith(base + os.sep):
                raise ValueError
            return open(destino).read()
    """,
    "chequea con lstat": """
        def leer(base, nombre):
            destino = os.path.normpath(os.path.join(base, nombre))
            os.lstat(destino)
            if not destino.startswith(base + os.sep):
                raise ValueError
            return open(destino).read()
    """,
    # Sin contención no hay nada que esta regla pueda decir: de eso se ocupa la regla de
    # composición. Marcarlo acá sería contar el mismo problema dos veces.
    "normpath sin ninguna comprobación": """
        def armar(base, nombre):
            return os.path.normpath(os.path.join(base, nombre))
    """,
    "un startswith sobre texto común": """
        def es_comentario(linea, prefijo):
            return linea.startswith(prefijo)
    """,
    "contención sin normalizar nada": """
        def leer(base, nombre):
            destino = Path(base) / nombre
            if not destino.is_relative_to(base):
                raise ValueError
            return destino.read_text()
    """,
}


@pytest.mark.parametrize("nombre", sorted(EVITABLE))
def test_marca_la_contencion_sobre_una_ruta_sin_resolver(tmp_path, nombre):
    assert correr(tmp_path, EVITABLE[nombre], SIN_RESOLVER), f"no marcó: {nombre}"


@pytest.mark.parametrize("nombre", sorted(SEGURO))
def test_se_calla_cuando_el_enlace_esta_cubierto(tmp_path, nombre):
    assert correr(tmp_path, SEGURO[nombre], SIN_RESOLVER) == [], f"marcó de más: {nombre}"


def test_marca_el_recorrido_que_sigue_enlaces(tmp_path):
    assert correr(tmp_path, """
        def recorrer(raiz):
            return list(os.walk(raiz, followlinks=True))
    """, WALK)


def test_no_marca_el_recorrido_normal(tmp_path):
    """El default de os.walk ya es no seguir enlaces: marcarlo sería marcar todo os.walk."""
    assert correr(tmp_path, """
        def recorrer(raiz):
            return list(os.walk(raiz))
    """, WALK) == []


def test_no_marca_followlinks_apagado_explicito(tmp_path):
    assert correr(tmp_path, """
        def recorrer(raiz):
            return list(os.walk(raiz, followlinks=False))
    """, WALK) == []
