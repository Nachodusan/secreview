"""Casos del criterio de SQL y SSRF analizados con el conjunto de producción."""

from __future__ import annotations

import shutil
import textwrap
from pathlib import Path

import pytest

from mcp_server.engine import RULE_SETS
from triage.semgrep import archivos_ilegibles, run_semgrep, sarif_to_origins

pytestmark = pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep no está instalado")

SQL = "py-sql-dynamic-query-method"
SSRF = "classic-py-api-arg-to-ssrf"


class FalsoPositivo(AssertionError):
    """La regla bajo prueba marcó código que el criterio acepta."""


SILENCIO = [
    pytest.param(SQL, """
        from sqlalchemy import select

        def buscar(session, User, uid):
            return session.execute(select(User).where(User.id == uid))
    """,
        # El ORM construye un objeto de consulta con parámetros.
        # Callaba desde D-055; antes era un xfail.
        id="01-sql-objeto-orm",
    ),
    pytest.param(SQL, """
        def ejecutar(tool, step, command_bus, arguments, ctx, cmd):
            tool.execute(arguments)
            step.execute(ctx)
            command_bus.execute(cmd)
    """,
        # El despacho a tools y pasos no ejecuta SQL.
        # Callaba desde D-055; antes era un xfail.
        id="02-sql-execute-ajeno-a-db",
    ),
    pytest.param(SQL, """
        def buscar(cursor, uid):
            cursor.execute("SELECT * FROM t WHERE id = ?", (uid,))
            cursor.execute("SELECT * FROM t WHERE id = %s", (uid,))
    """, id="03-sql-parametrizado"),
    pytest.param(SQL, """
        from sqlalchemy import text

        def consultar(conn):
            return conn.execute(text("SELECT 1"))
    """,
        # text() recibe una consulta enteramente literal.
        # Callaba desde D-055; antes era un xfail.
        id="04-sql-literal-envuelto",
    ),
    pytest.param(SQL, '''
        def listar(cursor):
            return cursor.execute("""
                SELECT id, nombre
                FROM t
                WHERE activo = 1
                ORDER BY nombre
            """)
    ''', id="05-sql-literal-multilinea"),
    pytest.param(SSRF, """
        import requests

        def consultar(item):
            item_id = item
            return requests.get(f"https://catalogo.example.invalid/v1/items/{item_id}")
    """,
        # El argumento solo ocupa un segmento de ruta y el host es fijo.
        # Callaba desde D-055; antes era un xfail.
        id="09-ssrf-ruta-sobre-host-fijo",
    ),
    pytest.param(SSRF, """
        from enum import Enum
        import requests

        class Catalogo(Enum):
            INVENTARIO = "https://catalogo.example.invalid/v1/inventario"

        def consultar():
            return requests.get(Catalogo.INVENTARIO.value)
    """, id="10-ssrf-catalogo-fijo"),
    pytest.param(SSRF, """
        from pathlib import Path

        def armar_ruta(filename):
            return Path("datos") / filename
    """, id="11-ssrf-ruta-de-archivo"),
    pytest.param(SSRF, """
        import requests

        HOSTS = {"catalogo.example.invalid", "inventario.example.invalid"}

        def consultar(endpoint):
            if endpoint not in HOSTS:
                raise ValueError("host fuera del catálogo")
            return requests.get(f"https://{endpoint}/recurso")
    """,
        # La lista blanca solo admite hosts del catálogo.
        marks=pytest.mark.xfail(strict=True, raises=FalsoPositivo, reason="La lista blanca solo admite hosts del catálogo."),
        id="12-ssrf-host-en-lista-blanca",
    ),
]

DISPARO = [
    pytest.param(SQL, """
        def buscar(cursor, uid):
            return cursor.execute(f"SELECT * FROM t WHERE id = {uid}")
    """, id="06-sql-interpolacion"),
    pytest.param(SQL, '''
        def buscar(cursor, nombre):
            return cursor.execute("SELECT * FROM t WHERE n = '" + nombre + "'")
    ''', id="07-sql-concatenacion"),
    pytest.param(SQL, """
        def listar(cursor, tabla):
            return cursor.execute("SELECT * FROM %s" % tabla)
    """, id="08-sql-tabla-dinamica"),
    pytest.param(SSRF, """
        import requests

        def consultar(url):
            return requests.get(url)
    """, id="13-ssrf-url-completa"),
    pytest.param(SSRF, """
        import requests

        def consultar(base_url):
            return requests.get(f"{base_url}/recurso")
    """, id="14-ssrf-base-dinamica"),
    pytest.param(SSRF, """
        from urllib.parse import urljoin
        import requests

        BASE = "https://catalogo.example.invalid/"

        def consultar(value):
            return requests.get(urljoin(BASE, value))
    """, id="15-ssrf-urljoin"),
    pytest.param(SSRF, """
        import requests

        def consultar(value):
            return requests.get(f"{value}://catalogo.example.invalid/recurso")
    """, id="16-ssrf-esquema-dinamico"),
]


def lineas_marcadas(tmp_path: Path, regla: str, codigo: str) -> list[int]:
    # Los fragmentos se escriben como entradas para Semgrep y solo se analizan estáticamente.
    (tmp_path / "caso.py").write_text(textwrap.dedent(codigo).lstrip(), encoding="utf-8")
    lineas = []
    for directorio in RULE_SETS["all"]:
        sarif = run_semgrep(tmp_path, rules=directorio, fast=True)
        assert not archivos_ilegibles(sarif)
        lineas.extend(o.line for o in sarif_to_origins(sarif) if o.rule_id == regla)
    return sorted(lineas)


@pytest.mark.parametrize(("regla", "codigo"), SILENCIO)
def test_silencio(tmp_path, regla, codigo):
    lineas = lineas_marcadas(tmp_path, regla, codigo)
    if lineas:
        raise FalsoPositivo(f"{regla} marcó las líneas {lineas}")


@pytest.mark.parametrize(("regla", "codigo"), DISPARO)
def test_disparo(tmp_path, regla, codigo):
    assert lineas_marcadas(tmp_path, regla, codigo), f"{regla} no disparó"
