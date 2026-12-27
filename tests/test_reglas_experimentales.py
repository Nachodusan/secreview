"""El cajón de reglas escritas pero todavía no medidas, y la reja que lo mantiene afuera.

Una regla sin corpus que la mida no puede entrar en `all`: `all` es lo que corre por default
y lo que midieron todas las corridas registradas del proyecto. Si una regla nueva se cuela
ahí, los números publicados pasan a incluir algo que nadie midió y dejan de ser comparables
con las corridas anteriores.

El cajón también sirve para lo contrario de lo que parece: permite escribir una regla ANTES
de que exista el corpus que la va a medir. Eso es lo que prueba que la regla no está ajustada
a los casos —el commit de la regla es anterior al del corpus— sin que mientras tanto toque
nada de lo que ya está medido.
"""

from __future__ import annotations

import shutil
import textwrap
from pathlib import Path

import pytest
import yaml

from mcp_server.engine import EXPERIMENTAL_RULES_DIR, RULE_SETS, RULES_DIR
from triage.semgrep import run_semgrep, sarif_to_origins


def _ids(directorio: Path) -> set[str]:
    out: set[str] = set()
    for f in sorted(directorio.glob("*.yaml")):
        out |= {r["id"] for r in yaml.safe_load(f.read_text(encoding="utf-8"))["rules"]}
    return out


def test_el_conjunto_all_no_incluye_el_directorio_experimental():
    assert EXPERIMENTAL_RULES_DIR not in RULE_SETS["all"]
    assert EXPERIMENTAL_RULES_DIR not in RULE_SETS["classic"]
    assert EXPERIMENTAL_RULES_DIR not in RULE_SETS["llm"]


def test_experimental_es_all_mas_el_cajon():
    assert RULE_SETS["experimental"] == (*RULE_SETS["all"], EXPERIMENTAL_RULES_DIR)


def test_ninguna_regla_experimental_esta_tambien_en_produccion():
    """Si una regla se mudó a producción, tiene que salir del cajón: si no, corre dos veces."""
    repetidas = _ids(EXPERIMENTAL_RULES_DIR) & _ids(RULES_DIR)
    assert not repetidas, f"estas reglas están en los dos lados: {sorted(repetidas)}"


def test_el_cajon_no_esta_vacio_y_sus_reglas_declaran_cwe():
    reglas = [r for f in sorted(EXPERIMENTAL_RULES_DIR.glob("*.yaml"))
              for r in yaml.safe_load(f.read_text(encoding="utf-8"))["rules"]]
    assert reglas
    for r in reglas:
        assert r["metadata"]["cwe"], f"{r['id']} no declara CWE"


@pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep no está instalado")
def test_una_regla_experimental_no_dispara_con_el_conjunto_de_produccion(tmp_path: Path):
    """La prueba de verdad: el mismo código, marcado solo cuando se pide el cajón."""
    (tmp_path / "caso.py").write_text(textwrap.dedent("""\
        import os


        def leer(base, nombre):
            destino = os.path.normpath(os.path.join(base, nombre))
            if not destino.startswith(base + os.sep):
                raise ValueError
            return open(destino).read()
    """), encoding="utf-8")
    de_produccion = {o.rule_id for o in sarif_to_origins(run_semgrep(tmp_path, rules=RULES_DIR, fast=True))}
    del_cajon = {o.rule_id for o in sarif_to_origins(
        run_semgrep(tmp_path, rules=EXPERIMENTAL_RULES_DIR, fast=True))}
    assert "py-contencion-sin-resolver-symlink" not in de_produccion
    assert "py-contencion-sin-resolver-symlink" in del_cajon
