"""CWE-88 · un valor no literal que se vuelve **opción** del programa que se ejecuta.

**De dónde salió.** Del diagnóstico de los 5 `CWE-78` de `corpus/mcp_servers` y de la muestra de
commits MCP. Contado el 2026-11-29: hay **11 advisories** de esta clase en los pools descargados,
y **4 ya tienen par armado** en el corpus —2 en `dev` etiquetados `CWE-78`, 2 en `holdout`
etiquetados `CWE-88`—.

**Qué es, y en qué se diferencia de su hermana.** `py-argv-invoca-shell` busca `["sh", "-c", X]`:
ahí hay un shell de verdad y los metacaracteres funcionan. Acá **no hay shell**. El agujero es
que un valor que empieza con `-` deja de ser un dato y pasa a ser una bandera del programa, y
muchas banderas leen archivos, los escriben o ejecutan algo: `git -c core.pager=...`,
`find -exec`, `curl -o`, `tar --to-command`.

**La forma de la regla es estructural a propósito**, y es una decisión del usuario registrada en
[`results/cwe88/plan.md`](../results/cwe88/plan.md): reconoce sólo neutralizaciones que se **ven
en la línea** —el separador `--` colocado antes del valor, o un prefijo `./`—. NO acepta "llamé a
una función que se llama `validate_algo`". Eso completaría un par más, pero es exactamente la
debilidad que D-049 le criticó a CodeQL cuando un `startswith` silenció un verdadero positivo: una
función que se llama `validate` y valida mal produce el mismo falso negativo. Un acierto comprado
con esa heurística vale menos que el cero honesto.

**Los tests de silencio son los que mandan.** Una lista de argumentos es **la forma recomendada**
de llamar a un proceso, y "un valor no literal en un argv" es casi cualquier llamada correcta. Si
esta regla marcara todas, estaría desaconsejando justo lo que hay que hacer. Por eso mira sólo
programas cuyas banderas tocan archivos o ejecutan, y sólo cuando falta el separador.
"""

from __future__ import annotations

import shutil
import textwrap
from pathlib import Path

import pytest

from mcp_server.engine import EXPERIMENTAL_RULES_DIR, RULE_SETS
from triage.semgrep import run_semgrep, sarif_to_origins

pytestmark = pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep no está instalado")

REGLA = "py-argv-valor-se-vuelve-opcion"
CABECERA = "import subprocess\n\n"


def correr(tmp_path: Path, codigo: str, *, rules=EXPERIMENTAL_RULES_DIR) -> list[int]:
    (tmp_path / "caso.py").write_text(CABECERA + textwrap.dedent(codigo).lstrip(), encoding="utf-8")
    origins = sarif_to_origins(run_semgrep(tmp_path, rules=rules, fast=True))
    return sorted(o.line for o in origins if o.rule_id == REGLA)


# --- tiene que disparar ---------------------------------------------------------------------

DISPARA = {
    "la forma del caso de awslabs: el separador está, pero DETRÁS del valor": """
        def escanear(base_ref):
            return subprocess.run(["git", "diff", base_ref, "--"], capture_output=True)
    """,
    "sin separador, un valor en zona de opciones": """
        def revisar(ref):
            return subprocess.run(["git", "checkout", ref])
    """,
    "find, cuyo -exec ejecuta": """
        def buscar(ruta):
            return subprocess.run(["find", ruta, "-name", "*.py"])
    """,
    "curl, cuyo -o escribe archivos": """
        def bajar(url):
            return subprocess.run(["curl", url])
    """,
    "tar, cuyo --to-command ejecuta": """
        def extraer(archivo):
            return subprocess.run(["tar", "-xf", archivo])
    """,
    "con ruta absoluta al programa": """
        def revisar(ref):
            return subprocess.run(["/usr/bin/git", "diff", ref])
    """,
    "el valor viene de un atributo, no de un parámetro": """
        def revisar(self):
            return subprocess.run(["git", "diff", self.ref])
    """,
}


# --- tiene que callarse ---------------------------------------------------------------------

CALLA = {
    "el separador ANTES del valor, que es la neutralización que sí se ve": """
        def ver(ruta):
            return subprocess.run(["git", "diff", "--", ruta])
    """,
    "todo literal: nadie de afuera elige nada": """
        def estado():
            return subprocess.run(["git", "status", "--porcelain"])
    """,
    "prefijo ./ sobre la ruta, que impide que empiece con guion": """
        def ver(ruta):
            return subprocess.run(["git", "diff", f"./{ruta}"])
    """,
    "sh -c es el agujero de la regla hermana, no de ésta": """
        def correr(cmd):
            return subprocess.run(["sh", "-c", cmd])
    """,
    "un programa cuyas banderas no tocan archivos ni ejecutan": """
        def decir(texto):
            return subprocess.run(["echo", texto])
    """,
    "una lista que no es un argv: no hay programa en la cabeza": """
        def juntar(a, b):
            return [a, b, "--"]
    """,
    "el separador antes, y el valor después de otro literal": """
        def ver(ruta, otro):
            return subprocess.run(["git", "log", "--", ruta, otro])
    """,
}


@pytest.mark.parametrize("caso", list(DISPARA), ids=list(DISPARA))
def test_dispara(tmp_path: Path, caso: str):
    assert correr(tmp_path, DISPARA[caso]), f"no disparó: {caso}"


@pytest.mark.parametrize("caso", list(CALLA), ids=list(CALLA))
def test_calla(tmp_path: Path, caso: str):
    lineas = correr(tmp_path, CALLA[caso])
    assert not lineas, f"disparó donde no debía ({caso}): líneas {lineas}"


def test_esta_apagada_en_produccion(tmp_path: Path):
    """La regla entra apagada, y es la condición que la deja no tocar ningún número publicado.

    Se comprueba de las dos formas que pueden fallar por separado: que el directorio
    experimental no esté en el conjunto de default, y que ninguna de las carpetas de producción
    la dispare igual.
    """
    caso = DISPARA["sin separador, un valor en zona de opciones"]
    assert EXPERIMENTAL_RULES_DIR not in RULE_SETS["all"], (
        "el directorio experimental entró en el conjunto de default")
    assert correr(tmp_path, caso) != [], "la regla no dispara ni con su propio conjunto"
    for dir_default in RULE_SETS["all"]:
        assert correr(tmp_path, caso, rules=dir_default) == [], (
            f"{dir_default.name} dispara la regla nueva")


def test_declara_cwe_88_y_no_78():
    """Si declarara CWE-78, sus aciertos se mezclarían con los de la regla hermana.

    Las dos clases comparten la familia `os_command_injection`, así que por coincidencia da igual;
    lo que no da igual es el reporte, donde hay que poder decir *"CWE-78 con shell sigue en 0"*
    aunque esta regla acierte.
    """
    import yaml

    reglas = yaml.safe_load((EXPERIMENTAL_RULES_DIR / "python.yaml").read_text(encoding="utf-8"))
    nuestra = next(r for r in reglas["rules"] if r["id"] == REGLA)
    cwes = nuestra["metadata"]["cwe"]
    assert any("CWE-88" in c for c in cwes), f"no declara CWE-88: {cwes}"
    assert not any("CWE-78" in c for c in cwes), f"declara CWE-78 y no debe: {cwes}"
