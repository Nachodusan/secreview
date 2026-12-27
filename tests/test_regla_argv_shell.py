"""CWE-78 · una lista de argumentos que invoca un shell con `-c`.

**De dónde salió.** `results/mcp_servers/` mide **0 de 5** en CWE-78, y al leer los cinco casos
uno es `argv = ["sh", "-c", command]` pasado a `sandbox.exec(argv)`. Ninguna regla del proyecto
lo ve: todas las de shell buscan `shell=True`, `os.system` o `subprocess` con una lista literal.

**Por qué una lista puede ser tan peligrosa como `shell=True`.** Una lista es segura porque el
sistema ejecuta el binario directamente y no hay shell que interprete nada. Pero si el binario
**es** un shell y el flag es `-c`, el elemento siguiente **es un script de shell**: `;`, `|`,
`$()` y los backticks vuelven a estar vivos. Es el mismo agujero con la cara de la forma segura.

**La regla mira la forma del argv, no quién lo recibe**, y eso es deliberado: en el caso que la
motivó el argv no va a `subprocess` sino a un método del propio proyecto, así que una regla
anclada en `subprocess` no lo vería nunca.

Los que más importan son los de silencio. Una lista de argumentos es **la forma recomendada** de
llamar a un proceso: si esta regla marcara cualquier lista, estaría desaconsejando justamente lo
que hay que hacer, y se apagaría el primer día.
"""

from __future__ import annotations

import shutil
import textwrap
from pathlib import Path

import pytest

from mcp_server.engine import EXPERIMENTAL_RULES_DIR, RULE_SETS
from triage.semgrep import run_semgrep, sarif_to_origins

pytestmark = pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep no está instalado")

REGLA = "py-argv-invoca-shell"
CABECERA = "import os, subprocess\n\n"


def correr(tmp_path: Path, codigo: str, *, rules=EXPERIMENTAL_RULES_DIR) -> list[int]:
    (tmp_path / "caso.py").write_text(CABECERA + textwrap.dedent(codigo).lstrip(), encoding="utf-8")
    origins = sarif_to_origins(run_semgrep(tmp_path, rules=rules, fast=True))
    return sorted(o.line for o in origins if o.rule_id == REGLA)


# --- tiene que disparar ---------------------------------------------------------------------

DISPARA = {
    "el caso real de ag2: el argv se arma y lo recibe un método propio": """
        async def execute(self, command, context):
            argv = ["sh", "-c", command]
            return await self.sandbox.exec(argv, env=None)
    """,
    "sh -c directo en la llamada": """
        def correr(cmd):
            return subprocess.run(["sh", "-c", cmd], capture_output=True)
    """,
    "bash -lc, que es -l y -c juntos": """
        def correr(cmd):
            return subprocess.run(["bash", "-lc", cmd])
    """,
    "con ruta absoluta al shell": """
        def correr(cmd):
            return subprocess.run(["/bin/sh", "-c", cmd])
    """,
    "con un f-string, que es el caso de cai": """
        def buscar(file_path, args):
            return subprocess.run(["sh", "-c", f"find {file_path} {args}"])
    """,
    "con elementos después del comando": """
        def correr(cmd, extra):
            return subprocess.run(["bash", "-c", cmd, "nombre", extra])
    """,
    "cmd /c en Windows": """
        def correr(cmd):
            return subprocess.run(["cmd.exe", "/c", cmd])
    """,
    "powershell -Command": """
        def correr(cmd):
            return subprocess.run(["powershell", "-Command", cmd])
    """,
}


@pytest.mark.parametrize("nombre", list(DISPARA))
def test_dispara(tmp_path, nombre):
    assert correr(tmp_path, DISPARA[nombre]), f"no disparó: {nombre}"


# --- tiene que callarse ---------------------------------------------------------------------

CALLA = {
    "el comando es texto fijo: no lo elige nadie de afuera": """
        def listar():
            return subprocess.run(["sh", "-c", "ls -la /var/log"])
    """,
    "una lista de argumentos normal, que es la forma CORRECTA": """
        def commitear(mensaje):
            return subprocess.run(["git", "commit", "-m", mensaje])
    """,
    "el binario no es un shell aunque haya un -c": """
        def comprimir(archivo):
            return subprocess.run(["tar", "-c", archivo])
    """,
    "sh con un script, sin -c: el argumento es una ruta, no un comando": """
        def correr(script):
            return subprocess.run(["sh", script])
    """,
    "bash con un script y sus argumentos": """
        def correr(usuario):
            return subprocess.run(["bash", "deploy.sh", usuario])
    """,
    "una lista de dos elementos cualesquiera": """
        def correr(archivo):
            return subprocess.run(["cat", archivo])
    """,
    "una lista que no es un argv": """
        def nombres(a, b):
            return ["sh", a, b]
    """,
}


@pytest.mark.parametrize("nombre", list(CALLA))
def test_se_calla(tmp_path, nombre):
    assert correr(tmp_path, CALLA[nombre]) == [], f"falso positivo: {nombre}"


# --- y tiene que estar APAGADA --------------------------------------------------------------


def test_esta_apagada_por_default(tmp_path):
    """Con el conjunto de default (`all`) no puede aparecer: el dir experimental no entra.

    Es la condición que hace que escribir la regla antes del corpus no toque ningún número
    publicado del motor. Se comprueba de las dos formas que pueden fallar por separado: que el
    directorio no esté en el conjunto, y que ninguna regla del conjunto la dispare igual.
    """
    assert EXPERIMENTAL_RULES_DIR not in RULE_SETS["all"], (
        "el directorio experimental entró en el conjunto de default")
    assert EXPERIMENTAL_RULES_DIR in RULE_SETS["experimental"], (
        "y tiene que seguir estando en el conjunto que sí se puede prender a mano")
    assert correr(tmp_path, DISPARA["sh -c directo en la llamada"]) != []
    for dir_default in RULE_SETS["all"]:
        assert correr(tmp_path, DISPARA["sh -c directo en la llamada"],
                      rules=dir_default) == [], f"{dir_default.name} dispara la regla nueva"
