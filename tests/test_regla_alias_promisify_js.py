"""CWE-78 en JS/TS por un alias: `const execAsync = promisify(exec)` y después `execAsync(...)`.

**De dónde salió.** Del diagnóstico A1b (D-065): en 3 de los 4 casos de inyección de comandos en
TypeScript que el motor no veía, el sumidero era un alias de `exec` armado con `promisify`, que la
regla de producción no lista. Esos 4 casos **no validan** la regla: se escribió mirándolos. La
validación es un conjunto ciego sorteado **después** de commitear esto
(`results/ts_inyeccion/criterio_arreglo.md`).

**Los tests de silencio son los que mandan**, igual que en CWE-88. El arreglo canónico de esta
clase es pasar de `exec(texto)` a `execFile(programa, [args])`; una regla que marcara también el
alias de `execFile` no distinguiría el código arreglado del vulnerable. Por eso la mitad de este
archivo es código correcto que tiene que quedar callado.
"""

from __future__ import annotations

import shutil
import textwrap
from pathlib import Path

import pytest
import yaml

from mcp_server.engine import EXPERIMENTAL_RULES_DIR, RULE_SETS
from triage.semgrep import run_semgrep, sarif_to_origins

pytestmark = pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep no está instalado")

RAIZ = Path(__file__).resolve().parents[1]
REGLA = "js-alias-promisify-exec-desde-argumento"


def correr(tmp_path: Path, codigo: str, *, rules=EXPERIMENTAL_RULES_DIR, nombre="caso.ts") -> list[int]:
    (tmp_path / nombre).write_text(textwrap.dedent(codigo).lstrip(), encoding="utf-8")
    origins = sarif_to_origins(run_semgrep(tmp_path, rules=rules, fast=True))
    return sorted(o.line for o in origins if o.rule_id == REGLA)


# --- tiene que disparar ---------------------------------------------------------------------

DISPARA = {
    "la forma del diagnóstico: alias al tope del archivo, template string en una función": """
        import { exec } from "child_process";
        import { promisify } from "util";
        const execAsync = promisify(exec);
        export async function convertir(filePath: string) {
          return await execAsync(`markitdown "${filePath}"`);
        }
    """,
    "el alias con otro nombre: se reconoce por su definición, no por cómo se llama": """
        import { exec } from "node:child_process";
        import { promisify } from "node:util";
        const correrComando = promisify(exec);
        export async function instalar(command: string) {
          return correrComando(command, { cwd: "/tmp" });
        }
    """,
    "util.promisify y el método de una clase": """
        import * as util from "util";
        import { exec } from "child_process";
        const run = util.promisify(exec);
        export class Servicio {
          async bajar(url: string) {
            const orden = "curl -s " + url;
            return run(orden);
          }
        }
    """,
    "promisify sobre child_process.exec": """
        import * as cp from "child_process";
        import { promisify } from "util";
        let execAsync = promisify(cp.exec);
        export async function ver(path: string) {
          return execAsync("ls " + path);
        }
    """,
    "en JavaScript con require": """
        const { exec } = require("child_process");
        const { promisify } = require("util");
        const execAsync = promisify(exec);
        async function clonar(url) {
          await execAsync(`git clone ${url}`);
        }
    """,
}


@pytest.mark.parametrize("nombre", sorted(DISPARA))
def test_dispara(tmp_path, nombre):
    ext = "caso.js" if "JavaScript" in nombre else "caso.ts"
    assert correr(tmp_path, DISPARA[nombre], nombre=ext), f"no disparó: {nombre}"


# --- tiene que quedar callada ---------------------------------------------------------------

CALLA = {
    "el arreglo canónico: alias de execFile con lista de argumentos": """
        import { execFile } from "child_process";
        import { promisify } from "util";
        const execFileAsync = promisify(execFile);
        export async function convertir(filePath: string) {
          return await execFileAsync("markitdown", [filePath]);
        }
    """,
    "el comando es un literal: no hay dato que entre": """
        import { exec } from "child_process";
        import { promisify } from "util";
        const execAsync = promisify(exec);
        export async function version(path: string) {
          return await execAsync("git --version");
        }
    """,
    "una función que se llama execAsync pero viene de otro lado": """
        import { execAsync } from "./mi-wrapper-seguro";
        export async function convertir(filePath: string) {
          return await execAsync(`markitdown "${filePath}"`);
        }
    """,
    "el parámetro no está en la lista de nombres de la regla: la fuente no se ensanchó": """
        import { exec } from "child_process";
        import { promisify } from "util";
        const execAsync = promisify(exec);
        export async function correr(input: { command: string }) {
          return await execAsync(input.command);
        }
    """,
    "el dato pasa por un saneador que la regla de producción ya reconoce": """
        import { exec } from "child_process";
        import { promisify } from "util";
        const execAsync = promisify(exec);
        export async function matar(value: string) {
          return await execAsync("kill " + parseInt(value));
        }
    """,
    "promisify de otra cosa: un alias de fs.readFile no es un sumidero de comandos": """
        import { readFile } from "fs";
        import { promisify } from "util";
        const leer = promisify(readFile);
        export async function abrir(path: string) {
          return await leer(path);
        }
    """,
}


@pytest.mark.parametrize("nombre", sorted(CALLA))
def test_calla(tmp_path, nombre):
    assert correr(tmp_path, CALLA[nombre]) == [], f"disparó y no debía: {nombre}"


# --- las condiciones de entrada al cajón ----------------------------------------------------

def test_no_esta_en_el_conjunto_de_produccion():
    """Apagada de verdad: con el conjunto `all`, que es el default, no puede emitir nada."""
    assert EXPERIMENTAL_RULES_DIR not in RULE_SETS["all"]
    assert EXPERIMENTAL_RULES_DIR in RULE_SETS["experimental"]


def test_con_las_reglas_de_produccion_el_caso_del_diagnostico_sigue_sin_verse(tmp_path):
    """El control: el mismo código, con el conjunto de producción, da cero de ESTA regla.
    Si esto empezara a dar hallazgos, la regla se habría prendido sin pasar por el punto de parada."""
    codigo = DISPARA["la forma del diagnóstico: alias al tope del archivo, template string en una función"]
    for d in RULE_SETS["all"]:
        assert correr(tmp_path, codigo, rules=d) == []


def test_las_fuentes_son_las_mismas_que_las_de_produccion():
    """Decisión 2 del criterio: este paso no ensancha la fuente. Si la lista de nombres de la regla
    de producción cambia, ésta tiene que cambiar igual, y este test es el que avisa."""
    def regex_de(ruta: Path, ident: str) -> str:
        regla = next(r for r in yaml.safe_load(ruta.read_text(encoding="utf-8"))["rules"] if r["id"] == ident)
        return next(p["metavariable-regex"]["regex"]
                    for p in regla["pattern-sources"][0]["patterns"] if "metavariable-regex" in p)

    prod = regex_de(RAIZ / "llm_audit" / "rules" / "javascript_classic.yaml", "classic-js-api-arg-to-cmd")
    mia = regex_de(EXPERIMENTAL_RULES_DIR / "javascript.yaml", REGLA)
    assert mia == prod
