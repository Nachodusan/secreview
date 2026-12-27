"""CWE-78 en JS/TS: cualquier parámetro que llega a `exec`/`execSync`, sin lista de nombres.

**De dónde salió.** De D-065 y D-066: entre los casos de inyección con shell que el motor no ve, la
causa que más se repite es que el dato entra por un parámetro cuyo nombre no está en la lista de la
regla de producción, o que llega desestructurado. El criterio es
`results/ts_inyeccion/criterio_fuente.md`, escrito antes que la regla.

**Los tests de silencio son los que mandan, y acá más que nunca.** Sin lista de nombres, lo único
que frena el ruido es que el sumidero sea de verdad el `exec` de `child_process`. `regex.exec(x)`
está en toda base de código de JavaScript: si esta regla lo marcara, no serviría para nada.
"""

from __future__ import annotations

import shutil
import textwrap
from pathlib import Path

import pytest

from mcp_server.engine import EXPERIMENTAL_RULES_DIR, RULE_SETS
from triage.semgrep import run_semgrep, sarif_to_origins

pytestmark = pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep no está instalado")

REGLA = "js-parametro-a-sumidero-de-shell"


def correr(tmp_path: Path, codigo: str, *, rules=EXPERIMENTAL_RULES_DIR, nombre="caso.ts") -> list[int]:
    (tmp_path / nombre).write_text(textwrap.dedent(codigo).lstrip(), encoding="utf-8")
    origins = sarif_to_origins(run_semgrep(tmp_path, rules=rules, fast=True))
    return sorted(o.line for o in origins if o.rule_id == REGLA)


# --- tiene que disparar ---------------------------------------------------------------------

DISPARA = {
    "un parámetro con un nombre que la regla de producción no conoce": """
        import { exec } from "child_process";
        export function matar(puerto: string) {
          exec(`lsof -t -i:${puerto}`);
        }
    """,
    "desestructurado en una flecha: la forma de una tool MCP": """
        import { exec } from "child_process";
        server.tool("which-app", { port: z.number() }, async ({ port }) => {
          exec(`lsof -t -i tcp:${port}`, () => {});
        });
    """,
    "desestructurado y tipado con un alias, en una función": """
        import { execSync } from "node:child_process";
        type Pedido = { rama: string; destino: string };
        export function clonar({ rama, destino }: Pedido) {
          return execSync("git clone -b " + rama + " " + destino);
        }
    """,
    "el método de una clase, con el alias de promisify": """
        import { exec } from "child_process";
        import { promisify } from "util";
        const execAsync = promisify(exec);
        export class Usuarios {
          async detalles(username: string) {
            return execAsync(`getent passwd "${username}"`);
          }
        }
    """,
    "require y un objeto de child_process": """
        const cp = require("child_process");
        function compilar(archivo) {
          return cp.execSync("lessc " + archivo).toString();
        }
    """,
    "una función anónima colgada de un objeto, y el comando pasa por una variable": """
        const exec = require("child_process").exec;
        const Tesseract = {
          procesar: function (imagen, opciones) {
            const orden = "tesseract " + imagen;
            exec(orden, function () {});
          },
        };
    """,
    "el helper que ejecuta lo que le pasen: dispara, y el criterio lo acepta": """
        import { exec } from "child_process";
        export function correr(orden: string) {
          return exec(orden);
        }
    """,
}


@pytest.mark.parametrize("nombre", sorted(DISPARA))
def test_dispara(tmp_path, nombre):
    ext = "caso.js" if "require" in DISPARA[nombre] else "caso.ts"
    assert correr(tmp_path, DISPARA[nombre], nombre=ext), f"no disparó: {nombre}"


# --- tiene que quedar callada ---------------------------------------------------------------

CALLA = {
    "regex.exec: el .exec más común de JavaScript no es un comando": """
        export function parsear(texto: string) {
          const re = /(\\d+)/;
          return re.exec(texto);
        }
    """,
    "db.exec: un método exec de otra cosa": """
        export function migrar(db: any, sql: string) {
          return db.exec(sql);
        }
    """,
    "un exec definido en el mismo archivo, que no es el de child_process": """
        function exec(orden: string) { return orden.trim(); }
        export function limpiar(texto: string) {
          return exec(texto);
        }
    """,
    "execFile con lista de argumentos: el arreglo canónico, sin shell": """
        import { execFile } from "child_process";
        export function ver(puerto: string) {
          execFile("lsof", ["-t", "-i", `tcp:${puerto}`], () => {});
        }
    """,
    "spawn sin shell": """
        import { spawn } from "node:child_process";
        export function correr(archivo: string) {
          return spawn("node", [archivo]);
        }
    """,
    "el comando es un literal y el parámetro va a otro lado": """
        import { exec } from "child_process";
        export function version(destino: string) {
          exec("git --version", () => console.log(destino));
        }
    """,
    "el parámetro pasa por parseInt, saneador que la regla de producción ya reconoce": """
        import { exec } from "child_process";
        export function matar(puerto: string) {
          exec("kill " + parseInt(puerto));
        }
    """,
    "this.config no es un parámetro: la definición no se estira": """
        import { exec } from "child_process";
        export class Dump {
          config = { password: "x" };
          correr() {
            exec(`PGPASSWORD="${this.config.password}" pg_dump`);
          }
        }
    """,
}


@pytest.mark.parametrize("nombre", sorted(CALLA))
def test_calla(tmp_path, nombre):
    assert correr(tmp_path, CALLA[nombre]) == [], f"disparó y no debía: {nombre}"


# --- lo que NO ve, medido y declarado ------------------------------------------------------

LIMITACIONES = {
    "desestructurado con el tipo de objeto escrito en línea": """
        import { execSync } from "child_process";
        export function clonar({ rama, destino }: { rama: string; destino: string }) {
          return execSync("git clone -b " + rama + " " + destino);
        }
    """,
    "desestructurado con un valor por defecto": """
        import { execSync } from "child_process";
        export function clonar({ rama = "main" }) {
          return execSync("git clone -b " + rama);
        }
    """,
}


@pytest.mark.parametrize("nombre", sorted(LIMITACIONES))
@pytest.mark.xfail(strict=True, reason="Semgrep no liga el parámetro desestructurado en estas dos formas")
def test_limitacion_conocida(tmp_path, nombre):
    """Dos formas que la regla debería ver y no ve. Se probaron cuatro variantes del patrón y
    ninguna las alcanza: es del motor de patrones, no de la regla. `strict=True` hace que este test
    FALLE el día que empiecen a disparar, que es la señal para mudarlas a DISPARA."""
    assert correr(tmp_path, LIMITACIONES[nombre]), f"sigue sin disparar: {nombre}"


# --- las condiciones de entrada al cajón ----------------------------------------------------

def test_no_esta_en_el_conjunto_de_produccion(tmp_path):
    """Apagada de verdad: con el conjunto `all` no puede emitir nada."""
    assert EXPERIMENTAL_RULES_DIR not in RULE_SETS["all"]
    codigo = DISPARA["un parámetro con un nombre que la regla de producción no conoce"]
    for d in RULE_SETS["all"]:
        assert correr(tmp_path, codigo, rules=d) == []
