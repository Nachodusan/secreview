"""CWE-78 en JS/TS: un parámetro que llega al **texto** de un comando de shell (E5a, etapa 2).

**Prendida el 2026-12-07 (D-091).** Vive en `triage/semgrep_rules/javascript_comandos.yaml`.

Criterio: `results/ts_inyeccion/criterio_e5a.md`, escrito antes que la regla. Es la regla de A1d
con sus dos defectos corregidos (D-067): reconoce el `exec` ligado con `var` o `let`, y mira el
comando en vez de la llamada entera.

**Ningún ejemplo de acá sale de un caso real.** Son formas escritas a mano, con nombres inventados.
Los tests de silencio son los que mandan: sin lista de nombres, lo único que frena el ruido es que
el sumidero sea de verdad un shell.
"""

from __future__ import annotations

import hashlib
import shutil
import textwrap
from pathlib import Path

import pytest
import yaml

from mcp_server.engine import EXPERIMENTAL_RULES_DIR, RULE_SETS
from triage import gen_js_comando_de_shell as gen
from triage.semgrep import run_semgrep, sarif_to_origins

pytestmark = pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep no está instalado")

REGLA = gen.ID


@pytest.fixture(scope="module")
def solo_la_regla(tmp_path_factory) -> Path:
    """Un directorio con esta regla sola: lo que dispare se le puede atribuir."""
    d = tmp_path_factory.mktemp("regla-e5a")
    (d / "javascript.yaml").write_text(
        gen.volcar({"rules": [gen.regla()]}), encoding="utf-8")
    return d


def correr(tmp_path: Path, codigo: str, reglas: Path, nombre: str = "caso.ts") -> list[int]:
    (tmp_path / nombre).write_text(textwrap.dedent(codigo).lstrip(), encoding="utf-8")
    origins = sarif_to_origins(run_semgrep(tmp_path, rules=reglas, fast=True))
    return sorted(o.line for o in origins if o.rule_id == REGLA)


# --- tiene que disparar ---------------------------------------------------------------------

DISPARA_TS = {
    "un parámetro con un nombre cualquiera": """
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
    "el alias sobre un objeto importado con el prefijo node:, ligado con let": """
        import * as cp from "node:child_process";
        import { promisify } from "util";
        let correrAsync = promisify(cp.exec);
        export async function listar(carpeta: string) {
          await correrAsync("ls " + carpeta, { timeout: 5 });
        }
    """,
    "importada con otro nombre": """
        import { exec as lanzar } from "node:child_process";
        export function listar(carpeta: string) {
          lanzar("ls " + carpeta);
        }
    """,
    "el campo de un objeto que llega como parámetro": """
        import { execSync } from "child_process";
        export const tool = async (input: { command: string }) => {
          return execSync(input.command);
        };
    """,
    "el helper que ejecuta lo que le pasen: dispara, y el criterio lo acepta": """
        import { exec } from "child_process";
        export function correr(orden: string) {
          return exec(orden);
        }
    """,
}

DISPARA_JS = {
    # El defecto 1 de D-067: la regla de A1d sólo contemplaba `const`.
    "exec ligado con var desde require": """
        var exec = require('child_process').exec;
        function escanear(interfaz) {
          exec('iwpriv ' + interfaz + ' set Sitio=1', function () {});
        }
    """,
    "exec ligado con let desde require": """
        let exec = require("child_process").exec;
        function listar(carpeta) {
          exec(`ls ${carpeta}`);
        }
    """,
    "exec ligado con var desde un objeto de child_process": """
        var childProcess = require('child_process');
        var exec = childProcess.exec;
        function matar(pid) {
          exec('taskkill /pid ' + pid + ' /T /F', function () {});
        }
    """,
    "desestructurado y renombrado desde require, con el prefijo node:": """
        var { execSync: correr } = require('node:child_process');
        function listar(carpeta) {
          return correr('ls ' + carpeta);
        }
    """,
    "require en el lugar": """
        function listar(carpeta) {
          require('child_process').exec('ls ' + carpeta);
        }
    """,
    "el alias de promisify sobre un require": """
        const util = require('util');
        const execP = util.promisify(require('child_process').exec);
        async function listar(carpeta) {
          await execP('ls ' + carpeta);
        }
    """,
    "una función anónima colgada de un objeto, y el comando pasa por una variable": """
        const exec = require("child_process").exec;
        const Lector = {
          procesar: function (imagen, opciones) {
            const orden = "leer " + imagen;
            exec(orden, function () {});
          },
        };
    """,
    # Variante 2 (E5a-2): desestructurar desde una variable que ya es el módulo.
    "desestructurado desde una variable que ya es el módulo": """
        const child_process = require('child_process');
        const { exec, execFile } = child_process;
        function listar(carpeta) {
          exec('ls ' + carpeta);
        }
    """,
    "el alias de promisify sobre un exec desestructurado desde una variable": """
        const child_process = require('child_process');
        const { promisify } = require('util');
        const { exec } = child_process;
        const correr = promisify(exec);
        async function version(programa) {
          const ordenes = { a: `${programa} --version` };
          await correr(ordenes[programa]);
        }
    """,
    "desestructurado y renombrado desde una variable": """
        const cp = require('node:child_process');
        const { execSync: correr } = cp;
        function listar(carpeta) {
          return correr('ls ' + carpeta);
        }
    """,
    # Con `shell: true` también hay un shell, aunque la función sea spawn o execFile.
    "spawn con shell: true": """
        const { spawn } = require('child_process');
        function correr(orden) {
          spawn(orden, { shell: true });
        }
    """,
    "spawn con shell: true y el dato en los argumentos": """
        const { spawn } = require('child_process');
        function correr(extra) {
          spawn('git', extra, { stdio: 'inherit', shell: true });
        }
    """,
    "execFile con shell: true": """
        const { execFile } = require('child_process');
        function correr(orden) {
          execFile(orden, [], { shell: true }, () => {});
        }
    """,
}


@pytest.mark.parametrize("nombre", sorted(DISPARA_TS))
def test_dispara_en_typescript(tmp_path, solo_la_regla, nombre):
    assert correr(tmp_path, DISPARA_TS[nombre], solo_la_regla), f"no disparó: {nombre}"


@pytest.mark.parametrize("nombre", sorted(DISPARA_JS))
def test_dispara_en_javascript(tmp_path, solo_la_regla, nombre):
    assert correr(tmp_path, DISPARA_JS[nombre], solo_la_regla, "caso.js"), f"no disparó: {nombre}"


# --- tiene que quedar callada ---------------------------------------------------------------

CALLA = {
    # El defecto 2 de D-067: el comando es un literal y el parámetro va en las opciones.
    "comando literal, el parámetro va en el entorno": """
        import { execSync } from "child_process";
        export function correr(proceso: any) {
          return execSync('npm run --silent ruta', { env: proceso.env });
        }
    """,
    "comando literal, el parámetro es el directorio de trabajo": """
        import { exec } from "child_process";
        export function estado(carpeta: string, listo: any) {
          exec("git status", { cwd: carpeta }, listo);
        }
    """,
    "comando literal, el parámetro se usa en el callback": """
        import { exec } from "child_process";
        export function version(destino: string) {
          exec("git --version", () => console.log(destino));
        }
    """,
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
    "promisify de un exec que no es el de child_process": """
        import { promisify } from "util";
        export function consultar(db: any, sql: string) {
          const correr = promisify(db.exec);
          return correr(sql);
        }
    """,
    "execFile con lista de argumentos: el arreglo canónico, sin shell": """
        import { execFile } from "child_process";
        export function ver(puerto: string) {
          execFile("lsof", ["-t", "-i", `tcp:${puerto}`], () => {});
        }
    """,
    "el alias de promisify(execFile): tampoco hay shell": """
        import { execFile } from "child_process";
        import { promisify } from "util";
        const execFileAsync = promisify(execFile);
        export async function listar(carpeta: string) {
          await execFileAsync("ls", [carpeta]);
        }
    """,
    "spawn sin shell": """
        import { spawn } from "node:child_process";
        export function correr(archivo: string) {
          return spawn("node", [archivo]);
        }
    """,
    "spawn con shell: false": """
        import { spawn } from "child_process";
        export function listar(carpeta: string) {
          spawn("ls", [carpeta], { shell: false });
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
def test_calla(tmp_path, solo_la_regla, nombre):
    assert correr(tmp_path, CALLA[nombre], solo_la_regla) == [], f"disparó y no debía: {nombre}"


# --- variante 2: lo que devuelve un comando -------------------------------------------------

def test_el_pid_de_un_proceso_no_dispara(tmp_path, solo_la_regla):
    """La falsa alarma de D-085: `child = exec(cmd)` y después `exec('kill ' + child.pid)`. El
    número de proceso lo pone el sistema operativo. La primera línea sí tiene que disparar."""
    codigo = """
        const child_process = require('child_process');
        function leer(imagen) {
          const hijo = child_process.exec('leer ' + imagen, function () {});
          setTimeout(function () {
            child_process.exec('kill ' + hijo.pid, function () {});
          }, 1000);
        }
    """
    assert correr(tmp_path, codigo, solo_la_regla, "caso.js") == [3]


def test_la_salida_de_un_comando_usada_en_otro_sigue_disparando(tmp_path, solo_la_regla):
    """Lo que el criterio de E5a-2 pedía y no se pudo: limpiar TODO lo que devuelve un sumidero.
    Semgrep no deja limpiar el resultado sin limpiar el argumento. Queda escrito para que el día
    que cambie se note: hoy la segunda línea dispara."""
    codigo = """
        const { execSync } = require('child_process');
        function rama(nombre) {
          const salida = execSync('git rev-parse ' + nombre);
          execSync('echo ' + salida);
        }
    """
    assert correr(tmp_path, codigo, solo_la_regla, "caso.js") == [3, 4]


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
def test_limitacion_conocida(tmp_path, solo_la_regla, nombre):
    """Las mismas dos formas que la regla de A1d no veía. Volví a probar: el patrón con el tipo en
    línea coincide con la función, pero el rastreo no arranca desde ese parámetro. `strict=True`
    hace que este test FALLE el día que empiecen a disparar."""
    assert correr(tmp_path, LIMITACIONES[nombre], solo_la_regla), f"sigue sin disparar: {nombre}"


# --- prendida (D-091) -----------------------------------------------------------------------

def test_el_archivo_de_produccion_es_exactamente_lo_que_sale_del_generador():
    """Si alguien edita el YAML a mano, o cambia el generador sin regenerar, esto lo avisa."""
    assert gen.PRODUCCION.read_text(encoding="utf-8") == gen.archivo_de_produccion(), \
        "corré `python -m triage.gen_js_comando_de_shell`"
    assert yaml.safe_load(gen.PRODUCCION.read_text(encoding="utf-8"))["rules"] == [gen.regla_de_produccion()]


def test_lo_que_se_prendio_es_la_variante_que_se_midio():
    """D-088 y D-090 midieron la variante 2 (huella `161b6f1c…`, registrada en el lock del holdout).
    En producción cambia una sola cosa: cómo se escriben los lenguajes (`js`, `ts`), que para
    Semgrep son los mismos que `javascript`, `typescript`. Si difiere en algo más, lo prendido no
    es lo medido."""
    medida, prendida = gen.regla("v2"), gen.regla_de_produccion()
    assert {k for k in medida if medida[k] != prendida[k]} == {"languages"}
    assert prendida["languages"] == ["js", "ts"] and medida["languages"] == ["javascript", "typescript"]
    huella = hashlib.sha256(gen.volcar([medida]).encode()).hexdigest()
    assert huella == "161b6f1c019de87e9456b886022dd570501d39f5661d9b29b11f24315a20516e"


def test_la_primera_variante_se_regenera_identica_a_la_que_se_midio():
    """D-085 midió la variante 1 (commit `b9902d2`). Su informe habla de esa regla: si el generador
    deja de poder armarla tal cual, el número de D-085 queda sin regla que lo respalde."""
    assert gen.regla() == gen.regla("v2") != gen.regla("v1")
    huella = hashlib.sha256(gen.volcar([gen.regla("v1")]).encode()).hexdigest()
    assert huella == "bae388dcc31e69db2d3f6afb5b401362e6a20a495ad120f943e0273453d205f9"


def test_esta_prendida_en_el_conjunto_de_produccion(tmp_path):
    """Hasta D-091 este test exigía lo contrario. El usuario la prendió después del holdout (D-090)."""
    assert gen.PRODUCCION.parent in RULE_SETS["all"]
    assert set(correr(tmp_path, DISPARA_TS["un parámetro con un nombre cualquiera"], gen.PRODUCCION.parent)) == {3}
    assert set(correr(tmp_path, DISPARA_JS["exec ligado con var desde require"], gen.PRODUCCION.parent, "caso.js")) == {3}


def test_en_produccion_calla_donde_callaba_al_medirla(tmp_path):
    """La misma regla con los lenguajes escritos de otra forma: los silencios tienen que seguir."""
    for nombre in ("comando literal, el parámetro va en el entorno", "regex.exec: el .exec más común de JavaScript no es un comando",
                   "execFile con lista de argumentos: el arreglo canónico, sin shell"):
        assert correr(tmp_path, CALLA[nombre], gen.PRODUCCION.parent) == [], nombre


def test_el_cajon_volvio_a_tener_solo_las_dos_reglas_apagadas():
    """Las de A1c y A1d siguen en el cajón como se midieron; la que se prendió ya no está ahí."""
    assert EXPERIMENTAL_RULES_DIR not in RULE_SETS["all"]
    ids = [r["id"] for r in yaml.safe_load((EXPERIMENTAL_RULES_DIR / "javascript.yaml").read_text("utf-8"))["rules"]]
    assert ids == ["js-alias-promisify-exec-desde-argumento", "js-parametro-a-sumidero-de-shell"]
