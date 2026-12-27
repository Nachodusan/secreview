"""Genera la regla `js-parametro-a-comando-de-shell` (E5a, etapa 2). **Prendida desde D-091.**

## Dónde vive, y cómo llegó ahí

En producción: `triage/semgrep_rules/javascript_comandos.yaml`, que entra en el conjunto `all`. El
usuario la prendió el 2026-12-07 («Sí, préndela», D-091) después de que pasara su criterio en
desarrollo (D-088) y de la única corrida del holdout congelado para medirla (D-090: en TypeScript
con shell, de 1 a 4 de 7; gana 3 casos, no pierde ninguno, Python idéntico, p = 0,25).

Lo que se prendió es **la variante 2 tal como se midió**, con una sola diferencia de forma: en
producción declara `languages: [js, ts]`, como el resto de `triage/semgrep_rules/`, en vez de
`[javascript, typescript]`. Para Semgrep son los mismos lenguajes; hay un test que exige que no
difieran en nada más, y `regla("v2")` sigue devolviendo la medida, con su huella.

Lo que sigue es la historia de la regla, de cuando estaba apagada.

Criterio: `results/ts_inyeccion/criterio_e5a.md`, escrito antes que esta regla. Es la idea de A1d
—cualquier parámetro que llega a un shell, sin lista de nombres— con los dos defectos que D-067
dejó escritos, corregidos:

1. **El `exec` ligado con `var` o `let`.** `var exec = require('child_process').exec` no disparaba:
   la regla de A1d sólo contemplaba `const`. Acá el patrón de ligadura va **sin** palabra clave
   (`$E = require(...).exec`), que Semgrep hace coincidir con `const`, `let` y `var`.
2. **El sumidero es el texto del comando, no la llamada.** `execSync("npm run x", { env: p })`
   disparaba porque el parámetro estaba *en algún lado* de la llamada. Acá el foco está en el
   primer argumento (`$CMD`).

Se genera, y no se escribe a mano, porque hay siete maneras de nombrar una función de
`child_process` (import por nombre, renombrado, objeto, `require`, prefijo `node:`…) y cada una se
repite para tres familias de llamadas: escritas a mano son 480 líneas donde un error de tipeo no
se ve. `tests/test_regla_parametro_a_comando_js.py` exige que el YAML de producción sea
exactamente lo que sale de acá.

    .venv/bin/python -m triage.gen_js_comando_de_shell          # reescribe el archivo de producción
    .venv/bin/python -m triage.gen_js_comando_de_shell --ver    # sólo lo imprime

## Variante 2 (E5a-2, `results/ts_inyeccion/criterio_e5a2.md`)

La primera variante (D-085) falló su criterio por dos defectos, que ésta corrige y nada más:

- **el número de un proceso no es el dato de entrada.** `child = exec(cmd)` devuelve un proceso, y
  `exec('kill ' + child.pid)` disparaba porque el rastreo arrastraba la marca. Ahora `.pid` es un
  saneador (más angosto que lo que pedía el criterio; el porqué está en `regla()`);
- **`const { exec } = child_process`**, desestructurado desde una variable y no desde el `require`.

La primera variante se regenera tal cual con `--variante v1`: su medición habla de esa regla, y un
test exige que siga saliendo idéntica.

*(Mientras estuvo apagada vivía en `triage/semgrep_rules_experimental/`, que no entra en `all`.)*
"""

from __future__ import annotations

import argparse
from pathlib import Path

import yaml

PRODUCCION = Path(__file__).resolve().parent / "semgrep_rules" / "javascript_comandos.yaml"
ID = "js-parametro-a-comando-de-shell"
# Como se llaman los lenguajes en `triage/semgrep_rules/` (las claves de `RULE_LANGUAGES` del motor).
LENGUAJES_DE_PRODUCCION = ["js", "ts"]
CABECERA = """\
# Inyección de comandos en JavaScript/TypeScript: un parámetro que llega al texto de un comando
# que se ejecuta con un shell. PRENDIDA el 2026-12-07 por decisión del usuario (D-091).
#
# GENERADO por triage/gen_js_comando_de_shell.py: no editar a mano. Para cambiarlo:
#     .venv/bin/python -m triage.gen_js_comando_de_shell
#
# Qué se midió antes de prenderla: en desarrollo, 14 de 24 casos por línea contra 6 (D-088); a
# ciegas, en el holdout congelado para esto, TypeScript con shell de 1 a 4 de 7, sin perder ningún
# caso y sin tocar Python; con tres casos de diferencia no se distingue del azar (D-090).
#
# Qué NO hace, medido: no reconoce el código arreglado con una guarda (sigue avisando, D-086); no
# ve comandos que pasan por un envoltorio de terceros ni `execFile`/`spawn` sin shell.
"""

# El módulo, con o sin el prefijo `node:`. Semgrep resuelve `child_process.exec` por su cuenta
# cuando el import no lleva prefijo; con `node:` no, y por eso hay patrones aparte.
MODULO = {"metavariable-regex": {"metavariable": "$M", "regex": "^(node:)?child_process$"}}

# Pasan el texto por un shell siempre.
DE_SHELL = "^(exec|execSync)$"
# Sólo pasan por un shell si las opciones dicen `shell: true`.
CON_OPCION = "^(spawn|spawnSync|execFile|execFileSync)$"

# Las mismas fuentes que la regla de A1d: cualquier parámetro, incluidos los desestructurados.
FUENTES = [
    "function $F(..., $P, ...) { ... }",
    "function (..., $P, ...) { ... }",
    "class $C { ... $F(..., $P, ...) { ... } ... }",
    "(..., $P, ...) => { ... }",
    "(..., $P, ...) => $CUERPO",
    "function $F(..., {..., $P, ...}, ...) { ... }",
    "function (..., {..., $P, ...}, ...) { ... }",
    "class $C { ... $F(..., {..., $P, ...}, ...) { ... } ... }",
    "(..., {..., $P, ...}, ...) => { ... }",
    "(..., {..., $P, ...}, ...) => $CUERPO",
]

# Los mismos tres saneadores de la regla de producción. El criterio dice que no se agrega ninguno.
SANEADORES = ["path.basename(...)", "parseInt(...)", "Number(...)"]


def _nombre(regex: str) -> dict:
    return {"metavariable-regex": {"metavariable": "$FN", "regex": regex}}


def _dentro(*sentencias: str) -> list[dict]:
    """`sentencia` seguida de cualquier cosa: «más abajo en el mismo bloque»."""
    return [{"pattern-inside": s + "\n...\n"} for s in sentencias]


OBJETO = _dentro('import $CP from "$M";', 'import * as $CP from "$M";', '$CP = require("$M");')
POR_NOMBRE = _dentro('import { ..., $FN, ... } from "$M";', '{..., $FN, ...} = require("$M");')
RENOMBRADO = _dentro('import { ..., $FN as $E, ... } from "$M";', '{..., $FN: $E, ...} = require("$M");',
                     '$E = require("$M").$FN;')


# Variante 2: desestructurado desde una variable que ya es el módulo (`const { exec } = cp`).
DESDE_VARIABLE = _dentro("{..., $FN, ...} = $CP;")
DESDE_VARIABLE_RENOMBRADO = _dentro("{..., $FN: $E, ...} = $CP;")


def _desde_variable(regex: str, args: str) -> list[dict]:
    return [
        # 8. `const { exec } = child_process`, cuando Semgrep sabe que esa variable es el módulo
        {"patterns": [{"pattern-inside": "{..., $FN, ...} = child_process;\n...\n"}, _nombre(regex),
                      {"pattern": f"$FN({args})"}]},
        {"patterns": [{"pattern-inside": "{..., $FN: $E, ...} = child_process;\n...\n"}, _nombre(regex),
                      {"pattern": f"$E({args})"}]},
        # 9. lo mismo cuando el módulo se importó con `node:` y Semgrep no lo resuelve
        {"patterns": [{"pattern-either": OBJETO}, MODULO, {"pattern-either": DESDE_VARIABLE}, _nombre(regex),
                      {"pattern": f"$FN({args})"}]},
        {"patterns": [{"pattern-either": OBJETO}, MODULO, {"pattern-either": DESDE_VARIABLE_RENOMBRADO},
                      _nombre(regex), {"pattern": f"$E({args})"}]},
    ]


def llamadas(regex: str, args: str, variante: str = "v2") -> list[dict]:
    """Las maneras de llamar a una función de `child_process` cuyo nombre cumple `regex`: siete en
    la primera variante, y dos más (desestructurar desde una variable) en la segunda."""
    return [*_llamadas_v1(regex, args), *(_desde_variable(regex, args) if variante == "v2" else [])]


def _llamadas_v1(regex: str, args: str) -> list[dict]:
    return [
        # 1. lo que Semgrep resuelve solo: import por nombre, objeto, `const { exec } = require(...)`
        {"patterns": [{"pattern": f"child_process.$FN({args})"}, _nombre(regex)]},
        # 2. `require("child_process").exec(...)` en el lugar
        {"patterns": [{"pattern": f'require("$M").$FN({args})'}, MODULO, _nombre(regex)]},
        # 3. importada por su nombre, con o sin `node:`
        {"patterns": [{"pattern-either": POR_NOMBRE}, MODULO, _nombre(regex), {"pattern": f"$FN({args})"}]},
        # 4. importada con otro nombre, o ligada con const/let/var (el defecto 1 de D-067)
        {"patterns": [{"pattern-either": RENOMBRADO}, MODULO, _nombre(regex), {"pattern": f"$E({args})"}]},
        # 5. `var exec = childProcess.exec`
        {"patterns": [{"pattern-inside": "$E = child_process.$FN;\n...\n"}, _nombre(regex),
                      {"pattern": f"$E({args})"}]},
        # 6. como miembro de un objeto importado con `node:`
        {"patterns": [{"pattern-either": OBJETO}, MODULO, _nombre(regex), {"pattern": f"$CP.$FN({args})"}]},
        # 7. …y ese miembro guardado en una variable
        {"patterns": [{"pattern-either": OBJETO}, MODULO, {"pattern-inside": "$E = $CP.$FN;\n...\n"},
                      _nombre(regex), {"pattern": f"$E({args})"}]},
    ]


def alias_de_promisify(variante: str = "v2") -> dict:
    """`const execAsync = promisify(exec)` y después `execAsync(cmd)` (el hallazgo de D-065).

    A diferencia de la regla de A1c, el `exec` tiene que ser el de `child_process`: un
    `promisify(db.exec)` no es un shell.
    """
    def prom(ref: str) -> list[dict]:
        return _dentro(f"$ALIAS = promisify({ref});", f"$ALIAS = $U.promisify({ref});")

    return {"patterns": [
        {"pattern-either": [
            {"pattern-either": prom("child_process.exec")},
            {"patterns": [{"pattern-either": prom('require("$M").exec')}, MODULO]},
            {"patterns": [{"pattern-either": _dentro('import { ..., exec, ... } from "$M";',
                                                     '{..., exec, ...} = require("$M");')}, MODULO,
                          {"pattern-either": prom("exec")}]},
            {"patterns": [{"pattern-either": OBJETO}, MODULO, {"pattern-either": prom("$CP.exec")}]},
            *([] if variante == "v1" else [
                # `const { exec } = child_process; const execAsync = promisify(exec)`
                {"patterns": [{"pattern-inside": "{..., exec, ...} = child_process;\n...\n"},
                              {"pattern-either": prom("exec")}]},
                {"patterns": [{"pattern-either": OBJETO}, MODULO,
                              {"pattern-inside": "{..., exec, ...} = $CP;\n...\n"}, {"pattern-either": prom("exec")}]},
            ]),
        ]},
        {"pattern": "$ALIAS($CMD, ...)"},
    ]}


VARIANTES = ("v1", "v2")


def _sumideros(variante: str) -> list[dict]:
    return [
        *llamadas(DE_SHELL, "$CMD, ...", variante),
        alias_de_promisify(variante),
        # Con `shell: true` el programa y sus argumentos se pegan en una sola línea de shell.
        *llamadas(CON_OPCION, "$CMD, ..., {..., shell: true, ...}, ...", variante),
        *llamadas(CON_OPCION, "$X, $CMD, ..., {..., shell: true, ...}, ...", variante),
    ]


def regla(variante: str = "v2") -> dict:
    if variante not in VARIANTES:
        raise ValueError(f"variante desconocida: {variante!r}")
    saneadores = [{"pattern": s} for s in SANEADORES]
    if variante == "v2":
        # El número de un proceso lo pone el sistema operativo, no quien llama. Sin esto,
        # `child = exec(cmd)` deja «sucio» a `child.pid` y `exec('kill ' + child.pid)` dispara.
        #
        # El criterio pedía más: que TODO lo que devuelve un sumidero quedara limpio. No se puede
        # escribir en Semgrep: poner la llamada como saneador limpia también su argumento, y la
        # regla deja de disparar en todo (probado). Queda esto, más angosto, declarado antes de
        # medir. La salida de un comando usada en otro comando sigue disparando: hay un test.
        saneadores.append({"pattern": "$PROC.pid"})
    return {
        "id": ID,
        "languages": ["javascript", "typescript"],
        "severity": "WARNING",
        "message": "Un parámetro de la función llega al texto de un comando que se ejecuta con un shell",
        "metadata": {"cwe": ["CWE-78: OS Command Injection"], "confidence": "LOW", "source_kind": "api_arg"},
        "mode": "taint",
        "pattern-sources": [{"patterns": [{"pattern-either": [{"pattern-inside": f} for f in FUENTES]},
                                          {"focus-metavariable": "$P"}]}],
        "pattern-sinks": [{"patterns": [
            {"pattern-either": _sumideros(variante)},
            # El defecto 2 de D-067: cuenta el comando, no cualquier argumento de la llamada.
            {"focus-metavariable": "$CMD"},
        ]}],
        "pattern-sanitizers": [{"pattern-either": saneadores}],
    }


class _Volcador(yaml.SafeDumper):
    def ignore_aliases(self, data) -> bool:  # noqa: D102
        return True


def volcar(dato) -> str:
    """YAML **sin anclas ni alias** (`&id001` / `*id001`).

    No es estética: los patrones de arriba comparten objetos de Python (`MODULO`, `OBJETO`), y
    `yaml.safe_dump` los escribe una vez y después los referencia. El motor rápido de Semgrep
    (`--experimental`, el que usa el producto) no entiende esas referencias y rechaza la regla
    entera con «Wrong field for a pattern». Todo el que escriba esta regla a disco pasa por acá.
    """
    return yaml.dump(dato, Dumper=_Volcador, allow_unicode=True, sort_keys=False, width=200)


def regla_de_produccion() -> dict:
    """La variante 2 que se midió, con los lenguajes escritos como en `triage/semgrep_rules/`."""
    return {**regla("v2"), "languages": list(LENGUAJES_DE_PRODUCCION)}


def archivo_de_produccion() -> str:
    return CABECERA + volcar({"rules": [regla_de_produccion()]})


def escribir(destino: Path = PRODUCCION) -> None:
    destino.write_text(archivo_de_produccion(), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ver", action="store_true", help="imprime la regla y no toca el cajón")
    ap.add_argument("--variante", choices=VARIANTES, default="v2",
                    help="v1 es la que midió D-085; sólo se puede imprimir, el cajón lleva la v2")
    args = ap.parse_args(argv)
    if args.variante != "v2" and not args.ver:
        ap.error("la variante v1 sólo se imprime (--ver): el cajón lleva la v2")
    if args.ver:
        print(volcar({"rules": [regla(args.variante)]}), end="")
    else:
        escribir()
        print(f"regla {ID} escrita en {PRODUCCION}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
