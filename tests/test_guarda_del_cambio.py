"""El detector de «este cambio agrega un chequeo antes de esta línea» (E5b-2).

Criterio: `results/guardas/criterio_mecanismo.md`, escrito antes que el detector. Los ejemplos de
acá están escritos a mano, con nombres inventados: ninguno sale de un caso real.

Lo que estos tests cuidan más: que **sólo cuente lo que el cambio agrega**, y que el módulo **no
esté conectado** a nada de producción.
"""

from __future__ import annotations

import difflib
import textwrap
from pathlib import Path

import pytest

from agent.diff import parse_unified_diff
from triage.guarda_del_cambio import chequeos_agregados, es_validador

RAIZ = Path(__file__).resolve().parents[1]


def cambio(tmp_path: Path, antes: str | None, despues: str, nombre: str = "caso.py"):
    """Escribe `despues` en disco y devuelve el diff de `antes` a `despues`, ya parseado."""
    despues = textwrap.dedent(despues).lstrip("\n")
    (tmp_path / nombre).write_text(despues, encoding="utf-8")
    viejo = [] if antes is None else textwrap.dedent(antes).lstrip("\n").splitlines()
    cuerpo = list(difflib.unified_diff(viejo, despues.splitlines(), "/dev/null" if antes is None else f"a/{nombre}",
                                       f"b/{nombre}", lineterm="", n=3))
    return parse_unified_diff("\n".join([f"diff --git a/{nombre} b/{nombre}", *cuerpo]) + "\n")


def linea_de(tmp_path: Path, marca: str, nombre: str = "caso.py") -> int:
    return next(i for i, l in enumerate((tmp_path / nombre).read_text().splitlines(), 1) if marca in l)


def chequeos(tmp_path: Path, antes: str | None, despues: str, marca: str, nombre: str = "caso.py"):
    diff = cambio(tmp_path, antes, despues, nombre)
    return chequeos_agregados(diff, tmp_path, nombre, linea_de(tmp_path, marca, nombre))


PY_ANTES = """
    import subprocess

    def instalar(nombre):
        partes = ["herramienta", "agregar", nombre]
        subprocess.run(partes, check=True)
"""

# --- tiene que encontrar la guarda que el cambio agrega --------------------------------------

DISPARA_PY = {
    "una llamada a un validador con nombre": ("llamada_a_validador", """
        import subprocess

        def instalar(nombre):
            validate_name(nombre)
            partes = ["herramienta", "agregar", nombre]
            subprocess.run(partes, check=True)
    """),
    "un validador que devuelve el dato": ("llamada_a_validador", """
        import subprocess

        def instalar(nombre):
            nombre = ensure_safe(nombre)
            partes = ["herramienta", "agregar", nombre]
            subprocess.run(partes, check=True)
    """),
    "una expresión regular que corta": ("condicional_que_corta", """
        import re
        import subprocess

        def instalar(nombre):
            if not re.match(r"^[a-z0-9_-]+$", nombre):
                raise ValueError("nombre inválido")
            partes = ["herramienta", "agregar", nombre]
            subprocess.run(partes, check=True)
    """),
    "una lista permitida, con la condición en varias líneas": ("condicional_que_corta", """
        import subprocess

        def instalar(nombre):
            if nombre and not esta_en_la_lista(
                nombre, PERMITIDOS
            ):
                raise ValueError(
                    f"{nombre} no está permitido"
                )
            partes = ["herramienta", "agregar", nombre]
            subprocess.run(partes, check=True)
    """),
    "un chequeo que devuelve en vez de tirar": ("condicional_que_corta", """
        import subprocess

        def instalar(nombre):
            if nombre.startswith("/") or ".." in nombre:
                return None
            partes = ["herramienta", "agregar", nombre]
            subprocess.run(partes, check=True)
    """),
}


@pytest.mark.parametrize("caso", sorted(DISPARA_PY))
def test_encuentra_la_guarda_en_python(tmp_path, caso):
    clase, despues = DISPARA_PY[caso]
    encontrados = chequeos(tmp_path, PY_ANTES, despues, "subprocess.run(")
    assert [c.clase for c in encontrados] == [clase], caso


TS_ANTES = """
    import { readFile } from "fs/promises";

    export async function leer(clave: string) {
      const ruta = armarRuta(clave);
      return readFile(ruta);
    }
"""

DISPARA_TS = {
    "expresión regular con throw en el bloque": ("condicional_que_corta", """
        import { readFile } from "fs/promises";

        export async function leer(clave: string) {
          if (!/^[a-zA-Z0-9_.-]+$/.test(clave)) {
            throw new Error("clave inválida");
          }
          const ruta = armarRuta(clave);
          return readFile(ruta);
        }
    """),
    "condicional de una línea": ("condicional_que_corta", """
        import { readFile } from "fs/promises";

        export async function leer(clave: string) {
          if (clave.includes("..")) throw new Error("clave inválida");
          const ruta = armarRuta(clave);
          return readFile(ruta);
        }
    """),
    "validador en camelCase": ("llamada_a_validador", """
        import { readFile } from "fs/promises";

        export async function leer(clave: string) {
          validateKey(clave);
          const ruta = armarRuta(clave);
          return readFile(ruta);
        }
    """),
    "validador con await y asignación": ("llamada_a_validador", """
        import { readFile } from "fs/promises";

        export async function leer(clave: string) {
          const limpia = await this.checkAccess(clave);
          const ruta = armarRuta(limpia);
          return readFile(ruta);
        }
    """),
}


@pytest.mark.parametrize("caso", sorted(DISPARA_TS))
def test_encuentra_la_guarda_en_typescript(tmp_path, caso):
    clase, despues = DISPARA_TS[caso]
    encontrados = chequeos(tmp_path, TS_ANTES, despues, "return readFile(", "caso.ts")
    assert [c.clase for c in encontrados] == [clase], caso


def test_dice_si_el_chequeo_usa_un_nombre_de_la_linea_marcada(tmp_path):
    con = chequeos(tmp_path, PY_ANTES, DISPARA_PY["una expresión regular que corta"][1], "partes = [")
    assert con and con[0].comparte_nombre          # `nombre` está en la guarda y en la línea
    sin = chequeos(tmp_path, PY_ANTES, DISPARA_PY["una expresión regular que corta"][1], "subprocess.run(")
    assert sin and not sin[0].comparte_nombre      # `subprocess.run(partes, …)` no nombra `nombre`


# --- tiene que quedar callado ---------------------------------------------------------------

def test_una_guarda_que_ya_estaba_no_cuenta(tmp_path):
    """Lo central de D-086: sólo lo que el cambio agrega. Acá la guarda está en las dos versiones y
    el cambio toca otra línea de la misma función."""
    con_guarda = DISPARA_PY["una expresión regular que corta"][1]
    despues = con_guarda.replace('"agregar"', '"sumar"')
    assert chequeos(tmp_path, con_guarda, despues, "subprocess.run(") == []


def test_un_archivo_nuevo_no_dispara(tmp_path):
    """Si todo es «agregado» no se sabe qué sumó el cambio. Así se miden los corpus: no puede
    cambiar ninguno de sus números."""
    assert chequeos(tmp_path, None, DISPARA_PY["una expresión regular que corta"][1], "subprocess.run(") == []


CALLA_PY = {
    "sólo pregunta si existe": """
        import subprocess

        def instalar(nombre):
            if not nombre:
                raise ValueError("falta el nombre")
            partes = ["herramienta", "agregar", nombre]
            subprocess.run(partes, check=True)
    """,
    "sólo pregunta si es None": """
        import subprocess

        def instalar(nombre):
            if nombre is None:
                return None
            partes = ["herramienta", "agregar", nombre]
            subprocess.run(partes, check=True)
    """,
    "un condicional que no corta": """
        import subprocess

        def instalar(nombre):
            if nombre.startswith("x"):
                nombre = nombre[1:]
            partes = ["herramienta", "agregar", nombre]
            subprocess.run(partes, check=True)
    """,
    "una llamada cualquiera, que no es un validador": """
        import subprocess

        def instalar(nombre):
            registrar(nombre)
            checkout(nombre)
            partes = ["herramienta", "agregar", nombre]
            subprocess.run(partes, check=True)
    """,
    "la guarda está después de la línea marcada": """
        import subprocess

        def instalar(nombre):
            partes = ["herramienta", "agregar", nombre]
            subprocess.run(partes, check=True)
            validate_name(nombre)
    """,
    "la guarda está en otra función": """
        import subprocess

        def otra(nombre):
            validate_name(nombre)

        def instalar(nombre):
            partes = ["herramienta", "agregar", nombre]
            subprocess.run(partes, check=True)
    """,
}


@pytest.mark.parametrize("caso", sorted(CALLA_PY))
def test_calla_en_python(tmp_path, caso):
    assert chequeos(tmp_path, PY_ANTES, CALLA_PY[caso], "subprocess.run(") == [], caso


CALLA_TS = {
    "sólo pregunta si existe": """
        import { readFile } from "fs/promises";

        export async function leer(clave: string) {
          if (!clave) {
            throw new Error("falta la clave");
          }
          const ruta = armarRuta(clave);
          return readFile(ruta);
        }
    """,
    "compara con undefined": """
        import { readFile } from "fs/promises";

        export async function leer(clave: string) {
          if (clave === undefined) return null;
          const ruta = armarRuta(clave);
          return readFile(ruta);
        }
    """,
}


@pytest.mark.parametrize("caso", sorted(CALLA_TS))
def test_calla_en_typescript(tmp_path, caso):
    assert chequeos(tmp_path, TS_ANTES, CALLA_TS[caso], "return readFile(", "caso.ts") == [], caso


# --- los nombres ----------------------------------------------------------------------------

@pytest.mark.parametrize("nombre", ["validate_name", "validateKey", "security_checks", "_verify_source",
                                    "ensure_safe", "sanitizeFilename", "assert_allowed", "is_valid_host",
                                    "isSafePath", "isAllowed", "guard_input"])
def test_nombres_que_cuentan_como_validador(nombre):
    assert es_validador(nombre)


@pytest.mark.parametrize("nombre", ["checkout", "checkbox", "recheck", "guardrail", "get_validated", "registrar",
                                    "is_empty", "isBlocked", "run"])
def test_nombres_que_no_cuentan(nombre):
    """Por palabra entera, no por subcadena: `checkout` no es `check`."""
    assert not es_validador(nombre)


# --- no está conectado ----------------------------------------------------------------------

def test_ningun_modulo_de_produccion_lo_importa():
    """El detector es para medir. Conectarlo al informe o al semáforo es una decisión del usuario,
    y este test falla el día que alguien lo haga sin pasar por ahí."""
    culpables = []
    for carpeta in ("mcp_server", "agent", "llm_audit", "triage", "runner", "scoring", "codeindex", "rastreo",
                    "privacidad"):
        base = RAIZ / carpeta
        if not base.exists():
            continue
        for p in base.rglob("*.py"):
            if p.name == "guarda_del_cambio.py":
                continue
            if "guarda_del_cambio" in p.read_text(encoding="utf-8", errors="replace"):
                culpables.append(str(p.relative_to(RAIZ)))
    assert not culpables, f"el detector quedó conectado en: {culpables}"
