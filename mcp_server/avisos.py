"""Por qué es peligroso y cómo se arregla, una línea de cada cosa, por CWE.

El catálogo vive en `avisos.yaml` y este módulo es lo único que lo lee. Está separado del motor
a propósito: `mcp_server/engine.py` lo tocan las tres sesiones (ver `COORDINACION.md`), así que
el cambio allá tiene que ser el más chico posible.

**Esto explica; no detecta.** El catálogo sólo llena `explanation` y la primera línea de
`fix.guidance`, que son campos del contrato que nada puntúa: ni `runner/`, ni `scoring/`, ni
`triage/` los leen. Agregar un CWE acá no puede mover ningún número publicado. Por eso el
sanitizador de un CWE sin especialista —CWE-918 y sus 12 reglas, por ejemplo— se agrega acá y no
inventando un especialista nuevo: los sumideros de un especialista se le muestran al modelo del
triaje como hechos deterministas, y eso sí cambiaría dos tiers ya medidos.

Criterio y números de antes: `results/mcp/criterio_avisos.md`.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

import yaml

from scoring.cwe import families_of, normalize_cwe

AVISOS_YAML = Path(__file__).with_name("avisos.yaml")

# El prefijo que cada analizador le pone a su propio texto: "Semgrep OSS py-shell-command: ...".
# Se saca para poder comparar el mensaje de la regla con el `title`, que ya lo trae sin prefijo.
_SEPARADOR = ": "
_CAMINO = " Camino: "


@dataclass(frozen=True)
class Aviso:
    """Las dos líneas de un CWE, más los términos que el test de anti-deriva vigila."""

    danger: str
    fix: str
    key: tuple[str, ...] = field(default=())


@lru_cache(maxsize=1)
def catalogo() -> dict[str, Aviso]:
    """CWE normalizado → aviso. Tal como está en el YAML, sin familias."""
    crudo = yaml.safe_load(AVISOS_YAML.read_text(encoding="utf-8")) or {}
    out: dict[str, Aviso] = {}
    for cwe, v in crudo.items():
        clave = normalize_cwe(str(cwe)) or str(cwe)
        out[clave] = Aviso(danger=" ".join(str(v["danger"]).split()),
                           fix=" ".join(str(v["fix"]).split()),
                           key=tuple(v.get("key") or ()))
    return out


@lru_cache(maxsize=1)
def _por_familia() -> dict[str, Aviso]:
    """Familia → aviso, para el CWE que no está nombrado pero comparte familia con uno que sí.

    Si dos CWE de la misma familia tienen aviso propio, el primero por número gana: es sólo un
    respaldo, y el camino normal es que el CWE esté nombrado.
    """
    out: dict[str, Aviso] = {}
    for cwe, aviso in sorted(catalogo().items(), key=_orden):
        for fam in families_of(cwe):
            out.setdefault(fam, aviso)
    return out


def _orden(par: tuple[str, Aviso]) -> int:
    try:
        return int(par[0].split("-")[1])
    except (IndexError, ValueError):
        return 10**9


def aviso_de(cwe: str) -> Aviso | None:
    """El aviso de este CWE: por número, y si no está, por familia. `None` si no hay ninguno."""
    clave = normalize_cwe(cwe) or cwe
    directo = catalogo().get(clave)
    if directo is not None:
        return directo
    porfam = _por_familia()
    return next((porfam[f] for f in sorted(families_of(clave)) if f in porfam), None)


def mensaje_propio(reasoning: str) -> str:
    """El texto de un analizador sin su prefijo. Lo que queda es comparable con el `title`."""
    return reasoning.split(_SEPARADOR, 1)[1].strip() if _SEPARADOR in reasoning else reasoning.strip()


def _sin_el_eco(cuerpo: str, base: str) -> str:
    """El mensaje de la regla sin la parte que el `title` ya dice.

    Las reglas de ruta mandan el mensaje y después la nota de la línea de uso ("La ruta se usa en
    la línea N..."), y el `title` se corta en 120 caracteres: el mensaje entero empieza entonces
    con el `title` y lo que agrega viene atrás. Repetir el pedazo común no informa de nada, así
    que se recorta y queda sólo lo nuevo. Si no hay nada nuevo, no queda nada.
    """
    if not base or not cuerpo:
        return cuerpo
    if cuerpo == base:
        return ""
    if not cuerpo.startswith(base):
        return cuerpo
    resto = cuerpo[len(base):]
    # El `title` se corta en 120 caracteres y el corte puede caer en mitad de una palabra: el
    # `conn.execute(query)` del título termina en `conn.execute(quer`, y restar el prefijo tal
    # cual dejaba el pedazo `y)` suelto al principio de la explicación. Si el resto no arranca
    # en un límite limpio, se tira lo que queda del token partido.
    if resto and not resto[0].isspace() and resto[0] not in ".;:,!?)]}":
        corte = resto.find(" ")
        resto = "" if corte < 0 else resto[corte:]
    return resto.lstrip(" .;:,-–—`)]}").strip()


def explicacion(cwe: str, reasonings: list[str], title: str, *, tope: int) -> str:
    """`explanation` del contrato: por qué es peligroso, y lo que los analizadores agreguen.

    Antes esto era el eco del `title` con el nombre del analizador adelante —723 de 748 hallazgos
    medidos—, así que el campo no decía nada. Ahora arranca con el peligro de la clase de
    sumidero y sólo conserva el texto de un analizador cuando aporta algo que el `title` no
    tiene: el camino que encontró, o el mensaje de una segunda regla distinta.
    """
    base = title.rstrip("…").strip().rstrip(".")
    extra: list[str] = []
    for r in dict.fromkeys(x.strip() for x in reasonings if x and x.strip()):
        cuerpo = mensaje_propio(r)
        cabeza, _, camino = cuerpo.partition(_CAMINO)
        cabeza = _sin_el_eco(cabeza.strip().rstrip("."), base)
        if cabeza:
            extra.append(cabeza if cabeza.endswith((".", "!", "?")) else cabeza + ".")
        if camino.strip():
            extra.append(f"{_CAMINO.strip()} {camino.strip()}")

    aviso = aviso_de(cwe)
    partes = ([aviso.danger] if aviso else []) + list(dict.fromkeys(extra))
    texto = " ".join(p for p in partes if p).strip()
    if not texto:
        # Sin catálogo y sin nada que agregar: se dice que no se sabe, no se rellena con el eco.
        texto = f"No curated description for {cwe}: read the line and judge it by hand."
    return (texto[: tope - 1] + "…") if len(texto) > tope else texto
