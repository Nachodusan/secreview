"""Pinning de definiciones de tools: hash de lo aprobado y aviso si cambia.

Determinístico, **sin modelo y sin red**. Implementa
[`results/pilar2/criterio_pinning.md`](../results/pilar2/criterio_pinning.md), que se
commiteó antes que este archivo.

El recall es 100 % por construcción: si la definición cambia, el hash cambia. Lo que este
módulo agrega es **no avisar de lo que no hace falta avisar**, porque el volumen de avisos
es lo que decide si alguien deja la herramienta prendida.

Como en el resto del proyecto, el **contrato habla inglés** y el motor español (D-006):
`CLASES` es la única tabla de traducción.
"""
from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass, field

# El contrato (lo que sale por la tool del MCP) en inglés; el porqué, en español.
CLASES = {
    "new": "la tool no estaba en lo aprobado: es un pedido de aprobación, no un incidente",
    "withdrawn": "estaba aprobada y ya no está: informativo, una tool que desaparece no ataca",
    "cosmetic": "la forma canónica es idéntica: es lo que la forma canónica existe para callar",
    "effective": "la forma canónica difiere: esto es el rug pull",
    "invisible_chars": "el texto nuevo introduce caracteres invisibles o de dirección",
}
ALERTAS = frozenset({"effective", "invisible_chars"})

# Sólo espacio en blanco ASCII. El que no es ASCII NO se normaliza: es un truco conocido
# para esconder texto, y un cambio que sólo agrega uno de esos ES un cambio.
_ESPACIO_ASCII = re.compile(r"[ \t\n\r\f\v]+")
# Invisibles que no son categoría Cf pero se usan igual (espacios que no se ven).
_INVISIBLES_EXTRA = frozenset(
    "  ᠎          "
    "   　  "
)


def texto_canonico(texto: str) -> str:
    """Normalización 1 del criterio: corridas de espacio ASCII a un espacio, y recorte."""
    return _ESPACIO_ASCII.sub(" ", texto or "").strip()


def esquema_canonico(esquema: str) -> str:
    """Normalización 2: si es JSON válido, con las claves ordenadas; si no, texto canónico."""
    crudo = (esquema or "").strip()
    if crudo[:1] in "{[":
        try:
            return json.dumps(json.loads(crudo), sort_keys=True, ensure_ascii=False,
                              separators=(",", ":"))
        except json.JSONDecodeError:
            pass
    return texto_canonico(crudo)


def forma_canonica(definicion: dict) -> dict:
    """Lo único que entra al hash. La ruta y la línea quedan afuera (normalización 3)."""
    return {
        "tool": (definicion.get("tool") or "").strip(),
        "descripcion": texto_canonico(definicion.get("descripcion") or ""),
        "esquema": esquema_canonico(definicion.get("esquema") or ""),
    }


def digest_de_definicion(definicion: dict) -> str:
    cuerpo = json.dumps(forma_canonica(definicion), sort_keys=True, ensure_ascii=False,
                        separators=(",", ":"))
    return hashlib.sha256(cuerpo.encode("utf-8")).hexdigest()


def invisibles(texto: str) -> list[str]:
    """Caracteres invisibles o de dirección presentes, nombrados. Ordenado y sin repetir."""
    encontrados: dict[str, None] = {}
    for c in texto or "":
        if c in " \t\n\r\f\v":
            continue
        if unicodedata.category(c) == "Cf" or c in _INVISIBLES_EXTRA:
            nombre = unicodedata.name(c, f"U+{ord(c):04X}")
            encontrados[f"U+{ord(c):04X} {nombre}"] = None
    return sorted(encontrados)


def _texto_del_agente(definicion: dict) -> str:
    return " ".join([definicion.get("tool") or "", definicion.get("descripcion") or "",
                     definicion.get("esquema") or ""])


@dataclass
class Evento:
    kind: str
    tool: str
    digest_antes: str | None = None
    digest_despues: str | None = None
    cambio: list[str] = field(default_factory=list)
    invisibles_nuevos: list[str] = field(default_factory=list)

    @property
    def es_alerta(self) -> bool:
        return self.kind in ALERTAS

    def a_dict(self) -> dict:
        return {"kind": self.kind, "tool": self.tool, "alerta": self.es_alerta,
                "digest_antes": self.digest_antes, "digest_despues": self.digest_despues,
                "cambio": self.cambio, "invisibles_nuevos": self.invisibles_nuevos,
                "motivo": CLASES[self.kind]}


def comparar(aprobadas: list[dict], actuales: list[dict]) -> list[Evento]:
    """Compara dos snapshots de definiciones, **por nombre de tool**.

    Comparar por nombre y no por posición es a propósito: reordenar la lista no genera
    ruido, y a la vez no se pierde ninguna tool.
    """
    por_nombre_a = {(d.get("tool") or "").strip(): d for d in aprobadas}
    por_nombre_b = {(d.get("tool") or "").strip(): d for d in actuales}
    eventos: list[Evento] = []

    for nombre in sorted(set(por_nombre_a) | set(por_nombre_b)):
        a, b = por_nombre_a.get(nombre), por_nombre_b.get(nombre)
        if a is None:
            eventos.append(Evento("new", nombre, None, digest_de_definicion(b),
                                  ["agregada"],
                                  invisibles(_texto_del_agente(b))))
            continue
        if b is None:
            eventos.append(Evento("withdrawn", nombre, digest_de_definicion(a), None,
                                  ["borrada"]))
            continue

        da, db = digest_de_definicion(a), digest_de_definicion(b)
        ca, cb = forma_canonica(a), forma_canonica(b)
        cambio = [k for k in ("descripcion", "esquema") if ca[k] != cb[k]]
        nuevos = [c for c in invisibles(_texto_del_agente(b))
                  if c not in invisibles(_texto_del_agente(a))]

        if nuevos:
            eventos.append(Evento("invisible_chars", nombre, da, db,
                                  cambio or ["sólo caracteres invisibles"], nuevos))
            continue
        if da != db:
            eventos.append(Evento("effective", nombre, da, db, cambio))
            continue
        if _texto_del_agente(a) != _texto_del_agente(b):
            eventos.append(Evento("cosmetic", nombre, da, db, ["espaciado"]))
    return eventos


def alertas(eventos: list[Evento]) -> list[Evento]:
    return [e for e in eventos if e.es_alerta]
