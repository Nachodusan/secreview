"""Las tablas de «Métricas» del README llevan el intervalo de cada porcentaje, y es el correcto.

La tabla principal publicó durante semanas porcentajes pelados —83,0 % de recall sobre 53 casos,
que es un rango de 71 a 91— contra una regla del propio proyecto: los números van siempre con
intervalo. Las tablas de más abajo sí lo llevaban; la primera que lee cualquiera, no. Se vio en
la revisión antes de abrir el repositorio (D-194).

Se cuidan dos cosas:

  1. **Que esté.** Toda celda de una tabla de esa sección que tenga un porcentaje tiene, en la
     misma celda, un intervalo entre corchetes.
  2. **Que sea el que es.** Donde la celda trae el conteo (`42/53`, `5 de 49`), el porcentaje y
     el intervalo se recalculan con `wilson_interval` y tienen que coincidir con lo escrito, a
     los decimales con que está escrito. Un número que se toca a mano sin tocar el de al lado
     deja de pasar.
"""

from __future__ import annotations

import re
from pathlib import Path

from scoring.stats import wilson_interval

RAIZ = Path(__file__).resolve().parent.parent

_PORCENTAJE = re.compile(r"(?<![\d,])(\d+(?:,\d+)?) %")
_INTERVALO = re.compile(r"\[(\d+(?:,\d+)?)\s*–\s*(\d+(?:,\d+)?)(?: %)?\]")
_CONTEO = re.compile(r"(?<![\d,/])(\d+)(?:/| de )(\d+)(?![\d,/])")


def _celdas() -> list[tuple[int, str]]:
    """(número de línea, celda) de cada tabla de la sección «Métricas»."""
    lineas = (RAIZ / "README.md").read_text(encoding="utf-8").splitlines()
    inicio = lineas.index("## Métricas")
    fin = next(i for i in range(inicio + 1, len(lineas)) if lineas[i].startswith("## "))
    celdas = []
    for n in range(inicio, fin):
        linea = lineas[n]
        if not linea.startswith("|") or set(linea) <= set("|-: "):
            continue
        celdas += [(n + 1, c.strip().replace("*", "")) for c in linea.strip("|").split("|")]
    return celdas


def _decimales(texto: str) -> int:
    return len(texto.split(",")[1]) if "," in texto else 0


def _numero(x: float, decimales: int) -> str:
    return f"{x:.{decimales}f}".replace(".", ",")


def test_cada_porcentaje_de_las_tablas_lleva_su_intervalo():
    sin = [(n, c) for n, c in _celdas() if _PORCENTAJE.search(c) and not _INTERVALO.search(c)]
    assert not sin, f"porcentaje sin intervalo en el README (línea, celda): {sin}"


def test_el_porcentaje_y_el_intervalo_son_los_que_da_el_conteo():
    verificadas, mal = 0, []
    for n, celda in _celdas():
        intervalo = _INTERVALO.search(celda)
        fuera = celda if not intervalo else celda[:intervalo.start()] + celda[intervalo.end():]
        conteo = _CONTEO.search(fuera)
        if not (intervalo and conteo):
            continue
        k, total = int(conteo.group(1)), int(conteo.group(2))
        bajo, alto = wilson_interval(k, total)
        escrito = (intervalo.group(1), intervalo.group(2))
        calculado = (_numero(bajo * 100, _decimales(escrito[0])),
                     _numero(alto * 100, _decimales(escrito[1])))
        if escrito != calculado:
            mal.append((n, celda, f"el intervalo de {k}/{total} es {calculado}"))
        porcentaje = _PORCENTAJE.search(fuera)
        if porcentaje:
            debe = _numero(k / total * 100, _decimales(porcentaje.group(1)))
            if porcentaje.group(1) != debe:
                mal.append((n, celda, f"{k}/{total} es {debe} %"))
        verificadas += 1
    assert not mal, f"el README no coincide con sus propios conteos: {mal}"
    # Si las tablas dejan de traer el conteo, este test no puede pasar por vacío.
    assert verificadas >= 50, f"sólo {verificadas} celdas traen conteo e intervalo"


def test_la_seccion_dice_como_leer_los_corchetes_y_que_la_precision_cuenta_hallazgos():
    texto = (RAIZ / "README.md").read_text(encoding="utf-8")
    seccion = texto[texto.index("\n## Métricas\n"):]
    seccion = seccion[:seccion.index("\n## ", 1)]
    assert "intervalo de Wilson al 95 %" in seccion
    assert "La precisión cuenta **hallazgos**" in seccion
    assert "El F1 no lleva intervalo" in seccion
