"""Aparta los tests que necesitan el corpus de evaluación, que no es público.

Este repositorio se arma desde otro, privado, donde vive el corpus con el que se mide el motor
(el README dice por qué no se publica). Algunos tests de acá corren sobre ese corpus. Los que
lo comprueban solos ya se saltean con su motivo; los de `tests/omitidos.txt` no lo comprueban,
así que sin esto fallarían por un archivo que falta y no por un bug.

Se deseleccionan en vez de marcarse como salteados para que un «skipped» siga significando lo
que dice su motivo. La lista es corta, cada línea tiene el suyo, y `pytest -q` informa cuántos
quedaron deseleccionados.
"""

from pathlib import Path

OMITIDOS = Path(__file__).parent / "tests" / "omitidos.txt"


def _omitidos() -> set[str]:
    if not OMITIDOS.exists():
        return set()
    ids = set()
    for linea in OMITIDOS.read_text(encoding="utf-8").splitlines():
        linea = linea.split("#", 1)[0].strip()
        if linea:
            ids.add(linea)
    return ids


def pytest_collection_modifyitems(config, items):
    omitidos = _omitidos()
    if not omitidos:
        return
    quedan, afuera = [], []
    for item in items:
        # Un test parametrizado trae `[caso]` al final: se aparta entero.
        (afuera if item.nodeid.split("[", 1)[0] in omitidos else quedan).append(item)
    if afuera:
        config.hook.pytest_deselected(items=afuera)
        items[:] = quedan
