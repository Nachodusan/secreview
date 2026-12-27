"""Las reglas de SSRF de Python: un `.get` genérico cuenta sólo si quien lo recibe parece un cliente.

**De dónde salió.** De la prueba de campo C4 (D-068): `diccionario.get(clave)` contado como un GET
de HTTP, 49 hallazgos. D-055 ya había sacado la forma de dos argumentos (`d.get(clave, default)`);
quedaba la de uno, que por la llamada es idéntica a `client.get(url)`.

**Qué cambió (D-074).** El sumidero `$CLIENT.get($U, ...)` queda sólo cuando el receptor parece un
cliente HTTP: por el nombre de su último tramo, o porque en la misma función se creó con un
constructor conocido. Se midió como candidata, fuera del motor, contra
`results/reglas_prendidas/criterio_dict_get.md` (D-073): cumplió las siete condiciones, y el usuario
la prendió.

La regla vieja se puede volver a generar con `gen_classic.py --variante dict-get-ancho`, para
repetir la comparación. Estos tests fijan que el defecto no vuelve, que la variante es exactamente
la regla de antes, y qué dispara y qué no, incluido el costo conocido.
"""

from __future__ import annotations

import re
import shutil
import textwrap
from pathlib import Path

import pytest
import yaml

from llm_audit.rules import gen_classic
from triage.semgrep import run_semgrep, sarif_to_origins

RAIZ = Path(__file__).resolve().parents[1]
PRODUCCION = RAIZ / "llm_audit" / "rules"
REGLA = "classic-py-api-arg-to-ssrf"
VIEJO = {"pattern": "$CLIENT.get($U, ...)"}
NUEVOS = gen_classic.get_de_cliente()


@pytest.fixture(scope="module")
def ancha(tmp_path_factory) -> Path:
    """La regla como era antes de D-074, generada aparte. El motor no la carga."""
    destino = tmp_path_factory.mktemp("dict_get_ancho")
    gen_classic.main(["--variante", "dict-get-ancho", "--out", str(destino)])
    return destino


def _reglas(directorio: Path, archivo: str) -> dict[str, dict]:
    datos = yaml.safe_load((directorio / archivo).read_text(encoding="utf-8"))
    return {r["id"]: r for r in datos["rules"]}


def _alternativas(regla: dict) -> list:
    return regla["pattern-sinks"][0]["patterns"][0]["pattern-either"]


# --- producción ------------------------------------------------------------------------------

def test_las_reglas_de_ssrf_de_produccion_llevan_el_get_con_filtro_de_receptor():
    prod = _reglas(PRODUCCION, "python_classic.yaml")
    ssrf = [i for i in prod if i.endswith("-to-ssrf")]
    assert ssrf
    assert len(NUEVOS) == 2 and all(x["patterns"][0] == VIEJO for x in NUEVOS)
    for i in ssrf:
        alternativas = _alternativas(prod[i])
        assert all(x in alternativas for x in NUEVOS)
        assert VIEJO not in alternativas, "volvió el `.get` sin filtro: es el defecto de D-068"
        # la exclusión de D-055 sigue en su lugar
        assert {"pattern-not": "$D.get($K, $V)"} in prod[i]["pattern-sinks"][0]["patterns"]


def test_el_yaml_de_produccion_es_lo_que_da_el_generador():
    """Nadie editó a mano el archivo generado, y el generador no quedó a medio cambiar."""
    antes = {p.name: p.read_bytes() for p in PRODUCCION.glob("*.yaml")}
    gen_classic.main([])
    assert {p.name: p.read_bytes() for p in PRODUCCION.glob("*.yaml")} == antes


def test_la_lista_de_nombres_mira_el_ultimo_tramo_del_receptor():
    patron = re.compile(gen_classic.DICT_GET_REGEX)
    for cliente in ("session", "client", "self.http_client", "self.requests_wrapper", "runner_client",
                    "self._session", "aiohttp.ClientSession()", "requests.Session()", "downloader"):
        assert patron.match(cliente), cliente
    for mapa in ("cache", "d", "kwargs", "data", "agent_store", "_host_reg", "self.store", "request.form",
                 "request.environ", "spec.executor.config", "_MODEL_PROFILES", "os.environ"):
        assert not patron.match(mapa), mapa


def test_el_costo_aceptado_queda_fijado_en_la_lista():
    """Lo que D-074 acepta perder: un cliente con un nombre que no dice nada. Si alguien amplía la
    lista y esto empieza a matchear, tiene que ser a propósito y con criterio nuevo."""
    patron = re.compile(gen_classic.DICT_GET_REGEX)
    for opaco in ("self.s", "conn", "api"):
        assert not patron.match(opaco), opaco


# --- la variante es exactamente la regla de antes --------------------------------------------

def test_generar_la_variante_no_cambia_las_reglas_de_produccion(ancha):
    antes = {p.name: p.read_bytes() for p in PRODUCCION.glob("*.yaml")}
    gen_classic.main(["--variante", "dict-get-ancho", "--out", str(ancha)])
    assert {p.name: p.read_bytes() for p in PRODUCCION.glob("*.yaml")} == antes


def test_la_variante_solo_difiere_en_el_get_generico_de_las_reglas_de_ssrf(ancha):
    prod, vieja = _reglas(PRODUCCION, "python_classic.yaml"), _reglas(ancha, "python_classic.yaml")
    assert list(prod) == list(vieja)
    distintas = [i for i in prod if prod[i] != vieja[i]]
    assert sorted(distintas) == sorted(i for i in prod if i.endswith("-to-ssrf"))
    for i in distintas:
        a, b = _alternativas(prod[i]), _alternativas(vieja[i])
        assert VIEJO in b and VIEJO not in a
        # sacando los dos nuevos y poniendo el viejo en su lugar, es la misma lista
        idx = a.index(NUEVOS[0])
        assert a[idx:idx + 2] == NUEVOS
        assert a[:idx] + [VIEJO] + a[idx + 2:] == b
        # la exclusión de D-055 y todo lo demás de la regla, igual
        assert prod[i]["pattern-sinks"][0]["patterns"][1:] == vieja[i]["pattern-sinks"][0]["patterns"][1:]
        assert {k: v for k, v in prod[i].items() if k != "pattern-sinks"} == \
               {k: v for k, v in vieja[i].items() if k != "pattern-sinks"}
    # JavaScript no se toca
    assert _reglas(PRODUCCION, "javascript_classic.yaml") == _reglas(ancha, "javascript_classic.yaml")


# --- qué dispara y qué no, con Semgrep -------------------------------------------------------

semgrep = pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep no está instalado")


def correr(tmp_path: Path, codigo: str, rules: Path) -> list[int]:
    caso = tmp_path / "caso"
    caso.mkdir(exist_ok=True)
    (caso / "caso.py").write_text(textwrap.dedent(codigo).lstrip(), encoding="utf-8")
    origins = sarif_to_origins(run_semgrep(caso, rules=rules, fast=True))
    return sorted(o.line for o in origins if o.rule_id == REGLA)


MAPAS = """
    PERFILES = {}

    def perfil(name):
        return PERFILES.get(name)

    def buscar(key, cache):
        return cache.get(key)

    class Repo:
        def leer(self, key):
            return self.store.get(key)

    def campo(key, request):
        return request.form.get(key)
"""

CLIENTES_POR_NOMBRE = """
    def bajar(url, session):
        return session.get(url)

    class Cliente:
        def bajar(self, url):
            return self.http_client.get(url, timeout=3)

        def envuelto(self, url):
            return self.requests_wrapper.get(url)
"""

CLIENTES_POR_CONSTRUCTOR = """
    import aiohttp
    import httpx
    import requests

    def uno(url):
        s = requests.Session()
        return s.get(url)

    def dos(url):
        with httpx.Client() as c:
            return c.get(url)

    async def tres(url):
        async with aiohttp.ClientSession() as s:
            return await s.get(url)
"""

DIRECTO = """
    import requests

    def bajar(url):
        return requests.get(url, timeout=3)
"""

COSTO_CONOCIDO = """
    class Cliente:
        def bajar(self, url):
            return self.s.get(url)

    def otro(url, conn):
        return conn.get(url)
"""


@semgrep
def test_la_regla_vieja_marcaba_los_mapas(tmp_path, ancha):
    """El defecto, fijado contra la variante: es lo que la regla de producción hacía hasta D-074."""
    assert correr(tmp_path, MAPAS, ancha) == [4, 7, 11, 14]


@semgrep
def test_produccion_calla_los_mapas(tmp_path):
    assert correr(tmp_path, MAPAS, PRODUCCION) == []


@semgrep
def test_produccion_sigue_marcando_un_cliente_por_su_nombre(tmp_path, ancha):
    assert correr(tmp_path, CLIENTES_POR_NOMBRE, PRODUCCION) == \
        correr(tmp_path, CLIENTES_POR_NOMBRE, ancha) == [2, 6, 9]


@semgrep
def test_produccion_sigue_marcando_un_cliente_por_como_se_creo(tmp_path, ancha):
    assert correr(tmp_path, CLIENTES_POR_CONSTRUCTOR, PRODUCCION) == \
        correr(tmp_path, CLIENTES_POR_CONSTRUCTOR, ancha) == [7, 11, 15]


@semgrep
def test_produccion_no_toca_requests_get(tmp_path, ancha):
    assert correr(tmp_path, DIRECTO, PRODUCCION) == correr(tmp_path, DIRECTO, ancha) == [4]


@semgrep
def test_el_costo_conocido_un_cliente_con_un_nombre_que_no_dice_nada(tmp_path, ancha):
    """Lo que el criterio declaró que se pierde y D-074 aceptó: un cliente que es atributo de una
    clase o que entra por parámetro, con un nombre que no lo delata. La regla vieja lo veía;
    producción, no."""
    assert correr(tmp_path, COSTO_CONOCIDO, ancha) == [3, 6]
    assert correr(tmp_path, COSTO_CONOCIDO, PRODUCCION) == []
