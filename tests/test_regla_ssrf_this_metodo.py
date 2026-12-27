"""Las reglas de SSRF de JS/TS: un método propio cuenta como pedido de red sólo si lo parece.

**De dónde salió.** De la prueba de campo C4 (D-068 a D-070): las cinco reglas de SSRF de JS
compartían el sumidero `this.$FETCH($U, ...)`, que tomaba cualquier llamada a un método propio como
un pedido de red. Explicó 39 de 51 hallazgos de SSRF de JS en producto y 29 de los 30 revisados en
el agregado de `mcp-chrome`, donde tapó una falla real que el motor sí había marcado.

**Qué cambió (D-072).** El sumidero queda sólo cuando el nombre del método parece un pedido de red.
Se midió como candidata, fuera del motor, contra `results/reglas_prendidas/criterio_this_metodo.md`
(D-071): cumplió seis de siete condiciones, y el usuario la prendió aceptando por escrito la
excepción de la séptima.

La regla vieja se puede volver a generar con `gen_classic.py --variante this-metodo-ancho`, para
repetir la comparación. Estos tests fijan que el defecto no vuelve, que la variante es exactamente
la regla de antes, y qué dispara y qué no.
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
REGLA = "classic-js-api-arg-to-ssrf"
VIEJO = {"pattern": "this.$FETCH($U, ...)"}
NUEVO = {"patterns": [VIEJO, {"metavariable-regex": {
    "metavariable": "$FETCH", "regex": gen_classic.THIS_METODO_REGEX}}]}
LAS_CINCO = sorted(f"classic-js-{f}-to-ssrf" for f in ("http-param", "upload", "config", "model-path", "api-arg"))


@pytest.fixture(scope="module")
def ancha(tmp_path_factory) -> Path:
    """La regla como era antes de D-072, generada aparte. El motor no la carga."""
    destino = tmp_path_factory.mktemp("this_metodo_ancho")
    gen_classic.main(["--variante", "this-metodo-ancho", "--out", str(destino)])
    return destino


def _reglas(directorio: Path) -> dict[str, dict]:
    datos = yaml.safe_load((directorio / "javascript_classic.yaml").read_text(encoding="utf-8"))
    return {r["id"]: r for r in datos["rules"]}


def _alternativas(regla: dict) -> list:
    return regla["pattern-sinks"][0]["patterns"][0]["pattern-either"]


# --- producción ------------------------------------------------------------------------------

def test_las_cinco_reglas_de_produccion_llevan_el_sumidero_con_filtro_de_nombre():
    prod = _reglas(PRODUCCION)
    assert sorted(i for i in prod if i.endswith("-to-ssrf")) == LAS_CINCO
    for i in LAS_CINCO:
        assert NUEVO in _alternativas(prod[i])
        assert VIEJO not in _alternativas(prod[i]), "volvió el sumidero sin filtro: es el defecto de D-068"


def test_el_yaml_de_produccion_es_lo_que_da_el_generador(tmp_path, monkeypatch):
    """Nadie editó a mano el archivo generado, y el generador no quedó a medio cambiar."""
    antes = {p.name: p.read_bytes() for p in PRODUCCION.glob("*.yaml")}
    gen_classic.main([])
    assert {p.name: p.read_bytes() for p in PRODUCCION.glob("*.yaml")} == antes


def test_get_no_esta_en_la_lista_de_nombres():
    patron = re.compile(gen_classic.THIS_METODO_REGEX)
    for ruido in ("getFullPath", "getChildLinks", "getAlignedBuffer", "moveToHead", "pickFirstString",
                  "isCacheExpired", "extractor", "parseNpmPackageName"):
        assert not patron.match(ruido), ruido
    for pedido in ("fetchWithTimeout", "request", "makeRequest", "httpGet", "downloadFile", "_fetch"):
        assert patron.match(pedido), pedido


def test_la_excepcion_aceptada_queda_fijada():
    """El costo conocido de D-072: un envoltorio con otro nombre deja de verse por este sumidero.

    `this.sendMessageToTab(tabId, {url})` de `chrome_network_request` es el hallazgo `por_diseño`
    que la regla nueva calla (condición 5 del criterio, aceptada por el usuario). Si alguien amplía
    la lista y esto empieza a matchear, tiene que ser a propósito y con criterio nuevo.
    """
    assert not re.compile(gen_classic.THIS_METODO_REGEX).match("sendMessageToTab")


# --- la variante es exactamente la regla de antes --------------------------------------------

def test_generar_la_variante_no_cambia_las_reglas_de_produccion(ancha):
    antes = {p.name: p.read_bytes() for p in PRODUCCION.glob("*.yaml")}
    gen_classic.main(["--variante", "this-metodo-ancho", "--out", str(ancha)])
    assert {p.name: p.read_bytes() for p in PRODUCCION.glob("*.yaml")} == antes


def test_el_generador_no_deja_escribir_la_variante_sobre_produccion():
    with pytest.raises(SystemExit):
        gen_classic.main(["--variante", "this-metodo-ancho", "--out", str(PRODUCCION)])


def test_la_variante_es_un_reemplazo_completo_del_directorio(ancha):
    assert {p.name for p in ancha.glob("*.yaml")} == {p.name for p in PRODUCCION.glob("*.yaml")}
    for nombre in ("python.yaml", "javascript.yaml"):
        assert (ancha / nombre).read_bytes() == (PRODUCCION / nombre).read_bytes()
    assert (yaml.safe_load((ancha / "python_classic.yaml").read_text(encoding="utf-8"))
            == yaml.safe_load((PRODUCCION / "python_classic.yaml").read_text(encoding="utf-8")))


def test_la_variante_solo_difiere_en_ese_sumidero_de_esas_cinco_reglas(ancha):
    prod, vieja = _reglas(PRODUCCION), _reglas(ancha)
    assert list(prod) == list(vieja)
    assert sorted(i for i in prod if prod[i] != vieja[i]) == LAS_CINCO
    for i in LAS_CINCO:
        a, b = _alternativas(prod[i]), _alternativas(vieja[i])
        assert [VIEJO if x == NUEVO else x for x in a] == b
        assert {k: v for k, v in prod[i].items() if k != "pattern-sinks"} == \
               {k: v for k, v in vieja[i].items() if k != "pattern-sinks"}


# --- qué dispara y qué no, con Semgrep -------------------------------------------------------

semgrep = pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep no está instalado")


def correr(tmp_path: Path, codigo: str, rules: Path) -> list[int]:
    caso = tmp_path / "caso"
    caso.mkdir(exist_ok=True)
    (caso / "caso.ts").write_text(textwrap.dedent(codigo).lstrip(), encoding="utf-8")
    origins = sarif_to_origins(run_semgrep(caso, rules=rules, fast=True))
    return sorted(o.line for o in origins if o.rule_id == REGLA)


RUIDO = """
    export class Cache {
      mover(url: string) {
        this.moveToHead(url);
        const ruta = this.getFullPath(url);
        return this.pickFirstString(url);
      }
    }
"""

PEDIDO = """
    export class Cliente {
      async bajar(url: string) {
        return await this.fetchWithTimeout(url, { timeout: 1000 });
      }
      async pedir(url: string) {
        return this.makeRequest(url);
      }
    }
"""

DIRECTO = """
    export async function bajar(url: string) {
      return await fetch(url);
    }
"""


@semgrep
def test_la_regla_vieja_marcaba_cualquier_metodo_propio(tmp_path, ancha):
    """El defecto, fijado contra la variante: es lo que la regla de producción hacía hasta D-072."""
    assert correr(tmp_path, RUIDO, ancha) == [3, 4, 5]


@semgrep
def test_produccion_calla_los_metodos_que_no_son_pedidos(tmp_path):
    assert correr(tmp_path, RUIDO, PRODUCCION) == []


@semgrep
def test_produccion_sigue_marcando_un_envoltorio_que_si_pide(tmp_path, ancha):
    assert correr(tmp_path, PEDIDO, PRODUCCION) == correr(tmp_path, PEDIDO, ancha) == [3, 6]


@semgrep
def test_produccion_no_toca_el_fetch_directo(tmp_path, ancha):
    assert correr(tmp_path, DIRECTO, PRODUCCION) == correr(tmp_path, DIRECTO, ancha) == [2]
