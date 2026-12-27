"""El servidor MCP de punta a punta, con un cliente MCP en memoria y un modelo guionado.

Lo que se verifica acá no es el motor (eso está en test_mcp_engine y test_mcp_triage) sino el
contrato con el agente que llama: que la respuesta rápida salga antes de que el triaje termine,
que `review_status` devuelva los veredictos confirmados, y que **ninguna tool le devuelva un
error al agente**. Esto último importa más de lo que parece: el SDK convierte una excepción en
"Error executing tool X", que no le dice nada al agente y lo deja sin saber si el código estaba
bien o si la herramienta se rompió.
"""

from __future__ import annotations

import os
import shutil
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).parent))
from pr_fixture import make_pr_repo, pr_diff  # noqa: E402
from test_triage import ScriptedTriage  # noqa: E402

anyio = pytest.importorskip("anyio")
pytest.importorskip("mcp", reason="falta el SDK de MCP (uv sync --extra mcp)")

from mcp.client.client import Client  # noqa: E402

from mcp_server.contract import ReviewContext, ReviewRequest  # noqa: E402
from mcp_server.engine import RULE_SETS, RulesConfig  # noqa: E402
from mcp_server.jobs import Job, JobStore, review_status, start_review  # noqa: E402
from mcp_server.providers import ProviderConfig  # noqa: E402
from mcp_server.server import build_server  # noqa: E402

pytestmark = pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep no está instalado")

LOCAL = ProviderConfig(kind="local", model="modelo-de-prueba")
GUION = {("app/db.py", 18): "explotable", ("app/routes.py", 36): "explotable",
         ("app/routes.py", 51): "explotable", ("app/routes.py", 44): "no_explotable",
         ("app/routes.py", 58): "no_explotable"}


class ScriptedLento(ScriptedTriage):
    """El mismo doble, pero tardando: así se puede comprobar que la respuesta rápida sale
    mientras el triaje todavía está corriendo."""

    def __init__(self, table, demora: float = 0.3):
        super().__init__(table)
        self.demora = demora

    def chat(self, *a, **kw):
        time.sleep(self.demora)
        return super().chat(*a, **kw)


@pytest.fixture(scope="module")
def repo(tmp_path_factory) -> Path:
    return make_pr_repo(tmp_path_factory.mktemp("mcp_server") / "pr")


def armar(cliente=None, **kw):
    """Conjunto clásico de reglas: estos tests miden el servidor, no qué reglas disparan."""
    store = JobStore(**kw)
    return (build_server(store=store, config=RulesConfig(rules=RULE_SETS["classic"]),
                         provider=LOCAL, client=cliente), store)


def llamar(server, tool: str, args: dict):
    async def _run():
        async with Client(server) as c:
            return await c.call_tool(tool, args)
    return anyio.run(_run)


def listar(server):
    async def _run():
        async with Client(server) as c:
            return await c.list_tools()
    return anyio.run(_run)


# --- Lo que el servidor publica ----------------------------------------------------------


def test_el_servidor_publica_las_dos_tools():
    srv, _ = armar()
    tools = {t.name: t for t in listar(srv).tools}
    assert set(tools) == {"review_diff", "review_status"}
    for t in tools.values():
        assert t.annotations.read_only_hint is True
        assert t.annotations.destructive_hint is False
        assert t.annotations.open_world_hint is False      # no sale a la red


def test_review_diff_solo_exige_el_diff():
    srv, _ = armar()
    t = {x.name: x for x in listar(srv).tools}["review_diff"]
    assert t.input_schema["required"] == ["diff"]
    assert set(t.input_schema["properties"]) == {"diff", "language", "context"}


def test_la_descripcion_avisa_que_un_partial_no_es_luz_verde():
    """Es la línea que evita el peor malentendido posible con esta herramienta."""
    t = {x.name: x for x in listar(armar()[0]).tools}["review_diff"]
    assert "clean bill of health" in t.description
    assert "partial" in t.description
    assert "gate" in t.description


def test_la_descripcion_de_status_aclara_que_known_false_no_es_codigo_limpio():
    t = {x.name: x for x in listar(armar()[0]).tools}["review_status"]
    assert "does NOT mean the code was clean" in t.description


# --- El flujo completo -------------------------------------------------------------------


def test_la_respuesta_rapida_sale_antes_de_que_termine_el_triaje(repo):
    srv, store = armar(ScriptedLento(GUION, demora=0.4))
    t0 = time.monotonic()
    r = llamar(srv, "review_diff", {"diff": pr_diff(repo), "context": {"repo": str(repo)}})
    rapido = time.monotonic() - t0
    datos = r.structured_content
    assert r.is_error is False
    assert rapido < 1.5, f"la respuesta rápida tardó {rapido:.1f}s"
    assert datos["status"] == "partial"
    assert datos["tiers"]["rules"]["state"] == "done"
    assert datos["tiers"]["triage"]["state"] == "running"
    assert datos["pending"]["tier"] == "triage"
    assert {f["verdict"] for f in datos["findings"]} == {"uncertain"}
    assert any("background" in n for n in datos["notes"])
    store.wait_all()


def test_review_status_devuelve_los_veredictos_confirmados(repo):
    srv, store = armar(ScriptedTriage(GUION))
    rapida = llamar(srv, "review_diff", {"diff": pr_diff(repo), "context": {"repo": str(repo)}})
    rid = rapida.structured_content["review_id"]
    st = llamar(srv, "review_status", {"review_id": rid, "wait_ms": 20_000}).structured_content
    assert st["known"] is True and st["state"] == "done"
    rev = st["review"]
    assert rev["tiers"]["triage"]["state"] == "done"
    assert {f["verdict"] for f in rev["findings"]} == {"exploitable"}
    assert {(f["file"], f["line"]) for f in rev["findings"]} == {
        ("app/db.py", 18), ("app/routes.py", 36), ("app/routes.py", 51)}
    assert rev["gate"]["decision"] == "block"
    assert rev["status"] == "partial"            # el agente no corrió: el análisis es parcial
    # ...y nadie lo pidió (depth por defecto = "triage"), así que no hay nada que esperar.
    assert rev["pending"] is None
    assert rev["tiers"]["agent"]["state"] == "skipped"
    store.wait_all()


def test_el_id_de_la_revision_no_cambia_al_confirmarse(repo):
    srv, store = armar(ScriptedTriage(GUION))
    rapida = llamar(srv, "review_diff", {"diff": pr_diff(repo), "context": {"repo": str(repo)}})
    rid = rapida.structured_content["review_id"]
    st = llamar(srv, "review_status", {"review_id": rid, "wait_ms": 20_000}).structured_content
    assert st["review"]["review_id"] == rid
    rapidos = {f["id"] for f in rapida.structured_content["findings"]}
    confirmados = {f["id"] for f in st["review"]["findings"]}
    assert confirmados <= rapidos                 # los mismos ids, un subconjunto confirmado
    store.wait_all()


def test_con_depth_rules_no_queda_nada_corriendo(repo):
    srv, store = armar(ScriptedTriage(GUION))
    r = llamar(srv, "review_diff", {"diff": pr_diff(repo),
                                    "context": {"repo": str(repo), "depth": "rules"}})
    datos = r.structured_content
    assert datos["tiers"]["triage"]["state"] == "skipped"
    assert datos["tiers"]["agent"]["state"] == "skipped"
    # Nada corriendo = nada que esperar. El semáforo igual no da verde (D-012), pero por el
    # motivo correcto: no se pidió, no "está corriendo". Si acá hubiera `pending`, un agente
    # se quedaría llamando review_status para siempre.
    assert datos["pending"] is None
    assert datos["gate"]["decision"] != "pass"
    assert "no se pidió" in datos["gate"]["why"]
    st = llamar(srv, "review_status", {"review_id": datos["review_id"]}).structured_content
    assert st["state"] == "done"
    store.wait_all()


def test_con_depth_agent_si_queda_algo_corriendo_y_se_declara(repo):
    """La contracara: cuando el agente SÍ se pidió, `pending` tiene que estar.

    Sin este test, "nunca pongas pending" pasaría los tests de arriba y rompería el único
    caso donde el cliente de verdad tiene que esperar.
    """
    srv, store = armar(ScriptedTriage(GUION))
    datos = llamar(srv, "review_diff", {"diff": pr_diff(repo),
                                        "context": {"repo": str(repo), "depth": "agent"}}).structured_content
    assert datos["tiers"]["agent"]["state"] == "pending"
    assert datos["pending"]["tier"] == "triage"
    assert "corriendo" in datos["gate"]["why"]
    store.wait_all()


# --- Lo que nunca tiene que pasar --------------------------------------------------------


def test_un_id_desconocido_no_se_hace_pasar_por_codigo_limpio():
    srv, _ = armar()
    st = llamar(srv, "review_status", {"review_id": "rv_inventado"}).structured_content
    assert st["known"] is False
    assert st["state"] is None
    assert st["review"] is None
    assert "No significa que la revisión estuviera limpia" in st["note"]


def test_un_repo_que_no_existe_no_devuelve_error_al_agente(tmp_path):
    """El agente tiene que recibir una respuesta que pueda leer, no "Error executing tool"."""
    srv, _ = armar()
    r = llamar(srv, "review_diff", {"diff": "--- a/x.py\n+++ b/x.py\n@@ -1,1 +1,2 @@\n x\n+import os\n",
                                    "context": {"repo": str(tmp_path / "no_existe")}})
    assert r.is_error is False
    datos = r.structured_content
    assert datos["tiers"]["rules"]["state"] == "skipped"
    assert datos["gate"]["decision"] == "review"
    assert datos["notes"]


def test_un_diff_vacio_lo_rechaza_la_validacion_no_una_excepcion():
    srv, _ = armar()
    r = llamar(srv, "review_diff", {"diff": ""})
    assert r.is_error is True                      # el esquema lo rechaza: diff tiene min_length=1
    assert "diff" in (getattr(r.content[0], "text", "") or "").lower()


def test_si_el_trabajo_en_background_explota_la_respuesta_rapida_queda(repo):
    class ClienteRoto:
        def model_info(self, model):
            raise RuntimeError("500 del proveedor")

        def chat(self, *a, **kw):
            raise RuntimeError("500 del proveedor")

    srv, store = armar(ClienteRoto())
    rapida = llamar(srv, "review_diff", {"diff": pr_diff(repo), "context": {"repo": str(repo)}})
    rid = rapida.structured_content["review_id"]
    st = llamar(srv, "review_status", {"review_id": rid, "wait_ms": 20_000}).structured_content
    assert st["state"] == "error"
    assert "RuntimeError" in st["note"]
    assert len(st["review"]["findings"]) == 5      # no se perdió ninguno
    assert {f["verdict"] for f in st["review"]["findings"]} == {"uncertain"}
    assert st["review"]["gate"]["decision"] == "review"
    store.wait_all()


# --- El almacén de trabajos --------------------------------------------------------------


def test_los_trabajos_terminados_vencen_pero_los_que_corren_no():
    store = JobStore(ttl_s=0.0)
    vivo = Job(review_id="rv_vivo", response=None, state="running")   # type: ignore[arg-type]
    listo = Job(review_id="rv_listo", response=None, state="done")    # type: ignore[arg-type]
    store.put(vivo)
    store.put(listo)
    assert store.get("rv_listo") is None          # venció
    assert store.get("rv_vivo") is not None       # todavía corre: sacarlo dejaría un hilo huérfano


def test_hay_un_tope_de_trabajos_recordados():
    store = JobStore(ttl_s=10_000, max_jobs=3)
    for i in range(6):
        store.put(Job(review_id=f"rv_{i}", response=None, state="done"))  # type: ignore[arg-type]
    vivos = [i for i in range(6) if store.get(f"rv_{i}") is not None]
    assert len(vivos) <= 3
    assert 5 in vivos                              # se conservan los más nuevos


def test_solo_un_trabajo_le_habla_al_modelo_a_la_vez(repo):
    """Ollama atiende de a uno: largar varios hilos solo movería la cola de lugar."""
    simultaneos, pico = [], 0
    import threading
    lock = threading.Lock()

    class ContandoSolapes(ScriptedTriage):
        def chat(self, *a, **kw):
            nonlocal pico
            with lock:
                simultaneos.append(1)
                pico = max(pico, len(simultaneos))
            time.sleep(0.05)
            try:
                return super().chat(*a, **kw)
            finally:
                with lock:
                    simultaneos.pop()

    store = JobStore(max_concurrent=1)
    diff = pr_diff(repo)
    for _ in range(3):
        start_review(ReviewRequest(diff=diff, context=ReviewContext(repo=str(repo))),
                     store=store, config=RulesConfig(rules=RULE_SETS["classic"]), provider=LOCAL,
                     client=ContandoSolapes(GUION))
    store.wait_all(timeout_s=60)
    assert pico == 1, f"hubo {pico} trabajos hablándole al modelo a la vez"


def test_wait_ms_no_espera_para_siempre(repo):
    srv, store = armar(ScriptedLento(GUION, demora=0.5))
    rapida = llamar(srv, "review_diff", {"diff": pr_diff(repo), "context": {"repo": str(repo)}})
    rid = rapida.structured_content["review_id"]
    t0 = time.monotonic()
    st = llamar(srv, "review_status", {"review_id": rid, "wait_ms": 200}).structured_content
    espera = time.monotonic() - t0
    assert espera < 1.0
    assert st["state"] in ("queued", "running")
    store.wait_all(timeout_s=60)


def test_la_respuesta_de_background_no_se_queja_del_presupuesto(repo):
    """El trabajo en background no tiene presupuesto: avisar que se pasó sería un aviso sin
    sentido. El presupuesto acota la respuesta que el agente está esperando, no lo que corre solo."""
    srv, store = armar(ScriptedLento(GUION, demora=0.2))
    rapida = llamar(srv, "review_diff", {"diff": pr_diff(repo),
                                         "context": {"repo": str(repo), "timeout_ms": 500}})
    rid = rapida.structured_content["review_id"]
    st = llamar(srv, "review_status", {"review_id": rid, "wait_ms": 30_000}).structured_content
    assert st["state"] == "done"
    assert not any("más que el presupuesto" in n for n in st["review"]["notes"])
    store.wait_all(timeout_s=60)


@pytest.mark.skipif(not (ROOT / ".venv" / "bin" / "python").exists(),
                    reason="hace falta el .venv del proyecto para levantar el subproceso")
def test_el_servidor_arranca_de_verdad_por_stdio():
    """El único test que prueba lo que va a pasar cuando Claude Code lo levante: lo arranca como
    subproceso, hace el handshake MCP real por stdin/stdout y le pide la lista de tools.

    Si algo escribiera en stdout fuera del protocolo —un print, un log mal configurado— el
    handshake fallaría acá. El cliente en memoria de los otros tests no detecta eso.
    """
    from mcp.client.stdio import StdioServerParameters

    params = StdioServerParameters(
        command=str(ROOT / ".venv" / "bin" / "python"), args=["-m", "mcp_server", "serve"],
        cwd=str(ROOT), env={**os.environ, "PYTHONPATH": str(ROOT), "PYTHONUNBUFFERED": "1"})

    async def _run():
        async with Client(params) as c:
            info = c.server_info
            tools = await c.list_tools()
            st = await c.call_tool("review_status", {"review_id": "rv_nada"})
            return info, [t.name for t in tools.tools], st.structured_content

    info, nombres, st = anyio.run(_run)
    assert info.name == "secreview"
    assert sorted(nombres) == ["review_diff", "review_status"]
    assert st["known"] is False          # el servidor recién arrancado no conoce ningún id
