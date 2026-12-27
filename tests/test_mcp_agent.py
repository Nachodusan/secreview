"""El tier del agente: el único que puede cerrar la revisión y habilitar el verde.

Con dobles guionados para el agente **y** para el triaje: se distinguen por el prompt, así un
solo cliente atiende a los dos y los tests no necesitan Ollama.

Lo que este tier aporta y los otros no: seguir el dato **entre archivos**. En el PR de ejemplo la
inyección SQL entra por `routes.py:21` y explota en `db.py:18`; las reglas de patrón ven el
sumidero pero no de dónde viene, y el agente sí.
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
from pr_fixture import make_pr_repo, pr_diff  # noqa: E402
from test_agent import ScriptedLLM, act, conclude  # noqa: E402
from test_triage import ScriptedTriage  # noqa: E402

from mcp_server.contract import ReviewRequest  # noqa: E402
from mcp_server.engine import (  # noqa: E402
    RULE_SETS,
    RulesConfig,
    review,
    run_agent_tier,
    run_rules_tier,
    run_triage_tier,
)
from mcp_server.providers import ProviderConfig  # noqa: E402
from triage.models import Origin, TriagedFinding  # noqa: E402
from triage.pipeline import origins_key  # noqa: E402

pytestmark = pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep no está instalado")

CLASICO = RulesConfig(rules=RULE_SETS["classic"])
LOCAL = ProviderConfig(kind="local", model="modelo-de-prueba")

SQLI_SRC = {"file": "app/routes.py", "line": 21, "expr": 'request.args.get("q", "")'}
SQLI_SINK = {"file": "app/db.py", "line": 18, "expr": "conn.execute(query)"}

# Los 5 candidatos que el tier de reglas deja sobre el PR de ejemplo.
TODO_EXPLOTABLE = {("app/db.py", 18): "explotable", ("app/routes.py", 36): "explotable",
                   ("app/routes.py", 51): "explotable", ("app/routes.py", 44): "no_explotable",
                   ("app/routes.py", 58): "no_explotable"}
TODO_LIMPIO = {k: "no_explotable" for k in TODO_EXPLOTABLE}
# Solo el SQLI entre archivos resulta explotable: los 4 candidatos de patrón se descartan. Es el
# escenario que muestra para qué sirve el agente, porque ese es el único que él aporta.
SOLO_EL_SQLI = {**TODO_LIMPIO, ("app/db.py", 18): "explotable"}


class DobleCombinado:
    """Un solo cliente para el agente y el triaje. El prompt del triaje dice "Location:" y el del
    agente "Function:", así que se enruta por ahí."""

    def __init__(self, politica_agente, tabla_triaje):
        self.agente = ScriptedLLM(politica_agente)
        self.triaje = ScriptedTriage(tabla_triaje)

    def model_info(self, model):
        return self.triaje.model_info(model)

    @property
    def llamadas_triaje(self) -> int:
        return self.triaje.calls

    def chat(self, model, messages, *, options, format=None, keep_alive=None):
        user = messages[1]["content"] if len(messages) > 1 else ""
        doble = self.triaje if "Location: " in user else self.agente
        return doble.chat(model, messages, options=options, format=format, keep_alive=keep_alive)


def agente_calla(fn, messages):
    """El agente no encuentra nada en ninguna función."""
    return conclude(None, {"file": fn.split("::")[0] or "app/x.py", "line": 1, "expr": "x"},
                    vulnerable=False)


def agente_encuentra_el_sqli(fn, messages):
    """Sigue el dato de routes.py:21 a db.py:18, que es lo que las reglas no pueden."""
    if fn == "app/db.py::search_products":
        if len(messages) == 2:
            return act("find_callers", function_id="app/db.py::search_products")
        return conclude(SQLI_SRC, SQLI_SINK, path=[{"file": "app/db.py", "line": 17, "expr": "query ="}])
    return agente_calla(fn, messages)


@pytest.fixture(scope="module")
def repo(tmp_path_factory) -> Path:
    return make_pr_repo(tmp_path_factory.mktemp("mcp_agente") / "pr")


def revisar(repo, politica, tabla, **ctx):
    cliente = DobleCombinado(politica, tabla)
    ctx = {"repo": str(repo), "depth": "agent", "timeout_ms": 600_000, **ctx}
    r = review(ReviewRequest(diff=pr_diff(repo), context=ctx), config=CLASICO, provider=LOCAL,
               client=cliente)
    return r, cliente


# --- El verde, por fin ------------------------------------------------------------------


def test_cuando_el_agente_termina_la_revision_queda_completa(repo):
    r, _ = revisar(repo, agente_calla, TODO_EXPLOTABLE)
    assert r.tiers["agent"].state == "done"
    assert r.status == "complete"
    assert r.pending is None            # no queda nada pendiente: es el tier más profundo


def test_el_semaforo_recien_aca_puede_dar_verde(repo):
    """Primera vez en toda la fase 5 que `pass` es alcanzable: el agente no encontró nada, el
    triaje descartó todo, y no queda ningún tier por correr."""
    r, _ = revisar(repo, agente_calla, TODO_LIMPIO)
    assert r.findings == []
    assert r.status == "complete"
    assert r.gate.decision == "pass"
    assert "sin hallazgos" in r.gate.why


def test_sigue_bloqueando_si_el_triaje_confirma_algo(repo):
    r, _ = revisar(repo, agente_calla, TODO_EXPLOTABLE)
    assert r.gate.decision == "block"
    assert r.status == "complete"        # completa y bloqueando: son cosas distintas


# --- Lo que el agente aporta -------------------------------------------------------------


def test_el_agente_aporta_la_cadena_entre_archivos(repo):
    r, _ = revisar(repo, agente_encuentra_el_sqli, TODO_EXPLOTABLE)
    sqli = next(f for f in r.findings if f.file == "app/db.py" and f.line == 18)
    assert "agent" in sqli.found_by
    assert sqli.tier == "agent"          # su evidencia más profunda es la del agente
    # La cadena entre archivos llega en el `title`: para un hallazgo del agente el título ES la
    # cadena ("fuente app/routes.py:21 ... → sumidero app/db.py:18"). Antes se comprobaba en
    # `explanation` porque ese campo era el volcado de todos los analizadores; desde el paso 7
    # arranca con el peligro de la clase de sumidero y lo que el agente agrega va detrás, donde
    # el tope del contrato lo puede recortar. El dato se comprueba donde vive.
    assert "routes.py:21" in sqli.title
    assert "app/db.py:18" in sqli.title, "la cadena tiene que llegar entera al título"


def test_un_hallazgo_que_solo_vio_semgrep_no_se_atribuye_al_agente(repo):
    r, _ = revisar(repo, agente_encuentra_el_sqli, TODO_EXPLOTABLE)
    shell = next(f for f in r.findings if f.line == 36)
    assert shell.found_by == ["semgrep"]
    assert shell.tier == "triage"


def test_el_agente_deja_dicho_cuanto_le_costo(repo):
    r, _ = revisar(repo, agente_encuentra_el_sqli, TODO_EXPLOTABLE)
    assert any("el agente aportó" in n and "llamadas al modelo" in n for n in r.notes)


# --- Reuso de veredictos ----------------------------------------------------------------


def test_los_grupos_que_no_cambiaron_no_se_vuelven_a_preguntar(repo):
    """Sin reuso, el triaje final preguntaría otra vez por los 5 candidatos de Semgrep."""
    r, cliente = revisar(repo, agente_encuentra_el_sqli, TODO_EXPLOTABLE)
    assert any("veredicto(s) reusados" in n for n in r.notes)
    reusados = int(next(n for n in r.notes if "veredicto(s) reusados" in n).split(";")[1].split()[0])
    assert reusados >= 3, f"solo reusó {reusados}: el triaje final está pagando de nuevo"
    # 5 del triaje + los que cambiaron de grupo: bastante menos que 10.
    assert cliente.llamadas_triaje < 10


def test_un_grupo_que_gana_el_origen_del_agente_se_vuelve_a_preguntar():
    """La clave incluye los orígenes: si el grupo cambia, el veredicto viejo no vale, porque el
    prompt lleva adentro el reasoning de cada origen."""
    def tf(*analizadores):
        origins = [Origin(analyzer=a, file="app/db.py", line=18, cwe="CWE-89", severity="high",
                          confidence=0.5, reasoning="r") for a in analizadores]
        return TriagedFinding(id="mismo-id", file="app/db.py", line=18, cwe="CWE-89",
                              family="sql_injection", severity="high", confidence=0.5,
                              origins=origins)

    assert origins_key(tf("semgrep")) == origins_key(tf("semgrep"))
    assert origins_key(tf("semgrep")) != origins_key(tf("semgrep", "agent"))
    assert origins_key(tf("semgrep", "agent")) == origins_key(tf("agent", "semgrep"))  # el orden no cuenta


# --- Degradación -------------------------------------------------------------------------


def test_si_el_agente_explota_vale_lo_que_dijo_el_triaje(repo):
    class AgenteRoto(DobleCombinado):
        def chat(self, model, messages, *, options, format=None, keep_alive=None):
            user = messages[1]["content"] if len(messages) > 1 else ""
            if "Location: " not in user:
                raise RuntimeError("el agente se cayó")
            return super().chat(model, messages, options=options, format=format, keep_alive=keep_alive)

    cliente = AgenteRoto(agente_calla, TODO_EXPLOTABLE)
    r = review(ReviewRequest(diff=pr_diff(repo),
                             context={"repo": str(repo), "depth": "agent", "timeout_ms": 600_000}),
               config=CLASICO, provider=LOCAL, client=cliente)
    assert r.tiers["agent"].state == "error"
    assert r.tiers["triage"].state == "done"
    assert r.status == "partial"          # no se puede cerrar la revisión
    # El agente se pidió y falló: no viene nada más, así que `pending` no promete nada. El
    # estado "error" del tier es lo que dice qué pasó, y el verde sigue imposible (D-031).
    assert r.pending is None
    assert r.gate.decision != "pass"
    assert len(r.findings) == 3           # los que el triaje confirmó, intactos
    assert r.gate.decision == "block"


def test_con_depth_triage_el_agente_no_corre(repo):
    r, _ = revisar(repo, agente_encuentra_el_sqli, TODO_EXPLOTABLE, depth="triage")
    assert r.tiers["agent"].state == "skipped"      # no se pidió, no "pending" (D-031)
    assert 'depth="triage"' in r.tiers["agent"].note
    assert r.status == "partial"
    assert r.pending is None
    assert not any(f.tier == "agent" for f in r.findings)


def test_el_agente_no_corre_si_el_triaje_no_pudo(repo):
    diff = pr_diff(repo)
    tier0 = run_rules_tier(repo, diff, CLASICO)
    tier1 = run_triage_tier(repo, diff, tier0, CLASICO, LOCAL, client=None,
                            deadline=None, prompt="triage_v2")
    # Sin cliente y sin Ollama alcanzable el triaje degrada; el agente tampoco tiene con qué.
    out = run_agent_tier(repo, diff, tier0, tier1, CLASICO, LOCAL,
                         client=DobleCombinado(lambda *a: (_ for _ in ()).throw(RuntimeError("x")),
                                               TODO_EXPLOTABLE))
    assert out.report.state == "error"
    assert out.findings == tier1.findings or out.findings == tier0.findings


# --- Por MCP, de punta a punta ----------------------------------------------------------


def test_por_mcp_la_respuesta_rapida_sale_y_el_agente_cierra_despues(repo):
    """El flujo completo que va a ver Claude Code con `depth="agent"`: respuesta en ~200 ms con
    todo incierto, y al final una revisión cerrada con los veredictos confirmados."""
    pytest.importorskip("mcp", reason="falta el SDK de MCP (uv sync --extra mcp)")
    import anyio
    from mcp.client.client import Client

    from mcp_server.jobs import JobStore
    from mcp_server.server import build_server

    store = JobStore()
    cliente = DobleCombinado(agente_encuentra_el_sqli, SOLO_EL_SQLI)
    srv = build_server(store=store, config=CLASICO, provider=LOCAL, client=cliente)

    async def _run():
        async with Client(srv) as c:
            rapida = await c.call_tool("review_diff", {
                "diff": pr_diff(repo), "context": {"repo": str(repo), "depth": "agent"}})
            st = await c.call_tool("review_status", {
                "review_id": rapida.structured_content["review_id"], "wait_ms": 300_000})
            return rapida.structured_content, st.structured_content

    rapida, st = anyio.run(_run)

    # La respuesta rápida: nada confirmado, el agente marcado como pendiente.
    assert rapida["status"] == "partial"
    assert rapida["tiers"]["agent"]["state"] == "pending"
    assert {f["verdict"] for f in rapida["findings"]} == {"uncertain"}

    # La final: revisión cerrada. Los 4 candidatos de patrón quedaron descartados y lo único que
    # se muestra es la cadena entre archivos que aportó el agente.
    assert st["state"] == "done"
    rev = st["review"]
    assert rev["tiers"]["agent"]["state"] == "done"
    assert rev["status"] == "complete"
    assert rev["pending"] is None
    assert len(rev["findings"]) == 1
    (unico,) = rev["findings"]
    assert unico["tier"] == "agent" and unico["file"] == "app/db.py" and unico["line"] == 18
    assert unico["verdict"] == "exploitable" and "agent" in unico["found_by"]
    assert rev["gate"]["decision"] == "block"
    store.wait_all(timeout_s=120)
