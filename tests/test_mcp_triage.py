"""El tier de triaje del MCP: acá el semáforo gana el derecho a ponerse rojo.

Con el LLM guionado de la fase 4 (`ScriptedTriage`), así los veredictos son deterministas y no
hace falta modelo. La verificación con el modelo real está en el README de la fase 5.

Dos invariantes que estos tests cuidan por encima del resto:
  - el semáforo **nunca** da verde, ni cuando el triaje descarta absolutamente todo;
  - una respuesta inválida del modelo deja el hallazgo **incierto**, nunca descartado.
"""

from __future__ import annotations

import shutil
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
from pr_fixture import make_pr_repo, pr_diff  # noqa: E402
from test_triage import ScriptedTriage  # noqa: E402  (el mismo doble de la fase 4, sin duplicarlo)

from mcp_server.contract import ReviewRequest  # noqa: E402
from mcp_server.engine import RULE_SETS, RulesConfig, run_rules_tier, run_triage_tier, review  # noqa: E402
from mcp_server.providers import ProviderConfig, ProviderError, from_env  # noqa: E402

necesita_semgrep = pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep no está instalado")
pytestmark = necesita_semgrep

# Estos tests miden el TIER DE TRIAJE, no qué reglas disparan: fijan el conjunto clásico para
# que agregar o quitar reglas en otro conjunto no los mueva. El default del producto es "all" y
# lo ancla test_el_default_son_los_dos_conjuntos_de_reglas.
CLASICO = RulesConfig(rules=RULE_SETS["classic"])
LOCAL = ProviderConfig(kind="local", model="modelo-de-prueba")
REMOTO = ProviderConfig(kind="remote", model="Qwen/Qwen3-32B")

# Los 5 hallazgos que el tier de reglas deja sobre el PR de ejemplo: 3 reales y 2 falsos.
SHELL_REAL = ("app/routes.py", 36)
SHELL_FALSO = ("app/routes.py", 44)
SQL_REAL = ("app/db.py", 18)
RUTA_REAL = ("app/routes.py", 51)
RUTA_FALSO = ("app/routes.py", 58)

# El triaje ideal: confirma los 3 reales y descarta los 2 falsos.
GUION_IDEAL = {SQL_REAL: "explotable", SHELL_REAL: "explotable", RUTA_REAL: "explotable",
               SHELL_FALSO: "no_explotable", RUTA_FALSO: "no_explotable"}
GUION_TODO_DESCARTADO = {k: "no_explotable" for k in GUION_IDEAL}


@pytest.fixture(scope="module")
def repo(tmp_path_factory) -> Path:
    return make_pr_repo(tmp_path_factory.mktemp("mcp_triaje") / "pr")


def revisar(repo, guion, *, provider=LOCAL, **ctx):
    cliente = ScriptedTriage(guion)
    r = review(ReviewRequest(diff=pr_diff(repo), context={"repo": str(repo), **ctx}),
               config=CLASICO, provider=provider, client=cliente)
    return r, cliente


# --- El semáforo -------------------------------------------------------------------------


def test_el_semaforo_se_pone_rojo_con_un_explotable_alto(repo):
    r, _ = revisar(repo, GUION_IDEAL)
    assert r.gate.decision == "block"
    assert "CWE-" in r.gate.why


def test_el_semaforo_nunca_da_verde_aunque_el_triaje_descarte_todo(repo):
    """Lo más importante del tier: con 0 hallazgos el agente podría leer verde como permiso."""
    r, _ = revisar(repo, GUION_TODO_DESCARTADO)
    assert r.findings == []
    assert r.gate.decision == "review"
    assert "profundo" in r.gate.why
    assert r.status == "partial"


def test_un_incierto_se_muestra_y_no_bloquea(repo):
    r, _ = revisar(repo, {k: "incierto" for k in GUION_IDEAL})
    assert r.gate.decision == "review"
    assert {f.verdict for f in r.findings} == {"uncertain"}
    assert len(r.findings) == 5


def test_con_el_triaje_hecho_y_sin_pedir_el_agente_la_revision_es_parcial_y_definitiva(repo):
    """El camino sincrónico no tiene background: nada queda "viniendo" (D-031).

    `depth` por defecto es "triage". El agente no corrió y nadie lo va a correr, así que la
    revisión es parcial (no se puede dar verde) pero definitiva (no hay nada que esperar).
    Antes acá salía `pending.tier == "agent"`, que mandaba al cliente a esperar para siempre.
    """
    r, _ = revisar(repo, GUION_IDEAL)
    assert r.tiers["triage"].state == "done"
    assert r.tiers["agent"].state == "skipped"
    assert r.status == "partial"
    assert r.pending is None


# --- Qué se muestra y qué no -------------------------------------------------------------


def test_el_triaje_ideal_deja_los_tres_reales_y_descarta_los_dos_falsos(repo):
    r, _ = revisar(repo, GUION_IDEAL, include_discarded=True)
    mostrados = {(f.file, f.line) for f in r.findings}
    descartados = {(f.file, f.line) for f in r.discarded}
    assert mostrados == {SQL_REAL, SHELL_REAL, RUTA_REAL}
    assert descartados == {SHELL_FALSO, RUTA_FALSO}
    assert {f.verdict for f in r.findings} == {"exploitable"}
    assert {f.verdict for f in r.discarded} == {"not_exploitable"}


def test_los_descartados_no_salen_sin_pedirlos_pero_se_cuentan(repo):
    r, _ = revisar(repo, GUION_IDEAL)
    assert r.discarded == []
    assert any("descartado" in n for n in r.notes)


def test_cada_descartado_lleva_la_justificacion_del_modelo(repo):
    r, _ = revisar(repo, GUION_IDEAL, include_discarded=True)
    assert all("no explotable" in f.motive for f in r.discarded)
    assert all("scripted no_explotable" in f.motive for f in r.discarded)


def test_los_hallazgos_triados_quedan_marcados_como_del_tier_de_triaje(repo):
    r, _ = revisar(repo, GUION_IDEAL)
    assert {f.tier for f in r.findings} == {"triage"}


def test_el_id_no_cambia_al_pasar_por_el_triaje(repo):
    """El id es el mismo del tier de reglas: si cambiara, una supresión escrita con el id de la
    respuesta rápida no serviría para la respuesta confirmada."""
    rapido = review(ReviewRequest(diff=pr_diff(repo), context={"repo": str(repo), "depth": "rules"}),
                    config=CLASICO)
    confirmado, _ = revisar(repo, GUION_IDEAL, include_discarded=True)
    ids_confirmados = {f.id for f in confirmado.findings} | {f.id for f in confirmado.discarded}
    assert {f.id for f in rapido.findings} == ids_confirmados


# --- Degradación -------------------------------------------------------------------------


def test_una_respuesta_invalida_del_modelo_deja_el_hallazgo_incierto(repo):
    """Nunca descartado: un fallo del modelo no puede hacer desaparecer una vulnerabilidad.
    El guion vacío hace que el doble devuelva algo que no es JSON para todos."""
    r, cliente = revisar(repo, {}, include_discarded=True)
    assert cliente.calls > 0
    assert r.discarded == []
    assert {f.verdict for f in r.findings} == {"uncertain"}
    assert any("no validaron" in n for n in r.notes)
    assert r.gate.decision == "review"


def test_sin_proveedor_se_conservan_los_hallazgos_del_tier_de_reglas(repo, monkeypatch):
    monkeypatch.setattr("mcp_server.engine.build_client",
                        lambda cfg: (_ for _ in ()).throw(ProviderError("falta DEEPINFRA_TOKEN")))
    r = review(ReviewRequest(diff=pr_diff(repo), context={"repo": str(repo)}), config=CLASICO,
               provider=REMOTO)
    assert r.tiers["triage"].state == "error"
    assert "DEEPINFRA_TOKEN" in r.tiers["triage"].note
    assert len(r.findings) == 5                       # no se perdió ninguno
    assert {f.verdict for f in r.findings} == {"uncertain"}
    assert r.gate.decision == "review"


def test_si_el_triaje_explota_la_respuesta_sigue_sirviendo(repo):
    class ClienteRoto:
        def model_info(self, model):
            raise RuntimeError("el proveedor devolvió 500")

        def chat(self, *a, **kw):
            raise RuntimeError("el proveedor devolvió 500")

    r = review(ReviewRequest(diff=pr_diff(repo), context={"repo": str(repo)}), config=CLASICO,
               provider=LOCAL, client=ClienteRoto())
    assert r.tiers["triage"].state == "error"
    assert "RuntimeError" in r.tiers["triage"].note
    assert len(r.findings) == 5
    assert r.gate.decision == "review"


def test_sin_presupuesto_el_triaje_no_arranca_y_se_dice(repo):
    r, cliente = revisar(repo, GUION_IDEAL, timeout_ms=500)
    assert cliente.calls == 0
    # "skipped" y no "pending": sin background, el presupuesto agotado no se retoma (D-031).
    assert r.tiers["triage"].state == "skipped"
    assert "presupuesto" in r.tiers["triage"].note
    assert r.pending is None
    assert any("presupuesto" in n for n in r.notes)
    assert {f.verdict for f in r.findings} == {"uncertain"}


def test_el_presupuesto_corta_el_triaje_a_mitad_de_camino(repo):
    """Con el plazo ya vencido, lo que queda sin triar sale incierto, nunca mostrado."""
    diff = pr_diff(repo)
    tier0 = run_rules_tier(repo, diff, CLASICO)
    out = run_triage_tier(repo, diff, tier0, CLASICO, LOCAL,
                          client=ScriptedTriage(GUION_IDEAL), deadline=time.monotonic() - 1)
    assert out.report.state == "done"
    assert any("sin triar por el presupuesto" in n for n in out.notes)
    assert {f.verdict for f in out.findings} == {"uncertain"}
    assert out.discarded == []


def test_con_depth_rules_el_triaje_no_se_llama(repo):
    r, cliente = revisar(repo, GUION_IDEAL, depth="rules")
    assert cliente.calls == 0
    assert r.tiers["triage"].state == "skipped"
    assert r.pending is None                       # no se pidió: no hay nada que esperar
    assert "no se pidió" in r.gate.why
    assert r.gate.decision != "pass"               # el verde sigue prohibido (D-012)


# --- Privacidad y metadata ---------------------------------------------------------------


def test_con_proveedor_local_la_respuesta_declara_offline(repo):
    r, _ = revisar(repo, GUION_IDEAL, provider=LOCAL)
    assert r.meta.offline is True
    assert r.meta.model == "modelo-de-prueba"
    assert r.meta.model_digest == "sha256:fake"
    assert len(r.meta.prompt_sha256) == 64


def test_con_proveedor_remoto_la_respuesta_declara_que_no_es_offline(repo):
    r, _ = revisar(repo, GUION_IDEAL, provider=REMOTO)
    assert r.meta.offline is False


def test_si_el_triaje_no_corre_nada_salio_de_la_maquina(repo):
    """Proveedor remoto configurado pero triaje no pedido: el código no salió, y se dice."""
    r, _ = revisar(repo, GUION_IDEAL, provider=REMOTO, depth="rules")
    assert r.meta.offline is True


# --- La fábrica de clientes --------------------------------------------------------------


def test_el_proveedor_por_default_es_local():
    cfg = from_env({})
    assert cfg.kind == "local" and cfg.offline is True
    assert cfg.model == "qwen2.5-coder:7b"


def test_el_modo_remoto_hay_que_pedirlo_explicito():
    cfg = from_env({"SECREVIEW_MCP_PROVIDER": "remote"})
    assert cfg.kind == "remote" and cfg.offline is False
    assert cfg.model == "Qwen/Qwen3-32B"


def test_un_timeout_basura_no_tumba_el_arranque():
    assert from_env({"SECREVIEW_MCP_TIMEOUT": "ni idea"}).timeout == 600.0


def test_un_ollama_que_no_es_loopback_se_rechaza():
    from mcp_server.providers import build_client
    with pytest.raises(ProviderError, match="explícito"):
        build_client(ProviderConfig(base_url="http://10.0.0.7:11434"))


def test_el_modo_remoto_sin_clave_falla_con_un_mensaje_que_dice_que_hacer(monkeypatch):
    from mcp_server.providers import build_client
    monkeypatch.delenv("DEEPINFRA_TOKEN", raising=False)
    with pytest.raises(ProviderError, match="SECREVIEW_MCP_PROVIDER"):
        build_client(REMOTO)


def test_si_la_respuesta_se_pasa_del_presupuesto_se_dice(repo, monkeypatch):
    """El plazo se chequea entre hallazgos, así que la respuesta puede pasarse por lo que dure
    uno. Medido con el modelo real: 14,7 s con 5.000 ms de presupuesto. No se esconde."""
    import mcp_server.engine as eng

    real = eng._ms
    monkeypatch.setattr(eng, "_ms", lambda t0: 99_000.0 if real(t0) > 0 else 0.0)
    r, _ = revisar(repo, GUION_IDEAL, timeout_ms=20_000)
    assert any("más que el presupuesto" in n for n in r.notes)
    assert r.meta.elapsed_ms == 99_000.0
