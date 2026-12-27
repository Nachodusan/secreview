"""El contrato de la tool `review_diff`: validación, gate y acoplamiento con el motor.

El test que importa más es `test_los_veredictos_del_motor_estan_todos_traducidos`: si alguien
agrega un veredicto en triage/models.py y no lo mapea acá, el contrato empieza a mentir y este
test lo frena antes del commit.
"""

from __future__ import annotations

import json
from typing import get_args

import pytest
from pydantic import ValidationError

from mcp_server.contract import (
    MAX_EXPLANATION,
    MAX_TITLE,
    VERDICT_FROM_ENGINE,
    Gate,
    ReviewContext,
    ReviewFinding,
    ReviewMeta,
    ReviewRequest,
    ReviewResponse,
    SuggestedFix,
    gate_for,
    review_request_schema,
    review_response_schema,
)
from runner.schema import Severity as HarnessSeverity
from triage.models import Verdict as EngineVerdict

DIFF = """--- a/app/routes.py
+++ b/app/routes.py
@@ -33,3 +33,4 @@
+    os.system("tar czf /tmp/x.tgz '" + name + "'")
"""


def finding(**kw) -> ReviewFinding:
    base = dict(
        id="3f2a9c1d0e4b5a6c", severity="high", cwe="CWE-78", cwe_family="CWE-74",
        file="app/routes.py", line=36, function="export_pack",
        title="Comando de shell armado con datos del request",
        explanation="name llega de request.form y entra a os.system.",
        fix=SuggestedFix(kind="guidance_only", guidance="Pasar los argumentos como lista sin shell=True."),
        confidence=0.85, verdict="exploitable", found_by=["semgrep"], tier="triage",
    )
    return ReviewFinding(**(base | kw))


# --- Entrada -----------------------------------------------------------------------------


def test_la_request_minima_es_solo_el_diff():
    r = ReviewRequest(diff=DIFF)
    assert r.language == "auto"
    assert r.context.depth == "triage"
    assert r.context.scope == "functions"
    assert r.context.timeout_ms == 20_000
    assert r.context.include_discarded is False
    assert r.context.repo is None


def test_un_diff_vacio_se_rechaza():
    with pytest.raises(ValidationError):
        ReviewRequest(diff="")


@pytest.mark.parametrize("campo,valor", [
    ("language", "cobol"),
    ("context", {"depth": "profundo"}),
    ("context", {"scope": "todo"}),
    ("context", {"timeout_ms": 0}),
    ("context", {"timeout_ms": 10_000_000}),
])
def test_valores_fuera_del_vocabulario_se_rechazan(campo, valor):
    with pytest.raises(ValidationError):
        ReviewRequest(diff=DIFF, **{campo: valor})


def test_un_campo_desconocido_se_rechaza_en_vez_de_ignorarse():
    """Si el agente que llama inventa un parámetro, mejor que se entere ahora."""
    with pytest.raises(ValidationError):
        ReviewRequest(diff=DIFF, deph="agent")
    with pytest.raises(ValidationError):
        ReviewContext(timeuot_ms=1000)


# --- Salida ------------------------------------------------------------------------------


@pytest.mark.parametrize("campo,valor", [
    ("confidence", 1.4),
    ("confidence", -0.1),
    ("line", 0),
    ("severity", "critical"),
    ("verdict", "explotable"),          # el valor del motor, no el del contrato
    ("title", "x" * (MAX_TITLE + 1)),
    ("explanation", "x" * (MAX_EXPLANATION + 1)),
])
def test_un_finding_invalido_no_sale_del_servidor(campo, valor):
    with pytest.raises(ValidationError):
        finding(**{campo: valor})


def test_la_respuesta_sobrevive_el_ida_y_vuelta_a_json():
    resp = ReviewResponse(
        status="partial", review_id="rv_9f2a1c", gate=gate_for([finding()], pending=True),
        tiers={"rules": {"state": "done", "ms": 410.0}, "agent": {"state": "pending"}},
        findings=[finding()], pending={"tier": "agent", "note": "4 candidatos"},
        notes=["el indice respondio complete=false para find_callers"],
        meta=ReviewMeta(engine="secreview 0.1.0", offline=True, backend="treesitter",
                        model="qwen2.5-coder:7b", timeout_ms=20_000, elapsed_ms=2140.0),
    )
    vuelta = ReviewResponse.model_validate(json.loads(resp.model_dump_json()))
    assert vuelta == resp
    assert vuelta.meta.offline is True


# --- El gate -----------------------------------------------------------------------------


def test_sin_hallazgos_y_analisis_terminado_pasa():
    g = gate_for([])
    assert g.decision == "pass"


@pytest.mark.parametrize("severidad", ["high", "medium"])
def test_un_explotable_alto_o_medio_bloquea(severidad):
    g = gate_for([finding(severity=severidad)])
    assert g.decision == "block"
    assert "app/routes.py:36" in g.why


def test_un_explotable_bajo_no_bloquea_pero_se_revisa():
    g = gate_for([finding(severity="low")])
    assert g.decision == "review"


def test_un_incierto_se_revisa_no_bloquea():
    g = gate_for([finding(verdict="uncertain")])
    assert g.decision == "review"
    assert "incierto" in g.why


def test_los_no_explotables_no_mueven_el_gate():
    g = gate_for([finding(verdict="not_exploitable"), finding(verdict="not_exploitable")])
    assert g.decision == "pass"


def test_con_un_tier_pendiente_nunca_pasa():
    """Un `pass` con el analisis a medias se lee como permiso para commitear."""
    assert gate_for([], pending=True).decision == "review"
    assert gate_for([finding(verdict="not_exploitable")], pending=True).decision == "review"


def test_un_explotable_que_bloquea_gana_sobre_lo_pendiente():
    g = gate_for([finding(), finding(verdict="uncertain")], pending=True)
    assert g.decision == "block"


def test_el_gate_elige_el_peor_para_explicar():
    g = gate_for([finding(severity="medium", cwe="CWE-22"), finding(severity="high", cwe="CWE-78")])
    assert "CWE-78" in g.why


# --- Acoplamiento con el motor -----------------------------------------------------------


def test_los_veredictos_del_motor_estan_todos_traducidos():
    assert set(VERDICT_FROM_ENGINE) == set(get_args(EngineVerdict))


def test_las_traducciones_son_valores_validos_del_contrato():
    for valor in VERDICT_FROM_ENGINE.values():
        finding(verdict=valor)  # no levanta


def test_la_severidad_es_la_misma_del_harness():
    """No se duplica el vocabulario: el contrato importa Severity de runner/schema.py."""
    from mcp_server.contract import Severity
    assert Severity is HarnessSeverity


# --- Esquemas JSON -----------------------------------------------------------------------


def test_el_esquema_de_entrada_solo_exige_el_diff():
    assert review_request_schema()["required"] == ["diff"]


def test_el_esquema_de_salida_trae_los_campos_que_promete_el_readme():
    props = review_response_schema()["properties"]
    assert {"status", "review_id", "gate", "tiers", "findings", "pending", "notes", "meta"} <= set(props)
    f = review_response_schema()["$defs"]["ReviewFinding"]["properties"]
    assert {"id", "severity", "cwe", "file", "line", "explanation", "fix", "confidence"} <= set(f)


def test_las_descripciones_llegan_al_esquema():
    """El agente que llama lee estas descripciones: si se pierden, la tool se usa mal."""
    schema = review_request_schema()
    assert "diff unificado" in schema["properties"]["diff"]["description"].lower()
    ctx = schema["$defs"]["ReviewContext"]["properties"]
    assert "cwd" in ctx["repo"]["description"]
    assert "partial" in ctx["timeout_ms"]["description"]


def test_el_gate_tiene_solo_tres_decisiones_posibles():
    assert set(get_args(Gate.model_fields["decision"].annotation)) == {"block", "review", "pass"}


# --- "falta y viene" no es lo mismo que "falta y no lo pediste" (D-031) ------------------


def test_shallow_tampoco_puede_dar_verde():
    """Las dos banderas bloquean el verde; si no, un depth="rules" limpio daría permiso."""
    assert gate_for([], shallow=True).decision == "review"
    assert gate_for([finding(verdict="not_exploitable")], shallow=True).decision == "review"


def test_el_motivo_distingue_lo_que_corre_de_lo_que_nadie_pidio():
    """Un agente lee gate.why para saber si vale la pena esperar. No da lo mismo."""
    corriendo = gate_for([], pending=True).why
    sin_pedir = gate_for([], shallow=True).why
    assert "corriendo" in corriendo and "no se pidió" not in corriendo
    assert "no se pidió" in sin_pedir and "corriendo" not in sin_pedir


def test_si_algo_corre_ese_motivo_manda_sobre_el_de_no_pedido():
    """Las dos juntas no deberían pasar, pero si pasan, "está corriendo" es el motivo útil."""
    g = gate_for([], pending=True, shallow=True)
    assert g.decision == "review"
    assert "corriendo" in g.why and "no se pidió" not in g.why


def test_un_explotable_que_bloquea_no_se_ablanda_por_las_banderas():
    """block es block: que falte análisis no convierte un explotable alto en "a revisar"."""
    for kw in ({}, {"pending": True}, {"shallow": True}):
        assert gate_for([finding(severity="high")], **kw).decision == "block"


def test_hay_mas_en_camino_mira_solo_los_tiers_mas_profundos():
    from mcp_server.contract import TierReport
    from mcp_server.engine import hay_mas_en_camino

    # el triaje corriendo cuenta cuando lo más profundo terminado son las reglas
    tiers = {"rules": TierReport(state="done"), "triage": TierReport(state="running"),
             "agent": TierReport(state="skipped")}
    assert hay_mas_en_camino(tiers, "rules") is True
    # ...y deja de contar cuando el triaje ya es lo más profundo terminado
    assert hay_mas_en_camino(tiers, "triage") is False
    # un tier en error no viene
    roto = {"rules": TierReport(state="done"), "triage": TierReport(state="error"),
            "agent": TierReport(state="skipped")}
    assert hay_mas_en_camino(roto, "rules") is False
    # el agente pendiente sí viene, aunque el triaje ya esté hecho
    con_agente = {"rules": TierReport(state="done"), "triage": TierReport(state="done"),
                  "agent": TierReport(state="pending")}
    assert hay_mas_en_camino(con_agente, "triage") is True
