"""Un archivo que no parsea sale igual que un archivo limpio: cero hallazgos (D-035).

Esta es la falla más engañosa que puede tener la herramienta, porque el resultado es
indistinguible del bueno. Semgrep lo avisa en las notificaciones del SARIF y deja
`executionSuccessful` en `true`; si nadie las mira, la respuesta dice "no encontré nada"
cuando la verdad es "no pude mirar".

Lo que estos tests fijan: que se detecte, que llegue al gate, y que el gate NUNCA dé verde
con un archivo sin leer.
"""

import shutil
import textwrap
from pathlib import Path

import pytest

from agent.whole import synthetic_diff
from mcp_server.contract import gate_for
from mcp_server.engine import RulesConfig, run_rules_tier
from tests.test_mcp_contract import finding
from triage.semgrep import archivos_ilegibles, run_semgrep

# `except A, B, C:` es sintaxis de Python 2: Python 3 la rechaza. Es el caso real que apareció
# en el corpus (homeassistant/components/backup/util.py, con tres excepciones).
#
# Con DOS nombres el parser de Semgrep se recupera solo y no avisa nada; con tres avisa. O sea
# que esto detecta los archivos que el analizador declara ilegibles, no todos los que Python
# rechazaría: el parser de Semgrep es tolerante y a veces recupera en silencio. Queda dicho
# acá porque es el límite real de la señal.
ROTO = """\
import tarfile


class Fallo(Exception):
    pass


def leer(p):
    try:
        return open(p).read()
    except tarfile.ReadError, Fallo, ValueError:
        return None
"""

SANO = """\
import os


def armar(base, nombre):
    return os.path.join(base, nombre)
"""


def test_sarif_vacio_no_rompe():
    assert archivos_ilegibles({}) == []
    assert archivos_ilegibles({"runs": []}) == []


def test_saca_el_archivo_del_mensaje():
    sarif = {"runs": [{"invocations": [{"toolExecutionNotifications": [
        {"descriptor": {"id": "Syntax error"},
         "message": {"text": "Syntax error at line ./pkg/mod.py:4422:\n `page` was unexpected"}}]}]}]}
    out = archivos_ilegibles(sarif)
    assert [a.file for a in out] == ["pkg/mod.py"]
    assert out[0].motivo == "Syntax error"


def test_prefiere_la_ubicacion_estructurada():
    sarif = {"runs": [{"invocations": [{"toolExecutionNotifications": [
        {"descriptor": {"id": "Lexical error"},
         "message": {"text": "algo sin ruta"},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a/b.py"}}}]}]}]}]}
    assert [a.file for a in archivos_ilegibles(sarif)] == ["a/b.py"]


def test_un_archivo_aparece_una_sola_vez():
    noti = {"descriptor": {"id": "Syntax error"},
            "message": {"text": "Syntax error at line m.py:1:\n x"}}
    sarif = {"runs": [{"invocations": [{"toolExecutionNotifications": [noti, noti]}]}]}
    assert len(archivos_ilegibles(sarif)) == 1


def test_una_notificacion_sin_archivo_se_ignora():
    sarif = {"runs": [{"invocations": [{"toolExecutionNotifications": [
        {"descriptor": {"id": "Timeout"}, "message": {"text": "se agoto el tiempo"}}]}]}]}
    assert archivos_ilegibles(sarif) == []


# --- El gate ----------------------------------------------------------------------------


def test_sin_ilegibles_y_sin_hallazgos_da_verde():
    assert gate_for([]).decision == "pass"


def test_un_archivo_ilegible_no_puede_dar_verde():
    g = gate_for([], ilegibles=1)
    assert g.decision == "review"
    assert "no se pudieron parsear" in g.why


def test_el_motivo_dice_cuantos():
    assert "3 archivo(s)" in gate_for([], ilegibles=3).why


def test_un_explotable_grave_sigue_bloqueando():
    # El bloqueo gana: lo ilegible agrega motivo para revisar, no reemplaza al hallazgo.
    g = gate_for([finding(verdict="exploitable", severity="high")], ilegibles=1)
    assert g.decision == "block"


def test_lo_ilegible_se_suma_a_los_otros_motivos():
    g = gate_for([], ilegibles=1, shallow=True)
    assert "no se pudieron parsear" in g.why and "no se pidió" in g.why


# --- Integración con el tier de reglas --------------------------------------------------

pytestmark_semgrep = pytest.mark.skipif(shutil.which("semgrep") is None,
                                        reason="semgrep no está instalado")


def _diff(repo: Path, *archivos: str) -> str:
    """El mismo diff sintético que usa el benchmark: el archivo entero como cambio."""
    return synthetic_diff(repo, list(archivos))


@pytestmark_semgrep
def test_el_tier_de_reglas_avisa_del_archivo_que_no_parsea(tmp_path: Path):
    (tmp_path / "roto.py").write_text(ROTO, encoding="utf-8")
    (tmp_path / "sano.py").write_text(SANO, encoding="utf-8")
    out = run_rules_tier(tmp_path, _diff(tmp_path, "roto.py", "sano.py"), RulesConfig(fast=True))
    assert [a.file for a in out.ilegibles] == ["roto.py"]
    assert any("no se pudieron parsear" in n for n in out.notes)
    assert any("no se pudieron revisar" in n for n in out.notes)


@pytestmark_semgrep
def test_sin_archivos_rotos_no_dice_nada(tmp_path: Path):
    (tmp_path / "sano.py").write_text(SANO, encoding="utf-8")
    out = run_rules_tier(tmp_path, _diff(tmp_path, "sano.py"), RulesConfig(fast=True))
    assert out.ilegibles == []
    assert not any("parsear" in n for n in out.notes)


@pytestmark_semgrep
def test_el_archivo_roto_no_tira_el_analisis_del_resto(tmp_path: Path):
    """Un archivo ilegible no puede hacer perder los hallazgos de los demás."""
    (tmp_path / "roto.py").write_text(ROTO, encoding="utf-8")
    (tmp_path / "sano.py").write_text(textwrap.dedent("""\
        import os


        def armar(base, nombre):
            return os.path.join(base, nombre)
    """), encoding="utf-8")
    out = run_rules_tier(tmp_path, _diff(tmp_path, "roto.py", "sano.py"), RulesConfig(fast=True))
    assert out.report.state == "done"
    assert any(o.file == "sano.py" for o in out.origins)


@pytestmark_semgrep
def test_semgrep_de_verdad_reporta_el_archivo_roto(tmp_path: Path):
    (tmp_path / "roto.py").write_text(ROTO, encoding="utf-8")
    ilegibles = archivos_ilegibles(run_semgrep(tmp_path, fast=True))
    assert [a.file for a in ilegibles] == ["roto.py"]


@pytestmark_semgrep
def test_la_respuesta_rapida_del_servidor_tambien_lo_dice(tmp_path: Path):
    """El camino del servidor (reglas ya, lo profundo en background) arrastra el aviso.

    Es el camino que usa un agente de verdad: si el aviso solo apareciera en la revisión
    sincrónica, el que llama por MCP no lo vería nunca.
    """
    from mcp_server.contract import ReviewContext, ReviewRequest
    from mcp_server.jobs import JobStore, start_review

    (tmp_path / "roto.py").write_text(ROTO, encoding="utf-8")
    req = ReviewRequest(diff=_diff(tmp_path, "roto.py"), language="python",
                        context=ReviewContext(repo=str(tmp_path), depth="rules"))
    r = start_review(req, store=JobStore(), config=RulesConfig(fast=True))
    assert r.gate.decision == "review"
    assert "no se pudieron parsear" in r.gate.why


def test_un_mensaje_con_dos_puntos_y_un_numero_no_inventa_un_archivo():
    """Un ilegible inventado deja el gate en amarillo para siempre: el patrón pide una ruta."""
    sarif = {"runs": [{"invocations": [{"toolExecutionNotifications": [
        {"descriptor": {"id": "Timeout"},
         "message": {"text": "se agoto el tiempo en la regla numero 3: 40 segundos"}}]}]}]}
    assert archivos_ilegibles(sarif) == []
