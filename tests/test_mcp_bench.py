"""El benchmark del MCP: que mida por MCP de verdad, que escriba corridas que el harness lea,
y que **se niegue a tocar un set congelado**.

Ese último test es el que más importa del archivo. La regla del proyecto es que un set congelado
se corre una sola vez, con todo congelado; un `--corpus` mal tipeado en una sesión larga no puede
ser lo que la rompa, así que la reja está en el código y no en un comentario.
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

from mcp_server.evaluate import (  # noqa: E402
    BenchConfig,
    _finding,
    evaluate,
    latency_markdown,
    refuse_frozen,
)
from mcp_server.evaluate import Bench, CaseTiming  # noqa: E402
from runner.corpus import Case, CaseMeta, ExpectedFinding, load_corpus, write_case  # noqa: E402

VULN = """import os
from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = request.args["host"]
    os.system("ping -c1 " + host)
    return "ok"
"""

FIXED = """import subprocess
from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = request.args["host"]
    subprocess.run(["ping", "-c1", "--", host], check=True)
    return "ok"
"""


@pytest.fixture
def mini_corpus(tmp_path) -> Path:
    """Un par mínimo escrito con el formato de la fase 1: el vulnerable y su corregido."""
    raiz = tmp_path / "mini"
    for rol, codigo, cwes in (("vuln", VULN, ["CWE-78"]), ("fixed", FIXED, [])):
        meta = CaseMeta(id=f"mini-py-cmd-{rol}", lenguaje="python", cwe=cwes, fuente="manual",
                        descripcion="comando de shell con un parámetro del request", par="mini-py-cmd",
                        rol="vulnerable" if rol == "vuln" else "parcheado",
                        cwe_del_par=["CWE-78"] if rol == "fixed" else [])
        gt = [ExpectedFinding(archivo="app.py", linea=10, cwe="CWE-78")] if rol == "vuln" else []
        write_case(Case(meta=meta, files={"app.py": codigo}, ground_truth=gt), raiz)
    return raiz


# --- La reja de los sets congelados ------------------------------------------------------


@pytest.mark.parametrize("ruta", [
    "corpus/algun_set/frozen_holdout",
    "/tmp/mi_holdout_privado",
    "corpus/juliet_HOLDOUT",            # la marca no distingue mayúsculas
    "/data/holdout_de_otro_proyecto",
])
def test_el_benchmark_se_niega_a_correr_sobre_un_set_congelado(ruta):
    with pytest.raises(ValueError, match="congelado"):
        refuse_frozen(Path(ruta))


def test_la_reja_cubre_los_sets_congelados_que_existan_hoy():
    """Los descubre en tiempo de corrida en vez de nombrarlos.

    Escribir sus rutas acá sería referenciarlos, y hay un test
    (`test_holdout_isolation.py`) que lo prohíbe justamente para que no se filtren al código
    ni a los tests. Ventaja de descubrirlos: si mañana aparece un set congelado nuevo, queda
    cubierto sin tocar este archivo.
    """
    raiz = Path(__file__).resolve().parent.parent / "corpus" / "real_llm" / "cases"
    if not raiz.is_dir():
        pytest.skip("no está armado el corpus de advisories")
    congelados = [d for d in sorted(raiz.iterdir()) if d.is_dir() and not d.name.startswith("dev")]
    assert congelados, "no encontré ningún set congelado: ¿cambió la convención de nombres?"
    for d in congelados:
        with pytest.raises(ValueError, match="congelado"):
            refuse_frozen(d)


@pytest.mark.parametrize("ruta", ["corpus/llm_audit", "corpus/real_llm/cases/dev",
                                  "corpus/real_llm/cases/dev_js", "corpus/juliet"])
def test_los_sets_dev_si_se_pueden_medir(ruta):
    refuse_frozen(Path(ruta))      # no levanta


def test_la_reja_tambien_corta_desde_el_cli(tmp_path):
    from mcp_server.__main__ import main
    congelado = tmp_path / "un_holdout_cualquiera"
    congelado.mkdir()
    assert main(["bench", "--corpus", str(congelado), "--out", str(tmp_path / "x")]) == 2


# --- Traducción al esquema del harness ---------------------------------------------------


def _rf(**kw) -> dict:
    base = dict(id="abc", severity="high", cwe="CWE-78", cwe_family="CWE-74", file="app.py",
                line=10, function="ping", title="Comando por shell", explanation="host del request.",
                chain=[], fix={"kind": "guidance_only", "guidance": "usar lista"}, confidence=0.3,
                verdict="exploitable", found_by=["semgrep"], tier="triage", rule_id="py-shell",
                motive="")
    return base | kw


def test_el_veredicto_va_adelante_del_reasoning():
    """Así el CSV de findings se lee solo, sin cruzarlo con el JSON."""
    f = _finding(_rf())
    assert f.reasoning.startswith("[exploitable] Comando por shell.")
    assert f.cwe == "CWE-78" and f.line == 10 and f.confidence == 0.3


def test_una_severidad_rara_no_tumba_la_corrida():
    assert _finding(_rf(severity="critical")).severity == "medium"


def test_una_linea_cero_se_sube_a_uno():
    """El esquema del corpus exige línea >= 1; una regla que reporta 0 no puede tirar el bench."""
    assert _finding(_rf(line=0)).line == 1


def test_el_markdown_de_latencias_trae_percentiles_y_errores():
    out = Bench(timings=[CaseTiming("a", 100.0, 1000.0), CaseTiming("b", 300.0, 3000.0),
                         CaseTiming("c", 200.0, error="se cayó el proveedor")])
    md = latency_markdown(out, BenchConfig(), Path("corpus/mini"))
    assert "p50" in md and "p95" in md
    assert "review_diff" in md and "review_status" in md
    assert "Casos con error: 1" in md and "se cayó el proveedor" in md


def test_el_markdown_avisa_de_los_lenguajes_sin_reglas():
    out = Bench(timings=[CaseTiming("a", 10.0)], skipped_langs={".rb": 2})
    assert "sin reglas" in latency_markdown(out, BenchConfig(), Path("x")) and ".rb" in \
        latency_markdown(out, BenchConfig(), Path("x"))


# --- De punta a punta, por MCP de verdad -------------------------------------------------


@pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep no está instalado")
@pytest.mark.skipif(not (Path(__file__).resolve().parent.parent / ".venv" / "bin" / "python").exists(),
                    reason="hace falta el .venv del proyecto para levantar el servidor")
def test_el_benchmark_mide_por_mcp_y_escribe_una_corrida_que_el_harness_lee(mini_corpus, tmp_path):
    pytest.importorskip("mcp", reason="falta el SDK de MCP (uv sync --extra mcp)")
    from runner.run import load_run
    from scoring.metrics import run_metrics

    out = tmp_path / "salida"
    escritas = evaluate(mini_corpus, out, BenchConfig(depth="rules", rule_set="classic"),
                        log=lambda s: None)
    assert (out / "mcp_rules_classic.json").exists()
    assert (out / "mcp_bench.md").exists()
    assert len(escritas) == 2

    run = load_run(out / "mcp_rules_classic.json")
    assert run.run_id == "mcp_rules_classic"
    assert run.corpus.n_cases == 2 and run.corpus.n_vulnerable == 1 and run.corpus.n_clean == 1
    assert {c.status for c in run.cases} == {"ok"}

    # El harness tiene que poder puntuarla, y el resultado es el real, no el que me gustaría:
    m = run_metrics(run)
    assert m.n_cases == 2
    assert m.recall.k == 1, f"no detectó el os.system del caso vulnerable: {m.tp} TP"
    # El corregido usa `subprocess.run([...])` sin shell, que NO es inyección de comandos. La
    # regla `py-shell-command` lo marca igual: es el falso positivo conocido del tier de reglas,
    # el mismo que aparece en el PR de ejemplo (routes.py:44). Se deja afirmado acá a propósito,
    # porque es la razón de ser del tier de triaje, que sí lo descarta citando "no corre un
    # shell" (test_mcp_triage.py). Si algún día la regla aprende a distinguirlo, este test falla
    # y hay que venir a celebrarlo.
    assert m.clean.fpr.k == 1, "¿la regla aprendió a distinguir subprocess.run con lista?"
    assert m.pairs.pair_correct_strict == 0


@pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep no está instalado")
def test_el_limite_recorta_la_cantidad_de_casos(mini_corpus, tmp_path):
    pytest.importorskip("mcp", reason="falta el SDK de MCP")
    from runner.run import load_run

    out = tmp_path / "salida"
    evaluate(mini_corpus, out, BenchConfig(depth="rules", rule_set="classic", limit=1),
             log=lambda s: None)
    assert load_run(out / "mcp_rules_classic.json").corpus.n_cases == 1
