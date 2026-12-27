"""Agente de PRs (fase 3): mecánica con un LLM guionado, sin Ollama.

El test de punta a punta con el modelo real está en test_agent_e2e.py."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from agent.candidates import select_candidates
from agent.diff import parse_unified_diff
from agent.evidence import Hop, SanitizerClaim, SourceReader, ToolRecord, Verdict, check_hop, finalize
from agent.run import ReviewConfig, merge_findings, review
from agent.specialists import load_specialists
from codeindex import TreeSitterIndex
from runner.ollama import ChatResult, ModelInfo
from runner.schema import Finding
from tests.pr_fixture import make_pr_repo, pr_diff


# --------------------------------------------------------------------------- fixtures

@pytest.fixture(scope="module")
def pr(tmp_path_factory):
    repo = make_pr_repo(tmp_path_factory.mktemp("pr") / "repo")
    return repo, pr_diff(repo)


@pytest.fixture(scope="module")
def ts(pr, tmp_path_factory):
    return TreeSitterIndex(pr[0], tmp_path_factory.mktemp("cache")).build()


def _chat(content: str) -> ChatResult:
    return ChatResult(content=content, done_reason="stop", prompt_eval_count=500, eval_count=80,
                      total_duration_ms=100.0, load_duration_ms=1.0, prompt_eval_duration_ms=10.0,
                      eval_duration_ms=50.0, wall_ms=101.0)


class ScriptedLLM:
    """Responde según la función candidata (se lee del primer mensaje del usuario)."""

    def __init__(self, policy):
        self.policy = policy
        self.calls: list[list[dict]] = []

    def model_info(self, model):
        return ModelInfo(name=model, digest="sha256:fake", details={}, context_length=32768, ollama_version="test")

    def chat(self, model, messages, *, options, format=None, keep_alive=None):
        self.calls.append([dict(m) for m in messages])  # copia: el bucle sigue agregando mensajes
        m = re.search(r"Function: (\S+)", messages[1]["content"])
        return _chat(self.policy(m.group(1) if m else "", messages))


def act(action: str, **args) -> str:
    return json.dumps({"thought": "t", "action": action, "args": args})


def conclude(src, sink, *, vulnerable=True, sanitizers=None, cwe="CWE-89", conf=0.9, path=None, missing=""):
    return act("conclude", source=src, path=path or [], sink=sink, attacker_controlled=vulnerable,
               reaches_sink=True, sanitizers=sanitizers or [], missing_hops=missing, cwe=cwe, severity="high",
               confidence=conf, explanation="scripted")


SQLI_SRC = {"file": "app/routes.py", "line": 21, "expr": 'request.args.get("q", "")'}
SQLI_SINK = {"file": "app/db.py", "line": 18, "expr": "conn.execute(query)"}


def run_review(pr, ts, policy, **cfg):
    client = ScriptedLLM(policy)
    result = review(pr[0], pr[1], ReviewConfig(**cfg), client=client, index=ts)
    return result, client


# --------------------------------------------------------------------------- diff

def test_diff_parser_line_numbers(pr):
    files = {f.path: f for f in parse_unified_diff(pr[1])}
    assert set(files) == {"app/db.py", "app/routes.py"}
    added = dict(files["app/routes.py"].hunks[0].added)
    assert added[36].strip().startswith("os.system(")
    assert dict(files["app/db.py"].hunks[0].added)[18].strip() == "return conn.execute(query).fetchall()"


def test_diff_parser_edge_cases():
    diff = ("diff --git a/q.sql b/q.sql\n--- a/q.sql\n+++ b/q.sql\n@@ -1,2 +1,2 @@\n--- old comment\n+-- new comment\n"
            " select 1;\n"
            "diff --git a/new.py b/new.py\nnew file mode 100644\n--- /dev/null\n+++ b/new.py\n@@ -0,0 +1,2 @@\n+a = 1\n+b = 2\n"
            "diff --git a/gone.py b/gone.py\ndeleted file mode 100644\n--- a/gone.py\n+++ /dev/null\n@@ -1 +0,0 @@\n-x = 1\n")
    files = {f.path: f for f in parse_unified_diff(diff)}
    assert files["q.sql"].hunks[0].removed == [(1, "-- old comment")]
    assert files["new.py"].hunks[0].added == [(1, "a = 1"), (2, "b = 2")] and files["new.py"].old_path is None
    assert files["gone.py"].deleted


def test_render_scoped_to_function(pr):
    h = [f for f in parse_unified_diff(pr[1]) if f.path == "app/routes.py"][0].hunks[0]
    text = h.render(40, 45)
    assert "def export_v2" in text and "def export()" not in text and "os.system" not in text


# --------------------------------------------------------- especialistas apagados

def test_authz_esta_apagado_por_default_y_se_puede_pedir(tmp_path):
    """D-044: authz puso 17 hallazgos, 0 aciertos y 56 de los 196 minutos de la corrida.

    Queda en el repo con su YAML y su medición al lado, pero no corre en una revisión
    normal. Pedirlo por nombre tiene que seguir funcionando: si no, no se lo puede volver
    a medir sin editar el YAML, y entonces apagarlo sería borrarlo.
    """
    por_default = {s.id for s in load_specialists()}
    assert "authz" not in por_default
    assert load_specialists(only=["authz"])[0].id == "authz"
    assert por_default, "apagar uno no puede dejar la lista vacía"


# ------------------------------------------- path traversal angosto (D-045)

# Estas líneas están escritas desde la definición de CWE-22, no sacadas del corpus: el
# especialista angosto se diseñó sin mirar los 56 falsos positivos del ancho, justamente
# para que la medición posterior signifique algo.
COMPONEN_UNA_RUTA = [
    'full = os.path.join(UPLOAD_DIR, filename)',
    'dest = os.path.join("static", request.args["name"])',
    'p = Path(base_dir) / name',
    'target = upload_dir / member.name',
    'path = f"{settings.DATA_DIR}/{user_file}"',
    'p = "%s/%s" % (base, name)',
    'p = base + "/" + name',
    'out = root.joinpath(rel)',
    'const p = path.join(ROOT, req.params.name)',
    'const p = `${root}/${name}`',
    'zf.extractall(dest)',
    'tar.extract(member, path=dest)',
    'shutil.unpack_archive(uploaded, dest)',
    'return send_file(request.args["f"])',
    'data = open(req.query.path).read()',
]

NO_COMPONEN_NADA = [
    'content = file_path.read_text()',
    'with open(CONFIG_PATH) as fh:',
    'os.remove(tmp)',
    'data = json.loads(p.read_bytes())',
    'shutil.rmtree(self.workdir)',
    'os.path.join("static", "css")',       # compone, pero de dos literales: no hay dato externo
    'fs.readFileSync("./package.json")',
    'df = frame.extract(cols)',
    'm = pattern.extract(text)',
    'self.path = "/var/lib/app"',
    'res.sendFile(INDEX_HTML)',
]


def _dispara(spec, linea: str) -> bool:
    return any(c.matches(linea) for c in spec.sinks)


def test_el_angosto_nace_apagado():
    """D-045: nace apagado y convive con el ancho hasta que una medición diga cuál queda."""
    assert "path_traversal_narrow" not in {s.id for s in load_specialists()}
    spec = load_specialists(only=["path_traversal_narrow"])[0]
    assert spec.by_default is False
    ancho = load_specialists(only=["path_traversal"])[0]
    assert (spec.max_steps, spec.entrypoints) == (ancho.max_steps, ancho.entrypoints), \
        "mismo presupuesto y entrypoints que el ancho: si cambian dos cosas, la medición no dice cuál movió el número"


def test_el_angosto_dispara_donde_se_arma_una_ruta():
    """El sumidero es la composición, que es lo que pide la definición de CWE-22."""
    spec = load_specialists(only=["path_traversal_narrow"])[0]
    mudos = [l for l in COMPONEN_UNA_RUTA if not _dispara(spec, l)]
    assert not mudos, f"no dispara donde se arma una ruta: {mudos}"


def test_el_angosto_no_dispara_con_tocar_un_archivo():
    """Y esto es todo el punto: `open(p)` no dice nada sobre de dónde salió `p`."""
    spec = load_specialists(only=["path_traversal_narrow"])[0]
    de_mas = [l for l in NO_COMPONEN_NADA if _dispara(spec, l)]
    assert not de_mas, f"dispara sin composición de dato externo: {de_mas}"


def test_el_angosto_es_mas_angosto_y_mas_sensible_que_el_ancho():
    """Las dos mitades del cambio, sobre las mismas líneas sintéticas.

    No es una medición del corpus —eso es otra corrida, sobre los 35 pares de `dev` que
    quedaron fuera de la muestra— sino la verificación de que el diseño hace lo que dice.
    """
    angosto = load_specialists(only=["path_traversal_narrow"])[0]
    ancho = load_specialists(only=["path_traversal"])[0]

    ruido_angosto = sum(_dispara(angosto, l) for l in NO_COMPONEN_NADA)
    ruido_ancho = sum(_dispara(ancho, l) for l in NO_COMPONEN_NADA)
    assert ruido_angosto < ruido_ancho, (ruido_angosto, ruido_ancho)

    pega_angosto = sum(_dispara(angosto, l) for l in COMPONEN_UNA_RUTA)
    pega_ancho = sum(_dispara(ancho, l) for l in COMPONEN_UNA_RUTA)
    assert pega_angosto > pega_ancho, (pega_angosto, pega_ancho)


def test_el_lookahead_de_los_literales_no_se_come_el_espacio():
    r"""El bug que tuvo este YAML antes de commitearse, fijado.

    `\s*(?!["\x27])` no sirve: `\s*` puede matchear vacío y entonces el espacio que sigue a
    la coma ya satisface "no es una comilla", así que `os.path.join("static", "css")`
    disparaba. Hay que obligar a consumir los espacios con una clase positiva.
    """
    spec = load_specialists(only=["path_traversal_narrow"])[0]
    assert not _dispara(spec, 'os.path.join("static", "css")')
    assert not _dispara(spec, "os.path.join('a', 'b')")
    assert _dispara(spec, 'os.path.join("static", name)')
    assert _dispara(spec, 'os.path.join(base, "name.txt")')


def test_apagar_un_especialista_no_le_saca_conocimiento_al_resto(tmp_path):
    """Apagar es sacarle costo al agente, no borrar lo que el proyecto sabe de un CWE.

    El triaje usa los sumideros de los especialistas como hechos deterministas que le muestra
    al modelo, y el MCP saca de ahí el texto de `fix.guidance`. Si esos dos filtraran por
    `por_default`, apagar un especialista del agente cambiaría el comportamiento del triaje
    —cuyos números están publicados— y dejaría CWE sin indicación de arreglo.
    """
    from mcp_server.engine import _guidance_by_cwe

    catalogo = {s.id for s in load_specialists(incluir_apagados=True)}
    prendidos = {s.id for s in load_specialists()}
    # Los tres que están apagados hoy, y el CWE que cada uno le aporta al catálogo.
    for esp, cwe in (("authz", "CWE-863"), ("path_traversal", "CWE-22"),
                     ("path_traversal_narrow", "CWE-22")):
        assert esp in catalogo, f"{esp} desapareció del catálogo"
        assert esp not in prendidos, f"{esp} tendría que estar apagado"

    _guidance_by_cwe.cache_clear()
    guia = _guidance_by_cwe()
    assert "CWE-863" in guia, "authz apagado le borró el fix.guidance a CWE-863"
    # El que más importa de los tres: D-047 apaga `path_traversal` diciendo que path traversal
    # "queda cubierto por reglas + triaje". Si apagarlo le sacara CWE-22 al triaje, esa frase
    # sería falsa y el proyecto habría perdido cobertura creyendo que la movía de tier.
    assert "CWE-22" in guia, "path_traversal apagado le borró el fix.guidance a CWE-22"

    cwes_del_catalogo = {c for s in load_specialists(incluir_apagados=True) for k in s.sinks
                         for c in ([k.cwe] if isinstance(k.cwe, str) else k.cwe)}
    assert "CWE-22" in cwes_del_catalogo

    import inspect

    from triage.llm import Evidence
    assert "incluir_apagados=True" in inspect.getsource(Evidence.__init__)


def test_un_especialista_desconocido_sigue_siendo_un_error(tmp_path):
    """Apagado y inexistente no son lo mismo: el segundo es un error del que lo invoca."""
    import pytest

    with pytest.raises(ValueError, match="desconocidos"):
        load_specialists(only=["no_existe_este"])


def test_el_flag_por_default_se_lee_del_yaml(tmp_path):
    """El mecanismo vive en el YAML, no en una lista en el código: agregar o apagar un
    especialista sigue siendo dejar o editar un archivo."""
    (tmp_path / "apagado.yaml").write_text(
        "id: apagado\nnombre: Apagado\npor_default: false\nprompt: x\n"
        "sinks:\n  - clase: c\n    cwe: CWE-1\n    patrones: ['x']\n", encoding="utf-8")
    (tmp_path / "prendido.yaml").write_text(
        "id: prendido\nnombre: Prendido\nprompt: x\n"
        "sinks:\n  - clase: c\n    cwe: CWE-1\n    patrones: ['x']\n", encoding="utf-8")
    assert [s.id for s in load_specialists(tmp_path)] == ["prendido"]
    assert [s.id for s in load_specialists(tmp_path, only=["apagado"])] == ["apagado"]


# --------------------------------------------------------------------------- triaje

def _cands(pr, ts, spec_id):
    spec = load_specialists(only=[spec_id])[0]
    diff = parse_unified_diff(pr[1])
    reader = SourceReader(pr[0])
    lines = {f.path: reader.lines(f.path) or [] for f in diff}
    src = {}
    for h in ts.list_entrypoints(None, max_tokens=None).results:
        src.setdefault(h.file, {})[h.line] = h.entry_type
    return select_candidates(spec, diff, ts.facts, src, lines)


def test_candidates_injection(pr, ts):
    cands, discards = _cands(pr, ts, "injection")
    by_fn = {c.function: c for c in cands}
    assert {"search_products", "search_products_safe", "export"} <= set(by_fn)
    assert [t.kind for t in by_fn["search_products"].triggers] == ["sink"]
    assert {t.kind for t in by_fn["export"].triggers} == {"sink", "source"}
    # subprocess.run con lista y sin shell=True no es un sumidero de shell: solo queda la fuente
    assert {t.kind for t in by_fn["export_v2"].triggers} == {"source"}


def test_candidates_discard_is_recorded(pr, ts):
    cands, discards = _cands(pr, ts, "deserialization")
    assert all(c.sink_triggers() == [] for c in cands)
    cands, discards = _cands(pr, ts, "secrets")
    assert cands == [] and discards and all("no toca" in d.reason for d in discards)


def test_multiline_shell_true_is_a_sink():
    spec = load_specialists(only=["injection"])[0]
    shell = spec.sink_classes()["shell"]
    lines = ["subprocess.run(", '    "ls " + x,', "    shell=True,", ")"]
    assert shell.matches_at(lines, 0) and not shell.matches_at(lines, 1)
    assert not shell.matches_at(['subprocess.run(["ls", x])'], 0)


# --------------------------------------------------------------------------- evidencia

def test_check_hop(pr):
    reader = SourceReader(pr[0])
    assert check_hop(reader, "sumidero", Hop(file="app/db.py", line=18, expr="conn.execute(query)")).ok
    off_by_one = Hop(file="app/db.py", line=19, expr="conn.execute(query)")
    assert check_hop(reader, "sumidero", off_by_one).ok and off_by_one.line == 18
    assert not check_hop(reader, "sumidero", Hop(file="app/db.py", line=18, expr="cursor.executemany(x)")).ok
    assert not check_hop(reader, "fuente", Hop(file="nope.py", line=1, expr="x")).ok
    assert not check_hop(reader, "paso", Hop(file="app/db.py", line=999, expr="x")).ok


def _verdict(**kw):
    base = dict(source=Hop(**SQLI_SRC), sink=Hop(**SQLI_SINK), attacker_controlled=True, reaches_sink=True,
                cwe="CWE-89", severity="high", confidence=0.9)
    return Verdict(**{**base, **kw})


def _trace_tool(path_steps, complete=True, backend="codeql", conclusive=None):
    resp = {"tool": "trace_dataflow", "backend": backend, "complete": complete,
            "conclusive": complete if conclusive is None else conclusive,
            "results": [{"steps": path_steps}] if path_steps else []}
    return ToolRecord("trace_dataflow", {"from_node": "app/routes.py:21", "to_node": "app/db.py:18"}, resp, "model")


def test_finalize_confirmed_chain(pr):
    out = finalize(_verdict(), reader=SourceReader(pr[0]), default_cwe="CWE-89",
                   tools=[_trace_tool([{"file": "app/routes.py", "line": 21, "expr": "x"},
                                       {"file": "app/db.py", "line": 18, "expr": "y"}])])
    assert out.finding and out.finding.confidence == 0.9 and not out.rules
    assert "app/routes.py:21" in out.finding.reasoning and "app/db.py:18" in out.finding.reasoning
    assert "confirmado por trace_dataflow (codeql)" in out.finding.reasoning


def test_finalize_confidence_rules(pr):
    reader = SourceReader(pr[0])
    bad_hop = finalize(_verdict(path=[Hop(file="app/db.py", line=17, expr="made_up()")]), reader=reader,
                       tools=[], default_cwe="CWE-89")
    assert bad_hop.finding.confidence == 0.5 and "no verificados" in bad_hop.finding.reasoning
    missing = finalize(_verdict(missing_hops="no vi dónde se llama"), reader=reader, tools=[], default_cwe="CWE-89")
    assert missing.finding.confidence == 0.5
    contradicted = finalize(_verdict(), reader=reader, tools=[_trace_tool([])], default_cwe="CWE-89")
    assert contradicted.finding.confidence == 0.3
    approx = finalize(_verdict(), reader=reader, default_cwe="CWE-89",
                      tools=[_trace_tool([{"file": "app/routes.py", "line": 21, "expr": "x"},
                                          {"file": "app/db.py", "line": 18, "expr": "y"}], complete=False,
                                         backend="treesitter")])
    assert approx.finding.confidence == pytest.approx(0.9 * 0.75, abs=0.01)
    assert "no concluyentes" in approx.finding.reasoning and "treesitter" in approx.finding.reasoning
    unrelated = ToolRecord("find_callers", {"function_id": "app/routes.py::search"},
                           {"tool": "find_callers", "backend": "codeql", "complete": False, "results": []}, "orchestrator")
    no_effect = finalize(_verdict(), reader=reader, tools=[unrelated], default_cwe="CWE-89")
    assert no_effect.finding.confidence == 0.9 and "sin efecto en la confianza" in no_effect.finding.reasoning
    not_sink = finalize(_verdict(sink=Hop(file="app/routes.py", line=21, expr="request.args.get")), reader=reader,
                        tools=[], default_cwe="CWE-89", is_sink=lambda f, ln: False)
    assert not_sink.finding.confidence == 0.2


def test_correct_sanitizer_means_no_finding(pr):
    v = _verdict(sanitizers=[SanitizerClaim(file="app/db.py", line=24, expr="?", correct_for_sink=True)])
    out = finalize(v, reader=SourceReader(pr[0]), tools=[], default_cwe="CWE-89")
    assert out.finding is None and not out.vulnerable


def test_merge_dedupes_by_file_line_and_family():
    f1 = Finding(file="a.py", line=10, cwe="CWE-89", severity="high", reasoning="A", confidence=0.9)
    f2 = Finding(file="a.py", line=10, cwe="CWE-564", severity="high", reasoning="B", confidence=0.5)
    f3 = Finding(file="a.py", line=10, cwe="CWE-78", severity="high", reasoning="C", confidence=0.5)
    merged = merge_findings([("injection", f2), ("authz", f1), ("injection", f3)])
    assert len(merged) == 2
    owner, best = next(x for x in merged if x[1].cwe == "CWE-89")
    assert owner == "authz+injection" and best.confidence == 0.9 and "También lo reportó" in best.reasoning


# --------------------------------------------------------------------------- bucle guionado

def test_scripted_review_reports_with_chain_and_trace(pr, ts):
    def policy(fn, messages):
        if fn == "app/db.py::search_products":
            if len(messages) == 2:
                return act("find_callers", function_id="app/db.py::search_products")
            return conclude(SQLI_SRC, SQLI_SINK, path=[{"file": "app/db.py", "line": 17, "expr": "query ="}])
        return conclude(None, {"file": fn.split("::")[0], "line": 1, "expr": "x"}, vulnerable=False)

    result, client = run_review(pr, ts, policy, specialists=["injection"])
    (f,) = [x for x in result.findings if x.file == "app/db.py"]
    assert (f.line, f.cwe) == (18, "CWE-89")
    assert "fuente app/routes.py:21" in f.reasoning and "sumidero app/db.py:18" in f.reasoning
    types = [e["type"] for e in result.trace.events]
    for t in ("candidates", "candidate_start", "conversation_start", "llm_call", "tool_call", "verdict", "done"):
        assert t in types
    model_tools = [e for e in result.trace.events if e["type"] == "tool_call" and e["actor"] == "model"]
    assert model_tools[0]["tool"] == "find_callers" and "response" in model_tools[0]
    assert result.trace.meta["model"]["digest"] == "sha256:fake"
    assert result.trace.meta["options"]["temperature"] == 0.0
    assert all(s["sha256"] for s in result.trace.meta["specialists"])


def test_budget_exhausted_emits_low_confidence_partial(pr, ts):
    result, _ = run_review(pr, ts, lambda fn, m: act("get_source", file="app/db.py", start=1, end=5),
                           specialists=["injection"], max_steps=3)
    partial = [f for f in result.findings if f.file == "app/db.py" and f.line == 18]
    assert partial and partial[0].confidence <= 0.25
    assert "Tramo faltante" in partial[0].reasoning and "agotado" in partial[0].reasoning
    assert result.stats["investigations"].get("budget_exhausted", 0) >= 1


def test_cost_limit_short_circuits(pr, ts):
    result, client = run_review(pr, ts, lambda fn, m: act("get_source", file="app/db.py", start=1, end=5),
                                specialists=["injection", "path_traversal"], max_llm_calls=2, max_steps=5)
    assert len(client.calls) == 2 and result.stats["cost_limit_reached"]
    assert result.stats["investigations"].get("skipped_cost_limit", 0) >= 1
    assert result.trace.of_type("cost_limit") and result.trace.of_type("candidate_skipped")


def test_invalid_output_is_recovered(pr, ts):
    def policy(fn, messages):
        if len(messages) == 2:
            return "not json"
        return conclude(None, {"file": fn.split("::")[0], "line": 1, "expr": "x"}, vulnerable=False)

    result, client = run_review(pr, ts, policy, specialists=["injection"])
    assert any(e.get("error") for e in result.trace.of_type("llm_call"))
    assert "invalid output" in client.calls[1][-1]["content"]


def test_critic_forces_judging_pattern_sanitizers(pr, ts):
    sink = {"file": "app/routes.py", "line": 61, "expr": "open(path)"}
    src = {"file": "app/routes.py", "line": 57, "expr": "def report_v2(name):"}

    def policy(fn, messages):
        if fn != "app/routes.py::report_v2":
            return conclude(None, {"file": fn.split("::")[0], "line": 1, "expr": "x"}, vulnerable=False, cwe="CWE-22")
        if not any("Before I accept this verdict" in m["content"] for m in messages):
            return conclude(src, sink, cwe="CWE-22")  # ignora el realpath + startswith
        return conclude(src, sink, cwe="CWE-22", sanitizers=[
            {"file": "app/routes.py", "line": 58, "expr": "os.path.realpath(os.path.join(REPORTS_DIR, name))",
             "correct_for_sink": True, "why": "resolved"},
            {"file": "app/routes.py", "line": 59, "expr": "path.startswith(REPORTS_DIR + os.sep)",
             "correct_for_sink": True, "why": "containment"}])

    result, _ = run_review(pr, ts, policy, specialists=["path_traversal"])
    critic = [e for e in result.trace.of_type("critic") if e["candidate"].endswith("report_v2")]
    assert critic and {p["line"] for p in critic[0]["pending"]} >= {58, 59}
    assert not [f for f in result.findings if 55 <= f.line <= 62]


def test_hallucinated_sanitizer_does_not_count(pr, ts):
    sink = {"file": "app/routes.py", "line": 61, "expr": "open(path)"}

    def policy(fn, messages):
        if fn != "app/routes.py::report_v2":
            return conclude(None, {"file": fn.split("::")[0], "line": 1, "expr": "x"}, vulnerable=False, cwe="CWE-22")
        fake = [{"file": "app/routes.py", "line": 58, "expr": "secure_filename(name)", "correct_for_sink": False}]
        return conclude({"file": "app/routes.py", "line": 57, "expr": "name"}, sink, cwe="CWE-22", sanitizers=fake)

    result, _ = run_review(pr, ts, policy, specialists=["path_traversal"])
    assert [e for e in result.trace.of_type("critic") if e["candidate"].endswith("report_v2")]
