"""Fase 4: deduplicación, supresión, triaje, priorización y reportes.

Con un LLM guionado (determinista). La verificación con el modelo real está en
test_triage_e2e.py."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
import yaml

from runner.ollama import ChatResult, ModelInfo
from triage.dedupe import cluster
from triage.models import Origin
from triage.pipeline import TriageConfig, run_triage
from triage.report import render_markdown, render_pr_comment, write_outputs
from triage.semgrep import sarif_to_origins
from triage.suppress import add_ignore, load_ignore

FIX = Path(__file__).parent / "fixtures"
HEAD = FIX / "pr_repo" / "head"


def load_dataset() -> tuple[list[Origin], dict[tuple[str, int], str]]:
    data = yaml.safe_load((FIX / "triage" / "findings_mixed.yaml").read_text(encoding="utf-8"))
    origins, labels = [], {}
    for analyzer, items in data.items():
        for it in items:
            labels[(it["file"], it["line"])] = it.pop("etiqueta")
            origins.append(Origin(analyzer=analyzer, **it))
    return origins, labels


class ScriptedTriage:
    """Decide según una tabla (archivo, línea) -> veredicto; lo demás, salida inválida."""

    def __init__(self, table: dict[tuple[str, int], str]):
        self.table = table
        self.calls = 0

    def model_info(self, model):
        return ModelInfo(name=model, digest="sha256:fake", details={}, context_length=8192, ollama_version="t")

    def chat(self, model, messages, *, options, format=None, keep_alive=None):
        self.calls += 1
        user = messages[1]["content"]
        loc = user.split("Location: ")[1].split("\n")[0]
        file, line = loc.rsplit(":", 1)
        verdict = self.table.get((file, int(line)))
        content = "definitely not json" if verdict is None else json.dumps({
            "source_controllable": "yes", "sanitizer_matches_sink": "none", "reachable": "yes", "verdict": verdict,
            "justification": f"scripted {verdict} at {loc}"})
        return ChatResult(content=content, done_reason="stop", prompt_eval_count=300, eval_count=40,
                          total_duration_ms=50.0, load_duration_ms=0.0, prompt_eval_duration_ms=10.0,
                          eval_duration_ms=30.0, wall_ms=51.0)


@pytest.fixture
def repo(tmp_path):
    target = tmp_path / "repo"
    shutil.copytree(HEAD, target)
    return target


def _by_loc(run):
    return {(f.file, f.line): f for f in run.findings}


TRUTH = {("app/db.py", 18): "explotable", ("app/routes.py", 36): "explotable", ("app/routes.py", 51): "explotable",
         ("app/routes.py", 44): "no_explotable", ("app/routes.py", 61): "no_explotable",
         ("app/routes.py", 58): "no_explotable", ("app/db.py", 24): "no_explotable", ("app/db.py", 3): "no_explotable"}


# --------------------------------------------------------------------------- dedupe

def test_dedupe_merges_across_analyzers_and_keeps_every_reasoning():
    origins, _ = load_dataset()
    groups = cluster(origins)
    assert len(origins) == 12 and len(groups) == 7
    sqli = next(g for g in groups if any(o.line == 18 for o in g))
    assert sorted(o.analyzer for o in sqli) == ["agent", "semgrep", "semgrep"]
    assert all(o.reasoning for o in sqli)
    path_fp = next(g for g in groups if any(o.line == 58 for o in g))
    assert sorted(o.line for o in path_fp) == [58, 61]  # ±3 líneas, misma familia


def test_dedupe_respects_family_and_tolerance():
    mk = lambda line, cwe, a="x": Origin(analyzer=a, file="f.py", line=line, cwe=cwe, severity="high", confidence=0.5, reasoning="r")
    assert len(cluster([mk(10, "CWE-89"), mk(12, "CWE-564")])) == 1   # misma familia SQL
    assert len(cluster([mk(10, "CWE-89"), mk(10, "CWE-78")])) == 2    # misma línea, familias distintas
    assert len(cluster([mk(10, "CWE-22"), mk(14, "CWE-22")])) == 2    # fuera de tolerancia
    assert len(cluster([mk(10, "CWE-22"), mk(13, "CWE-23"), mk(16, "CWE-36")])) == 1  # cadena transitiva


def test_merged_finding_takes_the_most_confident_origin(repo):
    origins, _ = load_dataset()
    run = run_triage(repo, origins, TriageConfig(use_llm=False))
    f = _by_loc(run)[("app/db.py", 18)]
    assert f.confidence == 1.0 and f.severity == "high" and f.analyzers == ["agent", "semgrep"]
    assert f.function == "search_products"


# --------------------------------------------------------------------------- triaje

def test_triage_keeps_real_and_discards_false_positives(repo):
    origins, labels = load_dataset()
    client = ScriptedTriage(TRUTH)
    run = run_triage(repo, origins, TriageConfig(), client=client)
    by = _by_loc(run)
    for loc, label in labels.items():
        f = by.get(loc) or next(x for x in run.findings if any((o.file, o.line) == loc for o in x.origins))
        if label == "tp":
            assert f.status == "mostrado", loc
        else:
            assert f.status == "descartado" and f.motive.startswith("triaje: no explotable"), loc
    assert run.metrics.explotable == 3 and run.metrics.descartado == 4 and run.metrics.after_dedupe == 7
    assert client.calls == 7  # uno por grupo deduplicado, no por finding de entrada


def test_nothing_is_dropped_silently(repo):
    origins, _ = load_dataset()
    run = run_triage(repo, origins, TriageConfig(), client=ScriptedTriage(TRUTH))
    covered = [(o.analyzer, o.file, o.line) for f in run.findings for o in f.origins]
    assert sorted(covered) == sorted((o.analyzer, o.file, o.line) for o in origins)
    assert all(f.status and f.motive for f in run.findings)
    data = json.loads(run.model_dump_json())
    assert sum(len(f["origins"]) for f in data["findings"]) == len(origins)


def test_invalid_model_output_becomes_incierto_never_discarded(repo):
    origins, _ = load_dataset()
    table = dict(TRUTH)
    del table[("app/routes.py", 51)]  # el guion devuelve basura para este
    run = run_triage(repo, origins, TriageConfig(), client=ScriptedTriage(table))
    f = _by_loc(run)[("app/routes.py", 51)]
    assert f.status == "incierto" and not f.triage.valid_output and f.triage.attempts == 2
    assert run.metrics.invalid_llm_outputs == 1


def test_priority_puts_incierto_after_every_explotable(repo):
    origins, _ = load_dataset()
    table = dict(TRUTH)
    table[("app/routes.py", 44)] = "incierto"
    run = run_triage(repo, origins, TriageConfig(), client=ScriptedTriage(table))
    statuses = [f.status for f in run.findings]
    assert statuses[:3] == ["mostrado"] * 3 and statuses[3] == "incierto"
    shown = [f for f in run.findings if f.status == "mostrado"]
    assert all(a.priority >= b.priority for a, b in zip(shown, shown[1:]))
    assert all(f.priority == 0 for f in run.findings if f.status == "descartado")


def test_pr_scope_filters_semgrep_but_not_the_agent(repo):
    from agent.diff import parse_unified_diff
    diff = parse_unified_diff("--- a/app/routes.py\n+++ b/app/routes.py\n@@ -35,0 +36,1 @@\n+x\n")
    origins, _ = load_dataset()
    run = run_triage(repo, origins, TriageConfig(use_llm=False), diff=diff)
    by = _by_loc(run)
    assert by[("app/routes.py", 36)].status == "mostrado"        # dentro del diff
    assert by[("app/db.py", 18)].status == "mostrado"            # lo reportó el agente
    assert by[("app/routes.py", 44)].status == "fuera_del_pr"    # solo Semgrep, fuera del diff
    assert "fuera del alcance del PR" in by[("app/routes.py", 44)].motive
    wide = run_triage(repo, origins, TriageConfig(use_llm=False, pr_scope="files"), diff=diff)
    assert _by_loc(wide)[("app/routes.py", 44)].status == "mostrado"  # mismo archivo que el diff
    # dentro de una función modificada cuenta aunque la línea no haya cambiado
    diff2 = parse_unified_diff("--- a/app/routes.py\n+++ b/app/routes.py\n@@ -42,0 +43,1 @@\n+x\n")
    run2 = run_triage(repo, origins, TriageConfig(use_llm=False), diff=diff2)
    assert _by_loc(run2)[("app/routes.py", 44)].status == "mostrado"


# --------------------------------------------------------------------------- supresión

def test_suppression_survives_line_moves(repo):
    origins, _ = load_dataset()
    first = run_triage(repo, origins, TriageConfig(use_llm=False))
    target = _by_loc(first)[("app/routes.py", 44)]
    add_ignore(repo, target.id, "lista de argumentos, sin shell", where="routes.py:44")
    assert target.id in load_ignore(repo)

    # el archivo cambia arriba: todas las líneas se corren 3 lugares
    src = (repo / "app" / "routes.py").read_text()
    (repo / "app" / "routes.py").write_text("# a\n# b\n# c\n" + src)
    moved = [o.model_copy(update={"line": o.line + 3}) if o.file == "app/routes.py" else o for o in origins]
    second = run_triage(repo, moved, TriageConfig(use_llm=False))
    f = _by_loc(second)[("app/routes.py", 47)]
    assert f.id == target.id and f.status == "suprimido" and "lista de argumentos" in f.motive
    assert second.metrics.suppressed == 1


def test_suppression_expires_when_the_code_changes(repo):
    origins, _ = load_dataset()
    first = run_triage(repo, origins, TriageConfig(use_llm=False))
    target = _by_loc(first)[("app/routes.py", 44)]
    add_ignore(repo, target.id, "revisado")
    src = (repo / "app" / "routes.py").read_text().replace('"--", name]', '"--", name, "-v"]')
    (repo / "app" / "routes.py").write_text(src)
    second = run_triage(repo, origins, TriageConfig(use_llm=False))
    assert _by_loc(second)[("app/routes.py", 44)].status == "mostrado"


def test_bad_ignore_id_is_rejected(repo):
    with pytest.raises(ValueError):
        add_ignore(repo, "not-a-hash", "x")


# ------------------------------------------------- silenciar con una marca en el código

OBJETIVO = ("app/routes.py", 44)


def _marcar(repo, loc, marca: str, *, arriba: bool = False):
    """Le pega la marca a la línea del hallazgo, o la pone como comentario en la de arriba."""
    rel, linea = loc
    p = repo / rel
    ls = p.read_text().splitlines()
    if arriba:
        sangria = " " * (len(ls[linea - 1]) - len(ls[linea - 1].lstrip()))
        ls.insert(linea - 1, f"{sangria}# {marca}")
    else:
        ls[linea - 1] = ls[linea - 1] + f"  # {marca}"
    p.write_text("\n".join(ls) + "\n")


def test_una_marca_en_la_linea_silencia_con_su_motivo(repo):
    origins, _ = load_dataset()
    _marcar(repo, OBJETIVO, "secreview: ignore — lista de argumentos, sin shell")
    run = run_triage(repo, origins, TriageConfig(use_llm=False))
    f = _by_loc(run)[OBJETIVO]
    assert f.status == "suprimido"
    assert "lista de argumentos, sin shell" in f.motive
    assert "marca en el código" in f.motive
    assert run.metrics.suppressed == 1
    assert run.meta["suprimidos_por_marca"] == 1 and run.meta["suprimidos_por_archivo"] == 0


def test_la_marca_no_cambia_el_id_estable(repo):
    """La condición dura del paso 8.

    El id es `sha256(archivo | familia | función | código de la línea)`, así que pegarle la marca
    a la línea le cambiaba el hash: 5 de 5 en el PR de ejemplo, medido antes de implementar
    (`results/mcp/criterio_silenciar.md`). Si cambia, la marca y `.secreview-ignore` se pelean.
    """
    origins, _ = load_dataset()
    antes = _by_loc(run_triage(repo, origins, TriageConfig(use_llm=False)))[OBJETIVO].id
    _marcar(repo, OBJETIVO, "secreview: ignore — revisado")
    despues = _by_loc(run_triage(repo, origins, TriageConfig(use_llm=False)))[OBJETIVO].id
    assert despues == antes, "la marca cambió el id: vuelve el problema que el paso 8 arregla"


def test_una_entrada_del_archivo_sigue_valiendo_con_la_marca_puesta(repo):
    """Las dos formas de silenciar no se pelean: es la consecuencia práctica del id invariante."""
    origins, _ = load_dataset()
    objetivo = _by_loc(run_triage(repo, origins, TriageConfig(use_llm=False)))[OBJETIVO]
    add_ignore(repo, objetivo.id, "venía de antes del comentario")
    _marcar(repo, OBJETIVO, "secreview: ignore — y además la marca")
    f = _by_loc(run_triage(repo, origins, TriageConfig(use_llm=False)))[OBJETIVO]
    assert f.status == "suprimido"
    assert "venía de antes" in f.motive, "ganó el archivo, que es el que se revisó primero"


def test_un_comentario_comun_si_cambia_el_id(repo):
    """La invariancia es sólo para NUESTRA marca.

    Si se ignoraran todos los comentarios, cambiaría el hash de cualquier línea que ya tenga uno
    y se invalidarían las entradas de `.secreview-ignore` que ya existen.
    """
    origins, _ = load_dataset()
    antes = _by_loc(run_triage(repo, origins, TriageConfig(use_llm=False)))[OBJETIVO].id
    _marcar(repo, OBJETIVO, "un comentario cualquiera")
    despues = _by_loc(run_triage(repo, origins, TriageConfig(use_llm=False)))[OBJETIVO].id
    assert despues != antes, "la línea cambió: el id tiene que cambiar"


def test_una_marca_sin_motivo_no_silencia_y_queda_avisada(repo):
    """Lo que se descarta se descarta con un porqué escrito. Sin motivo, no se descarta."""
    origins, _ = load_dataset()
    _marcar(repo, OBJETIVO, "secreview: ignore")
    run = run_triage(repo, origins, TriageConfig(use_llm=False))
    assert _by_loc(run)[OBJETIVO].status != "suprimido"
    avisos = run.meta["marcas_sin_efecto"]
    assert any("app/routes.py:44" in a and "sin motivo" in a for a in avisos), avisos


def test_una_marca_con_otro_cwe_no_silencia_y_queda_avisada(repo):
    """Con CWE, la marca silencia esa familia y nada más."""
    origins, _ = load_dataset()
    cwe = _by_loc(run_triage(repo, origins, TriageConfig(use_llm=False)))[OBJETIVO].cwe
    assert cwe != "CWE-22", "el caso perdería sentido si el hallazgo ya fuera CWE-22"
    _marcar(repo, OBJETIVO, "secreview: ignore CWE-22 — esto es otra cosa")
    run = run_triage(repo, origins, TriageConfig(use_llm=False))
    assert _by_loc(run)[OBJETIVO].status != "suprimido"
    assert any("no lo silencia" in a for a in run.meta["marcas_sin_efecto"])


def test_una_marca_con_el_cwe_correcto_si_silencia(repo):
    origins, _ = load_dataset()
    cwe = _by_loc(run_triage(repo, origins, TriageConfig(use_llm=False)))[OBJETIVO].cwe
    _marcar(repo, OBJETIVO, f"secreview: ignore {cwe} — es una lista, no un shell")
    f = _by_loc(run_triage(repo, origins, TriageConfig(use_llm=False)))[OBJETIVO]
    assert f.status == "suprimido" and cwe in f.motive


def test_una_marca_sola_arriba_vale_para_la_linea_de_abajo(repo):
    origins, _ = load_dataset()
    _marcar(repo, OBJETIVO, "secreview: ignore — la arma el server", arriba=True)
    movidos = [o.model_copy(update={"line": o.line + 1}) if o.file == OBJETIVO[0] and o.line >= OBJETIVO[1] else o
               for o in origins]
    f = _by_loc(run_triage(repo, movidos, TriageConfig(use_llm=False)))[(OBJETIVO[0], OBJETIVO[1] + 1)]
    assert f.status == "suprimido" and "arriba" in f.motive


def test_una_marca_al_final_de_una_linea_con_codigo_no_baja(repo):
    """Encontrado probándolo a mano: la marca de una línea se escapaba a la de abajo.

    `f(a)  # secreview: ignore — motivo` es de esa línea. Para valer hacia abajo, la línea tiene
    que ser sólo el comentario.
    """
    from triage.suppress import marca_para

    (repo / "caso.py").write_text("w = open(p4)  # secreview: ignore CWE-22 — de ESTA línea\n"
                                  "v = open(p5)\n")
    assert marca_para(repo, "caso.py", 1, "CWE-22")[0] is True
    assert marca_para(repo, "caso.py", 2, "CWE-22") == (False, "")


# --------------------------------------------------------------------------- SARIF y reportes

def test_semgrep_sarif_conversion():
    sarif = {"runs": [{"tool": {"driver": {"name": "Semgrep OSS", "rules": [
        {"id": "triage.semgrep_rules.py-shell-command", "defaultConfiguration": {"level": "error"},
         "properties": {"tags": ["CWE-78: OS Command Injection", "LOW CONFIDENCE", "security"]}}]}},
        "results": [{"ruleId": "triage.semgrep_rules.py-shell-command", "message": {"text": "shell"},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app/routes.py"},
                                                          "region": {"startLine": 36}}}]}]}]}
    (o,) = sarif_to_origins(sarif)
    assert (o.file, o.line, o.cwe, o.severity, o.confidence) == ("app/routes.py", 36, "CWE-78", "high", 0.3)
    assert o.rule_id.endswith("py-shell-command") and "shell" in o.reasoning


def test_reports(repo, tmp_path):
    origins, _ = load_dataset()
    run = run_triage(repo, origins, TriageConfig(), client=ScriptedTriage(TRUTH))
    md = render_markdown(run, link_base="https://example.test/blob/abc")
    assert "**3 explotables**" in md and "**0 inciertos**" in md and "## Lo que no se muestra (auditable)" in md
    assert "[app/db.py:18](https://example.test/blob/abc/app/db.py#L18)" in md
    assert "Reducción de ruido" in md and "57%" in md  # 4 de 7 grupos no quedan como explotables
    for f in run.findings:
        assert f.id in md  # también los descartados, con su motivo
    comment = render_pr_comment(run)
    assert comment.count("\n- **[") == 3 and "descartados por triaje" in comment
    assert "app/routes.py:44" not in comment
    paths = write_outputs(run, tmp_path / "out", title="PR de ejemplo")
    data = json.loads(paths["json"].read_text())
    assert data["metrics"]["noise_reduction"] == pytest.approx(4 / 7, abs=1e-3)
    assert data["meta"]["prompt"]["sha256"] and data["meta"]["model"]["digest"] == "sha256:fake"
    assert data["meta"]["options"]["temperature"] == 0.0 and data["meta"]["options"]["seed"] == 42


def test_reconcile_uses_only_decisive_negatives():
    from triage.llm import _Decision, reconcile
    mk = lambda v, s="yes", z="none", r="yes": _Decision(source_controllable=s, sanitizer_matches_sink=z, reachable=r,
                                                          verdict=v, justification="")
    assert reconcile(mk("incierto", s="no"))[0] == "no_explotable"
    assert reconcile(mk("explotable", z="yes"))[0] == "no_explotable"  # sanitizador correcto, a la vista
    assert reconcile(mk("explotable", r="no"))[0] == "incierto"        # contradicción global: a revisión
    assert reconcile(mk("incierto", s="no"), "memory_bounds")[0] == "incierto"  # defectos: la fuente no decide
    assert reconcile(mk("no_explotable"))[0] == "no_explotable"      # nunca sube a explotable
    assert reconcile(mk("explotable"))[0] == "explotable"
    assert reconcile(mk("incierto", s="unknown", r="unknown"))[0] == "incierto"


def test_no_sink_facts_only_for_languages_the_patterns_cover(tmp_path):
    """Regresión: los patrones de sumidero cubren Python/JS. En Java, que Runtime.exec no
    matchee NO puede presentarse como hecho ("no pasa por un shell"): así el triaje v1
    descartaba inyecciones de comandos reales."""
    from triage.llm import Evidence
    from triage.models import TriagedFinding
    from triage.suppress import FunctionLocator
    (tmp_path / "A.java").write_text('class A {\n  void run(String d) throws Exception {\n'
                                     '    Runtime.getRuntime().exec("cmd.exe /c dir " + d);\n  }\n}\n')
    (tmp_path / "a.py").write_text('import subprocess\n\ndef f(x):\n    subprocess.run(["ls", x])\n')
    ev = Evidence(tmp_path, FunctionLocator(tmp_path))
    mk = lambda file, line: TriagedFinding(id="x" * 16, file=file, line=line, cwe="CWE-78", family="os_command_injection",
                                           severity="high", confidence=0.5, origins=[Origin(
                                               analyzer="s", file=file, line=line, cwe="CWE-78", severity="high",
                                               confidence=0.5, reasoning="r")])
    java_facts, _ = ev.collect(mk("A.java", 3))
    py_facts, _ = ev.collect(mk("a.py", 4))
    assert java_facts == []
    assert py_facts and "does NOT run a shell" in py_facts[0]
