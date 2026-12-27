"""Índice de código sobre el repo de ejemplo fijo (tests/fixtures/sample_repo), con los
dos backends. Los tests de CodeQL se saltean si el CLI no está instalado."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from codeindex import CodeQLIndex, TreeSitterIndex, open_index
from codeindex.base import parse_node
from codeindex.repo import fingerprint
from codeindex.sarif import parse_sarif
from codeindex.tools import TOOL_NAMES, TOOL_SPECS, call_tool

SAMPLE = Path(__file__).parent / "fixtures" / "sample_repo"
ROOT = Path(__file__).resolve().parent.parent
HAS_CODEQL = shutil.which("codeql") is not None and (ROOT / "codeindex/ql/python/codeql-pack.lock.yml").exists()
needs_codeql = pytest.mark.skipif(not HAS_CODEQL, reason="CodeQL no instalado")


@pytest.fixture(scope="session")
def cache_dir(tmp_path_factory):
    # La caché es por contenido, así que reutilizarla entre corridas es correcto y ahorra ~1 min de CodeQL.
    if os.environ.get("CODEINDEX_TEST_FRESH"):
        return tmp_path_factory.mktemp("codeindex-cache")
    return ROOT / ".cache" / "test-codeindex"


@pytest.fixture(scope="session")
def ts_index(cache_dir):
    return TreeSitterIndex(SAMPLE, cache_dir).build()


@pytest.fixture(scope="session")
def ql_index(cache_dir):
    if not HAS_CODEQL:
        pytest.skip("CodeQL no instalado")
    return CodeQLIndex(SAMPLE, cache_dir).build()


@pytest.fixture(params=["codeql", "treesitter"])
def index(request):
    return request.getfixturevalue("ql_index" if request.param == "codeql" else "ts_index")


# ----------------------------------------------------------------------- find_symbol

def test_find_symbol(index):
    r = index.find_symbol("run_query")
    assert r.backend == index.backend and r.complete and r.conclusive
    (hit,) = r.results
    assert (hit.id, hit.file, hit.line, hit.kind) == ("app/db.py::run_query", "app/db.py", 21, "function")
    assert hit.signature == "def run_query(conn, sql)"


def test_find_symbol_qualified_kinds_and_nested(index):
    assert [h.id for h in index.find_symbol("UserRepo.by_id").results] == ["app/db.py::UserRepo.by_id"]
    assert [h.kind for h in index.find_symbol("UserRepo").results] == ["class"]
    assert [h.id for h in index.find_symbol("increment").results] == ["app/util.py::make_counter.increment"]
    assert [h.id for h in index.find_symbol("greet", kind="method").results] == ["web/greet.ts::Greeter.greet"]
    assert index.find_symbol("run_query", kind="class").results == []


def test_missing_symbol_is_conclusive_in_both(index):
    r = index.find_symbol("does_not_exist")
    assert r.results == [] and r.complete


# ----------------------------------------------------------------------- get_source

def test_get_source_numbered(index):
    r = index.get_source("app/db.py", 10, 13)
    assert r.complete and not r.truncated and (r.start, r.end) == (10, 13)
    assert r.text.splitlines()[2] == """12 |     query = "SELECT * FROM users WHERE name = '" + name + "'\""""


def test_get_source_truncates_to_budget(index):
    r = index.get_source("app/web.py", 1, 44, max_tokens=40)
    assert r.truncated and r.end < 44 and r.text


def test_get_source_unknown_file(index):
    r = index.get_source("nope.py", 1, 5)
    assert not r.complete and "no está en el índice" in r.error


def test_get_source_keeps_dot_directories(index):
    r = index.get_source(".github/workflows/ci.yml", 1, 3)
    assert r.error is None and "name: ci" in r.text


# ----------------------------------------------------------------------- find_callers / find_callees

def test_find_callers(index):
    r = index.find_callers("app/db.py::run_query")
    assert sorted((h.file, h.line, h.caller_id) for h in r.results) == [
        ("app/db.py", 13, "app/db.py::find_user"),
        ("app/db.py", 35, "app/db.py::UserRepo._fetch"),
    ]
    # la diferencia central entre backends: CodeQL garantiza, tree-sitter aproxima
    assert r.complete is (index.backend == "codeql")


def test_find_callers_method_and_class(index):
    by_id = index.find_callers("app/db.py::UserRepo.by_id")
    assert [(h.file, h.line) for h in by_id.results] == [("tools/admin_cli.py", 12)]
    ctor = index.find_callers("app/db.py::UserRepo")
    assert [(h.file, h.line) for h in ctor.results] == [("tools/admin_cli.py", 11)]


def test_decorated_handler_callers_are_never_conclusive(index):
    r = index.find_callers("app/web.py::list_users")
    assert r.results == [] and not r.complete and not r.conclusive
    if index.backend == "codeql":
        assert any("decorada" in n for n in r.notes)


def test_find_callers_js_cross_file(index):
    r = index.find_callers("web/greet.ts::buildGreeting")
    assert sorted(h.caller_id for h in r.results) == ["web/greet.ts::Greeter.greet", "web/server.js::<anonymous@11>"]


def test_find_callees(index):
    r = index.find_callees("app/web.py::list_users")
    resolved = sorted(h.callee_id for h in r.results if h.resolved)
    assert resolved == ["app/db.py::find_user", "app/util.py::normalize_name"]
    assert any(h.callee_id == "external::request.args.get" and not h.resolved for h in r.results)
    assert r.complete is (index.backend == "codeql")


def test_find_callees_js_anonymous_handler(index):
    r = index.find_callees("web/server.js::<anonymous@11>")
    assert {"web/server.js::runTool", "web/greet.ts::buildGreeting"} <= {h.callee_id for h in r.results}


def test_bad_function_id_is_reported(index):
    resp = call_tool(index, "find_callers", {"function_id": "no-separator"})
    assert resp["complete"] is False and "id de función inválido" in resp["error"]


# ----------------------------------------------------------------------- trace_dataflow

def test_trace_interprocedural(index):
    r = index.trace_dataflow("app/web.py:15", "app/db.py:23")
    if index.backend == "codeql":
        assert r.complete and len(r.results) >= 1
        lines = [(s.file, s.line) for s in r.results[0].steps]
        assert lines[0] == ("app/web.py", 15) and lines[-1] == ("app/db.py", 23)
        assert ("app/util.py", 5) in lines and ("app/db.py", 12) in lines
        assert all(s.expr for s in r.results[0].steps)
    else:
        # tree-sitter no sigue flujo entre funciones: no encuentra, y lo dice
        assert r.results == [] and not r.complete and not r.conclusive
        assert any("interprocedural" in n for n in r.notes)


def test_trace_intraprocedural(index):
    r = index.trace_dataflow("app/web.py:34", "app/web.py:35")
    assert len(r.results) == 1
    assert [s.line for s in r.results[0].steps][-1] == 35
    assert r.complete is (index.backend == "codeql")


def test_trace_absence_is_conclusive_only_with_codeql(index):
    # list_users_safe usa la consulta parametrizada: no llega a run_query
    r = index.trace_dataflow("app/web.py:22", "app/db.py:23")
    assert r.results == []
    assert r.conclusive is (index.backend == "codeql")


def test_trace_to_function_parameters(index):
    r = index.trace_dataflow("app/db.py:12", "app/db.py::run_query")
    if index.backend == "codeql":
        assert r.results and r.results[0].steps[-1].line == 21
    else:
        assert r.results and r.results[0].steps[-1].line == 13  # la llamada que pasa el dato


def test_trace_bad_node(index):
    r = index.trace_dataflow("app/web.py", "app/db.py:23")
    assert r.error and not r.complete


@needs_codeql
def test_trace_timeout_is_explicit(ql_index):
    r = ql_index.trace_dataflow("app/web.py:15", "app/db.py:23", timeout=0.01)
    assert r.timed_out and not r.complete and not r.conclusive and "timeout" in r.error


@needs_codeql
def test_trace_javascript(ql_index):
    r = ql_index.trace_dataflow("web/server.js:12", "web/server.js:8")
    assert r.complete and [s.line for s in r.results[0].steps][-1] == 8


# ----------------------------------------------------------------------- list_entrypoints

def _entries(index, kind):
    r = index.list_entrypoints(kind, max_tokens=None)
    assert not r.complete  # los entrypoints por patrones nunca son exhaustivos
    return {(h.file, h.line, h.entry_type) for h in r.results}


def test_entrypoints_api_web(index):
    got = _entries(index, "api_web")
    assert {("app/web.py", 15, "api_web.query_params"), ("app/web.py", 27, "api_web.path_params"),
            ("app/web.py", 34, "api_web.request_body"), ("app/web.py", 41, "api_web.headers"),
            ("app/web.py", 41, "api_web.cookies"), ("web/server.js", 12, "api_web.path_params"),
            ("web/server.js", 14, "api_web.query_params")} <= got
    if index.backend == "codeql":
        assert any(t == "codeql.remote" for _, _, t in got)


def test_entrypoints_ci_cli_bot(index):
    assert _entries(index, "ci") >= {(".github/workflows/ci.yml", 8, "ci.pr_title"),
                                     (".github/workflows/ci.yml", 10, "ci.branch_name")}
    assert _entries(index, "cli") >= {("tools/admin_cli.py", 8, "cli.argv"), ("tools/admin_cli.py", 9, "cli.env"),
                                      ("tools/admin_cli.py", 10, "cli.stdin")}
    assert _entries(index, "bot") >= {("bot/handlers.py", 5, "bot.message_text"), ("bot/handlers.py", 6, "bot.username")}


def test_entrypoints_specific_type_and_unknown_profile(index):
    got = _entries(index, "api_web.headers")
    assert got == {("app/web.py", 41, "api_web.headers")}
    r = index.list_entrypoints("nope")
    assert r.results == [] and any("perfil desconocido" in n for n in r.notes)


def test_user_profile_without_code(tmp_path, cache_dir):
    extra = tmp_path / "mine.yaml"
    extra.write_text("profiles:\n  internal_rpc:\n    python:\n      rpc_payload:\n        - call: normalize_name\n")
    idx = TreeSitterIndex(SAMPLE, cache_dir, entrypoints_file=extra).build()
    got = {(h.file, h.line, h.entry_type) for h in idx.list_entrypoints("internal_rpc").results}
    assert got == {("app/web.py", 16, "internal_rpc.rpc_payload")}


def test_list_budget_truncates(index):
    r = index.list_entrypoints(None, max_tokens=60)
    assert r.truncated and len(r.results) < r.total and not r.conclusive


# ----------------------------------------------------------------------- herramientas, caché, SARIF

def test_tool_specs_and_dispatch(ts_index):
    assert TOOL_NAMES == ["find_symbol", "get_source", "find_callers", "find_callees", "trace_dataflow",
                          "list_entrypoints"]
    assert all("complete" in t["description"] for t in TOOL_SPECS if t["name"] != "get_source")
    resp = call_tool(ts_index, "find_symbol", {"name": "connect"})
    assert resp["backend"] == "treesitter" and resp["results"][0]["id"] == "app/db.py::connect"
    assert "falta el argumento" in call_tool(ts_index, "get_source", {"file": "app/db.py"})["error"]
    assert "desconocida" in call_tool(ts_index, "rm_rf", {})["error"]


def test_capabilities_declare_the_difference():
    from codeindex.codeql_backend import CAPABILITIES as Q
    from codeindex.treesitter_backend import CAPABILITIES as T
    for tool in ("find_callers", "find_callees", "trace_dataflow"):
        assert getattr(Q, tool).level == "exact" and getattr(T, tool).level == "approximate"
    assert Q.find_symbol.level == T.find_symbol.level == "exact"


def test_treesitter_reindexes_only_changed_files(tmp_path):
    repo = tmp_path / "repo"
    shutil.copytree(SAMPLE, repo)
    cache = tmp_path / "cache"
    first = TreeSitterIndex(repo, cache).build()
    assert first.stats["reused"] == 0 and first.stats["parsed"] > 1
    (repo / "app" / "util.py").write_text((repo / "app" / "util.py").read_text() + "\n\ndef extra():\n    return 1\n")
    second = TreeSitterIndex(repo, cache).build()
    assert second.stats["parsed"] == 1 and second.stats["reused"] == first.stats["parsed"] - 1
    assert second.find_symbol("extra").results


def test_fingerprint_uses_commit_when_clean(tmp_path):
    repo = tmp_path / "repo"
    shutil.copytree(SAMPLE, repo)
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@t"}
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-qm", "init"], cwd=repo, check=True, env=env)
    fp = fingerprint(repo)
    assert fp.key.startswith("git-") and not fp.dirty
    (repo / "app" / "db.py").write_text("x = 1\n")
    fp2 = fingerprint(repo)
    assert fp2.dirty and fp2.key.startswith("tree-")


def test_parse_node_specs():
    assert parse_node("app/db.py:23").line == 23
    assert parse_node("./app/db.py:23:5").file == "app/db.py"
    ref = parse_node("app/db.py::UserRepo.by_id")
    assert (ref.kind, ref.file, ref.qualname) == ("function", "app/db.py", "UserRepo.by_id")


def test_sarif_parser_minimal():
    data = {"runs": [{"tool": {"driver": {"name": "semgrep", "rules": [{"id": "r1", "properties": {"tags": ["CWE-89"]}}]}},
                      "results": [{"ruleId": "r1", "message": {"text": "sqli"}, "level": "error",
                                   "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app/db.py"},
                                                                        "region": {"startLine": 23}}}],
                                   "codeFlows": [{"threadFlows": [{"locations": [
                                       {"location": {"physicalLocation": {"artifactLocation": {"uri": "app/web.py"},
                                                                          "region": {"startLine": 15}},
                                                     "message": {"text": "source"}}}]}]}]}]}]}
    (run,) = parse_sarif(data)
    (res,) = run.results
    assert run.tool == "semgrep" and res.rule_id == "r1" and res.locations[0].start_line == 23
    assert res.code_flows[0][0].file == "app/web.py" and res.rule["properties"]["tags"] == ["CWE-89"]


def test_open_index_auto_falls_back(tmp_path, monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda name: None)  # sin CodeQL a la vista
    idx = open_index(SAMPLE, backend="auto", cache_dir=tmp_path)
    assert idx.backend == "treesitter" and "CodeQL" in idx.fallback_reason
