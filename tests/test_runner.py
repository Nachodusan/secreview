"""Runner con un cliente de Ollama falso: reintento, parse_error, caché y errores de red."""

import json
import threading

import pytest

from runner.cache import OutputCache
from runner.corpus import Case, CaseMeta, ExpectedFinding
from runner.ollama import ChatResult, ModelInfo, OllamaError, RemoteHostRefused, resolve_base_url
from runner.prompts import load_prompt, number_lines, render_messages
from runner.records import RunConfig
from runner.run import run_eval
from scoring.metrics import run_metrics

GOOD = json.dumps({"findings": [{"file": "A.java", "line": 3, "cwe": "CWE-89", "severity": "high",
                                 "reasoning": "concat", "confidence": 0.9}]})


class FakeClient:
    """Devuelve respuestas guionadas por caso (según el contenido del código)."""

    def __init__(self, script: dict[str, list[str | Exception]]):
        self.script = {k: list(v) for k, v in script.items()}
        self.calls: list[list[dict]] = []
        self.lock = threading.Lock()

    def model_info(self, model):
        return ModelInfo(name=model, digest="sha256:fake", details={"parameter_size": "7B"}, context_length=32768,
                         ollama_version="0.0-test")

    def chat(self, model, messages, *, options, format=None, keep_alive=None):
        with self.lock:
            self.calls.append(messages)
            key = next(k for k in self.script if k in messages[1]["content"])
            item = self.script[key].pop(0)
        if isinstance(item, Exception):
            raise item
        return ChatResult(content=item, done_reason="stop", prompt_eval_count=100, eval_count=20,
                          total_duration_ms=1000.0, load_duration_ms=5.0, prompt_eval_duration_ms=300.0,
                          eval_duration_ms=600.0, wall_ms=1010.0)


def make_case(cid: str, marker: str, vulnerable: bool = True) -> Case:
    meta = CaseMeta(id=cid, language="java", cwe=["CWE-89"] if vulnerable else [], source="manual")
    gt = [ExpectedFinding(file="A.java", line=3, cwe="CWE-89")] if vulnerable else []
    return Case(meta=meta, files={"A.java": f"class A {{\n  // {marker}\n  q(\"x\" + in);\n}}\n"}, ground_truth=gt)


@pytest.fixture
def prompt():
    return load_prompt("v1")


def run(cases, client, prompt, cache=None, **cfg):
    return run_eval(cases, client=client, model_name="fake:7b", prompt=prompt, cfg=RunConfig(**cfg),
                    corpus_path="mem", cache=cache, progress=False)


def test_ok_first_try(prompt):
    client = FakeClient({"m1": [GOOD]})
    r = run([make_case("c1", "m1")], client, prompt)
    (c,) = r.cases
    assert c.status == "ok" and len(c.findings) == 1 and len(c.attempts) == 1
    assert c.attempts[0].raw_output == GOOD
    assert r.model.digest == "sha256:fake" and r.prompt.sha256 == prompt.sha256
    assert r.config.temperature == 0.0 and r.config.seed == 42


def test_retry_with_correction_message(prompt):
    client = FakeClient({"m1": ["not json at all", GOOD]})
    (c,) = run([make_case("c1", "m1")], client, prompt).cases
    assert c.status == "ok_retry" and len(c.attempts) == 2
    retry_msgs = client.calls[1]
    assert retry_msgs[-2] == {"role": "assistant", "content": "not json at all"}
    assert "not valid" in retry_msgs[-1]["content"] and "JSON inválido" in retry_msgs[-1]["content"]


def test_parse_error_is_recorded_and_run_continues(prompt):
    client = FakeClient({"m1": ["nope", "still nope"], "m2": [GOOD]})
    r = run([make_case("c1", "m1"), make_case("c2", "m2")], client, prompt)
    by = {c.case_id: c for c in r.cases}
    assert by["c1"].status == "parse_error" and by["c1"].findings == []
    assert [a.raw_output for a in by["c1"].attempts] == ["nope", "still nope"]
    assert by["c2"].status == "ok"
    m = run_metrics(r)
    assert m.parse.parse_error.k == 1
    assert m.fn == 1 and m.tp == 1  # el parse_error cuenta como FN


def test_call_error_is_not_cached(prompt, tmp_path):
    cache = OutputCache(tmp_path)
    client = FakeClient({"m1": [OllamaError("connection refused"), GOOD]})
    (c,) = run([make_case("c1", "m1")], client, prompt, cache=cache).cases
    assert c.status == "call_error" and "connection refused" in c.error
    (c2,) = run([make_case("c1", "m1")], client, prompt, cache=cache).cases
    assert c2.status == "ok" and not c2.cached


def test_cache_avoids_repeating_work(prompt, tmp_path):
    cache = OutputCache(tmp_path)
    client = FakeClient({"m1": ["bad", "worse"], "m2": [GOOD]})
    cases = [make_case("c1", "m1"), make_case("c2", "m2")]
    first = run(cases, client, prompt, cache=cache)
    n_calls = len(client.calls)
    second = run(cases, client, prompt, cache=cache)
    assert len(client.calls) == n_calls  # nada nuevo contra el modelo
    assert all(c.cached for c in second.cases)
    assert [c.status for c in second.cases] == [c.status for c in first.cases]  # parse_error también se cachea


def test_cache_key_changes_with_options(prompt, tmp_path):
    cache = OutputCache(tmp_path)
    client = FakeClient({"m1": [GOOD, GOOD]})
    run([make_case("c1", "m1")], client, prompt, cache=cache)
    (c,) = run([make_case("c1", "m1")], client, prompt, cache=cache, num_ctx=4096).cases
    assert not c.cached and len(client.calls) == 2


def test_concurrency_preserves_case_order(prompt):
    script = {f"m{i}": [GOOD] for i in range(8)}
    cases = [make_case(f"c{i}", f"m{i}") for i in range(8)]
    r = run(cases, FakeClient(script), prompt, concurrency=4)
    assert [c.case_id for c in r.cases] == [f"c{i}" for i in range(8)]


def test_prompt_rendering_numbers_lines(prompt):
    msgs = render_messages(prompt, make_case("c1", "m1"))
    assert "### File: A.java" in msgs[1]["content"]
    assert '  3 |   q("x" + in);' in msgs[1]["content"]
    assert '"findings"' in msgs[0]["content"]
    assert number_lines("a\nb\n") == "  1 | a\n  2 | b"


def test_only_loopback_is_allowed(monkeypatch):
    monkeypatch.delenv("OLLAMA_HOST", raising=False)
    assert resolve_base_url(None) == "http://localhost:11434"
    assert resolve_base_url("127.0.0.1:11434") == "http://127.0.0.1:11434"
    assert resolve_base_url("http://[::1]:11434") == "http://[::1]:11434"
    with pytest.raises(RemoteHostRefused):
        resolve_base_url("http://gpu-box.example.com:11434")
    with pytest.raises(RemoteHostRefused):
        resolve_base_url("10.0.0.5:11434")
    monkeypatch.setenv("OLLAMA_HOST", "http://evil.example.com")
    with pytest.raises(RemoteHostRefused):
        resolve_base_url(None)
    assert resolve_base_url("http://gpu-box.example.com:11434", allow_remote=True).startswith("http://gpu-box")
