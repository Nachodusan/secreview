"""Cliente OpenAI-compatible (DeepInfra) contra un servidor simulado: sin red ni clave real."""

from __future__ import annotations

import json

import httpx
import pytest

from llm_audit.openai_compat import OpenAICompatClient, split_reasoning
from runner.ollama import OllamaError

TOKEN = "test-token-no-real-123"
VERDICT = {"verdict": "NOT_VULNERABLE", "class": "x", "cwe": "CWE-22", "severity": "low", "confidence": 0.7,
           "location": "a.py:1", "source": "s", "sink": "k", "data_flow": "d", "attack_scenario": "a",
           "poc_input": None, "fix": "f", "missing_context": None}


def server(responses):
    calls = []

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append(req)
        if req.url.path.endswith("/models"):
            return httpx.Response(200, json={"data": [{"id": "Qwen/Qwen3-32B"}]})
        status, body = responses.pop(0)
        return httpx.Response(status, json=body, headers={"retry-after": "0"} if status == 429 else {})
    return httpx.MockTransport(handler), calls


def ok(content, reasoning=None, cost=0.0012):
    msg = {"role": "assistant", "content": content}
    if reasoning:
        msg["reasoning_content"] = reasoning
    return 200, {"model": "Qwen/Qwen3-32B", "choices": [{"message": msg, "finish_reason": "stop"}],
                 "usage": {"prompt_tokens": 1000, "completion_tokens": 400, "estimated_cost": cost}}


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setenv("DEEPINFRA_TOKEN", TOKEN)


def mk(tmp_path, transport, **kw):
    return OpenAICompatClient(log_dir=tmp_path, transport=transport, sleep=lambda s: None, **kw)


def test_requires_token(monkeypatch, tmp_path):
    monkeypatch.delenv("DEEPINFRA_TOKEN", raising=False)
    with pytest.raises(OllamaError, match="DEEPINFRA_TOKEN"):
        OpenAICompatClient(log_dir=tmp_path)


def test_parser_gets_only_the_final_answer(env, tmp_path):
    inner = json.dumps({**VERDICT, "verdict": "VULNERABLE"})
    transport, calls = server([ok(f"<think>borrador {inner}</think>\n" + json.dumps(VERDICT)),
                               ok(json.dumps(VERDICT), reasoning=f"pienso {inner}")])
    c = mk(tmp_path, transport)
    for _ in range(2):
        r = c.chat("Qwen/Qwen3-32B", [{"role": "user", "content": f"q{_}"}], options={"temperature": 0.1, "seed": 42})
        assert json.loads(r.content)["verdict"] == "NOT_VULNERABLE"
    body = json.loads(calls[0].content)
    assert body["temperature"] == 0.1 and body["seed"] == 42 and body["chat_template_kwargs"]["enable_thinking"]
    recs = [json.loads(x) for x in (tmp_path / "api_calls.jsonl").read_text().splitlines()]
    assert all("VULNERABLE" in r["reasoning"] for r in recs)  # el razonamiento se guarda completo, aparte
    assert recs[0]["cost_usd"] == 0.0012 and recs[0]["prompt_tokens"] == 1000


def test_retries_on_rate_limit_and_gives_up(env, tmp_path):
    transport, calls = server([(429, {"error": "rate"}), (503, {"error": "busy"}), ok(json.dumps(VERDICT))])
    r = mk(tmp_path, transport).chat("Qwen/Qwen3-32B", [{"role": "user", "content": "q"}], options={})
    assert json.loads(r.content)["verdict"] == "NOT_VULNERABLE" and len(calls) == 3
    transport, _ = server([(429, {})] * 4)
    with pytest.raises(OllamaError, match="reintentos"):
        mk(tmp_path / "b", transport, max_retries=3).chat("m", [{"role": "user", "content": "q"}], options={})
    transport, _ = server([(400, {"error": "bad request"})])
    with pytest.raises(OllamaError, match="rechazó"):
        mk(tmp_path / "c", transport).chat("m", [{"role": "user", "content": "q"}], options={})


def test_resume_uses_the_log_and_never_writes_the_token(env, tmp_path):
    transport, calls = server([ok(json.dumps(VERDICT))])
    mk(tmp_path, transport).chat("Qwen/Qwen3-32B", [{"role": "user", "content": "q"}], options={"seed": 42})
    transport2, calls2 = server([])
    c2 = mk(tmp_path, transport2)  # misma carpeta de corrida: reanuda desde el log
    r = c2.chat("Qwen/Qwen3-32B", [{"role": "user", "content": "q"}], options={"seed": 42})
    assert r.raw["cached"] and not [x for x in calls2 if x.url.path.endswith("/completions")]
    assert TOKEN not in (tmp_path / "api_calls.jsonl").read_text()
    other, calls3 = server([ok(json.dumps(VERDICT))])
    mk(tmp_path / "run2", other).chat("Qwen/Qwen3-32B", [{"role": "user", "content": "q"}], options={"seed": 42})
    assert len([x for x in calls3 if x.url.path.endswith("/completions")]) == 1  # otra corrida: no reutiliza


def test_split_reasoning_unclosed_block():
    assert split_reasoning('<think>cortado {"verdict": "VULNERABLE"}', None)[0] == ""


def test_cli_refuses_holdouts_with_remote_model(env, tmp_path, capsys):
    from llm_audit.cli import main

    for part in ("holdout", "holdout2"):
        corpus = tmp_path / "corpus" / "real_llm" / "cases" / part
        corpus.mkdir(parents=True, exist_ok=True)
        assert main(["eval", "--corpus", str(corpus), "--out", str(tmp_path / "o"), "--llm-backend", "deepinfra",
                     "--model", "Qwen/Qwen3-32B", "--i-know-this-is-final", "--profile", "v4"]) == 2
        assert "no está registrado para los holdouts" in capsys.readouterr().err


def test_out_of_credit_stops_the_run_instead_of_marking_needs_review(env, tmp_path):
    from llm_audit.openai_compat import RunMustStop

    transport, _ = server([(402, {"error": "insufficient balance"})])
    with pytest.raises(RunMustStop):
        mk(tmp_path, transport).chat("m", [{"role": "user", "content": "q"}], options={})
    assert not issubclass(RunMustStop, OllamaError)  # el pipeline solo ataja OllamaError
    transport, calls = server([ok(json.dumps(VERDICT), cost=0.5), ok(json.dumps(VERDICT), cost=0.5)])
    c = mk(tmp_path / "cap", transport, max_cost_usd=0.4)
    c.chat("m", [{"role": "user", "content": "a"}], options={})
    with pytest.raises(RunMustStop, match="tope de gasto"):
        c.chat("m", [{"role": "user", "content": "b"}], options={})
