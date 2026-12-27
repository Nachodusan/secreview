"""Ejecución de una corrida: corpus × modelo × prompt -> RunRecord."""

from __future__ import annotations

import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol

from runner.cache import OutputCache, cache_key
from runner.corpus import Case, corpus_hash
from runner.ollama import ChatResult, ModelInfo, OllamaError
from runner.parse import ParseOutcome, parse_findings
from runner.prompts import PromptTemplate, messages_hash, render_messages, render_retry
from runner.records import (
    Attempt,
    CaseResult,
    CorpusRecord,
    ModelOutput,
    ModelRecord,
    PromptRecord,
    RunConfig,
    RunRecord,
)
from runner.schema import FINDINGS_JSON_SCHEMA

TOOL_VERSION = "0.1.0"


class ChatClient(Protocol):
    def chat(self, model: str, messages: list[dict[str, str]], *, options: dict[str, Any],
             format: str | dict | None = None, keep_alive: str | None = None) -> ChatResult: ...

    def model_info(self, model: str) -> ModelInfo: ...


def model_options(cfg: RunConfig) -> dict[str, Any]:
    return {"temperature": cfg.temperature, "seed": cfg.seed, "num_ctx": cfg.num_ctx, "num_predict": cfg.num_predict}


def _format_arg(cfg: RunConfig) -> str | dict | None:
    return {"none": None, "json": "json", "schema": FINDINGS_JSON_SCHEMA}[cfg.json_mode]


def _attempt(r: ChatResult, o: ParseOutcome) -> Attempt:
    return Attempt(
        raw_output=r.content,
        done_reason=r.done_reason,
        prompt_tokens=r.prompt_eval_count,
        completion_tokens=r.eval_count,
        total_duration_ms=r.total_duration_ms,
        load_duration_ms=r.load_duration_ms,
        prompt_eval_duration_ms=r.prompt_eval_duration_ms,
        eval_duration_ms=r.eval_duration_ms,
        wall_ms=r.wall_ms,
        parse_ok=o.ok,
        parse_mode=o.mode,
        parse_error=o.error,
    )


def query_model(client: ChatClient, model: str, prompt: PromptTemplate, messages: list[dict[str, str]],
                cfg: RunConfig, *, default_file: str | None) -> ModelOutput:
    """Un intento + a lo sumo un reintento con mensaje de corrección. Nunca lanza por
    salida inválida: la registra como parse_error."""
    options = model_options(cfg)
    fmt = _format_arg(cfg)
    attempts: list[Attempt] = []
    flags = {"output_truncated": False, "context_saturated": False}

    def call(msgs: list[dict[str, str]]) -> tuple[ChatResult, ParseOutcome]:
        r = client.chat(model, msgs, options=options, format=fmt, keep_alive=cfg.keep_alive)
        o = parse_findings(r.content, lenient=cfg.lenient_parse, default_file=default_file)
        attempts.append(_attempt(r, o))
        if r.done_reason == "length":
            flags["output_truncated"] = True
        if r.prompt_eval_count + r.eval_count >= cfg.num_ctx:
            flags["context_saturated"] = True
        return r, o

    try:
        first, outcome = call(messages)
        status = "ok"
        if not outcome.ok:
            retry_msgs = messages + [
                {"role": "assistant", "content": first.content},
                {"role": "user", "content": render_retry(prompt, outcome.error or "invalid output")},
            ]
            _, outcome = call(retry_msgs)
            status = "ok_retry" if outcome.ok else "parse_error"
    except OllamaError as exc:
        return ModelOutput(status="call_error", attempts=attempts, error=str(exc), **flags)

    return ModelOutput(
        status=status,
        parse_mode=outcome.mode,
        findings=outcome.findings if outcome.ok else [],
        invalid_findings=outcome.invalid_findings,
        normalizations=outcome.normalizations,
        attempts=attempts,
        error=None if outcome.ok else outcome.error,
        **flags,
    )


def run_case(case: Case, *, client: ChatClient, model: ModelRecord, prompt: PromptTemplate, cfg: RunConfig,
             cache: OutputCache | None) -> CaseResult:
    messages = render_messages(prompt, case)
    mh = messages_hash(messages)
    key = cache_key(model=model.name, digest=model.digest, messages_hash=mh, options=model_options(cfg),
                    json_mode=cfg.json_mode, lenient_parse=cfg.lenient_parse, retry_template_sha=prompt.sha256)
    cached = cache.get(key) if cache else None
    if cached is not None:
        output, from_cache = cached, True
    else:
        default_file = next(iter(case.files)) if len(case.files) == 1 else None
        output = query_model(client, model.name, prompt, messages, cfg, default_file=default_file)
        from_cache = False
        if cache:
            cache.put(key, output)
    return CaseResult(
        **output.model_dump(),
        case_id=case.id,
        meta=case.meta.model_dump(by_alias=True, exclude_none=True),
        ground_truth=case.ground_truth,
        files={name: body.count("\n") + (0 if body.endswith("\n") else 1) for name, body in case.files.items()},
        case_hash=case.content_hash(),
        messages_hash=mh,
        cached=from_cache,
    )


def run_eval(cases: list[Case], *, client: ChatClient, model_name: str, prompt: PromptTemplate, cfg: RunConfig,
             corpus_path: str, run_id: str | None = None, cache: OutputCache | None = None,
             progress: bool = True) -> RunRecord:
    info = client.model_info(model_name)
    model = ModelRecord(name=info.name, digest=info.digest, details=info.details,
                        context_length=info.context_length, ollama_version=info.ollama_version)
    created = datetime.now(timezone.utc)
    if run_id is None:
        safe_model = model_name.replace(":", "-").replace("/", "_")
        run_id = f"{created:%Y%m%d-%H%M%S}_{safe_model}_{prompt.id}"

    results: list[CaseResult | None] = [None] * len(cases)
    t0 = time.perf_counter()
    done = 0
    with ThreadPoolExecutor(max_workers=max(1, cfg.concurrency)) as pool:
        futures = {
            pool.submit(run_case, case, client=client, model=model, prompt=prompt, cfg=cfg, cache=cache): i
            for i, case in enumerate(cases)
        }
        for fut in as_completed(futures):
            i = futures[fut]
            res = fut.result()
            results[i] = res
            done += 1
            if progress:
                ms = sum(a.total_duration_ms for a in res.attempts)
                tag = "cache" if res.cached else f"{ms / 1000:.1f}s"
                print(f"[{done}/{len(cases)}] {res.case_id:<44} {res.status:<11} "
                      f"findings={len(res.findings)} {tag}", file=sys.stderr, flush=True)

    final = [r for r in results if r is not None]
    n_clean = sum(1 for c in cases if c.meta.is_clean)
    return RunRecord(
        run_id=run_id,
        created_at=created.isoformat(),
        tool_version=TOOL_VERSION,
        corpus=CorpusRecord(path=corpus_path, hash=corpus_hash(cases), n_cases=len(cases),
                            n_vulnerable=len(cases) - n_clean, n_clean=n_clean),
        model=model,
        prompt=PromptRecord(id=prompt.id, path=str(prompt.path), sha256=prompt.sha256, description=prompt.description),
        config=cfg,
        wall_seconds=round(time.perf_counter() - t0, 1),
        cases=final,
    )


def load_run(path: Path) -> RunRecord:
    return RunRecord.model_validate_json(path.read_text(encoding="utf-8"))
