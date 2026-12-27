"""Orquestación de la revisión de un PR: especialistas por separado, unión deduplicada
por (archivo, línea, familia de CWE), findings en el esquema del harness y traza."""

from __future__ import annotations

import hashlib
import json
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agent.candidates import Trigger, is_block, select_candidates
from agent.diff import parse_unified_diff
from agent.evidence import SourceReader
from agent.llm import AgentLLM, CostLimitReached
from agent.loop import InvestigationConfig, Investigator, system_prompt
from agent.specialists import Specialist, load_specialists
from agent.trace import Trace
from codeindex import DEFAULT_CACHE, open_index
from runner.ollama import OllamaClient
from runner.schema import Finding, FindingsResponse
from scoring.cwe import same_family

TOOL_VERSION = "0.1.0"
WORKTREES = DEFAULT_CACHE.parent / "agent" / "worktrees"


@dataclass
class ReviewConfig:
    model: str = "qwen2.5-coder:7b"
    backend: str = "auto"
    specialists: list[str] | None = None
    specialists_dir: Path | None = None
    max_llm_calls: int = 60
    max_steps: int | None = None  # pisa el de cada especialista
    temperature: float = 0.0
    seed: int = 42
    num_ctx: int = 16384
    num_predict: int = 900
    obs_tokens: int = 900
    prework_traces: int = 3


@dataclass
class ReviewResult:
    findings: list[Finding]
    trace: Trace
    stats: dict[str, Any] = field(default_factory=dict)
    sources: list[str] = field(default_factory=list)  # especialistas por finding (mismo orden)


def git_worktree(repo: Path, head: str) -> Path:
    """Worktree del commit `head` (se reutiliza si ya existe)."""
    sha = subprocess.run(["git", "-C", str(repo), "rev-parse", head], capture_output=True, text=True, check=True).stdout.strip()
    target = WORKTREES / f"{repo.resolve().name}-{sha[:12]}"
    if not target.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "-C", str(repo), "worktree", "add", "--detach", str(target), sha],
                       capture_output=True, text=True, check=True)
    return target


def git_diff(repo: Path, base: str, head: str) -> str:
    return subprocess.run(["git", "-C", str(repo), "diff", "--no-color", "--unified=3", base, head],
                          capture_output=True, text=True, check=True).stdout


def reachable_sinks(index, facts: dict, reader: SourceReader, spec: Specialist, file: str, qual: str,
                    depth: int = 2) -> tuple[list[tuple[str, int, str]], list[str]]:
    """Sumideros del especialista en la función y en lo que llama, hasta `depth` niveles.
    Devuelve (sumideros, funciones visitadas). Sirve para descartar barato un candidato
    que solo tiene una fuente y cuyo dato no puede llegar a ningún sumidero relevante."""
    frontier, seen, found = [(file, qual)], set(), []
    for level in range(depth + 1):
        nxt = []
        for f, q in frontier:
            if (f, q) in seen:
                continue
            seen.add((f, q))
            ff = facts.get(f)
            scope = next((sc for sc in (ff.scopes if ff else []) if sc.qualname == q), None)
            lines = reader.lines(f) or []
            if scope is not None:
                for ln in range(scope.start, min(scope.end, len(lines)) + 1):
                    for sink in spec.sinks:
                        if sink.matches_at(lines, ln - 1):
                            found.append((f, ln, sink.name))
            if level < depth:
                for hit in index.find_callees(f"{f}::{q}", max_tokens=None).results:
                    if hit.resolved and "::" in hit.callee_id:
                        cf, cq = hit.callee_id.split("::", 1)
                        nxt.append((cf, cq))
        frontier = nxt
    return found, [f"{f}::{q}" for f, q in sorted(seen)]


def merge_findings(items: list[tuple[str, Finding]]) -> list[tuple[str, Finding]]:
    """Deduplica por (archivo, línea, familia de CWE); gana la de mayor confianza."""
    kept: list[tuple[str, Finding]] = []
    for spec_id, f in sorted(items, key=lambda x: -x[1].confidence):
        dup = next((i for i, (_, k) in enumerate(kept) if k.file == f.file and k.line == f.line
                    and same_family(k.cwe, f.cwe)), None)
        if dup is None:
            kept.append((spec_id, f))
        else:
            owner, k = kept[dup]
            if spec_id not in owner.split("+"):
                kept[dup] = (f"{owner}+{spec_id}", k.model_copy(update={
                    "reasoning": k.reasoning + f" (También lo reportó el especialista {spec_id}.)"}))
    return sorted(kept, key=lambda x: (x[1].file, x[1].line))


def review(repo: Path, diff_text: str, config: ReviewConfig, *, client=None, index=None,
           refs: dict[str, str] | None = None) -> ReviewResult:
    t0 = time.monotonic()
    client = client or OllamaClient()
    specialists: list[Specialist] = load_specialists(config.specialists_dir, config.specialists)
    if config.max_steps is not None:
        for s in specialists:
            s.max_steps = config.max_steps
    diff = parse_unified_diff(diff_text)
    index = index or open_index(repo, backend=config.backend)
    facts = index.facts if index.backend == "treesitter" else index._ts.facts  # estructura (rangos de funciones)
    reader = SourceReader(index.repo)
    model_info = client.model_info(config.model)

    trace = Trace({
        "tool_version": TOOL_VERSION,
        "repo": str(index.repo),
        "refs": refs or {},
        "index": {"backend": index.backend, "cache_key": index.fingerprint.key,
                  "fallback_reason": getattr(index, "fallback_reason", None)},
        "model": {"name": model_info.name, "digest": model_info.digest, "details": model_info.details,
                  "ollama_version": model_info.ollama_version},
        "options": {"temperature": config.temperature, "seed": config.seed, "num_ctx": config.num_ctx,
                    "num_predict": config.num_predict, "max_llm_calls": config.max_llm_calls,
                    "obs_tokens": config.obs_tokens},
        "specialists": [{"id": s.id, "sha256": s.sha256, "max_steps": s.max_steps,
                         "system_prompt_sha256": hashlib.sha256(system_prompt(s).encode()).hexdigest()}
                        for s in specialists],
        "diff_sha256": hashlib.sha256(diff_text.encode()).hexdigest(),
        "diff_files": [f.path for f in diff],
    })

    entry = index.list_entrypoints(None, max_tokens=None)
    source_lines: dict[str, dict[int, str]] = {}
    for h in entry.results:
        source_lines.setdefault(h.file, {}).setdefault(h.line, h.entry_type)
    trace.add("entrypoints", backend=entry.backend, complete=entry.complete, total=entry.total)
    file_lines = {f.path: reader.lines(f.path) or [] for f in diff}

    llm = AgentLLM(client, config.model, trace, temperature=config.temperature, seed=config.seed,
                   num_ctx=config.num_ctx, num_predict=config.num_predict, max_calls=config.max_llm_calls)
    investigator = Investigator(index=index, facts=facts, reader=reader, llm=llm, trace=trace,
                                source_lines=source_lines,
                                config=InvestigationConfig(obs_tokens=config.obs_tokens,
                                                           prework_traces=config.prework_traces))
    raw: list[tuple[str, Finding]] = []
    statuses: dict[str, int] = {}
    stopped = False
    for spec in specialists:
        candidates, discards = select_candidates(spec, diff, facts, source_lines, file_lines)
        for d in discards:
            trace.add("hunk_discarded", specialist=spec.id, file=d.file, hunk=d.hunk, reason=d.reason)
        trace.add("candidates", specialist=spec.id, n=len(candidates), keys=[c.key for c in candidates])
        for cand in candidates:
            if stopped:
                trace.add("candidate_skipped", candidate=cand.key, reason="cortocircuito de costo")
                statuses["skipped_cost_limit"] = statuses.get("skipped_cost_limit", 0) + 1
                continue
            if not cand.sink_triggers() and is_block(cand.function):
                # Bloque sin estructura (PHP, HTML, código suelto): no hay grafo de llamadas
                # que seguir, así que el alcance es el bloque mismo.
                lines = reader.lines(cand.file) or []
                hits = [(cand.file, ln, sink.name)
                        for ln in range(cand.start, min(cand.end, len(lines)) + 1)
                        for sink in spec.sinks if sink.matches_at(lines, ln - 1)]
                if not hits:
                    trace.add("candidate_discarded", candidate=cand.key,
                              reason="bloque sin estructura: hay una fuente pero ningún sumidero de este "
                                     "especialista en el bloque, y sin parser no se puede seguir la llamada")
                    statuses["discarded_unreachable"] = statuses.get("discarded_unreachable", 0) + 1
                    continue
                classes = spec.sink_classes()
                for f, ln, cls in hits[:4]:
                    cand.triggers.append(Trigger("sink", f, ln, (reader.lines(f) or [""] * ln)[ln - 1],
                                                 cls, classes[cls].cwe, changed=False))
            elif not cand.sink_triggers():
                sinks, visited = reachable_sinks(index, facts, reader, spec, cand.file, cand.function)
                if not sinks:
                    trace.add("candidate_discarded", candidate=cand.key, visited=visited,
                              reason="solo hay fuente, y ningún sumidero de este especialista es alcanzable "
                                     "desde la función a 2 niveles de llamadas")
                    statuses["discarded_unreachable"] = statuses.get("discarded_unreachable", 0) + 1
                    continue
                trace.add("reachability", candidate=cand.key, sinks=sinks, visited=visited)
                classes = spec.sink_classes()
                for f, ln, cls in sinks[:4]:
                    text = (reader.lines(f) or [""] * ln)[ln - 1]
                    cand.triggers.append(Trigger("sink", f, ln, text, cls, classes[cls].cwe, changed=False,
                                                 via=f"{cand.file}::{cand.function}"))
            try:
                inv = investigator.investigate(spec, cand)
            except CostLimitReached:
                stopped = True
                statuses["cost_limit"] = statuses.get("cost_limit", 0) + 1
                if investigator.last is not None:
                    raw.extend((spec.id, f) for f in investigator.last.findings)
                continue
            statuses[inv.status] = statuses.get(inv.status, 0) + 1
            raw.extend((spec.id, f) for f in inv.findings)

    merged = merge_findings(raw)
    stats = {
        "seconds": round(time.monotonic() - t0, 1),
        "llm_calls": llm.calls,
        "prompt_tokens": llm.prompt_tokens,
        "completion_tokens": llm.completion_tokens,
        "tool_calls": len(trace.of_type("tool_call")),
        "hunks_discarded": len(trace.of_type("hunk_discarded")),
        "investigations": statuses,
        "raw_findings": len(raw),
        "findings": len(merged),
        "cost_limit_reached": stopped,
    }
    trace.add("done", **stats)
    return ReviewResult([f for _, f in merged], trace, stats, [s for s, _ in merged])


def write_outputs(result: ReviewResult, out_dir: Path) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    findings_path = out_dir / "findings.json"
    findings_path.write_text(FindingsResponse(findings=result.findings).model_dump_json(indent=2), encoding="utf-8")
    trace_path = result.trace.save(out_dir / "trace.json")
    summary = out_dir / "summary.json"
    summary.write_text(json.dumps({"stats": result.stats, "specialists_per_finding": result.sources},
                                  ensure_ascii=False, indent=2), encoding="utf-8")
    return {"findings": findings_path, "trace": trace_path, "summary": summary}
