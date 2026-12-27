"""Pipeline completo de llm_audit sobre un repo local: candidatos → contexto → modelo → reporte."""

from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from llm_audit.candidates import Candidate, collect
from llm_audit.context import DEFAULT_MAX_TOKENS, ContextBuilder
from llm_audit.llm import DEFAULT_MODEL, audit_one, default_options
from llm_audit.config import get_profile, profile_hashes
from llm_audit.prompt import prompt_id, prompt_sha256
from llm_audit.report import AuditedFinding
from triage.semgrep import rules_hash, semgrep_version


@dataclass
class AuditConfig:
    model: str = DEFAULT_MODEL
    backend: str = "auto"  # índice de la fase 2: auto | codeql | treesitter | none
    max_ctx_tokens: int = DEFAULT_MAX_TOKENS
    num_ctx: int = 8192
    use_llm: bool = True
    max_per_file: int = 12  # candidatos auditados por archivo; el resto queda NEEDS_REVIEW sin auditar
    profile: str = "v2"  # configuración de reglas, queries, prompt y contexto (llm_audit/config.py)


def open_audit_index(repo: Path, backend: str, log: Callable[[str], None] = lambda s: None):
    if backend == "none":
        return None
    from codeindex import open_index

    idx = open_index(repo, backend=backend)
    reason = getattr(idx, "fallback_reason", None)
    if reason:
        log(f"índice: tree-sitter (CodeQL no pudo: {reason.splitlines()[0][:200]})")
    return idx


_SEV = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def _over_cap(cands: list[Candidate], cap: int) -> set[int]:
    """ids de los candidatos que exceden el tope por archivo, quedándose con los de más confianza
    (fuente HTTP o upload antes que api_arg/pattern) y severidad."""
    by_file: dict[str, list[Candidate]] = {}
    for c in cands:
        by_file.setdefault(c.file, []).append(c)
    rank = {"http_param": 3, "upload": 3, "llm_output": 3, "model_path": 2, "config": 2, "api_arg": 1, "pattern": 1}
    out: set[int] = set()
    for group in by_file.values():
        group.sort(key=lambda c: (-max((rank.get(k, 0) for k in c.source_kinds), default=0), -c.confidence,
                                  -_SEV.get(c.severity, 0), c.line))
        out |= {id(c) for c in group[cap:]}
    return out


def audit_candidates(repo: Path, cands: list[Candidate], cfg: AuditConfig, *, index=None, client=None,
                     log: Callable[[str], None] = lambda s: None) -> list[AuditedFinding]:
    prof = get_profile(cfg.profile)
    builder = ContextBuilder(repo, index, max_tokens=cfg.max_ctx_tokens, profile=prof)
    out: list[AuditedFinding] = []
    over = _over_cap(cands, cfg.max_per_file)
    for i, c in enumerate(cands, 1):
        ctx = builder.build(c)
        base = dict(id=c.id, file=c.file, line=c.line, rules=c.rules, analyzers=sorted({o.analyzer for o in c.origins}),
                    candidate_cwe=c.cwe, llm_class=c.llm_class, source_kinds=c.source_kinds, context_tokens=ctx.tokens,
                    context_notes=ctx.notes, origins=c.origins)
        if not cfg.use_llm or client is None or id(c) in over:
            why = "sin LLM" if not cfg.use_llm or client is None else \
                f"no auditado: supera el tope de {cfg.max_per_file} candidatos por archivo (se auditan los de más confianza)"
            out.append(AuditedFinding(**base, valid_output=False, notes=[why], result={
                "verdict": "NEEDS_REVIEW", "class": c.llm_class, "cwe": c.cwe, "severity": c.severity,
                "confidence": c.confidence, "location": f"{c.file}:{c.line}", "source": "", "sink": "",
                "data_flow": "", "attack_scenario": "", "poc_input": None, "fix": "",
                "missing_context": "no model was run" if why == "sin LLM" else why}))
            continue
        r = audit_one(c, ctx, client=client, model=cfg.model, options=default_options(cfg.num_ctx), profile=prof)
        out.append(AuditedFinding(**base, result=r.verdict.dump(), valid_output=r.valid_output,
                                  model_verdict=r.model_verdict, notes=r.notes, attempts=len(r.attempts),
                                  raw_outputs=[a.raw_output for a in r.attempts]))
        log(f"[{i}/{len(cands)}] {c.file}:{c.line} {c.cwe} → {r.verdict.verdict}"
            f"{'' if r.valid_output else ' (sin respuesta válida)'}")
    return out


def run_audit(repo: Path, cfg: AuditConfig, *, client=None, log: Callable[[str], None] = lambda s: None
              ) -> tuple[list[AuditedFinding], dict]:
    repo = repo.resolve()
    t0 = time.perf_counter()
    index = open_audit_index(repo, cfg.backend, log)
    cands, notes = collect(repo, index, profile=get_profile(cfg.profile))
    log(f"{len(cands)} candidatos ({'índice ' + index.backend if index else 'sin índice'})")
    findings = audit_candidates(repo, cands, cfg, index=index, client=client, log=log)
    info = client.model_info(cfg.model) if client is not None and cfg.use_llm else None
    meta = {"repo": str(repo), "created_at": datetime.now(timezone.utc).isoformat(), "model": cfg.model,
            "model_digest": info.digest if info else None, "ollama_version": info.ollama_version if info else None,
            "temperature": 0.1, "seed": 42, "num_ctx": cfg.num_ctx, "max_ctx_tokens": cfg.max_ctx_tokens,
            "format": "json", "profile": cfg.profile, "profile_hashes": profile_hashes(get_profile(cfg.profile)),
            "prompt_id": prompt_id(get_profile(cfg.profile)), "prompt_sha256": prompt_sha256(get_profile(cfg.profile)),
            "rules_sha256": rules_hash(Path(__file__).with_name("rules")),
            "semgrep_version": semgrep_version(), "backend": index.backend if index else "none",
            "notes": notes, "wall_seconds": round(time.perf_counter() - t0, 1)}
    return findings, meta
