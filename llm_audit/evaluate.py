"""Paso 6: medición sobre corpus/llm_audit (pares vulnerable/parcheado escritos a mano).

Escribe corridas en el formato de la fase 1, así `cli.py report` y `cli.py compare` sirven tal cual:
  llm_audit_candidates            Semgrep (+ CodeQL) deduplicado, sin modelo
  llm_audit_<modelo>_vulnerable   solo lo que el modelo marca VULNERABLE
  llm_audit_<modelo>_shown        VULNERABLE + NEEDS_REVIEW (lo que muestra findings.md)
"""

from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path
from typing import Callable

from llm_audit.candidates import RULES_DIR, collect
from llm_audit.pipeline import AuditConfig, audit_candidates, open_audit_index
from llm_audit.config import get_profile, profile_hashes
from llm_audit.prompt import prompt_id, prompt_sha256
from llm_audit.report import AuditedFinding
from runner.corpus import load_corpus
from runner.records import Attempt, ModelRecord, PromptRecord
from runner.results import write_run
from runner.schema import Finding
from scoring.metrics import compute_metrics, run_metrics
from triage.evaluate import _case_result, _record
from triage.semgrep import rules_hash

_SEV = {"critical": "high", "high": "high", "medium": "medium", "low": "low"}


def _finding(f: AuditedFinding) -> Finding:
    # El CWE que cuenta es el del candidato (la regla): el modelo decide si es real, no reclasifica.
    r = f.result
    return Finding(file=f.file, line=f.line, cwe=f.candidate_cwe, severity=_SEV.get(r["severity"], "medium"),
                   reasoning=(f"[fuente: {','.join(f.source_kinds) or 'pattern'}] {r['verdict']}: "
                              f"{r.get('data_flow') or r.get('missing_context') or ''}")[:500],
                   confidence=float(r["confidence"]))


def _rate(r) -> str:
    return f"{r.value:.1%} ({r.k}/{r.n}) [{r.ci_low:.0%}–{r.ci_high:.0%}]" if r.n else "—"


def breakdown(results, title: str) -> str:
    """Precisión, recall y FP en corregidos (Wilson 95 %) por clase y por antes/después del corte de
    entrenamiento, si los casos traen `clase` / `pre_corte` en meta.yaml (corpus real_llm)."""
    groups: list[tuple[str, list]] = [("todos", list(results))]
    classes = sorted({r.meta.get("clase") for r in results if r.meta.get("clase")})
    groups += [(f"clase {c}", [r for r in results if r.meta.get("clase") == c]) for c in classes]
    if any("pre_corte" in r.meta for r in results):
        groups += [("antes del corte", [r for r in results if r.meta.get("pre_corte") is True]),
                   ("después del corte", [r for r in results if r.meta.get("pre_corte") is False])]
    out = [f"## {title}", "", "| Grupo | Pares | Precisión | Recall | FP en corregidos |", "|---|---|---|---|---|"]
    for name, rs in groups:
        if not rs:
            continue
        m = compute_metrics(rs)
        out.append(f"| {name} | {m.n_vulnerable} | {_rate(m.precision)} | {_rate(m.recall)} | {_rate(m.clean.fpr)} |")
    return "\n".join(out) + "\n"


def tp_kinds(results) -> str:
    """Recall de candidatos por tipo de fuente: qué fuente trae cada falla encontrada (un TP puede
    venir de varias reglas a la vez)."""
    from scoring.metrics import score_cases

    counts: dict[str, int] = {}
    n_vuln = 0
    for r, sc in zip(results, score_cases(results)):
        if r.is_clean:
            continue
        n_vuln += 1
        tps = [pm.finding for pm in sc.preds if pm.tp]
        for k in {k for f in tps for k in re.findall(r"\[fuente: ([\w,]+)\]", f.reasoning) for k in k.split(",")}:
            counts[k] = counts.get(k, 0) + 1
    return ", ".join(f"{k} {v}" for k, v in sorted(counts.items(), key=lambda x: -x[1])) or "—"


def _log(s: str) -> None:
    print(s, flush=True)  # con la salida redirigida a un archivo, que se vea el avance


def evaluate(corpus: Path, out_dir: Path, cfg: AuditConfig, *, client, log: Callable[[str], None] = _log
             ) -> dict[str, Path]:
    cases = load_corpus(corpus)
    raw, vuln, shown = [], [], []
    t0 = datetime.now()
    done_dir = out_dir / "cases"
    done_dir.mkdir(parents=True, exist_ok=True)
    prof = get_profile(cfg.profile)
    if prof.name == "v2":  # mismo formato que las corridas ya guardadas de v2 (dev_v2), para poder retomarlas
        key = f"{cfg.model}|{prompt_sha256()}|{rules_hash(RULES_DIR)}|{cfg.backend}|{cfg.max_per_file}|{client is not None}"
    else:
        h = profile_hashes(prof)
        key = (f"{cfg.model}|{prof.name}|{h['reglas']}|{h['queries']}|{h['prompt']}|{h['contexto']}|{cfg.backend}|"
               f"{cfg.max_per_file}|{client is not None}")
    for i, case in enumerate(cases, 1):
        repo = (Path(case.path or "") / "code").resolve()
        cached = done_dir / f"{case.id}.json"
        found = None
        if cached.exists():  # retomar una corrida cortada: mismo modelo, prompt, reglas y backend
            data = json.loads(cached.read_text(encoding="utf-8"))
            if data.get("key") == key:
                found = [AuditedFinding.model_validate(f) for f in data["findings"]]
        if found is None:
            index = open_audit_index(repo, cfg.backend)
            cands, _ = collect(repo, index, profile=prof)
            found = audit_candidates(repo, cands, cfg, index=index, client=client)
            cached.write_text(json.dumps({"key": key, "findings": [f.model_dump() for f in found]}), encoding="utf-8")
        attempts = [Attempt(raw_output=o, parse_ok=f.valid_output) for f in found for o in f.raw_outputs]
        raw.append(_case_result(case, [_finding(f) for f in found], []))
        vuln.append(_case_result(case, [_finding(f) for f in found if f.verdict == "VULNERABLE"], attempts))
        shown.append(_case_result(case, [_finding(f) for f in found if f.verdict in ("VULNERABLE", "NEEDS_REVIEW")],
                                  attempts))
        verdicts = ", ".join(f"{f.file}:{f.line}={f.verdict}" for f in found) or "sin candidatos"
        log(f"[{i}/{len(cases)}] {case.id}: {verdicts}")
    secs = (datetime.now() - t0).total_seconds()
    if client is None:  # --no-llm: solo los candidatos
        rec = _record("llm_audit_candidates", cases, raw, str(corpus), ModelRecord(name="semgrep+codeql", digest=None),
                      PromptRecord(id="none", path="", sha256=""), secs)
        out_dir.mkdir(parents=True, exist_ok=True)
        paths = {"llm_audit_candidates": write_run(rec, out_dir)["json"]}
        text = breakdown(raw, "llm_audit_candidates") + f"\nTP por tipo de fuente: {tp_kinds(raw)}\n"
        (out_dir / "breakdown.md").write_text(f"# Candidatos sobre {corpus}\n\n{text}", encoding="utf-8")
        log(text)
        return paths
    info = client.model_info(cfg.model)
    model = ModelRecord(name=info.name, digest=info.digest,
                        details={**info.details, "ollama_url": getattr(client, "base_url", None)}, context_length=info.context_length,
                        ollama_version=info.ollama_version)
    prompt = PromptRecord(id=prompt_id(prof), path="llm_audit/prompt.py", sha256=prompt_sha256(prof),
                          description=f"perfil {prof.name}")
    tag = re.sub(r"[^A-Za-z0-9.]+", "-", cfg.model)
    paths = {}
    report = []
    for run_id, results, mdl in (("llm_audit_candidates", raw, ModelRecord(name="semgrep+codeql", digest=None)),
                                 (f"llm_audit_{tag}_vulnerable", vuln, model), (f"llm_audit_{tag}_shown", shown, model)):
        rec = _record(run_id, cases, results, str(corpus), mdl, prompt, secs)
        paths[run_id] = write_run(rec, out_dir)["json"]
        m = run_metrics(rec)
        report.append(breakdown(results, run_id))
        log(f"{run_id}: precision {m.precision.value:.1%} ({m.tp}/{m.tp + m.fp}) · recall {m.recall.value:.1%} "
            f"({m.tp}/{m.tp + m.fn}) · FP en limpios {m.clean.fpr.value:.1%}")
    bpath = out_dir / "breakdown.md"
    bpath.write_text(f"# llm_audit sobre {corpus} · {cfg.model}\n\n" + "\n".join(report), encoding="utf-8")
    log(f"desglose por clase: {bpath}")
    return paths
