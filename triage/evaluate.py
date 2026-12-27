"""Medición del modo híbrido sobre un corpus con ground truth (el de la fase 1).

Produce corridas en el formato de la fase 1 (results/<id>.json), así `cli.py report` y
`cli.py compare` sirven tal cual para comparar:
  semgrep_raw              Semgrep solo, tal cual (duplicados incluidos)
  semgrep_dedup            Semgrep deduplicado, sin LLM
  semgrep_<prompt>_shown   Semgrep + triaje; se cuenta lo que se muestra (explotable + incierto)
  semgrep_<prompt>_exploit Semgrep + triaje; solo lo marcado explotable
  <corrida>_<prompt>_*     lo mismo aplicado a los findings de una corrida de un modelo (fase 1)
(<prompt> es la versión del prompt de triaje, p. ej. triage_v2).
contra el modelo solo (las corridas de la fase 1). La diferencia entre dedup y triage aísla
cuánto ruido saca el LLM y cuánto recall se pierde en el camino.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from runner.corpus import Case, corpus_hash, load_corpus
from runner.ollama import OllamaClient
from runner.records import Attempt, CaseResult, CorpusRecord, ModelRecord, PromptRecord, RunConfig, RunRecord
from runner.results import write_run
from runner.run import load_run
from runner.schema import Finding
from triage.llm import load_triage_prompt
from triage.models import Origin, TriagedFinding
from triage.pipeline import TriageConfig, findings_to_origins, run_triage
from triage.semgrep import rules_hash, run_semgrep, sarif_to_origins, semgrep_version


def _finding(o: Origin | TriagedFinding) -> Finding:
    if isinstance(o, TriagedFinding):
        best = max(o.origins, key=lambda x: x.confidence)
        reasoning = best.reasoning + (f" | triaje: {o.triage.verdict}: {o.triage.justification}" if o.triage else "")
        return Finding(file=o.file, line=o.line, cwe=o.cwe, severity=o.severity if o.severity in ("low", "medium", "high")
                       else "medium", reasoning=reasoning, confidence=o.confidence)
    return Finding(file=o.file, line=o.line, cwe=o.cwe, severity=o.severity if o.severity in ("low", "medium", "high")
                   else "medium", reasoning=o.reasoning, confidence=o.confidence)


def _case_result(case: Case, findings: list[Finding], attempts: list[Attempt], status: str = "ok") -> CaseResult:
    return CaseResult(
        status=status, parse_mode="strict" if status == "ok" else None, findings=findings, attempts=attempts,
        case_id=case.id,
        meta=case.meta.model_dump(by_alias=True, exclude_none=True), ground_truth=case.ground_truth,
        files={n: b.count("\n") + (0 if b.endswith("\n") else 1) for n, b in case.files.items()},
        case_hash=case.content_hash(), messages_hash="",
    )


def _record(run_id: str, cases: list[Case], results: list[CaseResult], corpus_path: str, model: ModelRecord,
            prompt: PromptRecord, seconds: float, config: RunConfig | None = None) -> RunRecord:
    n_clean = sum(1 for c in cases if c.meta.is_clean)
    return RunRecord(
        run_id=run_id, created_at=datetime.now(timezone.utc).isoformat(), tool_version="0.1.0",
        corpus=CorpusRecord(path=corpus_path, hash=corpus_hash(cases), n_cases=len(cases),
                            n_vulnerable=len(cases) - n_clean, n_clean=n_clean),
        model=model, prompt=prompt, config=config or RunConfig(json_mode="schema"),
        wall_seconds=round(seconds, 1),
        cases=results,
    )


def _triage_attempts(tf: TriagedFinding) -> list[Attempt]:
    if tf.triage is None:
        return []
    return [Attempt(raw_output=tf.triage.raw_output, prompt_tokens=tf.triage.prompt_tokens,
                    completion_tokens=tf.triage.completion_tokens, total_duration_ms=tf.triage.duration_ms,
                    wall_ms=tf.triage.duration_ms, parse_ok=tf.triage.valid_output, parse_mode="strict")]


def _triage_variants(prefix: str, cases: list[Case], origins_by_case: dict[str, list[Origin]], corpus_path: str,
                     config: TriageConfig, client, base_model: ModelRecord, out_dir: Path, *, log,
                     base_status: dict[str, str] | None = None) -> list[Path]:
    """`base_status`: estado de cada caso en la corrida de origen. Un caso que allá fue
    parse_error sigue siéndolo acá: si pasara a "ok sin findings" contaría como un limpio
    acertado y la comparación con el modelo solo quedaría sesgada."""
    base_status = base_status or {}
    prompt = load_triage_prompt(config.prompt)
    info = client.model_info(config.model)
    shown, exploit, dedup = [], [], []
    t0 = datetime.now()
    for i, case in enumerate(cases, 1):
        origins = origins_by_case.get(case.id, [])
        repo = Path(case.path or "") / "code"
        status = base_status.get(case.id, "ok")
        if status != "ok" or not origins:
            for bucket in (shown, exploit, dedup):
                bucket.append(_case_result(case, [], [], status))
            continue
        nollm = run_triage(repo, origins, TriageConfig(use_llm=False))
        dedup.append(_case_result(case, [_finding(f) for f in nollm.findings], []))
        run = run_triage(repo, origins, config, client=client)
        attempts = [a for f in run.findings for a in _triage_attempts(f)]
        shown.append(_case_result(case, [_finding(f) for f in run.findings if f.status in ("mostrado", "incierto")],
                                  attempts))
        exploit.append(_case_result(case, [_finding(f) for f in run.findings if f.status == "mostrado"], attempts))
        log(f"[{i}/{len(cases)}] {case.id}: {len(origins)} → {run.metrics.after_dedupe} dedup → "
            f"{run.metrics.explotable} explotables, {run.metrics.incierto} inciertos")
    secs = (datetime.now() - t0).total_seconds()
    model = ModelRecord(name=f"{base_model.name}+triage:{info.name}", digest=info.digest,
                        details={"base": base_model.model_dump(), "triage_model": info.details},
                        ollama_version=info.ollama_version)
    p = PromptRecord(id=prompt.id, path=str(prompt.id), sha256=prompt.sha256)
    paths = []
    # el id incluye la versión del prompt de triaje: semgrep_triage_v2_shown
    for suffix, results, mdl in (("dedup", dedup, base_model), (f"{prompt.id}_shown", shown, model),
                                 (f"{prompt.id}_exploit", exploit, model)):
        rec = _record(f"{prefix}_{suffix}", cases, results, corpus_path, mdl, p, secs if suffix != "dedup" else 0.0)
        paths.append(write_run(rec, out_dir)["json"])
    return paths


def evaluate(corpus: Path, out_dir: Path, *, config: TriageConfig, with_runs: list[Path] | None = None,
             semgrep: bool = True, client=None, log=print) -> list[Path]:
    cases = load_corpus(corpus)
    client = client or OllamaClient()
    written: list[Path] = []
    if semgrep:
        t0 = datetime.now()
        sarif = run_semgrep(corpus)
        secs = (datetime.now() - t0).total_seconds()
        by_case: dict[str, list[Origin]] = defaultdict(list)
        for o in sarif_to_origins(sarif):
            parts = o.file.split("/")
            if len(parts) >= 3 and parts[1] == "code":
                by_case[parts[0]].append(o.model_copy(update={"file": "/".join(parts[2:])}))
        version = semgrep_version() or "?"
        sg_model = ModelRecord(name="semgrep", digest=f"semgrep-{version}", details={"rules_sha256": rules_hash()})
        sg_prompt = PromptRecord(id="semgrep_rules", path="triage/semgrep_rules", sha256=rules_hash())
        raw = [_case_result(c, [_finding(o) for o in by_case.get(c.id, [])], []) for c in cases]
        written.append(write_run(_record("semgrep_raw", cases, raw, str(corpus), sg_model, sg_prompt, secs), out_dir)["json"])
        log(f"semgrep: {sum(len(v) for v in by_case.values())} findings en {len(by_case)} casos ({secs:.1f}s)")
        written += _triage_variants("semgrep", cases, by_case, str(corpus), config, client, sg_model, out_dir, log=log)
    for run_path in with_runs or []:
        base = load_run(run_path)
        by_case = {c.case_id: findings_to_origins(c.findings, base.model.name) for c in base.cases}
        statuses = {c.case_id: ("ok" if c.status == "ok_retry" else c.status) for c in base.cases}
        wanted = {c.case_id for c in base.cases}
        subset = [c for c in cases if c.id in wanted]
        written += _triage_variants(base.run_id, subset, by_case, str(corpus), config, client, base.model, out_dir,
                                    log=log, base_status=statuses)
    return written

