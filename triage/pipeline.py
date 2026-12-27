"""Pipeline de triaje: dedupe → alcance del PR → supresión → triaje LLM → priorización.

Invariante: cada finding que entra aparece en la salida con un estado y un motivo.
  mostrado      explotable según el triaje
  incierto      el triaje no pudo decidir (o falló): se muestra al final, no se descarta
  descartado    no_explotable según el triaje, con la justificación del modelo
  suprimido     marcado como falso positivo en .secreview-ignore, con el motivo del usuario
  fuera_del_pr  un candidato fuera de las líneas (±3) y de las funciones que cambió el PR
"""

from __future__ import annotations

import hashlib
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agent.diff import FileDiff
from runner.ollama import OllamaClient
from runner.schema import Finding
from triage.dedupe import cluster, merged_fields
from triage.llm import CodeContext, TriagePrompt, load_triage_prompt, triage_one
from triage.models import Origin, RunMetrics, TriagedFinding, TriageRun
from triage.suppress import (FunctionLocator, line_text, load_ignore, marca_para,
                             semantic_hash)

SEVERITY_WEIGHT = {"high": 3.0, "medium": 2.0, "low": 1.0}
EXPLOITABILITY_WEIGHT = {"explotable": 1.0, "incierto": 0.5, "no_explotable": 0.0}
GROUP_ORDER = {"mostrado": 0, "incierto": 1, "descartado": 2, "suprimido": 3, "fuera_del_pr": 4}
PR_LINE_TOLERANCE = 3
PR_SCOPED_ANALYZERS = {"agent"}  # sus findings ya están acotados al PR por construcción


@dataclass
class TriageConfig:
    model: str = "qwen2.5-coder:7b"
    prompt: str = "triage_v2"
    use_llm: bool = True
    temperature: float = 0.0
    seed: int = 42
    num_ctx: int = 8192
    num_predict: int = 400
    ignore_file: Path | None = None
    pr_scope: str = "functions"  # lines | functions | files
    extra_meta: dict[str, Any] = field(default_factory=dict)


def findings_to_origins(findings: list[Finding], analyzer: str) -> list[Origin]:
    return [Origin(analyzer=analyzer, file=f.file, line=f.line, cwe=f.cwe, severity=f.severity,
                   confidence=f.confidence, reasoning=f.reasoning) for f in findings]


def changed_lines(diff: list[FileDiff]) -> dict[str, set[int]]:
    out: dict[str, set[int]] = {}
    for fd in diff:
        for h in fd.hunks:
            out.setdefault(fd.path, set()).update(ln for ln, _ in h.added)
    return out


def _in_pr(f: TriagedFinding, changed: dict[str, set[int]], locator: FunctionLocator, scope: str = "functions") -> bool:
    """¿El finding es del PR?
      lines      a ±3 líneas de una línea cambiada
      functions  lo anterior, o dentro de una función que el PR modificó (un cambio puede abrir
                 un flujo hacia un sumidero que no se tocó; el agente usa el mismo criterio)
      files      en cualquier archivo que el PR toca (revisión de los archivos del PR)"""
    if any(o.analyzer in PR_SCOPED_ANALYZERS for o in f.origins):
        return True
    for o in f.origins:
        if o.file not in changed:
            continue
        if scope == "files":
            return True
        lines = changed[o.file]
        if any(abs(o.line - ln) <= PR_LINE_TOLERANCE for ln in lines):
            return True
        if scope == "functions":
            sc = locator.scope_at(o.file, o.line)
            if sc is not None and any(sc.start <= ln <= sc.end for ln in lines):
                return True
    return False


def origins_key(f: TriagedFinding) -> str:
    """Identidad del grupo de orígenes de un finding, para poder reusar su veredicto.

    Incluye el id semántico **y** qué analizadores lo reportaron, en qué archivo, línea y CWE.
    Si el grupo gana un origen nuevo, la clave cambia y el triaje tiene que volver a preguntar:
    el prompt lleva el `reasoning` de cada origen adentro, así que un grupo con un origen más es
    literalmente otra pregunta. Reusar ahí sería contestar con información vieja.
    """
    partes = sorted(f"{o.analyzer}|{o.file}|{o.line}|{o.cwe}" for o in f.origins)
    return hashlib.sha256((f.id + "||" + "||".join(partes)).encode()).hexdigest()[:16]


def priority(f: TriagedFinding) -> float:
    """explotabilidad × severidad × confianza. El orden final además pone los inciertos
    después de todos los explotables, aunque su puntaje sea mayor."""
    # Sin triaje el veredicto se deriva del estado: "mostrado" sin modelo es el modo --no-llm,
    # y un "incierto" sin triaje es uno que se quedó sin presupuesto. Ese no puede valer 0, o
    # un incierto de severidad alta terminaría último entre los inciertos.
    verdict = (f.triage.verdict if f.triage else
               {"mostrado": "explotable", "incierto": "incierto"}.get(f.status, "no_explotable"))
    return round(EXPLOITABILITY_WEIGHT[verdict] * SEVERITY_WEIGHT.get(f.severity, 1.0) * f.confidence, 4)


def sort_key(f: TriagedFinding) -> tuple:
    return (GROUP_ORDER[f.status], -f.priority, f.file, f.line)


def run_triage(repo: Path, origins: list[Origin], config: TriageConfig, *, client=None,
               diff: list[FileDiff] | None = None, deadline: float | None = None,
               known: dict[str, TriageDecision] | None = None) -> TriageRun:
    """`deadline` es un instante de `time.monotonic()`. Pasado ese punto no se llama más al
    modelo y lo que queda sin triar sale como `incierto`, con el motivo. Lo usa el servidor
    MCP, que tiene un presupuesto de respuesta; sin él (el default) el comportamiento es el
    de siempre. Un finding sin triar no puede quedar como `mostrado`: eso lo contaría como
    explotable sin que nadie lo haya mirado.

    `known` son veredictos ya calculados, por `origins_key`. Sirve para una segunda pasada que
    agrega los findings de otro analizador: lo que no cambió no se vuelve a preguntar. Un grupo
    que ganó un origen reusa nada, porque es otra pregunta (ver `origins_key`)."""
    t0 = time.monotonic()
    repo = repo.resolve()
    locator = FunctionLocator(repo)
    prompt: TriagePrompt = load_triage_prompt(config.prompt)
    ignores = load_ignore(repo, config.ignore_file)
    changed = changed_lines(diff) if diff is not None else None

    findings: list[TriagedFinding] = []
    for group in cluster(origins):
        fields = merged_fields(group)
        function = locator.function_at(fields["file"], fields["line"])
        fid = semantic_hash(fields["file"], fields["family"], function, line_text(repo, fields["file"], fields["line"]))
        findings.append(TriagedFinding(id=fid, function=function, origins=group, **fields))

    client = client or (OllamaClient() if config.use_llm else None)
    context = CodeContext(repo)
    options = {"temperature": config.temperature, "seed": config.seed, "num_ctx": config.num_ctx,
               "num_predict": config.num_predict}
    llm_calls = invalid = untriaged = reused = 0
    por_archivo = por_marca = 0
    sin_efecto: list[str] = []
    for f in findings:
        if changed is not None and not _in_pr(f, changed, locator, config.pr_scope):
            f.status, f.motive = "fuera_del_pr", f"fuera del alcance del PR (--scope {config.pr_scope})"
            continue
        if f.id in ignores:
            f.status, f.motive = "suprimido", f"suprimido por .secreview-ignore: {ignores[f.id]}"
            por_archivo += 1
            continue
        silencia, nota = marca_para(repo, f.file, f.line, f.cwe)
        if silencia:
            f.status, f.motive = "suprimido", nota
            por_marca += 1
            continue
        if nota:
            # Una marca que el usuario escribió y no silenció nada no puede pasar en silencio.
            sin_efecto.append(f"{f.file}:{f.line} {nota}")
        if not config.use_llm:
            f.status, f.motive = "mostrado", "sin triaje (--no-llm)"
            continue
        previo = known.get(origins_key(f)) if known else None
        if previo is not None:
            f.triage = previo
            reused += 1
        else:
            if deadline is not None and time.monotonic() >= deadline:
                untriaged += 1
                f.status, f.motive = "incierto", "sin triar: se agotó el presupuesto de tiempo"
                continue
            f.triage = triage_one(f, client=client, model=config.model, prompt=prompt,
                                  context=context, options=options)
            llm_calls += f.triage.attempts
            if not f.triage.valid_output:
                invalid += 1
        note = f" [{f.triage.verdict_note}]" if f.triage.verdict_note else ""
        if f.triage.verdict == "explotable":
            f.status, f.motive = "mostrado", "triaje: explotable"
        elif f.triage.verdict == "incierto":
            f.status, f.motive = "incierto", f"triaje: incierto. {f.triage.justification}{note}"
        else:
            f.status, f.motive = "descartado", f"triaje: no explotable. {f.triage.justification}{note}"
    for f in findings:
        f.priority = priority(f) if f.status in ("mostrado", "incierto") else 0.0
    findings.sort(key=sort_key)

    status = Counter(f.status for f in findings)
    explotable = sum(1 for f in findings if f.status == "mostrado" and (f.triage is None or f.triage.verdict == "explotable"))
    metrics = RunMetrics(
        input_findings=len(origins),
        after_dedupe=len(findings),
        out_of_pr=status.get("fuera_del_pr", 0),
        suppressed=status.get("suprimido", 0),
        triaged=sum(1 for f in findings if f.triage is not None),
        explotable=explotable,
        incierto=status.get("incierto", 0),
        descartado=status.get("descartado", 0),
        shown=status.get("mostrado", 0) + status.get("incierto", 0),
        llm_calls=llm_calls,
        invalid_llm_outputs=invalid,
        untriaged=untriaged,
        reused=reused,
        seconds=round(time.monotonic() - t0, 1),
        by_severity_shown=dict(Counter(f.severity for f in findings if f.status in ("mostrado", "incierto"))),
        by_analyzer_input=dict(Counter(o.analyzer for o in origins)),
    )
    meta = {
        "repo": str(repo),
        "model": None, "prompt": {"id": prompt.id, "sha256": prompt.sha256},
        "options": options if config.use_llm else None,
        "use_llm": config.use_llm,
        "ignore_entries": len(ignores),
        # De dónde salió cada supresión, para que la respuesta lo pueda decir sin mirar textos.
        "suprimidos_por_archivo": por_archivo,
        "suprimidos_por_marca": por_marca,
        "marcas_sin_efecto": sin_efecto,
        **config.extra_meta,
    }
    if config.use_llm and hasattr(client, "model_info"):
        info = client.model_info(config.model)
        meta["model"] = {"name": info.name, "digest": info.digest, "ollama_version": info.ollama_version}
    return TriageRun(meta=meta, metrics=metrics, findings=findings)
