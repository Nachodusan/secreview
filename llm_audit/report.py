"""Paso 5: findings.json (todo, con estado y motivo) y findings.md (solo VULNERABLE y
NEEDS_REVIEW, ordenado por severidad y confidence)."""

from __future__ import annotations

import json
from pathlib import Path

from pydantic import BaseModel, Field

from triage.models import Origin

SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
SHOWN = ("VULNERABLE", "NEEDS_REVIEW")


class AuditedFinding(BaseModel):
    id: str
    file: str
    line: int
    rules: list[str]
    analyzers: list[str]
    candidate_cwe: str
    llm_class: str
    source_kinds: list[str] = Field(default_factory=list)  # llm_output, http_param, api_arg, upload, config, model_path
    result: dict  # AuditVerdict con la clave "class"
    valid_output: bool
    model_verdict: str | None = None
    notes: list[str] = Field(default_factory=list)
    context_tokens: int = 0
    context_notes: list[str] = Field(default_factory=list)
    attempts: int = 0
    raw_outputs: list[str] = Field(default_factory=list)
    origins: list[Origin] = Field(default_factory=list)

    @property
    def verdict(self) -> str:
        return self.result["verdict"]


def sort_key(f: AuditedFinding) -> tuple:
    return (-SEV_RANK.get(f.result["severity"], 0), -float(f.result["confidence"]), f.file, f.line)


def write_reports(findings: list[AuditedFinding], meta: dict, out_dir: Path) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    findings = sorted(findings, key=sort_key)
    counts = {v: sum(1 for f in findings if f.verdict == v) for v in ("VULNERABLE", "NEEDS_REVIEW", "NOT_VULNERABLE")}
    meta = {**meta, "counts": counts, "candidates": len(findings)}
    jpath = out_dir / "findings.json"
    jpath.write_text(json.dumps({"meta": meta, "findings": [f.model_dump() for f in findings]}, indent=2,
                                ensure_ascii=False), encoding="utf-8")
    mpath = out_dir / "findings.md"
    mpath.write_text(render_markdown(findings, meta), encoding="utf-8")
    return {"json": jpath, "md": mpath}


def _cell(text: str | None) -> str:
    return (text or "—").replace("|", "\\|").replace("\n", " ")


def render_markdown(findings: list[AuditedFinding], meta: dict) -> str:
    shown = [f for f in sorted(findings, key=sort_key) if f.verdict in SHOWN]
    c = meta["counts"]
    out = [f"# llm_audit: {meta.get('repo', '')}", "",
           f"Modelo `{meta.get('model')}` · temperatura {meta.get('temperature')} · índice `{meta.get('backend')}` · "
           f"{meta['candidates']} candidatos → **{c['VULNERABLE']} VULNERABLE**, **{c['NEEDS_REVIEW']} NEEDS_REVIEW**, "
           f"{c['NOT_VULNERABLE']} NOT_VULNERABLE (no se muestran; están en `findings.json` con su justificación).", "",
           "Todo lo de abajo es candidato a revisión humana antes de cualquier reporte a los mantenedores.", ""]
    for note in meta.get("notes", []):
        out.append(f"> {note}")
    if meta.get("notes"):
        out.append("")
    if not shown:
        out.append("Sin findings para mostrar.")
        return "\n".join(out) + "\n"
    out += ["| # | Veredicto | Severidad | Confianza | Ubicación | Clase | CWE |", "|---|---|---|---|---|---|---|"]
    for i, f in enumerate(shown, 1):
        r = f.result
        out.append(f"| {i} | {r['verdict']} | {r['severity']} | {float(r['confidence']):.2f} | `{f.file}:{f.line}` | "
                   f"{_cell(r['class'])} | {_cell(r['cwe'])} |")
    out.append("")
    for i, f in enumerate(shown, 1):
        r = f.result
        poc = "`" + r["poc_input"].replace("`", "'") + "`" if r.get("poc_input") else "—"
        out += [f"## {i}. {r['verdict']} · {r['severity']} · `{f.file}:{f.line}` · {r['cwe']}", "",
                f"- **id**: `{f.id}` · reglas: {', '.join(f.rules) or '—'} · analizadores: {', '.join(f.analyzers)}"
                f" · fuente: {', '.join(f.source_kinds) or '—'}",
                f"- **ubicación según el modelo**: `{r['location']}`",
                f"- **fuente**: {_cell(r['source'])}", f"- **sumidero**: {_cell(r['sink'])}",
                f"- **flujo**: {_cell(r['data_flow'])}", f"- **escenario**: {_cell(r['attack_scenario'])}",
                f"- **PoC**: {poc}",
                f"- **fix**: {_cell(r['fix'])}", f"- **falta contexto**: {_cell(r.get('missing_context'))}"]
        if f.model_verdict:
            out.append(f"- **ajuste**: el modelo dijo {f.model_verdict}; " + "; ".join(n for n in f.notes if "->" in n))
        if not f.valid_output:
            out.append("- **el modelo no dio una respuesta válida**: " + "; ".join(f.notes))
        if f.context_notes:
            out.append("- **notas del contexto**: " + "; ".join(f.context_notes))
        out.append("")
    return "\n".join(out)
