"""Escritura de resultados de una corrida: JSON completo, dos CSV y el reporte markdown."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from runner.records import RunRecord
from scoring.match import match_case
from scoring.metrics import run_metrics
from scoring.report import render_report


def write_run(run: RunRecord, out_dir: Path) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = out_dir / run.run_id  # ojo: run_id puede tener puntos ("qwen2.5-..."), no usar with_suffix
    metrics = run_metrics(run)

    paths = {
        "json": Path(f"{stem}.json"),
        "cases_csv": Path(f"{stem}.cases.csv"),
        "findings_csv": Path(f"{stem}.findings.csv"),
        "report": Path(f"{stem}.md"),
    }
    data = json.loads(run.model_dump_json())
    data["metrics"] = json.loads(metrics.model_dump_json())  # informativo: `report` las recalcula
    paths["json"].write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")

    tol = run.config.line_tolerance
    with paths["cases_csv"].open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["case_id", "rol", "cwe", "cwe_del_par", "lenguaje", "fuente", "status", "parse_mode", "retried",
                    "n_findings", "tp", "fp", "fn", "invalid_findings", "latency_ms", "wall_ms", "prompt_tokens",
                    "completion_tokens", "cached", "output_truncated", "context_saturated", "error"])
        for c in run.cases:
            s = match_case(c, tolerance=tol)
            w.writerow([
                c.case_id, c.meta.get("rol", ""), ";".join(c.meta.get("cwe") or []),
                ";".join(c.meta.get("cwe_del_par") or []), c.meta.get("lenguaje", ""), c.meta.get("fuente", ""),
                c.status, c.parse_mode or "", len(c.attempts) > 1, len(c.findings), s.tp, s.fp, s.fn,
                len(c.invalid_findings), round(sum(a.total_duration_ms for a in c.attempts)),
                round(sum(a.wall_ms for a in c.attempts)), sum(a.prompt_tokens for a in c.attempts),
                sum(a.completion_tokens for a in c.attempts), c.cached, c.output_truncated, c.context_saturated,
                c.error or "",
            ])

    with paths["findings_csv"].open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["case_id", "file", "line", "cwe_emitido", "cwe_normalizado", "cwe_metodo", "severity",
                    "confidence", "resultado", "motivo_fp", "linea_esperada", "distancia", "reasoning"])
        for c in run.cases:
            s = match_case(c, tolerance=tol)
            for p in s.preds:
                gt = s.gts[p.gt_index].expected if p.gt_index is not None else None
                w.writerow([
                    c.case_id, p.finding.file, p.finding.line, p.finding.cwe, p.cwe or "", p.cwe_method,
                    p.finding.severity, p.finding.confidence, "TP" if p.tp else "FP", p.fp_reason or "",
                    gt.line if gt else "", p.line_distance if p.line_distance is not None else "",
                    p.finding.reasoning,
                ])

    paths["report"].write_text(render_report(run, metrics), encoding="utf-8")
    return paths
