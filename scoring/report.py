"""Reportes markdown: una corrida (`report`) y comparación entre corridas (`compare`)."""

from __future__ import annotations

from runner.records import CaseResult, RunRecord
from scoring.match import match_case
from scoring.metrics import Metrics, Rate, Row, run_metrics
from scoring.stats import mcnemar_exact

FP_REASONS = {
    "clean_case": "finding sobre un caso limpio (versión parcheada)",
    "wrong_cwe": "línea correcta, CWE de otra familia",
    "wrong_line": "CWE correcto, línea fuera de tolerancia",
    "duplicate": "duplicado de una falla ya encontrada",
    "wrong_file": "archivo que no existe en el caso",
    "unknown_cwe": "CWE ilegible",
    "spurious": "nada que ver con la falla esperada",
}
FN_REASONS = {
    "missed": "sin ningún finding relacionado",
    "right_cwe_wrong_line": "CWE correcto en el archivo, línea fuera de tolerancia",
    "wrong_cwe_at_location": "algo reportado en el lugar, con CWE de otra familia",
    "case_error": "el modelo no produjo salida válida (parse_error/call_error)",
}


def _pct(x: float) -> str:
    return f"{100 * x:.1f}%"


def _rate(r: Rate) -> str:
    return f"{_pct(r.value)} ({r.k}/{r.n})"


def _ci(r: Rate) -> str:
    return f"{_pct(r.ci_low)}–{_pct(r.ci_high)}"


def _dur(seconds: float) -> str:
    m, s = divmod(int(round(seconds)), 60)
    return f"{m}m {s:02d}s" if m else f"{s}s"


def _row_line(r: Row) -> str:
    return (f"| {r.key} | {r.expected} | {r.tp} | {r.fn} | {r.fp} | {r.fp_on_clean} | "
            f"{_pct(r.precision) if r.tp + r.fp else '—'} | {_pct(r.recall) if r.expected else '—'} | "
            f"{r.f1:.2f} |")


def _warnings(run: RunRecord, m: Metrics) -> list[str]:
    w: list[str] = []
    if m.parse.parse_error.k:
        w.append(f"{m.parse.parse_error.k} casos con parse_error ({_pct(m.parse.parse_error.value)}): "
                 "cuentan como FN y se excluyen del FPR de limpios.")
    if m.parse.call_error:
        w.append(f"{m.parse.call_error} casos con call_error (Ollama no respondió). No se cachean: "
                 "volvé a correr para reintentarlos. Mientras tanto, los números están incompletos.")
    if m.parse.context_saturated:
        w.append(f"{m.parse.context_saturated} casos llegaron a num_ctx={run.config.num_ctx}: Ollama pudo "
                 "haber truncado el código. Subí --num-ctx.")
    if m.parse.output_truncated:
        w.append(f"{m.parse.output_truncated} salidas se cortaron por num_predict={run.config.num_predict}.")
    if m.n_vulnerable < 30:
        w.append(f"Solo {m.n_vulnerable} casos vulnerables: mirá los intervalos de confianza antes de "
                 "sacar conclusiones; por CWE, los números son anecdóticos.")
    return w


def render_report(run: RunRecord, m: Metrics | None = None) -> str:
    m = m or run_metrics(run)
    c = run.config
    d = run.model.details or {}
    model_desc = ", ".join(x for x in (d.get("parameter_size"), d.get("quantization_level")) if x)
    out: list[str] = []
    out.append(f"# Reporte de evaluación: `{run.run_id}`\n")
    out.append("| | |\n|---|---|")
    out.append(f"| Modelo | `{run.model.name}` · digest `{(run.model.digest or '?')[:12]}` · {model_desc} · "
               f"Ollama {run.model.ollama_version or '?'} |")
    out.append(f"| Prompt | `{run.prompt.id}` · sha256 `{run.prompt.sha256[:12]}` |")
    out.append(f"| Corpus | `{run.corpus.path}` · {run.corpus.n_cases} casos ({run.corpus.n_vulnerable} vulnerables, "
               f"{run.corpus.n_clean} limpios) · hash `{run.corpus.hash[:12]}` |")
    out.append(f"| Config | temperature {c.temperature} · seed {c.seed} · num_ctx {c.num_ctx} · num_predict "
               f"{c.num_predict} · json_mode `{c.json_mode}` · parseo {'tolerante' if c.lenient_parse else 'estricto'} "
               f"· concurrencia {c.concurrency} · tolerancia ±{m.tolerance} líneas |")
    out.append(f"| Fecha | {run.created_at} · duración {_dur(run.wall_seconds)} |\n")

    warnings = _warnings(run, m)
    if warnings:
        out.append("> **Atención**")
        for w in warnings:
            out.append(f"> - {w}")
        out.append("")

    out.append("## Resumen\n")
    out.append("| Métrica | Valor | IC 95% (Wilson) |\n|---|---|---|")
    out.append(f"| Precision | {_rate(m.precision)} | {_ci(m.precision)} |")
    out.append(f"| Recall | {_rate(m.recall)} | {_ci(m.recall)} |")
    out.append(f"| F1 | {m.f1:.3f} | |")
    out.append(f"| Falsos positivos en casos limpios (≥1 finding) | {_rate(m.clean.fpr)} | {_ci(m.clean.fpr)} |")
    out.append(f"| Casos vulnerables detectados (≥1 TP) | {_rate(m.vulnerable_detected)} | {_ci(m.vulnerable_detected)} |")
    out.append(f"| Casos vulnerables marcados (≥1 finding, correcto o no) | {_rate(m.vulnerable_flagged)} | "
               f"{_ci(m.vulnerable_flagged)} |")
    out.append(f"| Recall a nivel archivo (CWE correcto, línea ignorada) | {_rate(m.file_level_recall)} | "
               f"{_ci(m.file_level_recall)} |")
    p = m.pairs
    n_ok = p.n_pairs - p.n_with_errors
    out.append(f"| Pares correctos estrictos (vulnerable con TP y parcheado sin findings) | "
               f"{_rate(Rate.of(p.pair_correct_strict, n_ok))} | {_ci(Rate.of(p.pair_correct_strict, n_ok))} |")
    out.append(f"| parse_error | {_rate(m.parse.parse_error)} | {_ci(m.parse.parse_error)} |")
    out.append(f"\nTP {m.tp} · FP {m.fp} · FN {m.fn}\n")

    out.append("## Por CWE\n")
    out.append("TP y FN van a la fila del CWE esperado; FP a la del CWE que predijo el modelo. "
               "Las filas suman exactamente los totales.\n")
    out.append("| CWE | Esperados | TP | FN | FP | FP en limpios | Precision | Recall | F1 |\n|---|---|---|---|---|---|---|---|---|")
    out.extend(_row_line(r) for r in m.by_cwe)
    out.append("\n## Por familia de CWE\n")
    out.append("| Familia | Esperados | TP | FN | FP | FP en limpios | Precision | Recall | F1 |\n|---|---|---|---|---|---|---|---|---|")
    out.extend(_row_line(r) for r in m.by_family)

    out.append("\n## Casos limpios\n")
    out.append(f"{m.clean.n_evaluated} evaluados ({m.clean.n_errors} excluidos por error), "
               f"{m.clean.n_flagged} con al menos un finding, {m.clean.fp_findings} findings falsos en total.\n")
    out.append("| CWE del par vulnerable | Limpios | Marcados | Tasa |\n|---|---|---|---|")
    for cwe, r in m.clean.by_pair_cwe.items():
        out.append(f"| {cwe} | {r.n} | {r.k} | {_pct(r.value)} |")

    out.append("\n## Pares vulnerable/parcheado\n")
    out.append(f"{p.n_pairs} pares ({p.n_with_errors} con algún error, excluidos).\n")
    out.append("| Resultado | Pares |\n|---|---|")
    out.append(f"| Correcto: vulnerable marcado, parcheado limpio | {p.pair_correct} |")
    out.append(f"| Correcto estricto: además la vulnerable tiene un TP | {p.pair_correct_strict} |")
    out.append(f"| Ambos marcados (no distingue el fix) | {p.both_flagged} |")
    out.append(f"| Ambos limpios (no ve la falla) | {p.both_clean} |")
    out.append(f"| Invertido | {p.reversed} |")

    out.append("\n## Diagnóstico\n")
    out.append("| Falsos positivos por motivo | Cantidad |\n|---|---|")
    for k, v in sorted(m.fp_reasons.items(), key=lambda x: -x[1]):
        out.append(f"| {FP_REASONS.get(k, k)} | {v} |")
    out.append("\n| Falsos negativos por motivo | Cantidad |\n|---|---|")
    for k, v in sorted(m.fn_reasons.items(), key=lambda x: -x[1]):
        out.append(f"| {FN_REASONS.get(k, k)} | {v} |")

    ps = m.parse
    out.append("\n## Formato de salida\n")
    out.append("| Estado | Casos |\n|---|---|")
    for k in ("ok", "ok_retry", "parse_error", "call_error"):
        out.append(f"| {k} | {ps.status.get(k, 0)} |")
    modes = ", ".join(f"{k}: {v}" for k, v in sorted(ps.parse_modes.items())) or "—"
    out.append(f"\nModo de parseo de las respuestas válidas: {modes}. Findings inválidos descartados: "
               f"{ps.invalid_findings}. Casos con alguna normalización: {ps.cases_with_normalizations}. "
               f"CWE inferido por nombre: {ps.cwe_from_alias}; ilegible: {ps.cwe_unparsed}. "
               f"Salidas cortadas por num_predict: {ps.output_truncated}. Contexto saturado: {ps.context_saturated}.\n")

    out.append("## Latencia y tokens\n")
    out.append("| Por caso | Media | p50 | p95 | Máx | Total |\n|---|---|---|---|---|---|")
    for label, dist, fmt in (
        ("Latencia servidor (s)", m.latency_ms, lambda x: f"{x / 1000:.1f}"),
        ("Latencia cliente (s)", m.wall_ms, lambda x: f"{x / 1000:.1f}"),
        ("Tokens de prompt", m.prompt_tokens, lambda x: f"{x:.0f}"),
        ("Tokens de salida", m.completion_tokens, lambda x: f"{x:.0f}"),
    ):
        out.append(f"| {label} | {fmt(dist.mean)} | {fmt(dist.p50)} | {fmt(dist.p95)} | {fmt(dist.max)} | {fmt(dist.total)} |")
    out.append(f"\nCargas de modelo detectadas: {m.model_loads}. La latencia de servidor suma los reintentos; "
               "la de cliente incluye la cola por concurrencia. Los tokens de prompt los reporta Ollama y pueden "
               "bajar si reutiliza la caché KV de un prefijo común.\n")

    out.append("## Casos\n")
    out.append("| Caso | Tipo | Estado | Findings | TP | FP | FN | Latencia (s) |\n|---|---|---|---|---|---|---|---|")
    for case in run.cases:
        s = match_case(case, tolerance=m.tolerance)
        kind = ", ".join(case.meta.get("cwe") or []) or "limpio"
        lat = sum(a.total_duration_ms for a in case.attempts) / 1000
        out.append(f"| `{case.case_id}` | {kind} | {case.status} | {len(case.findings)} | {s.tp} | {s.fp} | {s.fn} | {lat:.1f} |")
    return "\n".join(out) + "\n"


# --------------------------------------------------------------------------- compare

def case_correct(case: CaseResult, tolerance: int) -> bool:
    """Acierto por caso: vulnerable = ≥1 TP; limpio = sin findings. Un error nunca acierta."""
    if case.status in ("parse_error", "call_error"):
        return False
    s = match_case(case, tolerance=tolerance)
    return s.tp > 0 if not case.is_clean else not s.preds


def pair_correct_map(run: RunRecord, tolerance: int) -> dict[str, bool]:
    """Acierto por par: la vulnerable con >=1 TP y la parcheada sin ningun finding.

    Es la unidad que corresponde al uso de pre-commit, donde la herramienta ve un cambio
    entero y nunca media mitad. Un par al que le falta una mitad, o que tuvo un error en
    cualquiera de las dos, se excluye -- el mismo criterio que `compute_metrics`. El porque
    de medir el par aparte del caso esta en docs/decisiones.md, D-030.
    """
    mitades: dict[str, dict[str, CaseResult]] = {}
    for c in run.cases:
        if c.pair_id and c.role:
            mitades.setdefault(c.pair_id, {})[c.role] = c
    out: dict[str, bool] = {}
    for pid, m in mitades.items():
        vuln, parcheado = m.get("vulnerable"), m.get("parcheado")
        if vuln is None or parcheado is None:
            continue
        malos = ("parse_error", "call_error")
        if vuln.status in malos or parcheado.status in malos:
            continue
        out[pid] = (match_case(vuln, tolerance=tolerance).tp > 0
                    and not match_case(parcheado, tolerance=tolerance).preds)
    return out


def _label(run: RunRecord) -> str:
    return f"{run.model.name} · {run.prompt.id} · {run.config.json_mode}"


def render_compare(runs: list[RunRecord]) -> str:
    if len(runs) < 2:
        raise ValueError("compare necesita al menos dos corridas")
    base = runs[0]
    # Solo se comparan casos presentes en todas las corridas con el mismo contenido.
    common = set.intersection(*[{(c.case_id, c.case_hash) for c in r.cases} for r in runs])
    notes: list[str] = []
    if any(r.corpus.hash != base.corpus.hash for r in runs[1:]):
        notes.append(f"Los corpus no son idénticos: se comparan solo los {len(common)} casos presentes, con el "
                     "mismo contenido, en todas las corridas.")
    subsets = []
    for r in runs:
        sub = r.model_copy(update={"cases": [c for c in r.cases if (c.case_id, c.case_hash) in common]})
        subsets.append(sub)
    metrics = [run_metrics(r) for r in subsets]
    tol = base.config.line_tolerance
    names = [chr(ord("A") + i) for i in range(len(runs))]

    out = ["# Comparación de corridas\n"]
    out.append("| | " + " | ".join(names) + " |\n|---|" + "---|" * len(runs))
    out.append("| Corrida | " + " | ".join(f"`{r.run_id}`" for r in runs) + " |")
    out.append("| Modelo | " + " | ".join(f"`{r.model.name}` (`{(r.model.digest or '?')[:12]}`)" for r in runs) + " |")
    out.append("| Prompt | " + " | ".join(f"`{r.prompt.id}` (`{r.prompt.sha256[:12]}`)" for r in runs) + " |")
    out.append("| json_mode / parseo | " + " | ".join(
        f"{r.config.json_mode} / {'tolerante' if r.config.lenient_parse else 'estricto'}" for r in runs) + " |")
    out.append("| num_ctx / seed | " + " | ".join(f"{r.config.num_ctx} / {r.config.seed}" for r in runs) + " |")
    out.append(f"| Casos comparados | {len(common)} |" + " |" * (len(runs) - 1) + "\n")
    for n in notes:
        out.append(f"> {n}\n")

    def metric_row(label: str, vals: list[str]) -> str:
        return f"| {label} | " + " | ".join(vals) + " |"

    out.append("## Global\n")
    out.append("| Métrica | " + " | ".join(names) + " |\n|---|" + "---|" * len(runs))
    out.append(metric_row("Precision", [_rate(m.precision) for m in metrics]))
    out.append(metric_row("Recall", [_rate(m.recall) for m in metrics]))
    out.append(metric_row("F1", [f"{m.f1:.3f}" for m in metrics]))
    out.append(metric_row("FP en limpios", [_rate(m.clean.fpr) for m in metrics]))
    out.append(metric_row("Vulnerables detectados", [_rate(m.vulnerable_detected) for m in metrics]))
    out.append(metric_row("Pares correctos estrictos",
                          [f"{m.pairs.pair_correct_strict}/{m.pairs.n_pairs - m.pairs.n_with_errors}" for m in metrics]))
    out.append(metric_row("parse_error", [_rate(m.parse.parse_error) for m in metrics]))
    out.append(metric_row("call_error", [str(m.parse.call_error) for m in metrics]))
    out.append(metric_row("Latencia p50 (s)", [f"{m.latency_ms.p50 / 1000:.1f}" for m in metrics]))
    out.append(metric_row("Tokens salida (media)", [f"{m.completion_tokens.mean:.0f}" for m in metrics]))

    out.append("\n## Significancia (casos pareados)\n")
    out.append("Acierto por caso: vulnerable con ≥1 TP; limpio sin findings; un error nunca es acierto. "
               "Test exacto de McNemar sobre los casos discordantes, cada corrida contra A.\n")
    out.append("| Contra A | A acierta, X falla | A falla, X acierta | p-valor | Lectura |\n|---|---|---|---|---|")
    ids = sorted(cid for cid, _ in common)
    correct = []
    for r in subsets:
        by = {c.case_id: c for c in r.cases}
        correct.append({cid: case_correct(by[cid], tol) for cid in ids})
    for i in range(1, len(runs)):
        b = sum(1 for cid in ids if correct[0][cid] and not correct[i][cid])
        cc = sum(1 for cid in ids if not correct[0][cid] and correct[i][cid])
        pval = mcnemar_exact(b, cc)
        reading = "diferencia significativa (p<0.05)" if pval < 0.05 else "no se distingue del ruido"
        out.append(f"| {names[i]} | {b} | {cc} | {pval:.3f} | {reading} |")

    pares = [pair_correct_map(r, tol) for r in subsets]
    comunes = sorted(set.intersection(*[set(p) for p in pares])) if all(pares) else []
    if comunes:
        out.append("\n## Significancia (pares completos)\n")
        out.append("Acierto por par: la mitad vulnerable con >=1 TP **y** la parcheada muda. Es la unidad del "
                   "uso de pre-commit, donde se ve un cambio entero (D-030). Un par con un error queda afuera.\n")
        out.append("| | " + " | ".join(names) + " |\n|---|" + "---|" * len(runs))
        out.append(f"| Pares que acierta | " + " | ".join(
            f"{sum(p[k] for k in comunes)}/{len(comunes)}" for p in pares) + " |")
        out.append("\n| Contra A | A acierta, X falla | A falla, X acierta | p-valor | Lectura |"
                   "\n|---|---|---|---|---|")
        for i in range(1, len(runs)):
            b = sum(1 for k in comunes if pares[0][k] and not pares[i][k])
            cc = sum(1 for k in comunes if not pares[0][k] and pares[i][k])
            pval = mcnemar_exact(b, cc)
            piso = mcnemar_exact(0, b + cc) if (b + cc) else 1.0
            if b + cc == 0:
                reading = "identicos: ningun par cambia de resultado"
            elif pval < 0.05:
                reading = "diferencia significativa (p<0.05)"
            elif piso >= 0.05:
                reading = (f"no alcanza, y con {b + cc} discordantes no podria: el p minimo "
                           f"posible es {piso:.4f}")
            else:
                reading = "no se distingue del ruido"
            out.append(f"| {names[i]} | {b} | {cc} | {pval:.4f} | {reading} |")

    out.append("\n## Por CWE (esperado)\n")
    keys = sorted({r.key for m in metrics for r in m.by_cwe if r.expected},
                  key=lambda k: -max((r.expected for m in metrics for r in m.by_cwe if r.key == k), default=0))
    out.append("| CWE | Esperados | " + " | ".join(f"Recall {n}" for n in names) + " | "
               + " | ".join(f"FP {n}" for n in names) + " |\n|---|---|" + "---|" * (2 * len(runs)))
    for k in keys:
        rows = [next((r for r in m.by_cwe if r.key == k), Row(key=k)) for m in metrics]
        out.append(f"| {k} | {rows[0].expected} | " + " | ".join(_pct(r.recall) for r in rows) + " | "
                   + " | ".join(str(r.fp) for r in rows) + " |")

    out.append("\n## Casos que cambian respecto de A\n")
    changed = [cid for cid in ids if any(correct[i][cid] != correct[0][cid] for i in range(1, len(runs)))]
    if not changed:
        out.append("Ninguno.")
    else:
        out.append("| Caso | " + " | ".join(names) + " |\n|---|" + "---|" * len(runs))
        for cid in changed:
            out.append(f"| `{cid}` | " + " | ".join("✓" if correct[i][cid] else "✗" for i in range(len(runs))) + " |")
    return "\n".join(out) + "\n"
