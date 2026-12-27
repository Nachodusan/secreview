"""Salidas: reporte markdown por PR, comentario corto listo para pegar y JSON."""

from __future__ import annotations

import json
import re
from pathlib import Path

from triage.models import TriagedFinding, TriageRun

SEV_LABEL = {"high": "alta", "medium": "media", "low": "baja"}
_LOC_RE = re.compile(r"(?<![\w/.-])([\w./-]+\.(?:py|js|ts|tsx|jsx|java|c|cpp|h)):(\d+)")


def plural(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


def link(file: str, line: int, base: str) -> str:
    target = f"{base.rstrip('/')}/{file}#L{line}" if base else f"{file}#L{line}"
    return f"[{file}:{line}]({target})"


def linkify(text: str, base: str) -> str:
    return _LOC_RE.sub(lambda m: link(m.group(1), int(m.group(2)), base), text)


def _finding_block(i: int, f: TriagedFinding, base: str) -> list[str]:
    fn = f" (`{f.function}`)" if f.function and f.function != "<module>" else ""
    out = [f"### {i}. {f.cwe} · {SEV_LABEL.get(f.severity, f.severity)} · {link(f.file, f.line, base)}{fn}", ""]
    out.append(f"- Reportado por: {', '.join(f.analyzers)} · confianza {f.confidence:.2f} · prioridad "
               f"{f.priority:.2f} · id `{f.id}`")
    if f.triage:
        t = f.triage
        out.append(f"- Triaje: **{t.verdict}**. {linkify(t.justification, base)}")
        out.append(f"  - fuente controlable: {t.source_controllable} · sanitizador correcto para el sumidero: "
                   f"{t.sanitizer_matches_sink} · alcanzable: {t.reachable}")
    best = max(f.origins, key=lambda o: (o.analyzer == "agent", o.confidence))
    out.append(f"- Cadena ({best.analyzer}): {linkify(best.reasoning, base)}")
    if len(f.origins) > 1:
        out.append("")
        out.append("<details><summary>Razonamiento de cada analizador</summary>")
        out.append("")
        for o in f.origins:
            rule = f" `{o.rule_id.split('.')[-1]}`" if o.rule_id else ""
            out.append(f"- **{o.analyzer}**{rule} en {link(o.file, o.line, base)}, {o.cwe}, confianza "
                       f"{o.confidence:.2f}: {linkify(o.reasoning, base)}")
        out.append("")
        out.append("</details>")
    out.append("")
    return out


def render_markdown(run: TriageRun, *, title: str = "Revisión de seguridad", link_base: str = "",
                    repo_hint: str = "<repo>") -> str:
    m = run.metrics
    shown = [f for f in run.findings if f.status == "mostrado"]
    unsure = [f for f in run.findings if f.status == "incierto"]
    hidden = [f for f in run.findings if f.status not in ("mostrado", "incierto")]
    out = [f"# {title}", ""]
    out.append(f"**{plural(m.explotable, 'explotable', 'explotables')}** y "
               f"**{plural(m.incierto, 'incierto', 'inciertos')}** para revisar, de "
               f"{plural(m.after_dedupe, 'candidato deduplicado', 'candidatos deduplicados')} "
               f"({plural(m.input_findings, 'finding', 'findings')} de entrada). "
               f"{plural(m.descartado, 'descartado', 'descartados')} por el triaje, "
               f"{plural(m.suppressed, 'suprimido', 'suprimidos')}, {m.out_of_pr} fuera del PR.")
    out.append("")
    out.append("| Severidad | Explotables | Inciertos |\n|---|---|---|")
    for sev in ("high", "medium", "low"):
        e = sum(1 for f in shown if f.severity == sev)
        u = sum(1 for f in unsure if f.severity == sev)
        out.append(f"| {SEV_LABEL[sev]} | {e} | {u} |")
    model = run.meta.get("model") or {}
    out.append("")
    out.append(f"Triaje con `{model.get('name', 'sin LLM')}` (digest `{str(model.get('digest', '-'))[:12]}`), prompt "
               f"`{run.meta['prompt']['id']}` (`{run.meta['prompt']['sha256'][:12]}`), temperatura 0. Analizadores: "
               + ", ".join(f"{k} ({v})" for k, v in sorted(m.by_analyzer_input.items())) + ".")
    out.append("")
    if shown:
        out.append("## Explotables")
        out.append("")
        for i, f in enumerate(shown, 1):
            out.extend(_finding_block(i, f, link_base))
    if unsure:
        out.append("## Inciertos: el triaje no pudo decidir, revisar a mano")
        out.append("")
        for i, f in enumerate(unsure, len(shown) + 1):
            out.extend(_finding_block(i, f, link_base))
    if not shown and not unsure:
        out.append("No quedó nada para revisar.")
        out.append("")
    out.append("## Lo que no se muestra (auditable)")
    out.append("")
    out.append(f"<details><summary>{plural(len(hidden), 'finding descartado, suprimido o fuera del PR', 'findings descartados, suprimidos o fuera del PR')}</summary>")
    out.append("")
    out.append("| id | Ubicación | CWE | Analizadores | Estado | Motivo |\n|---|---|---|---|---|---|")
    for f in hidden:
        motive = f.motive.replace("|", "\\|").replace("\n", " ")
        out.append(f"| `{f.id}` | {link(f.file, f.line, link_base)} | {f.cwe} | {', '.join(f.analyzers)} | "
                   f"{f.status} | {motive} |")
    out.append("")
    out.append("</details>")
    out.append("")
    out.append("## Métricas de la corrida")
    out.append("")
    out.append("| | |\n|---|---|")
    rows = [("Findings de entrada", m.input_findings), ("Después de deduplicar", m.after_dedupe),
            ("Fuera del PR", m.out_of_pr), ("Suprimidos (.secreview-ignore)", m.suppressed),
            ("Triados por el modelo", m.triaged), ("Explotables", m.explotable), ("Inciertos", m.incierto),
            ("Descartados por el triaje", m.descartado), ("Reducción de ruido", f"{100 * m.noise_reduction:.0f}%"),
            ("Llamadas al modelo", m.llm_calls), ("Respuestas inválidas del modelo", m.invalid_llm_outputs),
            ("Latencia total", f"{m.seconds:.1f} s")]
    out.extend(f"| {k} | {v} |" for k, v in rows)
    out.append("")
    out.append("La reducción de ruido es la fracción de candidatos deduplicados dentro del PR que no quedan como explotables.")
    out.append(f"Para marcar un falso positivo: `python -m triage ignore --repo {repo_hint} --id <id> --reason \"...\"`. "
               "El id es un hash semántico, así que sobrevive a cambios de número de línea.")
    return "\n".join(out) + "\n"


def render_pr_comment(run: TriageRun, *, link_base: str = "", report_url: str = "") -> str:
    shown = [f for f in run.findings if f.status == "mostrado"]
    m = run.metrics
    if not shown:
        head = "**secreview**: sin vulnerabilidades explotables en este PR."
    else:
        head = f"**secreview**: {len(shown)} posible{'s' if len(shown) != 1 else ''} vulnerabilidad" \
               f"{'es' if len(shown) != 1 else ''} explotable{'s' if len(shown) != 1 else ''} en este PR."
    out = [head, ""]
    for f in shown:
        just = (f.triage.justification if f.triage else "").strip()
        just = (just[:220] + "…") if len(just) > 220 else just
        out.append(f"- **[{SEV_LABEL.get(f.severity, f.severity)}] {f.cwe}** {link(f.file, f.line, link_base)}: {just}")
    extra = []
    if m.incierto:
        extra.append(f"{m.incierto} incierto{'s' if m.incierto != 1 else ''}")
    if m.descartado:
        extra.append(f"{m.descartado} descartado{'s' if m.descartado != 1 else ''} por triaje")
    if m.suppressed:
        extra.append(f"{m.suppressed} suprimido{'s' if m.suppressed != 1 else ''}")
    tail = "Análisis local: el código no salió de la máquina."
    if extra:
        tail = f"{', '.join(extra).capitalize()}: ver el reporte completo{f' ({report_url})' if report_url else ''}. " + tail
    out += ["", f"<sub>{tail}</sub>"]
    return "\n".join(out) + "\n"


def write_outputs(run: TriageRun, out_dir: Path, *, title: str, link_base: str = "", repo_hint: str = "<repo>") -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = {"json": out_dir / "triage.json", "report": out_dir / "report.md", "comment": out_dir / "pr_comment.md"}
    data = json.loads(run.model_dump_json())
    data["metrics"]["noise_reduction"] = round(run.metrics.noise_reduction, 4)
    paths["json"].write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    paths["report"].write_text(render_markdown(run, title=title, link_base=link_base, repo_hint=repo_hint), encoding="utf-8")
    paths["comment"].write_text(render_pr_comment(run, link_base=link_base), encoding="utf-8")
    return paths
