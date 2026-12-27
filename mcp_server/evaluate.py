"""Paso 5: benchmark del MCP. Llama la tool **por MCP de verdad** y mide sobre el set dev.

"Por MCP de verdad" significa levantar `python -m mcp_server serve` como subproceso y hablarle
por stdin/stdout con el cliente del SDK, igual que hace Claude Code. Medir llamando a
`engine.review()` directo sería más rápido y más cómodo, y mediría otra cosa: no probaría el
esquema de la tool, ni la serialización, ni el ida y vuelta del protocolo. Si el contrato se
rompe, acá se ve.

Escribe corridas en el formato de la fase 1, así `cli.py report` y `cli.py compare` —McNemar e
intervalos de Wilson incluidos— sirven tal cual:

    mcp_rules                la respuesta rápida (~200 ms): todo `uncertain`
    mcp_<prompt>_shown       tras el triaje: explotables + inciertos (lo que se le muestra al agente)
    mcp_<prompt>_exploit     tras el triaje: solo lo confirmado explotable

Las tres salen de **una sola pasada** por el corpus: `review_diff` da la primera y
`review_status` las otras dos. Y escribe `mcp_bench.md` con las latencias, que el reporte de la
fase 1 no tiene por qué conocer.

El diff de cada caso es el **diff sintético** de la fase 3 (`agent.whole.synthetic_diff`): cada
archivo cuenta como nuevo y cada línea como agregada. Hay que decir qué mide eso y qué no: mide
"revisar este archivo entero como si lo acabaras de escribir", que es el modo `--all` del agente,
no un diff chico de pre-commit. Es la única forma de que los números sean comparables con las
corridas que ya existen (`semgrep_raw`, `llm_audit_candidates`, los modelos solos), que también
reciben el archivo completo. Un benchmark con diffs de par (corregido → vulnerable) mediría el
caso de uso real del MCP, y es trabajo aparte porque no es comparable con nada de lo que hay.

**Holdouts:** este módulo no los toca ni los nombra. Solo sets dev.
"""

from __future__ import annotations

import os
import statistics
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

import anyio

from agent.whole import synthetic_diff
from mcp_server import TOOL_VERSION
from mcp_server.contract import ReviewResponse
from mcp_server.engine import RULE_SETS, SUPPORTED_EXTS
from runner.corpus import Case, load_corpus, refuse_frozen  # la reja de congelados vive en la fase 1
from runner.records import Attempt, CaseResult, ModelRecord, PromptRecord
from runner.results import write_run
from runner.schema import Finding
from triage.evaluate import _case_result, _record  # el formato de corrida de la fase 1, sin duplicarlo
from triage.semgrep import rules_hash

ROOT = Path(__file__).resolve().parent.parent

@dataclass
class BenchConfig:
    model: str = "qwen2.5-coder:7b"
    depth: str = "triage"          # "rules" mide solo la respuesta rápida, sin modelo
    scope: str = "functions"
    timeout_ms: int = 600_000      # el benchmark no tiene apuro: mide calidad, no latencia de respuesta
    wait_ms: int = 900_000
    limit: int | None = None
    prompt: str = "triage_v2"
    rule_set: str = "all"          # classic | llm | all (engine.RULE_SETS)


@dataclass
class CaseTiming:
    case_id: str
    fast_ms: float
    confirmed_ms: float = 0.0
    rules_findings: int = 0
    shown: int = 0
    exploitable: int = 0
    error: str = ""
    # Parches: cuántos hallazgos recibieron plantilla, cuántos aplican y cuántos sacan el
    # hallazgo al volver a correr la regla. Son tres cosas distintas y se cuentan por separado.
    con_parche: int = 0
    aplican: int = 0
    arreglan: int = 0


@dataclass
class Bench:
    rules: list[CaseResult] = field(default_factory=list)
    shown: list[CaseResult] = field(default_factory=list)
    exploit: list[CaseResult] = field(default_factory=list)
    timings: list[CaseTiming] = field(default_factory=list)
    model_digest: str = ""
    prompt_sha256: str = ""
    skipped_langs: dict[str, int] = field(default_factory=dict)


def _finding(f: dict) -> Finding:
    """ReviewFinding (como viene por el protocolo) -> Finding del harness.

    El `reasoning` se arma con el veredicto adelante, para que al leer el CSV de findings se vea
    de una qué dijo el triaje y no haya que cruzar dos archivos.
    """
    sev = f["severity"] if f["severity"] in ("low", "medium", "high") else "medium"
    razon = f"[{f['verdict']}] {f['title']}. {f['explanation']}"
    return Finding(file=f["file"], line=max(1, int(f["line"])), cwe=f["cwe"], severity=sev,
                   reasoning=razon[:2000], confidence=float(f["confidence"]))


def _attempt(ms: float, n: int) -> list[Attempt]:
    """Una corrida del harness espera "intentos" con su tiempo. Acá el intento es la llamada MCP."""
    return [Attempt(raw_output=f"{n} hallazgo(s) por MCP", wall_ms=round(ms, 1),
                    total_duration_ms=round(ms, 1), parse_ok=True, parse_mode="strict")]


def _case_files(case: Case) -> list[str]:
    return sorted(case.files)


async def _run_cases(cases: list[Case], cfg: BenchConfig, log) -> Bench:
    from mcp.client.client import Client
    from mcp.client.stdio import StdioServerParameters

    out = Bench()
    params = StdioServerParameters(
        command=str(ROOT / ".venv" / "bin" / "python"), args=["-m", "mcp_server", "serve"],
        cwd=str(ROOT),
        env={**os.environ, "PYTHONPATH": str(ROOT), "PYTHONUNBUFFERED": "1",
             "SECREVIEW_MCP_PROVIDER": "local", "SECREVIEW_MCP_MODEL": cfg.model,
             "SECREVIEW_MCP_RULE_SET": cfg.rule_set})

    async with Client(params) as client:
        log(f"servidor MCP arriba: {client.server_info.name} {client.server_info.version}")
        for i, case in enumerate(cases, 1):
            repo = Path(case.path or "") / "code"
            files = _case_files(case)
            for f in files:
                ext = Path(f).suffix.lower()
                if ext not in SUPPORTED_EXTS:
                    out.skipped_langs[ext or "(sin extensión)"] = out.skipped_langs.get(ext or "(sin extensión)", 0) + 1
            diff = synthetic_diff(repo, files)
            ctx = {"repo": str(repo), "depth": cfg.depth, "scope": cfg.scope,
                   "timeout_ms": cfg.timeout_ms}

            t0 = time.monotonic()
            r = await client.call_tool("review_diff", {"diff": diff, "context": ctx})
            fast_ms = (time.monotonic() - t0) * 1000
            if r.is_error:
                motivo = (getattr(r.content[0], "text", "") if r.content else "")[:200]
                for b in (out.rules, out.shown, out.exploit):
                    b.append(_case_result(case, [], [], "call_error"))
                out.timings.append(CaseTiming(case.id, fast_ms, error=motivo))
                log(f"[{i}/{len(cases)}] {case.id}: ERROR {motivo}")
                continue

            rapida = r.structured_content
            rules_f = [_finding(f) for f in rapida["findings"]]
            out.rules.append(_case_result(case, rules_f, _attempt(fast_ms, len(rules_f))))
            fixes = [f.get("fix") or {} for f in rapida["findings"]]
            t = CaseTiming(
                case.id, fast_ms, rules_findings=len(rules_f),
                con_parche=sum(1 for x in fixes if x.get("patch")),
                aplican=sum(1 for x in fixes if x.get("applies_clean") is True),
                arreglan=sum(1 for x in fixes if x.get("removes_finding") is True))

            if cfg.depth == "rules":
                out.shown.append(_case_result(case, rules_f, _attempt(fast_ms, len(rules_f))))
                out.exploit.append(_case_result(case, [], _attempt(fast_ms, 0)))
            else:
                t1 = time.monotonic()
                st = (await client.call_tool("review_status",
                                             {"review_id": rapida["review_id"],
                                              "wait_ms": cfg.wait_ms})).structured_content
                t.confirmed_ms = (time.monotonic() - t1) * 1000
                rev: dict = st.get("review") or rapida
                out.model_digest = out.model_digest or (rev.get("meta", {}).get("model_digest") or "")
                out.prompt_sha256 = out.prompt_sha256 or (rev.get("meta", {}).get("prompt_sha256") or "")
                mostrados = [_finding(f) for f in rev["findings"]]
                explotables = [_finding(f) for f in rev["findings"] if f["verdict"] == "exploitable"]
                att = _attempt(t.confirmed_ms, len(mostrados))
                out.shown.append(_case_result(case, mostrados, att))
                out.exploit.append(_case_result(case, explotables, att))
                t.shown, t.exploitable = len(mostrados), len(explotables)
                if st.get("state") == "error":
                    t.error = st.get("note", "")[:200]

            out.timings.append(t)
            log(f"[{i}/{len(cases)}] {case.id}: {t.rules_findings} de regla "
                f"({t.fast_ms:.0f} ms) → {t.shown} mostrados, {t.exploitable} explotables "
                f"({t.confirmed_ms / 1000:.1f} s)" + (f"  [{t.error}]" if t.error else ""))
    return out


def _p(valores: list[float], q: float) -> float:
    if not valores:
        return 0.0
    orden = sorted(valores)
    return orden[min(len(orden) - 1, int(q * len(orden)))]


def latency_markdown(out: Bench, cfg: BenchConfig, corpus: Path) -> str:
    rapidas = [t.fast_ms for t in out.timings if not t.error]
    confirmadas = [t.confirmed_ms for t in out.timings if not t.error and t.confirmed_ms > 0]
    lineas = [
        f"# Latencia del MCP sobre `{corpus}`",
        "",
        f"{len(out.timings)} casos · modelo `{cfg.model}` · profundidad `{cfg.depth}` · "
        f"{datetime.now().isoformat(timespec='seconds')}",
        "",
        "| | p50 | p95 | peor | n |",
        "|---|---|---|---|---|",
    ]
    for nombre, vals in (("respuesta rápida (`review_diff`)", rapidas),
                         ("espera del confirmado (`review_status`)", confirmadas)):
        if vals:
            lineas.append(f"| {nombre} | {_p(vals, 0.5):.0f} ms | {_p(vals, 0.95):.0f} ms | "
                          f"{max(vals):.0f} ms | {len(vals)} |")
    hallazgos = sum(t.rules_findings for t in out.timings)
    con_parche = sum(t.con_parche for t in out.timings)
    if hallazgos:
        def frac(k):
            return f"{k} ({k / hallazgos * 100:.0f} % de los hallazgos)"
        lineas += [
            "",
            "## Parches sugeridos",
            "",
            "| | Cantidad |",
            "|---|---|",
            f"| hallazgos | {hallazgos} |",
            f"| con parche de plantilla | {frac(con_parche)} |",
            f"| que aplican con `git apply --check` | {frac(sum(t.aplican for t in out.timings))} |",
            f"| que **sacan el hallazgo** al reverificar | {frac(sum(t.arreglan for t in out.timings))} |",
            "",
            "Los que no reciben parche no quedan sin respuesta: llevan la indicación de qué "
            "sanitizador corresponde a ese sumidero, que sale de los especialistas de la fase 3. "
            "Solo se emite parche donde la reescritura es mecánica (D-029).",
        ]
    errores = [t for t in out.timings if t.error]
    lineas += ["", f"Casos con error: {len(errores)}"]
    for t in errores[:10]:
        lineas.append(f"- `{t.case_id}`: {t.error}")
    if out.skipped_langs:
        detalle = ", ".join(f"{n}× {ext}" for ext, n in sorted(out.skipped_langs.items()))
        lineas += ["", f"Archivos sin reglas que los cubran (no se revisaron): {detalle}"]
    return "\n".join(lineas) + "\n"


def evaluate(corpus: Path, out_dir: Path, cfg: BenchConfig | None = None, *, log=print,
             permitir_congelado: bool = False) -> list[Path]:
    """`permitir_congelado=True` es la única puerta para medir un set congelado, y la usa un
    solo llamador: el corredor del holdout, que verifica los hashes, exige
    `--i-know-this-is-final` y deja la corrida registrada en el `.lock` antes de empezar. La
    CLI nunca lo pasa, así que `python -m mcp_server bench` sigue negándose."""
    cfg = cfg or BenchConfig()
    if not permitir_congelado:
        refuse_frozen(corpus)
    cases = load_corpus(corpus)
    if cfg.limit:
        cases = cases[: cfg.limit]
    log(f"{len(cases)} casos en {corpus}")
    t0 = time.monotonic()
    out: Bench = anyio.run(_run_cases, cases, cfg, log)
    secs = time.monotonic() - t0

    dirs = RULE_SETS[cfg.rule_set]
    sha = rules_hash(dirs)
    rules_model = ModelRecord(name=f"mcp_rules_{cfg.rule_set}", digest=f"semgrep-{sha[:12]}",
                              details={"tool_version": TOOL_VERSION, "depth": "rules",
                                       "rule_set": cfg.rule_set,
                                       "rule_dirs": [str(d) for d in dirs]})
    rules_prompt = PromptRecord(id=f"semgrep_{cfg.rule_set}",
                                path=", ".join(str(d) for d in dirs), sha256=sha)
    triage_model = ModelRecord(name=f"mcp+{cfg.model}", digest=out.model_digest or None,
                               details={"tool_version": TOOL_VERSION, "depth": cfg.depth,
                                        "via": "mcp stdio"})
    triage_prompt = PromptRecord(id=cfg.prompt, path=f"triage/prompts/{cfg.prompt}",
                                 sha256=out.prompt_sha256 or rules_hash())

    out_dir.mkdir(parents=True, exist_ok=True)
    escritas = []
    sufijo = f"_{cfg.rule_set}"
    variantes = [(f"mcp_rules{sufijo}", out.rules, rules_model, rules_prompt)]
    if cfg.depth != "rules":
        variantes += [(f"mcp{sufijo}_{cfg.prompt}_shown", out.shown, triage_model, triage_prompt),
                      (f"mcp{sufijo}_{cfg.prompt}_exploit", out.exploit, triage_model, triage_prompt)]
    for run_id, results, model, prompt in variantes:
        rec = _record(run_id, cases, results, str(corpus), model, prompt, secs)
        escritas.append(write_run(rec, out_dir)["json"])

    md = out_dir / "mcp_bench.md"
    md.write_text(latency_markdown(out, cfg, corpus), encoding="utf-8")
    escritas.append(md)
    log(f"\n{len(escritas)} archivos en {out_dir} ({secs / 60:.1f} min)")
    return escritas
