"""Benchmark del tier del agente (fase 3) sobre un corpus de pares.

Es la medición que faltaba. El tier de reglas y el de triaje tienen números sobre
`real_llm/cases/dev` (53 pares reales); el agente tenía cinco PRs de pyload y un fixture, o
sea anécdotas. Acá corre sobre el mismo corpus, con la misma entrada y el mismo formato de
corrida, así que `cli.py compare` puede cruzarlo contra los otros tiers con McNemar.

    .venv/bin/python -m agent bench --corpus corpus/real_llm/cases/dev --out results/agent/real_llm_dev

**La entrada de cada caso es el diff sintético** (`agent.whole.synthetic_diff`): cada archivo
nuevo, cada línea agregada. Es el modo `--all` del agente y es exactamente lo que recibieron
las corridas que ya existen (`semgrep_raw`, `llm_audit`, el benchmark del MCP), así que los
números son comparables. Mide "revisá este archivo como si lo acabaras de escribir", no un
diff chico de pre-commit; el agente rinde menos acá que con un diff de PR, donde concentra el
presupuesto en lo que se tocó. Eso hay que decirlo al leer el resultado, y está en D-025.

Escribe **dos corridas** de una sola pasada, y el umbral que las separa sale de la política de
confianza del agente, no de mirar los resultados:

    agent_todo          todos los findings que emite
    agent_verificado    solo los de confianza > 0,5

Toda regla de confianza del agente topea en 0,5 o menos (cita que no coincide con el código,
tramo faltante declarado, `trace_dataflow` sin camino, presupuesto agotado, sumidero que no es
sumidero). Entonces "> 0,5" significa *ninguna regla se disparó*: la cadena quedó verificada
contra el código. Es el análogo del filtro `exploitable` del triaje, y queda definido antes de
ver un solo número.

**Reanudable.** Una corrida de horas no puede perderse por un corte: cada caso se guarda
terminado en `casos/<id>.json` y una corrida nueva sobre el mismo `--out` saltea los que ya
están. `--rehacer` los vuelve a correr.

**Holdouts:** este módulo no los toca. La reja (`runner.corpus.refuse_frozen`) corta antes de
cargar el corpus.
"""

from __future__ import annotations

import json
import time
import traceback
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from agent.run import TOOL_VERSION, ReviewConfig, review
from agent.whole import synthetic_diff
from runner.corpus import Case, load_corpus, refuse_frozen
from runner.records import Attempt, CaseResult, ModelRecord, PromptRecord, RunConfig
from runner.results import write_run
from runner.schema import Finding
from triage.evaluate import _case_result, _record  # el formato de corrida de la fase 1, sin duplicarlo

ROOT = Path(__file__).resolve().parent.parent

# El corte que separa las dos corridas. Sale de la política de confianza (agent/README.md):
# toda regla de penalización topea en 0,5 o menos, así que por encima de 0,5 no se disparó
# ninguna y la cadena quedó verificada contra el código.
UMBRAL_VERIFICADO = 0.5


@dataclass
class AgentBenchConfig:
    model: str = "qwen2.5-coder:7b"
    backend: str = "auto"          # auto = CodeQL y, si no puede, tree-sitter (queda en la traza)
    specialists: list[str] | None = None
    max_llm_calls: int = 60
    max_steps: int | None = None
    seed: int = 42
    num_ctx: int = 16384
    timeout: float = 900.0
    limit: int | None = None
    guardar_trazas: bool = True
    pares: list[str] | None = None   # ids de par, en el orden en que hay que correrlos


@dataclass
class CaseRun:
    """Lo que queda guardado de un caso, y lo que alcanza para rearmar la corrida sin volver
    a correr el modelo."""

    case_id: str
    seconds: float = 0.0
    findings: list[dict] = field(default_factory=list)
    llm_calls: int = 0
    tool_calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    backend: str = ""
    fallback_reason: str | None = None
    cost_limit: bool = False
    investigations: dict[str, int] = field(default_factory=dict)
    error: str = ""

    @property
    def parsed(self) -> list[Finding]:
        return [Finding(**f) for f in self.findings]

    @property
    def verificados(self) -> list[Finding]:
        return [f for f in self.parsed if f.confidence > UMBRAL_VERIFICADO]


def _attempts(run: CaseRun, n: int) -> list[Attempt]:
    ms = round(run.seconds * 1000, 1)
    return [Attempt(raw_output=f"{n} hallazgo(s) del agente en {run.llm_calls} llamada(s) al modelo",
                    prompt_tokens=run.prompt_tokens, completion_tokens=run.completion_tokens,
                    wall_ms=ms, total_duration_ms=ms, parse_ok=not run.error,
                    parse_mode="strict" if not run.error else None)]


def _review_config(cfg: AgentBenchConfig) -> ReviewConfig:
    """El ReviewConfig de la corrida, en un solo lugar.

    Lo usan el que corre los casos y el que arma el record. Si viven separados, el record
    termina declarando valores que el agente no usó, que es justo el bug que esto arregla:
    `_record` rellenaba con los defaults de la fase 1 (num_ctx 8192, num_predict 2048,
    concurrencia 2) mientras el agente corría con 16384, 900 y de a un caso.
    """
    return ReviewConfig(model=cfg.model, backend=cfg.backend, specialists=cfg.specialists,
                        max_llm_calls=cfg.max_llm_calls, max_steps=cfg.max_steps, seed=cfg.seed,
                        num_ctx=cfg.num_ctx)


def _run_config(cfg: AgentBenchConfig) -> RunConfig:
    """Lo que hay que escribir en el record para que se pueda reproducir la corrida."""
    rc = _review_config(cfg)
    return RunConfig(json_mode="schema", temperature=rc.temperature, seed=rc.seed,
                     num_ctx=rc.num_ctx, num_predict=rc.num_predict,
                     concurrency=1)  # el bench del agente corre los casos de a uno


def _reloj(out_dir: Path, secs: float) -> float:
    """Reloj acumulado de la medición, no el de esta invocación.

    El bench es reanudable: los casos quedan en `casos/` y una segunda invocación los relee
    en segundos. Si el record guardara el reloj de la invocación, regenerar los records
    borraría las horas que costó medir, que es justo lo que pasó la primera vez. Así que se
    acumula en disco.

    Ojo con qué mide: `time.monotonic()` en macOS no avanza mientras la máquina duerme, así
    que esto es tiempo de máquina trabajando, no tiempo de reloj de pared. Para costo es el
    número que sirve; para "¿a qué hora termina?" hay que sumarle las siestas.
    """
    f = out_dir / "reloj.json"
    previo, invocaciones = 0.0, []
    if f.exists():
        try:
            d = json.loads(f.read_text(encoding="utf-8"))
            previo = float(d.get("wall_seconds", 0.0))
            invocaciones = list(d.get("invocaciones", []))
        except (ValueError, OSError, TypeError):
            previo, invocaciones = 0.0, []
    total = previo + secs
    invocaciones.append({"fecha": datetime.now(timezone.utc).isoformat(), "segundos": round(secs, 1)})
    f.write_text(json.dumps({"wall_seconds": round(total, 1), "invocaciones": invocaciones},
                            ensure_ascii=False, indent=1), encoding="utf-8")
    return total


def _run_case(case: Case, cfg: AgentBenchConfig, client, out_dir: Path) -> CaseRun:
    repo = Path(case.path or "") / "code"
    files = sorted(case.files)
    diff = synthetic_diff(repo, files)
    rc = _review_config(cfg)
    t0 = time.monotonic()
    try:
        result = review(repo, diff, rc, client=client, refs={"caso": case.id, "modo": "corpus"})
    except Exception as exc:  # noqa: BLE001 - un caso roto no puede tumbar una corrida de horas
        return CaseRun(case.id, seconds=round(time.monotonic() - t0, 1),
                       error=f"{type(exc).__name__}: {exc}"[:300])
    idx = result.trace.meta.get("index", {})
    if cfg.guardar_trazas:
        destino = out_dir / "trazas" / case.id
        destino.mkdir(parents=True, exist_ok=True)
        result.trace.save(destino / "trace.json")
    st = result.stats
    return CaseRun(
        case.id, seconds=st.get("seconds", round(time.monotonic() - t0, 1)),
        findings=[json.loads(f.model_dump_json()) for f in result.findings],
        llm_calls=st.get("llm_calls", 0), tool_calls=st.get("tool_calls", 0),
        prompt_tokens=st.get("prompt_tokens", 0), completion_tokens=st.get("completion_tokens", 0),
        backend=idx.get("backend", ""), fallback_reason=idx.get("fallback_reason"),
        cost_limit=bool(st.get("cost_limit_reached")), investigations=st.get("investigations", {}))


def filtrar_pares(cases: list[Case], pares: list[str]) -> list[Case]:
    """Deja solo los casos de esos pares, **en el orden de la lista** y con las dos mitades
    pegadas. El orden importa: la lista viene ordenada por hash, así un corte a mitad de
    corrida deja una muestra al azar y no el prefijo alfabético de una clase."""
    quiero = [p.lower() for p in pares]
    desconocidos = set(quiero) - {(c.meta.pair_id or c.id).lower() for c in cases}
    if desconocidos:
        raise ValueError(f"pares que no están en el corpus: {sorted(desconocidos)}")
    por_par: dict[str, list[Case]] = {}
    for c in sorted(cases, key=lambda c: c.id):
        por_par.setdefault((c.meta.pair_id or c.id).lower(), []).append(c)
    return [c for par in quiero for c in por_par.get(par, [])]


def _cargar(path: Path) -> CaseRun | None:
    if not path.exists():
        return None
    try:
        return CaseRun(**json.loads(path.read_text(encoding="utf-8")))
    except Exception:  # noqa: BLE001 - un parcial corrupto se vuelve a correr, no rompe nada
        return None


def markdown(runs: list[CaseRun], cfg: AgentBenchConfig, corpus: Path, secs: float) -> str:
    ok = [r for r in runs if not r.error]
    tiempos = sorted(r.seconds for r in ok)
    def p(q: float) -> float:
        return tiempos[min(len(tiempos) - 1, int(q * len(tiempos)))] if tiempos else 0.0
    backends: dict[str, int] = {}
    for r in ok:
        backends[r.backend or "(sin índice)"] = backends.get(r.backend or "(sin índice)", 0) + 1
    estados: dict[str, int] = {}
    for r in ok:
        for k, v in r.investigations.items():
            estados[k] = estados.get(k, 0) + v
    lineas = [
        f"# Costo del tier del agente sobre `{corpus}`",
        "",
        f"{len(runs)} casos · modelo `{cfg.model}` · backend pedido `{cfg.backend}` · "
        f"presupuesto {cfg.max_llm_calls} llamadas/caso · {datetime.now().isoformat(timespec='seconds')}",
        "",
        f"Reloj de máquina trabajando: **{secs / 3600:.2f} h** ({secs / 60:.0f} min), "
        "acumulado sobre todas las invocaciones. No cuenta el tiempo que la máquina durmió.",
        "",
        "| | p50 | p95 | peor | total |",
        "|---|---|---|---|---|",
        f"| segundos por caso | {p(0.5):.0f} s | {p(0.95):.0f} s | {max(tiempos, default=0):.0f} s | "
        f"{sum(tiempos):.0f} s |",
        f"| llamadas al modelo | {sorted(r.llm_calls for r in ok)[len(ok) // 2] if ok else 0} | - | "
        f"{max((r.llm_calls for r in ok), default=0)} | {sum(r.llm_calls for r in ok)} |",
        f"| llamadas a herramientas | - | - | {max((r.tool_calls for r in ok), default=0)} | "
        f"{sum(r.tool_calls for r in ok)} |",
        "",
        f"Tokens: {sum(r.prompt_tokens for r in ok):,} de prompt, "
        f"{sum(r.completion_tokens for r in ok):,} de salida.",
        "",
        "## Índice de código por caso",
        "",
    ]
    for nombre, n in sorted(backends.items(), key=lambda x: -x[1]):
        lineas.append(f"- `{nombre}`: {n} casos")
    caidos = [r for r in ok if r.fallback_reason]
    if caidos:
        lineas += ["", f"Cayeron a tree-sitter {len(caidos)} casos. Primer motivo: "
                       f"`{caidos[0].fallback_reason[:200]}`"]
    if estados:
        lineas += ["", "## Investigaciones", "", "| Estado | Cantidad |", "|---|---|"]
        for k, v in sorted(estados.items(), key=lambda x: -x[1]):
            lineas.append(f"| `{k}` | {v} |")
    cortados = [r for r in ok if r.cost_limit]
    lineas += ["", f"Casos que agotaron el presupuesto de llamadas: {len(cortados)}"]
    errores = [r for r in runs if r.error]
    lineas += ["", f"Casos con error: {len(errores)}"]
    for r in errores[:10]:
        lineas.append(f"- `{r.case_id}`: {r.error}")
    return "\n".join(lineas) + "\n"


def evaluate(corpus: Path, out_dir: Path, cfg: AgentBenchConfig | None = None, *, log=print,
             client=None, rehacer: bool = False) -> list[Path]:
    cfg = cfg or AgentBenchConfig()
    refuse_frozen(corpus)
    cases = load_corpus(corpus)
    if cfg.pares:
        cases = filtrar_pares(cases, cfg.pares)
        log(f"muestra: {len(cfg.pares)} pares, {len(cases)} casos")
    if cfg.limit:
        cases = cases[: cfg.limit]
    casos_dir = out_dir / "casos"
    casos_dir.mkdir(parents=True, exist_ok=True)
    if client is None:
        from runner.ollama import OllamaClient
        client = OllamaClient(timeout=cfg.timeout)
    info = client.model_info(cfg.model)

    log(f"{len(cases)} casos en {corpus}")
    t0 = time.monotonic()
    runs: list[CaseRun] = []
    for i, case in enumerate(cases, 1):
        destino = casos_dir / f"{case.id}.json"
        previo = None if rehacer else _cargar(destino)
        if previo is not None:
            runs.append(previo)
            log(f"[{i}/{len(cases)}] {case.id}: ya estaba ({len(previo.findings)} hallazgos)")
            continue
        try:
            r = _run_case(case, cfg, client, out_dir)
        except KeyboardInterrupt:
            log("interrumpido; lo hecho queda guardado y se reanuda con el mismo --out")
            raise
        except Exception:  # noqa: BLE001
            r = CaseRun(case.id, error=traceback.format_exc(limit=2)[:300])
        destino.write_text(json.dumps(asdict(r), ensure_ascii=False, indent=1), encoding="utf-8")
        runs.append(r)
        log(f"[{i}/{len(cases)}] {case.id}: {len(r.findings)} hallazgos "
            f"({len(r.verificados)} verificados), {r.llm_calls} llamadas, {r.seconds:.0f} s"
            + (f"  [{r.error}]" if r.error else ""))
    secs = _reloj(out_dir, time.monotonic() - t0)

    por_id = {r.case_id: r for r in runs}
    todo, verificado = [], []
    for case in cases:
        r = por_id.get(case.id) or CaseRun(case.id, error="no corrió")
        estado = "call_error" if r.error else "ok"
        fs, vs = r.parsed, r.verificados
        todo.append(_case_result(case, fs, _attempts(r, len(fs)), estado))
        verificado.append(_case_result(case, vs, _attempts(r, len(vs)), estado))

    model = ModelRecord(name=f"agent+{cfg.model}", digest=info.digest,
                        details={"tool_version": TOOL_VERSION, "tier": "agent",
                                 "backend": cfg.backend, "max_llm_calls": cfg.max_llm_calls,
                                 "specialists": cfg.specialists or "todos"},
                        ollama_version=info.ollama_version)
    especialistas = sorted((ROOT / "agent" / "specialists").glob("*.yaml"))
    from triage.semgrep import rules_hash
    prompt = PromptRecord(id="agent_specialists", path="agent/specialists",
                          sha256=rules_hash(ROOT / "agent" / "specialists"),
                          description=f"{len(especialistas)} especialistas")

    out_dir.mkdir(parents=True, exist_ok=True)
    escritas = []
    for run_id, results in (("agent_todo", todo), ("agent_verificado", verificado)):
        rec = _record(run_id, cases, results, str(corpus), model, prompt, secs, _run_config(cfg))
        escritas.append(write_run(rec, out_dir)["json"])
    md = out_dir / "agent_bench.md"
    md.write_text(markdown(runs, cfg, corpus, secs), encoding="utf-8")
    escritas.append(md)
    log(f"\n{len(escritas)} archivos en {out_dir} ({secs / 60:.1f} min)")
    return escritas
