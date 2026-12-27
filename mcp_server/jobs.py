"""Trabajos en background: la respuesta rápida sale ya, lo profundo sigue solo.

Esto es lo que arregla el problema que quedó medido en el paso 3 (D-014): el triaje tarda ~7 s
por hallazgo, así que correrlo dentro de la llamada hacía que la respuesta tardara 34 s. Acá el
tier de reglas contesta en ~200 ms y los tiers profundos siguen en un hilo; el agente que llamó
recupera el resultado con `review_status`.

Tres cosas que el diseño cuida:

- **Un solo trabajo habla con el modelo a la vez.** Ollama atiende de a uno; largar cinco hilos
  solo mueve la cola de lugar y hace que todos tarden más. Los demás esperan su turno y el
  estado lo dice (`queued`).
- **Los trabajos vencen.** Un servidor MCP vive lo que vive la sesión del agente, y nadie limpia
  a mano. Cada trabajo tiene TTL y hay un tope de cuántos se recuerdan.
- **"No me acuerdo" no es "no había nada".** Si el id venció, `review_status` devuelve
  `known=false` y lo dice. Un `known=false` que se leyera como "todo bien" sería peor que no
  contestar.
"""

from __future__ import annotations

import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from mcp_server.contract import (
    JobState,
    Pending,
    ReviewRequest,
    ReviewResponse,
    StatusResponse,
    TierReport,
)
from mcp_server.engine import (
    RulesConfig,
    build_response,
    new_review_id,
    run_agent_tier,
    run_rules_tier,
    run_triage_tier,
)
from mcp_server.providers import ProviderConfig, from_env

DEFAULT_TTL_S = 900.0          # 15 minutos: lo que dura una sesión de trabajo razonable
DEFAULT_MAX_JOBS = 32
DEFAULT_MAX_CONCURRENT = 1     # el modelo es el cuello de botella; ver el docstring
DEFAULT_BACKGROUND_S = 600.0   # tope duro para que un trabajo no quede vivo para siempre
DEFAULT_AGENT_CALLS = 60       # el cortocircuito de costo del agente, igual que su CLI


@dataclass
class Job:
    review_id: str
    response: ReviewResponse
    state: JobState
    created_at: float = field(default_factory=time.monotonic)
    error: str = ""
    # Archivos que el tier de reglas no pudo parsear: el gate los arrastra en cada respuesta
    # parcial, porque siguen sin revisarse por más que el triaje termine (D-035).
    ilegibles: int = 0
    done: threading.Event = field(default_factory=threading.Event)

    def age_s(self) -> float:
        return time.monotonic() - self.created_at


class JobStore:
    """Las revisiones que este servidor recuerda. Seguro para usar desde varios hilos."""

    def __init__(self, *, ttl_s: float = DEFAULT_TTL_S, max_jobs: int = DEFAULT_MAX_JOBS,
                 max_concurrent: int = DEFAULT_MAX_CONCURRENT,
                 background_s: float = DEFAULT_BACKGROUND_S,
                 agent_max_llm_calls: int = DEFAULT_AGENT_CALLS) -> None:
        self.ttl_s = ttl_s
        self.max_jobs = max_jobs
        self.background_s = background_s
        self.agent_max_llm_calls = agent_max_llm_calls
        self._jobs: dict[str, Job] = {}
        self._lock = threading.Lock()
        self._slots = threading.Semaphore(max_concurrent)
        self._threads: list[threading.Thread] = []

    @contextmanager
    def slot(self):
        """Turno para hablarle al modelo. De a uno por default."""
        self._slots.acquire()
        try:
            yield
        finally:
            self._slots.release()

    def put(self, job: Job) -> None:
        with self._lock:
            self._jobs[job.review_id] = job
            self._evict_locked()

    def get(self, review_id: str) -> Job | None:
        with self._lock:
            self._evict_locked()
            return self._jobs.get(review_id)

    def _evict_locked(self) -> None:
        """Saca los vencidos y, si quedan de más, los más viejos. Un trabajo que todavía corre
        no se saca aunque esté vencido: sacarlo dejaría un hilo escribiendo en el vacío."""
        for rid, job in list(self._jobs.items()):
            if job.age_s() > self.ttl_s and job.state in ("done", "error"):
                del self._jobs[rid]
        if len(self._jobs) > self.max_jobs:
            sobran = sorted(self._jobs.values(), key=lambda j: j.created_at)
            for job in sobran[: len(self._jobs) - self.max_jobs]:
                if job.state in ("done", "error"):
                    self._jobs.pop(job.review_id, None)

    def track(self, thread: threading.Thread) -> None:
        with self._lock:
            self._threads = [t for t in self._threads if t.is_alive()]
            self._threads.append(thread)

    def wait_all(self, timeout_s: float = 30.0) -> None:
        """Solo para los tests: espera a que terminen los hilos en vuelo."""
        limite = time.monotonic() + timeout_s
        for t in list(self._threads):
            t.join(max(0.0, limite - time.monotonic()))


def start_review(request: ReviewRequest, *, store: JobStore, config: RulesConfig | None = None,
                 provider: ProviderConfig | None = None, client=None) -> ReviewResponse:
    """Corre el tier de reglas y devuelve ya. Los tiers profundos siguen en background.

    La respuesta que sale de acá siempre es `partial` con `pending`: es la respuesta rápida, y
    decir otra cosa sería afirmar que el análisis terminó.
    """
    t0 = time.monotonic()
    config = config or RulesConfig(scope=request.context.scope)
    provider = provider or from_env()
    repo = Path(request.context.repo or Path.cwd())
    review_id = new_review_id()

    tier0 = run_rules_tier(repo, request.diff, config)
    notes = list(tier0.notes)

    if request.context.depth == "rules":
        profundo, nota_triaje = False, 'no se pidió (depth="rules")'
    elif tier0.report.state != "done":
        profundo, nota_triaje = False, f"el tier de reglas no pudo correr ({tier0.report.state})"
    elif not tier0.origins:
        profundo, nota_triaje = False, "el tier de reglas no dejó candidatos"
    else:
        profundo, nota_triaje = True, "corriendo en background; recuperalo con review_status"

    # El agente solo queda `pending` si de verdad lo pidieron Y el triaje va a correr: es el
    # background el que lo levanta después del triaje. Si no, `skipped` con el motivo: un
    # `pending` que nadie va a atender deja al cliente llamando review_status para siempre.
    if request.context.depth != "agent":
        agente = TierReport(state="skipped",
                            note=f'no se pidió (depth="{request.context.depth}")')
    elif profundo:
        agente = TierReport(state="pending",
                            note="corre después del triaje; recuperalo con review_status")
    else:
        agente = TierReport(state="skipped", note=nota_triaje)

    tiers = {
        "rules": tier0.report,
        "triage": TierReport(state="running" if profundo else "skipped", note=nota_triaje),
        "agent": agente,
    }
    if profundo:
        notes.append(f"el triaje sigue corriendo en background: pedí review_status con "
                     f"review_id={review_id} para los veredictos confirmados")

    respuesta = build_response(request, review_id=review_id, tiers=tiers, findings=tier0.findings,
                              discarded=tier0.discarded, notes=notes, deepest="rules",
                              provider=provider, config=config, elapsed_ms=round(
                                  (time.monotonic() - t0) * 1000, 1),
                              ilegibles=len(tier0.ilegibles))
    job = Job(review_id=review_id, response=respuesta, state="queued" if profundo else "done",
              ilegibles=len(tier0.ilegibles))
    if not profundo:
        job.done.set()
    store.put(job)

    if profundo:
        hilo = threading.Thread(target=_finish, name=f"secreview-{review_id}", daemon=True,
                                args=(store, job, request, tier0, config, provider, client, repo))
        store.track(hilo)
        hilo.start()
    return respuesta


def _finish(store: JobStore, job: Job, request: ReviewRequest, tier0, config: RulesConfig,
            provider: ProviderConfig, client, repo: Path) -> None:
    """Corre el triaje sin apuro y reemplaza la respuesta del trabajo. Nunca levanta: si algo
    explota, queda en `state="error"` con el motivo y la respuesta rápida intacta."""
    t0 = time.monotonic()
    try:
        with store.slot():
            job.state = "running"
            tier1 = run_triage_tier(repo, request.diff, tier0, config, provider, client=client,
                                    deadline=time.monotonic() + store.background_s)
            job.response = _publicar(job, request, tier0, tier1, None, config, provider, t0)

            # El agente es opt-in: tarda entre 60 y 214 s por diff con un 7B.
            if request.context.depth == "agent" and tier1.report.state == "done":
                tiers = dict(job.response.tiers)
                tiers["agent"] = TierReport(state="running",
                                            note="el agente está siguiendo el dato entre archivos")
                job.response = job.response.model_copy(update={"tiers": tiers})
                tier2 = run_agent_tier(repo, request.diff, tier0, tier1, config, provider,
                                       client=client, max_llm_calls=store.agent_max_llm_calls)
                job.response = _publicar(job, request, tier0, tier1, tier2, config, provider, t0)
                job.state = "done" if tier2.report.state == "done" else "error"
                if tier2.report.state != "done":
                    job.error = tier2.report.note
            else:
                job.state = "done" if tier1.report.state == "done" else "error"
                if tier1.report.state != "done":
                    job.error = tier1.report.note
    except BaseException as exc:  # noqa: BLE001 - un hilo que muere en silencio es lo peor
        job.state = "error"
        job.error = f"{type(exc).__name__}: {exc}"
    finally:
        job.done.set()


def _publicar(job: Job, request: ReviewRequest, tier0, tier1, tier2, config: RulesConfig,
              provider: ProviderConfig, t0: float) -> ReviewResponse:
    """La respuesta del trabajo con lo que haya hasta ahora.

    Se llama después de cada tier, así `review_status` muestra los veredictos del triaje mientras
    el agente todavía está corriendo, en vez de hacer esperar por todo. `budgeted=False` porque
    el background no tiene presupuesto (D-017).
    """
    ultimo = tier2 if (tier2 is not None and tier2.report.state == "done") else tier1
    hondo = ("agent" if (tier2 is not None and tier2.report.state == "done")
             else "triage" if tier1.report.state == "done" else "rules")
    tiers = dict(job.response.tiers)
    tiers["triage"] = tier1.report
    if tier2 is not None:
        tiers["agent"] = tier2.report
    base = [n for n in job.response.notes if "sigue corriendo en background" not in n]
    notas = base + tier1.notes + (tier2.notes if tier2 is not None else [])
    return build_response(request, review_id=job.review_id, tiers=tiers, findings=ultimo.findings,
                          discarded=ultimo.discarded, notes=notas, deepest=hondo,
                          provider=provider, config=config,
                          elapsed_ms=round((time.monotonic() - t0) * 1000, 1),
                          extra=ultimo.extra, budgeted=False, ilegibles=job.ilegibles)


def review_status(review_id: str, *, store: JobStore, wait_ms: int = 0) -> StatusResponse:
    """En qué anda el análisis profundo de una revisión.

    `wait_ms` espera hasta ese tiempo a que termine, para que el agente no tenga que preguntar
    en loop. Si vence, devuelve lo que hay con el estado puesto.
    """
    job = store.get(review_id)
    if job is None:
        return StatusResponse(review_id=review_id, known=False,
                              note="este servidor no conoce ese review_id: venció su TTL o se "
                                   "reinició. No significa que la revisión estuviera limpia: "
                                   "volvé a llamar review_diff.")
    if wait_ms > 0:
        job.done.wait(timeout=wait_ms / 1000)
    nota = {
        "queued": "esperando turno para hablarle al modelo",
        "running": "el triaje está corriendo",
        "done": "el triaje terminó; los veredictos de esta respuesta están confirmados",
        "error": f"el triaje no pudo terminar ({job.error}); valen los hallazgos sin confirmar",
    }[job.state]
    return StatusResponse(review_id=review_id, known=True, state=job.state,
                          review=job.response, note=nota)
