"""Paso 3 del bucle: investigar un candidato tirando de la cuerda con las herramientas.

1. El orquestador junta contexto sin gastar pasos del modelo (código de la función,
   llamadores, fuentes cercanas y trace_dataflow fuente→sumidero). Esas llamadas quedan en
   la traza con actor="orchestrator".
2. El modelo pide herramientas de a una, hasta `max_steps` turnos, y cierra con
   `conclude` y un veredicto estructurado (fuente, saltos, sumidero, sanitizadores).
3. El código audita el veredicto (evidence.finalize) y arma el finding.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from pydantic import ValidationError

from agent.candidates import Candidate
from agent.evidence import Hop, SourceReader, ToolRecord, Verdict, check_hop, finalize, partial_finding
from agent.llm import AgentLLM, CostLimitReached
from agent.specialists import Specialist
from agent.trace import Trace
from codeindex.budget import approx_tokens
from codeindex.tools import TOOL_NAMES, TOOL_SPECS, call_tool
from runner.schema import Finding

BASE_PROMPT = """You are a security analyst agent reviewing a pull request. You investigate ONE candidate at a time \
with code-query tools, then you conclude.

METHOD (source -> sink -> sanitizer):
- Source: data that comes from someone you do not control: request parameters, headers, cookies, body, uploaded \
files, bot messages, command-line arguments, stdin, environment variables in CI, pull request titles, files an \
attacker can write.
- Sink: an operation that INTERPRETS the data (SQL query, shell command, template, eval, file path, deserializer), \
not one that only stores or prints it.
- Sanitizer: a transformation that stops the interpretation. A sanitizer is valid ONLY for the sink it matches. \
Escaping quotes does not protect a shell command. Removing "../" once does not protect a file path.
- There is a vulnerability only if data flows from a source to a sink WITHOUT a sanitizer that is correct for that sink.

TOOLS (one call per turn):
{tools}
Notes on tools:
- trace_dataflow shows that data FLOWS between two points. It does NOT check sanitizers: you must read the code \
and judge them yourself.
- Every result has "complete". complete=false means the backend only approximated: an empty result is NOT evidence \
that something does not exist.
- A function decorated as a web route is called by the framework: its parameters and request.* reads are sources.

RULES:
- Base every claim on code you have seen in the diff or in a tool result. Never invent a line, a call or a hop.
- For every hop give file, line and the exact code expression from that line.
- You have at most {max_steps} turns. Conclude as soon as the evidence is enough. If a hop cannot be verified, \
conclude anyway and describe it in "missing_hops".

RESPONSE FORMAT: exactly one JSON object per turn: {{"thought": "...", "action": "<tool name or conclude>", "args": {{...}}}}
To conclude, use action "conclude" with args:
{{"source": {{"file": "...", "line": 0, "expr": "..."}} or null,
 "path": [{{"file": "...", "line": 0, "expr": "..."}}],
 "sink": {{"file": "...", "line": 0, "expr": "..."}},
 "attacker_controlled": true or false,
 "reaches_sink": true or false,
 "sanitizers": [{{"file": "...", "line": 0, "expr": "...", "correct_for_sink": true or false, "why": "..."}}],
 "missing_hops": "",
 "cwe": "CWE-...", "severity": "low|medium|high", "confidence": 0.0,
 "explanation": "one or two sentences"}}
"path" lists the intermediate hops in order (it can be empty). "sanitizers" lists every transformation of the data \
between source and sink, correct or not.

SPECIALTY:
{specialty}

Correct sanitizers for each sink in this specialty:
{sanitizers}
"""


def tools_block() -> str:
    lines = []
    for t in TOOL_SPECS:
        params = ", ".join(t["parameters"]["properties"])
        desc = t["description"].split(" Every response")[0]
        lines.append(f"- {t['name']}({params}): {desc}")
    return "\n".join(lines)


def system_prompt(spec: Specialist) -> str:
    return BASE_PROMPT.format(tools=tools_block(), max_steps=spec.max_steps, specialty=spec.prompt.strip(),
                              sanitizers=spec.sanitizer_table())


@dataclass
class InvestigationConfig:
    obs_tokens: int = 900  # tope por observación
    prework_traces: int = 3


@dataclass
class Investigation:
    candidate: Candidate
    findings: list[Finding] = field(default_factory=list)
    status: str = "pending"  # reported | not_vulnerable | budget_exhausted | cost_limit | invalid
    steps: int = 0
    tools: list[ToolRecord] = field(default_factory=list)
    verdict: dict[str, Any] | None = None
    reasoning: str = ""


def _compact(resp: dict[str, Any], budget: int) -> str:
    """Observación para el modelo: sin campos vacíos y cortada al presupuesto."""
    slim = {k: v for k, v in resp.items() if v not in (None, [], "", False) or k in ("complete", "results")}
    text = json.dumps(slim, ensure_ascii=False)
    if approx_tokens(text) > budget:
        text = text[: int(budget * 3.5)] + ' ..."(cortado por presupuesto)"'
    return text


class Investigator:
    def __init__(self, *, index, facts: dict, reader: SourceReader, llm: AgentLLM, trace: Trace,
                 source_lines: dict[str, dict[int, str]], config: InvestigationConfig | None = None) -> None:
        self.index = index
        self.facts = facts
        self.reader = reader
        self.llm = llm
        self.trace = trace
        self.source_lines = source_lines
        self.config = config or InvestigationConfig()
        self.last: Investigation | None = None

    # ------------------------------------------------------------------ herramientas
    def _tool(self, inv: Investigation, name: str, args: dict[str, Any], actor: str, step: int | None = None
              ) -> dict[str, Any]:
        resp = call_tool(self.index, name, args, max_tokens=self.config.obs_tokens)
        inv.tools.append(ToolRecord(name, args, resp, actor))
        self.trace.add("tool_call", candidate=inv.candidate.key, actor=actor, step=step, tool=name, args=args,
                       backend=resp.get("backend"), complete=resp.get("complete"), conclusive=resp.get("conclusive"),
                       truncated=resp.get("truncated"), timed_out=resp.get("timed_out"), error=resp.get("error"),
                       response=resp)
        return resp

    def _enclosing_range(self, file: str, line: int) -> tuple[str, int, int]:
        from agent.candidates import _enclosing
        return _enclosing(self.facts.get(file), line)

    # ------------------------------------------------------------------ contexto inicial
    def _prework(self, inv: Investigation) -> list[str]:
        c = inv.candidate
        blocks: list[str] = []
        start, end = (c.start, c.end) if c.function != "<module>" else (
            max(1, min(t.line for t in c.triggers) - 15), max(t.line for t in c.triggers) + 15)
        decorators = self._decorators(c.file, start) if c.function != "<module>" else []
        shown_from = start - len(decorators)
        src = self._tool(inv, "get_source", {"file": c.file, "start": shown_from, "end": min(end, start + 120)},
                         "orchestrator")
        blocks.append(f"Current code of {c.file}::{c.function}:\n{src.get('text', src.get('error', ''))}")
        if decorators:
            blocks.append(
                f"FACT: {c.function} is decorated ({'; '.join(decorators)}). Decorated functions are registered with "
                "and invoked by a framework (web routes, API endpoints, permission wrappers), not by code in this repo, "
                "so find_callers will not show who calls it. Treat it as reachable by whoever the decorators allow "
                "(for example any user holding that permission), unless the code shows otherwise.")

        sources: list[tuple[str, int, str]] = [(c.file, ln, et) for ln, et in self.source_lines.get(c.file, {}).items()
                                               if start <= ln <= end]
        if c.function != "<module>":
            callers = self._tool(inv, "find_callers", {"function_id": f"{c.file}::{c.function}"}, "orchestrator")
            blocks.append(f"find_callers({c.file}::{c.function}) -> {_compact(callers, 400)}")
            for hit in (callers.get("results") or [])[:5]:
                qual, s2, e2 = self._enclosing_range(hit["file"], hit["line"])
                for ln, et in self.source_lines.get(hit["file"], {}).items():
                    if s2 <= ln <= e2:
                        sources.append((hit["file"], ln, et))
        if sources:
            listed = "; ".join(f"{f}:{ln} ({et}): {self._line(f, ln)}" for f, ln, et in sorted(set(sources))[:8])
            blocks.append(f"Untrusted inputs found near this code (list_entrypoints): {listed}")
        sinks = [t for t in c.triggers if t.kind == "sink"]
        traced = 0
        for s_file, s_line, _ in sorted(set(sources), key=lambda x: (x[0] != c.file, x[1])):
            for t in sinks:
                if traced >= self.config.prework_traces:
                    break
                resp = self._tool(inv, "trace_dataflow", {"from_node": f"{s_file}:{s_line}", "to_node": f"{t.file}:{t.line}"},
                                  "orchestrator")
                traced += 1
                blocks.append(f"trace_dataflow({s_file}:{s_line} -> {t.file}:{t.line}) -> {_compact(resp, 500)}")
        return blocks

    def _sanitizer_hints(self, spec: Specialist, c: Candidate) -> list[tuple[str, int, str, str]]:
        """Líneas entre el inicio de la función y cada sumidero que matchean un sanitizador
        del especialista (file, línea, texto, clase de sumidero). No deciden nada: se le
        muestran al modelo, que tiene que juzgarlas, y el crítico verifica que lo haga."""
        classes = spec.sink_classes()
        out: dict[tuple[str, int], tuple[str, int, str, str]] = {}
        spans = [(c.file, c.start)]  # la función candidata, desde su inicio
        for t in c.sink_triggers():
            sink = classes.get(t.sink_class or "")
            if sink is None:
                continue
            _, fstart, _ = self._enclosing_range(t.file, t.line)
            lines = self.reader.lines(t.file) or []
            for file, start in spans + [(t.file, fstart)]:
                if file != t.file:
                    continue
                for ln in range(max(1, start), min(t.line, len(lines)) + 1):
                    if sink.sanitizer_in(lines[ln - 1]):
                        out.setdefault((file, ln), (file, ln, lines[ln - 1].strip(), sink.name))
        return sorted(out.values(), key=lambda x: (x[0], x[1]))

    def _decorators(self, file: str, def_line: int) -> list[str]:
        """Decoradores (Python/TS) inmediatamente arriba de la definición."""
        lines = self.reader.lines(file) or []
        out: list[str] = []
        ln = def_line - 1
        while ln >= 1 and lines[ln - 1].strip().startswith("@"):
            out.insert(0, lines[ln - 1].strip())
            ln -= 1
        return out

    def _line(self, file: str, line: int) -> str:
        lines = self.reader.lines(file) or []
        return lines[line - 1].strip() if 1 <= line <= len(lines) else ""

    def _initial_message(self, spec: Specialist, inv: Investigation, blocks: list[str],
                         hints: list[tuple[str, int, str, str]]) -> str:
        c = inv.candidate
        why = "\n".join(f"- {t.describe()}" for t in c.triggers)
        if hints:
            blocks = blocks + ["Possible sanitizers on the way to the sink (found by pattern; YOU must judge whether "
                               "each one is correct for its sink, and list it in 'sanitizers'):\n"
                               + "\n".join(f"- {f}:{ln} ({cls}): {txt}" for f, ln, txt, cls in hints)]
        lo, hi = (c.start - 2, c.end + 2) if c.function != "<module>" else (
            min(t.line for t in c.triggers) - 15, max(t.line for t in c.triggers) + 15)
        hunks = "\n\n".join(h.render(lo, hi) for h in c.hunks)
        return (f"PULL REQUEST CANDIDATE for the {spec.id} specialist\n"
                f"Function: {c.file}::{c.function} (lines {c.start}-{c.end})\n\n"
                f"Why it was selected:\n{why}\n\n"
                f"Diff hunk(s) (line numbers of the new version; '(n) -' lines were removed):\n{hunks}\n\n"
                + "\n\n".join(blocks)
                + "\n\nInvestigate with the tools if you need more evidence, then conclude.")

    # ------------------------------------------------------------------ bucle
    def investigate(self, spec: Specialist, candidate: Candidate) -> Investigation:
        inv = Investigation(candidate)
        self.trace.add("candidate_start", candidate=candidate.key, specialist=spec.id, file=candidate.file,
                       function=candidate.function, triggers=[t.__dict__ for t in candidate.triggers])
        blocks = self._prework(inv)
        hints = self._sanitizer_hints(spec, candidate)
        messages = [{"role": "system", "content": system_prompt(spec)},
                    {"role": "user", "content": self._initial_message(spec, inv, blocks, hints)}]
        self.trace.add("conversation_start", candidate=candidate.key, system=messages[0]["content"],
                       user=messages[1]["content"])
        default_cwe = next((t.cwe for t in candidate.triggers if t.cwe), spec.sinks[0].cwe)
        verdict: Verdict | None = None
        critic_done = False
        limit = spec.max_steps
        step = 0
        try:
            while step < limit:
                step += 1
                inv.steps = step
                action, raw = self.llm.act(messages, candidate=candidate.key, step=step)
                messages.append({"role": "assistant", "content": raw})
                if action is None:
                    obs = '{"error": "invalid output: reply with one JSON object {thought, action, args}"}'
                elif action["action"] == "conclude":
                    try:
                        proposed = Verdict.model_validate(action["args"])
                    except ValidationError as exc:
                        errs = "; ".join(f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in exc.errors()[:4])
                        obs = json.dumps({"error": f"invalid conclude args: {errs}"})
                    else:
                        pending = self._unaddressed(proposed, hints) if proposed.vulnerable and not critic_done else []
                        if not pending:
                            verdict = proposed
                            break
                        # crítico: una sola vez, aunque sea el último paso
                        critic_done = True
                        limit = max(limit, step + 1)
                        msg = self._critic_message(spec, pending)
                        messages.append({"role": "user", "content": msg})
                        self.trace.add("critic", candidate=candidate.key, step=step, pending=[
                            {"file": f, "line": ln, "text": t, "sink_class": c} for f, ln, t, c in pending],
                            content=msg)
                        continue
                elif action["action"] in TOOL_NAMES:
                    resp = self._tool(inv, action["action"], action["args"], "model", step)
                    obs = _compact(resp, self.config.obs_tokens)
                    if resp.get("error"):
                        obs += (f"\nHint: a node is a file and line like '{candidate.file}:{candidate.start}' or a "
                                f"function id like '{candidate.file}::{candidate.function}' (no brackets); function "
                                "ids come from find_symbol.")
                else:
                    obs = json.dumps({"error": f"unknown action {action['action']!r}"})
                remaining = limit - step
                suffix = "\nYou have ONE turn left: conclude now." if remaining == 1 else (
                    f"\n({remaining} turns left)")
                messages.append({"role": "user", "content": f"OBSERVATION: {obs}{suffix}"})
                self.trace.add("observation", candidate=candidate.key, step=step, content=messages[-1]["content"])
        except CostLimitReached as exc:
            inv.status = "cost_limit"
            self.trace.add("cost_limit", candidate=candidate.key, detail=str(exc))
            self._partial(spec, inv)
            self.last = inv  # el orquestador recupera el finding parcial
            raise

        if verdict is None:
            inv.status = "budget_exhausted"
            self.trace.add("budget_exhausted", candidate=candidate.key, steps=inv.steps)
            self._partial(spec, inv)
            return inv

        outcome = finalize(verdict, reader=self.reader, tools=inv.tools, default_cwe=default_cwe,
                           is_sink=lambda f, ln: self._is_sink(spec, f, ln))
        inv.verdict = verdict.model_dump()
        inv.reasoning = outcome.reasoning
        if outcome.finding is not None:
            inv.status = "reported"
            inv.findings.append(outcome.finding)
        else:
            inv.status = "not_vulnerable"
        self.trace.add("verdict", candidate=candidate.key, status=inv.status, verdict=inv.verdict,
                       checks=[{"role": c.role, "file": c.hop.file, "line": c.hop.line, "ok": c.ok, "actual": c.actual,
                                "note": c.note} for c in outcome.checks],
                       rules=outcome.rules, finding=outcome.finding.model_dump() if outcome.finding else None,
                       reasoning=outcome.reasoning)
        return inv

    def _unaddressed(self, v: Verdict, hints: list[tuple[str, int, str, str]]) -> list[tuple[str, int, str, str]]:
        """Pistas que el veredicto no evaluó. Un sanitizador citado cuenta solo si su expresión
        está de verdad en esa línea: una cita alucinada no "evalúa" nada."""
        judged = []
        for san in v.sanitizers:
            if san.line is None:
                continue
            hop = Hop(file=san.file or v.sink.file, line=san.line, expr=san.expr)
            if check_hop(self.reader, "sanitizador", hop).ok:
                judged.append((hop.file, hop.line))
        return [h for h in hints if not any(f.strip("./") == h[0] and abs(ln - h[1]) <= 1 for f, ln in judged)]

    def _is_sink(self, spec: Specialist, file: str, line: int) -> bool:
        lines = self.reader.lines(file) or []
        return any(sink.matches_at(lines, ln - 1) for sink in spec.sinks for ln in (line - 1, line, line + 1))

    @staticmethod
    def _critic_message(spec: Specialist, pending: list[tuple[str, int, str, str]]) -> str:
        classes = spec.sink_classes()
        rows = "\n".join(f"- {f}:{ln}: {txt}" for f, ln, txt, _ in pending)
        guide = "\n".join(f"- {c}: {classes[c].sanitizers}" for c in sorted({p[3] for p in pending}) if c in classes)
        return ("Before I accept this verdict: it does not evaluate these lines, which look like sanitizers on the "
                f"way to the sink:\n{rows}\nFor each one decide whether it is CORRECT for the sink "
                f"(guidance below), then conclude again listing them in 'sanitizers' with correct_for_sink true or "
                f"false and why.\n{guide}")

    def _partial(self, spec: Specialist, inv: Investigation) -> None:
        sinks = inv.candidate.sink_triggers()
        if not sinks:
            self.trace.add("no_conclusion", candidate=inv.candidate.key,
                           detail="sin sumidero conocido: no hay ubicación que reportar")
            return
        t = next((x for x in sinks if x.changed), sinks[0])
        observed: list[str] = []
        for rec in inv.tools:
            if rec.tool == "trace_dataflow":
                for p in rec.response.get("results") or []:
                    observed = [f"{s['file']}:{s['line']} `{s['expr']}`" for s in p.get("steps", [])]
                    break
        f = partial_finding(sink_file=t.file, sink_line=t.line, sink_text=t.text, cwe=t.cwe or spec.sinks[0].cwe,
                            observed=observed, tools=inv.tools, steps=spec.max_steps)
        inv.findings.append(f)
        self.trace.add("partial_finding", candidate=inv.candidate.key, finding=f.model_dump())
