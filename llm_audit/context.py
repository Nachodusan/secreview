"""Paso 2: armado del contexto de cada candidato con el índice de la fase 2.

Bloques, en orden de prioridad (si no entran todos en el presupuesto se cortan los últimos y
queda anotado):
  1. la función que contiene el sumidero (o una ventana alrededor si es muy larga o está a nivel de módulo);
  2. las funciones de las líneas de fuente que dio CodeQL, si están en otra función;
  3. la cabecera del módulo (imports y constantes: allowlists, directorios base, claves);
  4. los llamadores de la función del sumidero (de dónde vienen los datos);
  5. las funciones del repo que llama la función del sumidero (validadores, confirmaciones).

Para deserialización (pickle, torch.load, joblib, yaml) se agrega además el ORIGEN del dato: las
asignaciones de la variable que se deserializa, siguiendo `with open(x) as f` y `x = ...` hasta tres
saltos dentro de la función, y si termina en un parámetro, se dice cuál (los llamadores ya se muestran).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from codeindex.base import function_id, parse_function_id
from codeindex.budget import approx_tokens
from llm_audit.candidates import Candidate, rule_metadata, short_rule
from triage.suppress import FunctionLocator

DEFAULT_MAX_TOKENS = 5000
MAX_FUNCTION_LINES = 80
WINDOW = 25
MAX_RELATED = 3
DESER_CWES = {"CWE-502"}
# --- evidencia de validación de rutas (feature "path_guards", perfil v4) ----------------------------
PATH_CWES = {"CWE-22", "CWE-23", "CWE-29", "CWE-35", "CWE-36", "CWE-73", "CWE-59"}
_NORMALIZE = re.compile(r"\b(realpath|abspath|normpath)\(|\.resolve\(|path\.(resolve|normalize)\(|fs\.realpath|realpathSync")
_CONTAIN = re.compile(r"startswith\(|startsWith\(|commonpath\(|is_relative_to\(|\.relative_to\(|path\.relative\(|"
                      r"safe_join\(|isPathInside|is_within|within_directory|is_safe_path")
_REDUCE = re.compile(r"secure_filename\(|os\.path\.basename\(|path\.basename\(|\bbasename\(")
_DOTDOT = re.compile(r"""['"]\.\.['"]|\.\./|includes\(['"]\.\.""")
_ALLOW = re.compile(r"\b(not in|in)\s+[A-Z_]{3,}|allow(ed)?_?(list|paths|dirs)|whitelist|ALLOWED")


def path_guard_evidence(lines: list[str], ranges: list[tuple[int, int]], sink: int) -> tuple[str, list[tuple[int, str]]]:
    """Busca guardas de rutas en las funciones del camino (la del sink y sus llamadores mostrados).
    Devuelve (resumen, líneas). No decide: es evidencia para el modelo."""
    hits: list[tuple[int, str, str]] = []
    for a, b in ranges:
        for i in range(max(1, a), min(b, len(lines)) + 1):
            t = lines[i - 1]
            if t.lstrip().startswith(("#", "//", "*")):
                continue
            for kind, rx in (("normalization", _NORMALIZE), ("containment check", _CONTAIN),
                             ("filename reduction", _REDUCE), ("'..' check", _DOTDOT), ("allowlist", _ALLOW)):
                if rx.search(t):
                    hits.append((i, kind, t.strip()[:120]))
    kinds = {k for _, k, _ in hits}
    if "containment check" in kinds and "normalization" in kinds:
        summary = "normalization followed by a containment/prefix check was found"
    elif "filename reduction" in kinds:
        summary = "the path component is reduced to a plain file name"
    elif "containment check" in kinds:
        summary = "a prefix/containment check was found but WITHOUT normalizing the path first"
    elif "normalization" in kinds:
        summary = "the path is normalized but there is NO containment check"
    elif kinds:
        summary = "only partial checks (" + ", ".join(sorted(kinds)) + ")"
    else:
        summary = "no path validation was found in the functions shown"
    seen: set[int] = set()
    lines_out = []
    for i, kind, t in hits:
        if i not in seen:
            seen.add(i)
            lines_out.append((i, f"[{kind}] {t}"))
    return summary, lines_out[:10]


_NOT_VARS = {"self", "cls", "with", "open", "as", "rb", "r", "w", "wb", "f", "str", "int", "None", "True", "False",
             "os", "path", "Path", "io", "pickle", "torch", "json", "for", "in", "if", "else", "not", "and", "or"}
_DESER_ARG = re.compile(r"(?:pickle|cloudpickle|dill|joblib|marshal|torch|yaml|np|numpy|pd|pandas|smio)\.\w*load\w*\(\s*"
                        r"([A-Za-z_][\w.]*)|([A-Za-z_][\w.]*)\.recv_pyobj\(")


@dataclass
class AuditContext:
    rules: str
    code: str
    shown: set[tuple[str, int]]
    notes: list[str] = field(default_factory=list)
    omitted: list[str] = field(default_factory=list)
    tokens: int = 0


class ContextBuilder:
    def __init__(self, repo: Path, index=None, *, max_tokens: int = DEFAULT_MAX_TOKENS, profile=None) -> None:
        from llm_audit.config import get_profile

        self.profile = profile or get_profile(None)
        self.repo = repo
        self.index = index
        self.max_tokens = max_tokens
        self.locator = FunctionLocator(repo)
        self._lines: dict[str, list[str]] = {}

    def lines(self, rel: str) -> list[str]:
        if rel not in self._lines:
            try:
                self._lines[rel] = (self.repo / rel).read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                self._lines[rel] = []
        return self._lines[rel]

    def _scope_range(self, rel: str, line: int) -> tuple[int, int, str]:
        scope = self.locator.scope_at(rel, line)
        n = len(self.lines(rel))
        if scope is not None and scope.end - scope.start + 1 <= MAX_FUNCTION_LINES:
            return self._with_decorators(rel, scope.start), scope.end, scope.qualname
        name = scope.qualname if scope else "<module>"
        return max(1, line - WINDOW), min(n, line + WINDOW), name

    def _with_decorators(self, rel: str, start: int) -> int:
        """Incluye los decoradores (@app.get, @tool): dicen de dónde vienen los datos."""
        lines = self.lines(rel)
        while start > 1 and lines[start - 2].lstrip().startswith("@"):
            start -= 1
        return start

    def _scope_by_name(self, rel: str, qual: str):
        self.locator.scope_at(rel, 1)  # fuerza el parseo
        facts = self.locator._facts.get(rel)
        return next((s for s in getattr(facts, "scopes", []) if s.qualname == qual), None)

    def _module_header(self, rel: str) -> tuple[int, int] | None:
        """Imports y constantes: desde el principio hasta la primera definición."""
        lines = self.lines(rel)
        end = 0
        for i, ln in enumerate(lines, 1):
            s = ln.lstrip()
            if s.startswith(("def ", "async def ", "class ", "@", "function ", "app.", "export function")):
                break
            end = i
        return (1, min(end, 40)) if end else None

    def _block(self, label: str, rel: str, start: int, end: int, mark: set[int]) -> tuple[str, set[tuple[str, int]]]:
        lines = self.lines(rel)
        start, end = max(1, start), min(len(lines), end)
        body = "\n".join(f"{'>' if i in mark else ' '}{i:>5} | {lines[i - 1]}" for i in range(start, end + 1))
        return f"### {rel} lines {start}-{end} ({label})\n{body}", {(rel, i) for i in range(start, end + 1)}

    def _related(self, c: Candidate, qual: str, notes: list[str]) -> tuple[list[tuple], list[tuple]]:
        """(llamadores, llamados del repo) de la función del sumidero, según el índice."""
        if self.index is None or qual == "<module>":
            return [], []
        fid = function_id(c.file, qual)
        callers, callees = [], []
        r = self.index.find_callers(fid)
        for hit in r.results[:MAX_RELATED]:
            callers.append((hit.file, hit.line))
        if not r.conclusive:
            notes.append(f"callers of {qual}: index answer is not conclusive ({r.backend}"
                         f"{', ' + r.notes[0] if r.notes else ''}); a framework may call it")
        r = self.index.find_callees(fid)
        for hit in r.results:
            if hit.resolved and not hit.callee_id.startswith("external::") and len(callees) < MAX_RELATED:
                f, q = parse_function_id(hit.callee_id)
                if (f, q) != (c.file, qual):
                    callees.append((f, q))
        return callers, callees

    def data_origin(self, c: Candidate, start: int) -> tuple[list[int], list[str]]:
        """Líneas donde se define lo que se deserializa en la línea del sink, y una nota legible."""
        lines = self.lines(c.file)
        if not 1 <= c.line <= len(lines):
            return [], []
        m = _DESER_ARG.search(" ".join(lines[c.line - 1:c.line + 2]))
        if not m:
            return [], []
        var = (m.group(1) or m.group(2)).split(".")[-1]
        found: list[int] = []
        notes: list[str] = []
        seen = {var}
        frontier = [var]
        for _ in range(3):
            nxt = []
            for v in frontier:
                pat = re.compile(rf"(?:\b{re.escape(v)}\s*(?::[^=]+)?=(?!=)|\bas\s+{re.escape(v)}\b|for\s+{re.escape(v)}\s+in\b)")
                for i in range(c.line - 1, start - 1, -1):
                    if pat.search(lines[i - 1]):
                        found.append(i)
                        notes.append(f"`{v}` is set at {c.file}:{i}: {lines[i - 1].strip()[:120]}")
                        rhs = lines[i - 1].split("=", 1)[-1] if " as " not in lines[i - 1] else lines[i - 1]
                        nxt += [w for w in re.findall(r"(?<![\w.])([A-Za-z_]\w*)(?![\w(])", rhs)
                                if w not in seen and w not in _NOT_VARS]
                        break
                else:
                    sig_end = next((j for j in range(start, min(start + 10, len(lines)) + 1)
                                    if lines[j - 1].rstrip().endswith(":")), start)
                    sig = " ".join(lines[start - 1:sig_end])
                    if re.search(rf"\b{re.escape(v)}\b", sig):
                        notes.append(f"`{v}` is a parameter of the function at {c.file}:{start}: check its callers")
            seen |= set(nxt)
            frontier = nxt[:4]
        if not notes:
            notes.append(f"could not find where `{var}` comes from inside the function")
        return found, ["Origin of the deserialized data: " + " | ".join(notes)]

    def build(self, c: Candidate) -> AuditContext:
        meta = rule_metadata(self.profile.rules_dirs)
        rules = []
        for o in c.origins:
            m = meta.get(short_rule(o.rule_id), {})
            rules.append(f"- [{o.analyzer}] rule {short_rule(o.rule_id) or '?'} at {o.file}:{o.line} ({o.cwe}, "
                         f"class {m.get('llm_class', c.llm_class)}): {m.get('message') or o.reasoning}")
        notes: list[str] = []
        flagged = {o.line for o in c.origins if o.file == c.file} | {c.line}
        start, end, qual = self._scope_range(c.file, c.line)
        blocks: list[tuple[str, str, int, int, set[int]]] = [("sink function " + qual, c.file, start, end, flagged)]
        if c.cwe in DESER_CWES:
            fn_start = (self.locator.scope_at(c.file, c.line).start if self.locator.scope_at(c.file, c.line) else start)
            origin, onotes = self.data_origin(c, fn_start)
            notes += onotes
            for ln in origin:
                if not start <= ln <= end:
                    blocks.insert(1, ("origin of the deserialized data", c.file, ln - 2, ln + 2, {ln}))
        for s in c.source_lines:
            if not start <= s <= end:
                s0, s1, sq = self._scope_range(c.file, s)
                blocks.append((f"LLM call / source in {sq}", c.file, s0, s1, {s}))
        header = self._module_header(c.file)
        if header and header[1] < start:
            blocks.append(("module imports and constants", c.file, header[0], header[1], set()))
        callers, callees = self._related(c, qual, notes)
        if "path_guards" in self.profile.features and c.cwe in PATH_CWES:
            ranges = [(start, c.line)] + [self._scope_range(f, ln)[:2] for f, ln in callers if f == c.file]
            summary, glines = path_guard_evidence(self.lines(c.file), ranges, c.line)
            notes.append("PATH VALIDATION EVIDENCE (between source and sink): " + summary
                         + ("" if not glines else " | " + " | ".join(f"{c.file}:{i}: {t}" for i, t in glines)))
        for f, ln in callers:
            s0, s1, sq = self._scope_range(f, ln)
            blocks.append((f"caller {sq} of {qual}", f, s0, s1, {ln}))
        for f, q in callees:
            sc = self._scope_by_name(f, q)
            if sc is not None and sc.end - sc.start + 1 <= MAX_FUNCTION_LINES:
                blocks.append((f"function {q} called from {qual}", f, self._with_decorators(f, sc.start), sc.end, set()))

        rendered: list[str] = []
        shown: set[tuple[str, int]] = set()
        omitted: list[str] = []
        used = approx_tokens("\n".join(rules))
        for label, f, s0, s1, mark in blocks:
            if all((f, i) in shown for i in range(s0, s1 + 1)):
                continue
            text, lines = self._block(label, f, s0, s1, mark)
            cost = approx_tokens(text)
            if rendered and used + cost > self.max_tokens:
                omitted.append(f"{f}:{s0}-{s1} ({label})")
                continue
            if not rendered and cost > self.max_tokens:  # el sumidero solo ya no entra: ventana chica
                text, lines = self._block(label, f, c.line - 10, c.line + 10, mark)
                cost = approx_tokens(text)
                notes.append(f"the sink function was cut to lines {c.line - 10}-{c.line + 10} to fit the context")
            rendered.append(text)
            shown |= lines
            used += cost
        if omitted:
            notes.append("omitted for context size: " + "; ".join(omitted))
        return AuditContext(rules="\n".join(rules), code="\n\n".join(rendered), shown=shown, notes=notes,
                            omitted=omitted, tokens=used)
