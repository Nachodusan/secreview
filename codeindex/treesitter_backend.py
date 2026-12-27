"""Backend tree-sitter: fallback sintáctico, sin CodeQL.

Qué garantiza (ver CAPABILITIES):
  - find_symbol / get_source: exactos. Las definiciones son hechos sintácticos.
  - find_callers / find_callees: APROXIMADOS. Las llamadas se resuelven por nombre
    (imports, self.x(), funciones del módulo). Los métodos sobre objetos de tipo
    desconocido se resuelven a todos los métodos con ese nombre. Siempre complete=false.
  - trace_dataflow: APROXIMADO e intraprocedural. Sigue asignaciones dentro de una
    función, sin sanitizadores ni alias. "Sin camino" nunca es concluyente.
  - list_entrypoints: patrones de entrypoints.yaml; nunca exhaustivo.

Caché: un archivo JSON por (contenido del archivo, versión del extractor). Reindexar
después de un commit solo reparsea los archivos que cambiaron.
"""

from __future__ import annotations

import posixpath
import time
from pathlib import Path

from codeindex.base import (
    DEFAULT_LIST_TOKENS,
    DEFAULT_SOURCE_TOKENS,
    function_id,
    parse_function_id,
    parse_node,
    read_source,
)
from codeindex.budget import fit_list
from codeindex.entrypoints import load_profiles, match_file, match_text_files
from codeindex.models import (
    CalleeHit,
    CallerHit,
    Capabilities,
    Capability,
    EntrypointHit,
    FlowPath,
    FlowStep,
    SourceResponse,
    SymbolHit,
    ToolResponse,
)
from codeindex.repo import LANG_BY_EXT, file_hash, fingerprint, list_files
from codeindex.ts_extract import EXTRACTOR_VERSION, FileFacts, TCall, extract

CAPABILITIES = Capabilities(
    backend="treesitter",
    find_symbol=Capability(level="exact", notes="definiciones sintácticas (def/class/function/métodos/variables de módulo)"),
    get_source=Capability(level="exact"),
    find_callers=Capability(level="approximate",
                            notes="resolución por nombre: puede faltar un llamador (alias, reflexión, callbacks) "
                                  "o sobrar uno (métodos homónimos en otras clases)"),
    find_callees=Capability(level="approximate", notes="mismo criterio que find_callers"),
    trace_dataflow=Capability(level="approximate",
                              notes="solo intraprocedural y por nombres de variable; no ve sanitizadores, alias ni "
                                    "flujo entre funciones. Una respuesta vacía NO significa que no haya camino"),
    list_entrypoints=Capability(level="approximate", notes="patrones de entrypoints.yaml; nunca exhaustivo"),
)

_JS_EXTS = (".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs")
MAX_CANDIDATES = 5


class TreeSitterIndex:
    backend = "treesitter"
    capabilities = CAPABILITIES

    def __init__(self, repo: Path, cache_dir: Path, *, entrypoints_file: Path | None = None) -> None:
        self.repo = repo.resolve()
        self.cache_dir = cache_dir
        self.entrypoints_file = entrypoints_file
        self.files: list[str] = []
        self.facts: dict[str, FileFacts] = {}
        self.stats = {"parsed": 0, "reused": 0}
        self._edges: list[tuple[str, TCall, list[tuple[str, str]]]] = []

    # ------------------------------------------------------------------ construcción
    def _cache_path(self, sha: str, lang: str) -> Path:
        return self.cache_dir / "treesitter" / sha[:2] / f"{sha}-{lang}-v{EXTRACTOR_VERSION}.json"

    def build(self) -> TreeSitterIndex:
        self.files = list_files(self.repo)
        self.fingerprint = fingerprint(self.repo, self.files)
        for rel in self.files:
            lang = LANG_BY_EXT.get(Path(rel).suffix)
            if lang is None:
                continue
            path = self.repo / rel
            sha = file_hash(path)
            cp = self._cache_path(sha, lang)
            facts: FileFacts | None = None
            if cp.exists():
                try:
                    facts = FileFacts.model_validate_json(cp.read_text(encoding="utf-8"))
                    self.stats["reused"] += 1
                except ValueError:
                    facts = None
            if facts is None:
                facts = extract(rel, lang, path.read_bytes(), sha)
                cp.parent.mkdir(parents=True, exist_ok=True)
                cp.write_text(facts.model_dump_json(), encoding="utf-8")
                self.stats["parsed"] += 1
            facts.path = rel  # el mismo contenido puede estar en otra ruta
            self.facts[rel] = facts
        self._module_files = self._python_modules()
        self._edges = [(path, call, self._resolve(self.facts[path], call))
                       for path in sorted(self.facts) for call in self.facts[path].calls]
        return self

    def _python_modules(self) -> dict[str, str]:
        """Nombre de módulo -> archivo. Cada archivo se registra con su ruta completa
        ('src.pyload.core.x') y relativa a la raíz de paquetes ('pyload.core.x'): la raíz
        es el primer directorio hacia arriba que ya no tiene __init__.py."""
        py = {rel for rel, f in self.facts.items() if f.lang == "python"}
        out: dict[str, str] = {}
        for rel in sorted(py):
            parts = rel[:-3].split("/")
            if parts[-1] == "__init__":
                parts = parts[:-1]
            if not parts:
                continue
            out.setdefault(".".join(parts), rel)
            # subir mientras el directorio contenedor sea un paquete
            dirs = rel.split("/")[:-1]
            root = len(dirs)
            while root > 0 and "/".join(dirs[:root] + ["__init__.py"]) in py:
                root -= 1
            if root:
                out.setdefault(".".join(parts[root:]), rel)
        return out

    # ------------------------------------------------------------------ resolución
    def _module_defs(self, rel: str) -> dict[str, str]:
        """Funciones y clases de nivel de módulo: nombre -> qualname."""
        f = self.facts.get(rel)
        if f is None:
            return {}
        return {s.name: s.qualname for s in f.symbols if s.qualname == s.name and s.kind in ("function", "class")}

    def _callable(self, rel: str, qual: str) -> str:
        """Una llamada a una clase va a su constructor, como en CodeQL."""
        f = self.facts[rel]
        sym = next((s for s in f.symbols if s.qualname == qual), None)
        if sym is not None and sym.kind == "class":
            ctor = "__init__" if f.lang == "python" else "constructor"
            if any(s.qualname == f"{qual}.{ctor}" for s in f.symbols):
                return f"{qual}.{ctor}"
        return qual

    def _resolve_module(self, facts: FileFacts, module: str) -> str | None:
        if facts.lang == "python":
            if module.startswith("."):
                level = len(module) - len(module.lstrip("."))
                pkg = facts.path.split("/")[:-1]
                pkg = pkg[: len(pkg) - (level - 1)] if level > 1 else pkg
                module = ".".join(pkg + ([module.lstrip(".")] if module.lstrip(".") else []))
            return self._module_files.get(module)
        if not module.startswith("."):
            return None
        base = posixpath.normpath(posixpath.join(posixpath.dirname(facts.path), module))
        for cand in [base, *(base + e for e in _JS_EXTS), *(f"{base}/index{e}" for e in _JS_EXTS)]:
            if cand in self.facts:
                return cand
        return None

    def _resolve(self, facts: FileFacts, call: TCall) -> list[tuple[str, str]]:
        parts = call.callee.split(".")
        if "?" in parts[0] or not parts[0]:
            return []
        imports = {i.alias: i for i in facts.imports}
        local = self._module_defs(facts.path)
        if len(parts) == 1:
            name = parts[0]
            if name in local:
                return [(facts.path, self._callable(facts.path, local[name]))]
            imp = imports.get(name)
            if imp is not None and imp.name:
                target = self._resolve_module(facts, imp.module)
                if target and imp.name in self._module_defs(target):
                    return [(target, self._callable(target, self._module_defs(target)[imp.name]))]
            return []
        head, attr = parts[0], parts[-1]
        if head in ("self", "this") and len(parts) == 2:
            cls = call.caller.rsplit(".", 1)[0] if "." in call.caller else None
            if cls and any(s.qualname == f"{cls}.{attr}" for s in facts.symbols):
                return [(facts.path, f"{cls}.{attr}")]
        imp = imports.get(head)
        if imp is not None and len(parts) == 2:
            module = imp.module if imp.name is None else (
                f"{imp.module}.{imp.name}" if facts.lang == "python" else imp.module)
            target = self._resolve_module(facts, module)
            if target and attr in self._module_defs(target):
                return [(target, self._callable(target, self._module_defs(target)[attr]))]
            if target:
                return []
        # método sobre un objeto de tipo desconocido: todos los métodos con ese nombre
        cands = [(rel, s.qualname) for rel, f in self.facts.items() for s in f.symbols
                 if s.kind == "method" and s.name == attr]
        return cands if 0 < len(cands) <= MAX_CANDIDATES else []

    # ------------------------------------------------------------------ herramientas
    def _response(self, tool: str, items: list, max_tokens: int | None, complete: bool, notes: list[str]):
        kept, truncated = fit_list(items, max_tokens)
        return ToolResponse(tool=tool, backend="treesitter", complete=complete, truncated=truncated,
                            total=len(items), notes=notes, results=kept)

    def find_symbol(self, name: str, kind: str | None = None, *, max_tokens: int | None = DEFAULT_LIST_TOKENS
                    ) -> ToolResponse[SymbolHit]:
        hits = []
        for rel in sorted(self.facts):
            for s in self.facts[rel].symbols:
                if (s.name == name or s.qualname == name) and (kind is None or s.kind == kind):
                    hits.append(SymbolHit(id=function_id(rel, s.qualname), file=rel, line=s.line, kind=s.kind,
                                          signature=s.signature, end_line=s.end_line))
        broken = [f for f in sorted(self.facts) if self.facts[f].error]
        notes = []
        if broken:
            notes.append(f"{len(broken)} archivos con errores de sintaxis (p. ej. {', '.join(broken[:3])}): "
                         "una definición en ellos puede faltar")
        return self._response("find_symbol", hits, max_tokens, True, notes)

    def get_source(self, file: str, start: int, end: int, *, max_tokens: int | None = DEFAULT_SOURCE_TOKENS
                   ) -> SourceResponse:
        return read_source(self.repo, "treesitter", file, start, end, max_tokens, set(self.files))

    def _targets(self, fid: str) -> set[tuple[str, str]]:
        file, qual = parse_function_id(fid)
        out = {(file, qual)}
        if file in self.facts:
            out.add((file, self._callable(file, qual)))
        return out

    def find_callers(self, function_id_: str, *, max_tokens: int | None = DEFAULT_LIST_TOKENS
                     ) -> ToolResponse[CallerHit]:
        targets = self._targets(function_id_)
        hits = [CallerHit(file=path, line=call.line, caller_id=function_id(path, call.caller))
                for path, call, cands in self._edges if targets & set(cands)]
        return self._response("find_callers", hits, max_tokens, False,
                              ["resolución por nombre (tree-sitter): puede faltar o sobrar algún llamador"])

    def find_callees(self, function_id_: str, *, max_tokens: int | None = DEFAULT_LIST_TOKENS
                     ) -> ToolResponse[CalleeHit]:
        file, qual = parse_function_id(function_id_)
        hits: list[CalleeHit] = []
        for path, call, cands in self._edges:
            if path != file or call.caller != qual:
                continue
            if cands:
                hits.extend(CalleeHit(file=path, line=call.line, callee_id=function_id(f, q)) for f, q in cands)
            else:
                hits.append(CalleeHit(file=path, line=call.line, callee_id=f"external::{call.callee}", resolved=False))
        notes = ["resolución por nombre (tree-sitter): los métodos sobre objetos se resuelven a todos los homónimos"]
        if file not in self.facts:
            notes.append(f"el archivo {file!r} no está en el índice")
        return self._response("find_callees", hits, max_tokens, False, notes)

    def _scope_at(self, facts: FileFacts, line: int) -> tuple[str, int, int, list[str]]:
        best = None
        for s in facts.scopes:
            if s.start <= line <= s.end and (best is None or s.end - s.start < best.end - best.start):
                best = s
        if best is None:
            return "<module>", 1, 10**9, []
        return best.qualname, best.start, best.end, best.params

    def trace_dataflow(self, from_node: str, to_node: str, *, max_tokens: int | None = DEFAULT_LIST_TOKENS,
                       timeout: float | None = None) -> ToolResponse[FlowPath]:
        notes = ["tree-sitter: flujo solo intraprocedural y por nombres; una respuesta vacía no es concluyente"]
        try:
            src, dst = parse_node(from_node), parse_node(to_node)
        except ValueError as exc:
            return ToolResponse(tool="trace_dataflow", backend="treesitter", complete=False, error=str(exc))
        deadline = time.monotonic() + (timeout or 30.0)
        facts = self.facts.get(src.file)
        if facts is None or dst.file != src.file:
            if dst.file != src.file:
                notes.append("origen y destino están en archivos distintos: hace falta flujo interprocedural")
            return ToolResponse(tool="trace_dataflow", backend="treesitter", complete=False, notes=notes)

        if src.kind == "function":
            scope = src.qualname or ""
            sc = next((s for s in facts.scopes if s.qualname == scope), None)
            if sc is None:
                return ToolResponse(tool="trace_dataflow", backend="treesitter", complete=False, notes=notes,
                                    error=f"no encuentro la función {from_node}")
            start, end, tainted = sc.start, sc.end, set(sc.params)
            steps = [FlowStep(file=src.file, line=sc.start, expr=self._line_text(src.file, sc.start))]
        else:
            scope, start, end, _ = self._scope_at(facts, src.line or 0)
            here = [a for a in facts.assigns if a.line == src.line and a.scope == scope and a.targets]
            tainted = {t for a in here for t in a.targets} or set(facts.names_by_line.get(src.line or 0, []))
            start = src.line or start
            steps = [FlowStep(file=src.file, line=start, expr=self._line_text(src.file, start))]

        if dst.kind == "line":
            dscope, *_ = self._scope_at(facts, dst.line or 0)
            if dscope != scope:
                notes.append(f"el destino está en otra función ({dscope}): hace falta flujo interprocedural")
                return ToolResponse(tool="trace_dataflow", backend="treesitter", complete=False, notes=notes)
            stop = dst.line or end
        else:
            stop = end

        for a in sorted((a for a in facts.assigns if a.scope == scope and start < a.line <= stop), key=lambda a: a.line):
            if time.monotonic() > deadline:
                return ToolResponse(tool="trace_dataflow", backend="treesitter", complete=False, timed_out=True,
                                    notes=notes, error="timeout")
            if tainted & set(a.uses) and a.targets:
                tainted |= set(a.targets)
                steps.append(FlowStep(file=src.file, line=a.line, expr=self._line_text(src.file, a.line)))

        found = False
        if dst.kind == "line":
            found = bool(tainted & set(facts.names_by_line.get(dst.line or 0, [])))
            if found and steps[-1].line != dst.line:
                steps.append(FlowStep(file=dst.file, line=dst.line or 0, expr=self._line_text(dst.file, dst.line or 0)))
        else:
            targets = self._targets(function_id(dst.file, dst.qualname or ""))
            for path, call, cands in self._edges:
                if path == src.file and call.caller == scope and start <= call.line <= stop and targets & set(cands):
                    if any(tainted & set(arg) for arg in call.args):
                        steps.append(FlowStep(file=path, line=call.line, expr=self._line_text(path, call.line)))
                        found = True
                        break
        paths = [FlowPath(steps=steps)] if found else []
        return self._response("trace_dataflow", paths, max_tokens, False, notes)

    def _line_text(self, rel: str, line: int) -> str:
        try:
            return (self.repo / rel).read_text(encoding="utf-8", errors="replace").splitlines()[line - 1].strip()
        except (OSError, IndexError):
            return ""

    def list_entrypoints(self, kind: str | None = None, *, max_tokens: int | None = DEFAULT_LIST_TOKENS
                         ) -> ToolResponse[EntrypointHit]:
        profiles = load_profiles(self.repo, self.entrypoints_file)
        selected, notes = select_profiles(profiles, kind)
        hits = entrypoint_hits(self.repo, self.files, self.facts, selected, kind)
        notes.append("patrones de entrypoints.yaml: una fuente sin patrón declarado no aparece")
        return self._response("list_entrypoints", hits, max_tokens, False, notes)


def select_profiles(profiles: dict, kind: str | None) -> tuple[list, list[str]]:
    """`kind` puede ser un perfil ('api_web'), un tipo ('api_web.query_params') o None (todos)."""
    if kind is None or kind == "all":
        return list(profiles.values()), []
    name = kind.split(".", 1)[0]
    if name not in profiles:
        return [], [f"perfil desconocido {name!r}; disponibles: {', '.join(sorted(profiles))}"]
    return [profiles[name]], []


def entrypoint_hits(repo: Path, files: list[str], facts: dict[str, FileFacts], profiles: list,
                    kind: str | None) -> list[EntrypointHit]:
    hits: list[EntrypointHit] = []
    for profile in profiles:
        for rel in sorted(facts):
            hits.extend(match_file(facts[rel], profile))
        hits.extend(match_text_files(repo, files, profile))
    if kind and "." in kind:
        hits = [h for h in hits if h.entry_type == kind]
    return sorted(hits, key=lambda h: (h.file, h.line, h.entry_type))
