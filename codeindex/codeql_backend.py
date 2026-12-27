"""Backend CodeQL: base de datos por (repo, commit), tablas precalculadas y
taint tracking global para trace_dataflow.

Flujo:
  build():  `codeql database create` por lenguaje (python, javascript) si no está en
            caché, y una pasada de queries de tabla (símbolos, llamadas, fuentes,
            funciones con llamadores indirectos) cuyo resultado se guarda en JSON.
            find_symbol / find_callers / find_callees responden desde esas tablas.
  trace_dataflow(): query path-problem compilada una vez; origen y destino entran como
            predicados externos (--external=pred=archivo.csv), así cambiar de nodos no
            recompila. El resultado se interpreta a SARIF y se parsean los codeFlows.

CodeQL no permite actualizar una base incrementalmente: un commit nuevo reconstruye la
base. Las de commits anteriores quedan en caché (se conservan las últimas KEEP_COMMITS).
"""

from __future__ import annotations

import csv
import json
import os
import shutil
import signal
import subprocess
import tempfile
import time
from dataclasses import dataclass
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
from codeindex.entrypoints import load_profiles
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
from codeindex.repo import LANG_BY_EXT, fingerprint, list_files, repo_cache_dir
from codeindex.sarif import parse_sarif
from codeindex.treesitter_backend import TreeSitterIndex, entrypoint_hits, select_profiles

QL_DIR = Path(__file__).with_name("ql")
# El extractor de JavaScript de CodeQL también indexa el JS embebido en .html.
CODEQL_LANG = {"python": "python", "javascript": "javascript", "typescript": "javascript",
               "html": "javascript"}
TABLES = ("symbols", "calls", "sources", "escapes")
KEEP_COMMITS = 3
# threat model de CodeQL -> perfil de entrypoints.yaml
THREAT_PROFILE = {"remote": "api_web", "commandargs": "cli", "environment": "cli", "stdin": "cli",
                  "file": "generic", "database": "generic"}

CAPABILITIES = Capabilities(
    backend="codeql",
    find_symbol=Capability(level="exact"),
    get_source=Capability(level="exact"),
    find_callers=Capability(
        level="exact",
        notes="call graph de CodeQL (imports, métodos por type tracking). complete=false si la función está "
              "decorada o se usa como valor: la puede invocar un framework o un callback que el grafo no ve"),
    find_callees=Capability(level="exact", notes="todas las llamadas del cuerpo; las no resueltas van como external::"),
    trace_dataflow=Capability(
        level="exact",
        notes="taint tracking global de CodeQL. 'Sin camino' es concluyente dentro de su modelo, que no sigue datos "
              "a través de persistencia (base de datos, archivos), reflexión ni librerías sin modelo"),
    list_entrypoints=Capability(level="approximate",
                                notes="patrones de entrypoints.yaml más las fuentes de los modelos de CodeQL"),
)


class CodeQLUnavailable(RuntimeError):
    pass


class CodeQLBuildError(RuntimeError):
    def __init__(self, language: str, message: str) -> None:
        super().__init__(f"CodeQL no pudo construir la base de {language}: {message}")
        self.language = language


@dataclass
class _Proc:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool
    seconds: float


def _run(cmd: list[str], timeout: float, cwd: Path | None = None) -> _Proc:
    """Corre un comando; si pasa el timeout mata TODO el grupo de procesos (el JVM de
    CodeQL incluido) y lo informa, en vez de dejar un proceso colgado."""
    t0 = time.monotonic()
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd=cwd,
                            start_new_session=True)
    try:
        out, err = proc.communicate(timeout=timeout)
        return _Proc(proc.returncode, out, err, False, time.monotonic() - t0)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        out, err = proc.communicate()
        return _Proc(-9, out or "", err or "", True, time.monotonic() - t0)


def _tail(text: str, n: int = 12) -> str:
    return "\n".join(text.strip().splitlines()[-n:])


class CodeQLIndex:
    backend = "codeql"
    capabilities = CAPABILITIES

    def __init__(self, repo: Path, cache_dir: Path, *, codeql_bin: str | None = None, ram_mb: int = 2048,
                 threads: int = 0, build_timeout: float = 1800, query_timeout: float = 180,
                 entrypoints_file: Path | None = None, languages: list[str] | None = None) -> None:
        self.repo = repo.resolve()
        self.cache_dir = cache_dir
        self.codeql = codeql_bin or shutil.which("codeql")
        if not self.codeql:
            raise CodeQLUnavailable("no encuentro el CLI de CodeQL (brew install --cask codeql)")
        self.ram_mb = ram_mb
        self.threads = threads
        self.build_timeout = build_timeout
        self.query_timeout = query_timeout
        self.entrypoints_file = entrypoints_file
        self.wanted_languages = languages
        self.tables: dict[str, dict[str, list[list]]] = {}
        self.stats: dict[str, object] = {}

    # ------------------------------------------------------------------ construcción
    def _repo_dir(self) -> Path:
        return repo_cache_dir(self.cache_dir / "codeql", self.repo)

    def _commit_dir(self) -> Path:
        return self._repo_dir() / self.fingerprint.key

    def db_path(self, lang: str) -> Path:
        return self._commit_dir() / f"db-{lang}"

    def build(self) -> CodeQLIndex:
        self.files = list_files(self.repo)
        self.fingerprint = fingerprint(self.repo, self.files)
        langs = sorted({CODEQL_LANG[LANG_BY_EXT[Path(f).suffix]] for f in self.files if Path(f).suffix in LANG_BY_EXT})
        if self.wanted_languages:
            langs = [l for l in langs if l in self.wanted_languages]
        self.languages = langs
        self._file_lang = {f: CODEQL_LANG[LANG_BY_EXT[Path(f).suffix]] for f in self.files if Path(f).suffix in LANG_BY_EXT}
        self._commit_dir().mkdir(parents=True, exist_ok=True)
        for lang in langs:
            self._ensure_db(lang)
            self._ensure_tables(lang)
        self._prune_old_commits()
        # Los patrones de entrypoints.yaml se evalúan sobre los hechos de tree-sitter.
        self._ts = TreeSitterIndex(self.repo, self.cache_dir, entrypoints_file=self.entrypoints_file).build()
        self._load()
        return self

    def _ensure_db(self, lang: str) -> None:
        db = self.db_path(lang)
        marker = db / ".secreview-complete"
        if marker.exists():
            self.stats[f"db-{lang}"] = "caché"
            return
        if db.exists():
            shutil.rmtree(db)
        cmd = [self.codeql, "database", "create", str(db), f"--language={lang}", f"--source-root={self.repo}",
               "--overwrite", f"--ram={self.ram_mb}", f"--threads={self.threads}", "-q"]
        p = _run(cmd, self.build_timeout)
        if p.timed_out:
            raise CodeQLBuildError(lang, f"timeout de {self.build_timeout:.0f}s creando la base")
        if p.returncode != 0:
            raise CodeQLBuildError(lang, _tail(p.stderr or p.stdout))
        marker.write_text(json.dumps({"seconds": round(p.seconds, 1)}), encoding="utf-8")
        self.stats[f"db-{lang}"] = f"creada en {p.seconds:.0f}s"

    def _query(self, lang: str, name: str, *, externals: dict[str, list[tuple]] | None = None,
               timeout: float | None = None, workdir: Path) -> tuple[Path | None, _Proc]:
        bqrs = workdir / f"{name}.bqrs"
        cmd = [self.codeql, "query", "run", f"--database={self.db_path(lang)}", f"--output={bqrs}",
               f"--ram={self.ram_mb}", f"--threads={self.threads}"]
        for pred, rows in (externals or {}).items():
            path = workdir / f"{pred}.csv"
            with path.open("w", newline="", encoding="utf-8") as fh:
                csv.writer(fh).writerows(rows)
            cmd.append(f"--external={pred}={path}")
        cmd.append(str(QL_DIR / lang / f"{name}.ql"))
        p = _run(cmd, timeout or self.query_timeout)
        return (bqrs if p.returncode == 0 and bqrs.exists() else None), p

    def _decode(self, bqrs: Path) -> list[list]:
        p = _run([self.codeql, "bqrs", "decode", "--format=json", "--result-set=#select", str(bqrs)], 300)
        if p.returncode != 0:
            raise RuntimeError(f"bqrs decode falló: {_tail(p.stderr)}")
        return json.loads(p.stdout).get("tuples", [])

    def _ensure_tables(self, lang: str) -> None:
        path = self._commit_dir() / f"tables-{lang}.json"
        if path.exists():
            self.tables[lang] = json.loads(path.read_text(encoding="utf-8"))
            return
        out: dict[str, list[list]] = {}
        with tempfile.TemporaryDirectory(prefix="secreview-ql-") as tmp:
            for name in TABLES:
                bqrs, p = self._query(lang, name, timeout=self.build_timeout, workdir=Path(tmp))
                if bqrs is None:
                    why = "timeout" if p.timed_out else _tail(p.stderr or p.stdout)
                    raise CodeQLBuildError(lang, f"la query {name}.ql falló: {why}")
                out[name] = self._decode(bqrs)
        path.write_text(json.dumps(out), encoding="utf-8")
        self.tables[lang] = out

    def _prune_old_commits(self) -> None:
        """Conserva las últimas KEEP_COMMITS bases DE ESTE repo."""
        root = self._repo_dir()
        dirs = sorted((d for d in root.iterdir() if d.is_dir()), key=lambda d: d.stat().st_mtime, reverse=True)
        for old in dirs[KEEP_COMMITS:]:
            if old != self._commit_dir():
                shutil.rmtree(old, ignore_errors=True)

    def _load(self) -> None:
        self._symbols: list[SymbolHit] = []
        self._symbol_names: list[str] = []
        self._calls: list[tuple[str, str, int, str, str, str]] = []
        self._sources: list[tuple[str, int, str, str]] = []
        self._escapes: dict[tuple[str, str], list[str]] = {}
        for lang, t in self.tables.items():
            for file, line, kind, name, qual, sig in t.get("symbols", []):
                self._symbols.append(SymbolHit(id=function_id(file, qual), file=file, line=int(line), kind=kind,
                                               signature=sig))
                self._symbol_names.append(name)
            seen = set()
            for row in t.get("calls", []):
                cf, cq, line, callee, tf, tq = row
                key = (cf, cq, int(line), callee, tf, tq)
                if key in seen or (callee == "?" and not tf):
                    continue
                seen.add(key)
                self._calls.append(key)
            for file, line, tm, desc in t.get("sources", []):
                self._sources.append((file, int(line), tm, desc))
            for file, qual, reason in t.get("escapes", []):
                self._escapes.setdefault((file, qual), []).append(reason)

    # ------------------------------------------------------------------ herramientas
    def _response(self, tool: str, items: list, max_tokens: int | None, complete: bool, notes: list[str]):
        kept, truncated = fit_list(items, max_tokens)
        return ToolResponse(tool=tool, backend="codeql", complete=complete, truncated=truncated, total=len(items),
                            notes=notes, results=kept)

    def find_symbol(self, name: str, kind: str | None = None, *, max_tokens: int | None = DEFAULT_LIST_TOKENS
                    ) -> ToolResponse[SymbolHit]:
        hits = [s for s, n in zip(self._symbols, self._symbol_names)
                if (n == name or s.id.split("::", 1)[1] == name) and (kind is None or s.kind == kind)]
        hits.sort(key=lambda s: (s.file, s.line))
        return self._response("find_symbol", hits, max_tokens, True, [])

    def get_source(self, file: str, start: int, end: int, *, max_tokens: int | None = DEFAULT_SOURCE_TOKENS
                   ) -> SourceResponse:
        return read_source(self.repo, "codeql", file, start, end, max_tokens, set(self.files))

    def _targets(self, file: str, qual: str) -> set[tuple[str, str]]:
        """Una clase se invoca a través de su constructor."""
        out = {(file, qual)}
        for ctor in ("__init__", "constructor"):
            if any(s.id == function_id(file, f"{qual}.{ctor}") for s in self._symbols):
                out.add((file, f"{qual}.{ctor}"))
        return out

    def find_callers(self, function_id_: str, *, max_tokens: int | None = DEFAULT_LIST_TOKENS
                     ) -> ToolResponse[CallerHit]:
        file, qual = parse_function_id(function_id_)
        targets = self._targets(file, qual)
        unique = {(cf, line, cq) for cf, cq, line, _, tf, tq in self._calls if (tf, tq) in targets}
        hits = [CallerHit(file=cf, line=line, caller_id=function_id(cf, cq)) for cf, line, cq in sorted(unique)]
        reasons = sorted({r for t in targets for r in self._escapes.get(t, [])})
        notes = []
        if reasons:
            notes.append(f"la función está {' y '.join(reasons)}: puede tener llamadores indirectos (framework, "
                         "callbacks) que el call graph no ve")
        if not any(s.id in {function_id(f, q) for f, q in targets} for s in self._symbols):
            notes.append(f"no hay ningún símbolo con id {function_id_!r}")
        return self._response("find_callers", hits, max_tokens, not reasons, notes)

    def find_callees(self, function_id_: str, *, max_tokens: int | None = DEFAULT_LIST_TOKENS
                     ) -> ToolResponse[CalleeHit]:
        file, qual = parse_function_id(function_id_)
        hits = []
        for cf, cq, line, callee, tf, tq in sorted(self._calls, key=lambda c: (c[2], c[3])):
            if cf == file and cq == qual:
                if tf:
                    hits.append(CalleeHit(file=cf, line=line, callee_id=function_id(tf, tq)))
                else:
                    hits.append(CalleeHit(file=cf, line=line, callee_id=f"external::{callee}", resolved=False))
        return self._response("find_callees", hits, max_tokens, True,
                              ["las llamadas que CodeQL no resuelve dentro del repo aparecen como external::"])

    def trace_dataflow(self, from_node: str, to_node: str, *, max_tokens: int | None = DEFAULT_LIST_TOKENS,
                       timeout: float | None = None) -> ToolResponse[FlowPath]:
        try:
            src, dst = parse_node(from_node), parse_node(to_node)
        except ValueError as exc:
            return ToolResponse(tool="trace_dataflow", backend="codeql", complete=False, error=str(exc))
        lang = self._file_lang.get(src.file)
        if lang is None or lang not in self.languages:
            return ToolResponse(tool="trace_dataflow", backend="codeql", complete=False,
                                error=f"el archivo de origen {src.file!r} no está en ninguna base de CodeQL")
        if self._file_lang.get(dst.file) != lang:
            return ToolResponse(tool="trace_dataflow", backend="codeql", complete=False,
                                notes=["origen y destino están en lenguajes distintos: CodeQL no modela ese flujo"])
        ext: dict[str, list[tuple]] = {"fromLine": [], "toLine": [], "fromFunction": [], "toFunction": []}
        for ref, prefix in ((src, "from"), (dst, "to")):
            if ref.kind == "line":
                ext[f"{prefix}Line"].append((ref.file, ref.line))
            else:
                ext[f"{prefix}Function"].append((ref.file, ref.qualname))
        limit = timeout or self.query_timeout
        with tempfile.TemporaryDirectory(prefix="secreview-trace-") as tmp:
            work = Path(tmp)
            bqrs, p = self._query(lang, "dataflow", externals=ext, timeout=limit, workdir=work)
            if p.timed_out:
                return ToolResponse(tool="trace_dataflow", backend="codeql", complete=False, timed_out=True,
                                    error=f"timeout: la consulta superó {limit:.0f}s",
                                    notes=["sin resultado: el timeout no dice nada sobre si hay camino"])
            if bqrs is None:
                return ToolResponse(tool="trace_dataflow", backend="codeql", complete=False,
                                    error=f"la query falló: {_tail(p.stderr or p.stdout, 6)}")
            sarif = work / "trace.sarif"
            q = _run([self.codeql, "bqrs", "interpret", "--format=sarif-latest", "-t=kind=path-problem",
                      f"-t=id=secreview/{lang}/trace", f"--source-archive={self.db_path(lang) / 'src.zip'}",
                      f"--source-location-prefix={self.repo}", f"--output={sarif}", str(bqrs)], 300)
            if q.returncode != 0 or not sarif.exists():
                return ToolResponse(tool="trace_dataflow", backend="codeql", complete=False,
                                    error=f"bqrs interpret falló: {_tail(q.stderr, 6)}")
            paths = self._sarif_paths(sarif)
        notes = [f"consulta en {p.seconds:.0f}s"]
        if not paths:
            notes.append("sin camino dentro del modelo de CodeQL (no sigue persistencia ni reflexión)")
        return self._response("trace_dataflow", paths, max_tokens, True, notes)

    def _sarif_paths(self, sarif: Path) -> list[FlowPath]:
        cache: dict[str, list[str]] = {}

        def text(file: str, line: int, c0: int | None, c1: int | None, end_line: int | None) -> str:
            if file not in cache:
                try:
                    cache[file] = (self.repo / file).read_text(encoding="utf-8", errors="replace").splitlines()
                except OSError:
                    cache[file] = []
            lines = cache[file]
            if not 1 <= line <= len(lines):
                return ""
            src = lines[line - 1]
            if c0 and c1 and (end_line in (None, line)):
                return src[c0 - 1 : c1 - 1].strip() or src.strip()
            return src.strip()

        seen: set[tuple] = set()
        out: list[FlowPath] = []
        for run in parse_sarif(sarif):
            for res in run.results:
                for flow in res.code_flows:
                    steps: list[FlowStep] = []
                    for loc in flow:
                        step = FlowStep(file=loc.file, line=loc.start_line,
                                        expr=text(loc.file, loc.start_line, loc.start_column, loc.end_column, loc.end_line))
                        if steps and (steps[-1].file, steps[-1].line) == (step.file, step.line):
                            continue  # varios nodos en la misma línea: uno alcanza
                        steps.append(step)
                    key = tuple((s.file, s.line) for s in steps)
                    if key in seen or any(k[-len(key):] == key for k in seen if len(k) > len(key)):
                        continue
                    seen.add(key)
                    out.append(FlowPath(steps=steps))
        # los caminos que son sufijo de otro más largo sobran
        keys = [tuple((s.file, s.line) for s in p.steps) for p in out]
        return [p for p, k in zip(out, keys) if not any(len(o) > len(k) and o[-len(k):] == k for o in keys)]

    def list_entrypoints(self, kind: str | None = None, *, max_tokens: int | None = DEFAULT_LIST_TOKENS
                         ) -> ToolResponse[EntrypointHit]:
        profiles = load_profiles(self.repo, self.entrypoints_file)
        selected, notes = select_profiles(profiles, kind)
        hits = entrypoint_hits(self.repo, self.files, self._ts.facts, selected, kind)
        wanted = {p.name for p in selected}
        seen = {(h.file, h.line) for h in hits}
        for file, line, tm, desc in self._sources:
            if THREAT_PROFILE.get(tm) in wanted and (kind is None or "." not in kind):
                if (file, line) not in seen:
                    hits.append(EntrypointHit(file=file, line=line, entry_type=f"codeql.{tm}", expr=desc))
        hits.sort(key=lambda h: (h.file, h.line, h.entry_type))
        notes.append("patrones de entrypoints.yaml + fuentes de los modelos de frameworks de CodeQL; no es exhaustivo")
        return self._response("list_entrypoints", hits, max_tokens, False, notes)
