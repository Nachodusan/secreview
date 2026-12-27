"""Paso 1: candidatos. Semgrep con las reglas de llm_audit (y, si el índice es CodeQL, la query
de flujo salida-del-LLM → sumidero), deduplicados con la misma lógica de la fase 4."""

from __future__ import annotations

import json
import re
import tempfile
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

import yaml

from scoring.cwe import normalize_cwe
from triage.dedupe import cluster, merged_fields, representative
from triage.models import Origin
from triage.semgrep import run_semgrep, sarif_to_origins

RULES_DIR = Path(__file__).with_name("rules")
QL_DIR = Path(__file__).with_name("ql")

# CWE -> categoría del system prompt, para lo que no trae metadata (CodeQL)
_CLASS_BY_CWE = {"CWE-79": "xss", "CWE-94": "code_injection", "CWE-78": "code_injection", "CWE-1336": "code_injection",
                 "CWE-22": "path_traversal", "CWE-918": "ssrf", "CWE-502": "deserialization",
                 "CWE-1427": "prompt_injection", "CWE-862": "excessive_agency", "CWE-798": "sensitive_data_leakage",
                 "CWE-200": "sensitive_data_leakage", "CWE-494": "insecure_model_loading"}


@lru_cache(maxsize=8)
def rule_metadata(rules_dirs: tuple[Path, ...] = (RULES_DIR,)) -> dict[str, dict]:
    """id corto de la regla -> {message, cwe, llm_class, confidence, source_kind}."""
    out: dict[str, dict] = {}
    for p in sorted(x for d in rules_dirs for x in d.glob("*.yaml")):
        for rule in yaml.safe_load(p.read_text(encoding="utf-8"))["rules"]:
            meta = rule.get("metadata") or {}
            out[rule["id"]] = {"message": rule.get("message", ""), "cwe": normalize_cwe((meta.get("cwe") or [""])[0]),
                               "llm_class": meta.get("llm_class", "insecure_output_handling"),
                               "confidence": meta.get("confidence", "LOW"),
                               "source_kind": meta.get("source_kind") or _legacy_source_kind(rule["id"])}
    return out


def _legacy_source_kind(rule_id: str) -> str:
    """Las reglas originales no declaran source_kind: las de salida del LLM son llm_output, la de
    input al prompt es http_param, y las que son solo un patrón (sin fuente) quedan como pattern."""
    if "output-to" in rule_id or "codeql-output-flow" in rule_id:
        return "llm_output"
    if "untrusted-input" in rule_id:
        return "http_param"
    return "pattern"


SOURCE_KINDS = ("llm_output", "http_param", "api_arg", "upload", "config", "model_path", "pattern")


def short_rule(rule_id: str | None) -> str:
    return (rule_id or "").split(".")[-1]


@dataclass
class Candidate:
    id: str
    file: str
    line: int
    cwe: str
    family: str
    severity: str
    confidence: float
    llm_class: str
    origins: list[Origin]
    source_lines: list[int] = field(default_factory=list)  # líneas de fuente que dio CodeQL, si las hay
    source_kinds: list[str] = field(default_factory=list)  # qué tipo de fuente originó cada regla que disparó

    @property
    def rules(self) -> list[str]:
        return sorted({short_rule(o.rule_id) for o in self.origins if o.rule_id})


def semgrep_origins(repo: Path, rules_dirs: tuple[Path, ...] = (RULES_DIR,)) -> list[Origin]:
    return [o for d in rules_dirs for o in sarif_to_origins(run_semgrep(repo, rules=d), analyzer="semgrep")]


def codeql_origins(index, ql_dir: Path = QL_DIR) -> tuple[list[Origin], list[str]]:
    """Corre llm_output_flow.ql y classic_flow.ql sobre las bases que ya construyó el índice. Devuelve
    (origins, notas). Con el backend tree-sitter no hay nada que correr."""
    from codeindex.codeql_backend import CodeQLIndex, _run, _tail

    if not isinstance(index, CodeQLIndex):
        return [], ["CodeQL no disponible (índice tree-sitter): solo candidatos de Semgrep"]
    out: list[Origin] = []
    notes: list[str] = []
    for lang in index.languages:
        for qname in ("llm_output_flow", "classic_flow"):
            query = ql_dir / lang / f"{qname}.ql"
            if not query.exists():
                continue
            with tempfile.TemporaryDirectory(prefix="llm-audit-ql-") as tmp:
                bqrs = Path(tmp) / "out.bqrs"
                p = _run([index.codeql, "query", "run", f"--database={index.db_path(lang)}", f"--output={bqrs}",
                          f"--ram={index.ram_mb}", f"--threads={index.threads}", str(query)], index.query_timeout)
                if p.returncode != 0 or not bqrs.exists():
                    notes.append(f"la query {qname} de {lang} falló: {'timeout' if p.timed_out else _tail(p.stderr, 4)}")
                    continue
                d = _run([index.codeql, "bqrs", "decode", "--format=json", "--result-set=#select", str(bqrs)], 300)
                rows = json.loads(d.stdout).get("tuples", []) if d.returncode == 0 else []
            for row in rows:
                file, line, cwe, src_line = row[:4]
                if qname == "llm_output_flow":
                    out.append(Origin(analyzer="codeql", file=file, line=int(line), cwe=cwe, severity="high",
                                      confidence=0.6, rule_id=f"llm-{lang}-codeql-output-flow",
                                      reasoning=f"CodeQL: la salida del LLM de {file}:{src_line} llega a un sumidero "
                                                f"{cwe}. Camino: {file}:{src_line} → {file}:{line}"))
                else:
                    kind = row[4]
                    out.append(Origin(analyzer="codeql", file=file, line=int(line), cwe=cwe, severity="medium",
                                      confidence=0.5 if kind == "http_param" else 0.3,
                                      rule_id=f"classic-{lang}-codeql-{kind.replace('_', '-')}",
                                      reasoning=f"CodeQL: dato de la fuente {kind} de {file}:{src_line} llega a un "
                                                f"sumidero {cwe}. Camino: {file}:{src_line} → {file}:{line}"))
    return out, notes


_SRC_RE = re.compile(r"(?:salida del LLM|fuente \w+) de .+?:(\d+) llega")
_KIND_RE = re.compile(r"fuente (\w+) de ")


def _origin_kind(o: Origin, meta: dict) -> str:
    if m := _KIND_RE.search(o.reasoning):
        return m.group(1)
    return meta.get(short_rule(o.rule_id), {}).get("source_kind") or _legacy_source_kind(short_rule(o.rule_id))


def group(origins: list[Origin], rules_dirs: tuple[Path, ...] = (RULES_DIR,)) -> list[Candidate]:
    meta = rule_metadata(rules_dirs)
    out: list[Candidate] = []
    for g in cluster(origins):
        fields = merged_fields(g)
        rep = representative(g)
        cls = (meta.get(short_rule(rep.rule_id), {}).get("llm_class")
               or ("insecure_output_handling" if "output-flow" in (rep.rule_id or "") else None)
               or _CLASS_BY_CWE.get(fields["cwe"], "insecure_output_handling"))
        srcs = sorted({int(m.group(1)) for o in g for m in [_SRC_RE.search(o.reasoning)] if m})
        kinds = sorted({_origin_kind(o, meta) for o in g})
        out.append(Candidate(id="", llm_class=cls, origins=g, source_lines=srcs, source_kinds=kinds, **fields))
    return out


def assign_ids(cands: list[Candidate], repo: Path) -> None:
    """Mismo hash semántico que la fase 4: sobrevive a corrimientos de línea."""
    from triage.suppress import FunctionLocator, line_text, semantic_hash

    loc = FunctionLocator(repo)
    for c in cands:
        c.id = semantic_hash(c.file, c.family, loc.function_at(c.file, c.line), line_text(repo, c.file, c.line))


def collect(repo: Path, index=None, *, use_semgrep: bool = True, profile=None) -> tuple[list[Candidate], list[str]]:
    from llm_audit.config import get_profile

    prof = profile or get_profile(None)
    origins: list[Origin] = []
    notes: list[str] = []
    if use_semgrep:
        origins += semgrep_origins(repo, prof.rules_dirs)
    if index is not None:
        extra, n = codeql_origins(index, prof.ql_dir)
        origins += extra
        notes += n
    cands = group(origins, prof.rules_dirs)
    assign_ids(cands, repo)
    return cands, notes
