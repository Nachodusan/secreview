"""Contrato de salida del modelo de llm_audit: los campos del system prompt, validados con
pydantic. Igual que en la fase 1, nada se corrige en silencio: cada relajación queda en
`notes`, y una ubicación que no estaba en el input baja el veredicto a NEEDS_REVIEW."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from runner.parse import _load_json

Verdict = Literal["VULNERABLE", "NOT_VULNERABLE", "NEEDS_REVIEW"]
Severity = Literal["critical", "high", "medium", "low"]

# Categorías del system prompt (sección "Scope"), con las palabras que las identifican.
CLASSES: dict[str, tuple[str, ...]] = {
    "prompt_injection": ("prompt injection", "prompt_injection", "injection into prompt"),
    "insecure_output_handling": ("insecure output", "output handling", "insecure_output_handling"),
    "excessive_agency": ("excessive agency", "excessive_agency", "agency"),
    "sensitive_data_leakage": ("sensitive data", "data leakage", "sensitive_data_leakage", "leak", "secret"),
    "insecure_model_loading": ("model/data loading", "model loading", "insecure_model_loading", "deserializ",
                               "trust_remote_code", "loading"),
    "classic_llm_tooling": ("classic", "path traversal", "ssrf", "authentication", "hardcoded",
                            "classic_llm_tooling"),
}


class AuditVerdict(BaseModel):
    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    verdict: Verdict
    class_: str = Field(alias="class")
    cwe: str
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    location: str
    source: str
    sink: str
    data_flow: str
    attack_scenario: str
    poc_input: str | None = None
    fix: str
    missing_context: str | None = None

    def dump(self) -> dict:
        return self.model_dump(by_alias=True)


@dataclass
class VerdictParse:
    ok: bool
    verdict: AuditVerdict | None = None
    error: str | None = None
    mode: str | None = None
    notes: list[str] = field(default_factory=list)


def canonical_class(raw: str) -> str | None:
    low = raw.strip().lower()
    for key, words in CLASSES.items():
        if low == key or any(w in low for w in words):
            return key
    m = re.match(r"^\s*(\d)\b", low)  # "2. Insecure output handling" o solo "2"
    if m and 1 <= int(m.group(1)) <= len(CLASSES):
        return list(CLASSES)[int(m.group(1)) - 1]
    return None


def _normalize(item: dict, notes: list[str]) -> dict:
    item = dict(item)
    v = item.get("verdict")
    if isinstance(v, str):
        n = re.sub(r"[\s-]+", "_", v.strip()).upper()
        if n != v:
            notes.append(f"verdict {v!r}->{n!r}")
        item["verdict"] = n
    sev = item.get("severity")
    if isinstance(sev, str) and sev != sev.strip().lower():
        notes.append(f"severity {sev!r}->{sev.strip().lower()!r}")
        item["severity"] = sev.strip().lower()
    conf = item.get("confidence")
    if isinstance(conf, str):
        try:
            item["confidence"] = conf = float(conf.strip().rstrip("%"))
            notes.append("confidence string->float")
        except ValueError:
            pass
    if isinstance(conf, (int, float)) and not isinstance(conf, bool) and 1.0 < conf <= 100.0:
        notes.append(f"confidence {conf}->{conf / 100} (porcentaje)")
        item["confidence"] = conf / 100
    cwe = item.get("cwe")
    if isinstance(cwe, int):
        item["cwe"] = f"CWE-{cwe}"
        notes.append(f"cwe {cwe}->'CWE-{cwe}'")
    cls = item.get("class")
    if isinstance(cls, str):
        c = canonical_class(cls)
        if c and c != cls:
            notes.append(f"class {cls!r}->{c!r}")
            item["class"] = c
    for k in ("poc_input", "missing_context"):
        if isinstance(item.get(k), str) and item[k].strip().lower() in ("", "null", "none", "n/a"):
            item[k] = None
        elif item.get(k) is not None and not isinstance(item[k], str):
            item[k] = str(item[k])
    return item


def parse_verdict(raw: str, *, lenient: bool = True) -> VerdictParse:
    """Valida la salida cruda contra AuditVerdict. ok=False si no hay JSON o no cumple el esquema."""
    loaded, value, mode = _load_json(raw, lenient)
    if not loaded:
        return VerdictParse(ok=False, error=mode)
    if isinstance(value, list) and len(value) == 1 and isinstance(value[0], dict):
        value = value[0]
    if not isinstance(value, dict):
        return VerdictParse(ok=False, error=f"se esperaba un objeto JSON, llegó {type(value).__name__}", mode=mode)
    notes: list[str] = [] if mode == "strict" else [f"json {mode}"]
    item = _normalize(value, notes)
    try:
        verdict = AuditVerdict.model_validate(item)
    except ValidationError as exc:
        errs = "; ".join(f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in exc.errors()[:5])
        return VerdictParse(ok=False, error=f"no cumple el esquema: {errs}", mode=mode, notes=notes)
    if canonical_class(verdict.class_) is None:
        notes.append(f"class {verdict.class_!r} no es una categoría del scope")
    return VerdictParse(ok=True, verdict=verdict, mode=mode, notes=notes)


_LOC_RE = re.compile(r"^\s*`?(?P<file>[^\s:`]+):(?P<line>\d+)(?:-\d+)?(?::\d+)?`?\s*$")


def location_in_input(location: str, shown: set[tuple[str, int]]) -> bool:
    """La ubicación tiene que ser archivo:línea de una línea que el modelo vio."""
    m = _LOC_RE.match(location or "")
    if not m:
        return False
    file, line = m.group("file"), int(m.group("line"))
    while file.startswith("./"):
        file = file[2:]
    return any(line == ln and (file == f or f.endswith("/" + file) or file.endswith("/" + f)) for f, ln in shown)
