"""Esquemas de lo que se guarda por corrida (results/<run>.json)."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

from runner.corpus import ExpectedFinding
from runner.schema import Finding

CaseStatus = Literal["ok", "ok_retry", "parse_error", "call_error"]
JsonMode = Literal["none", "json", "schema"]


class Attempt(BaseModel):
    """Un llamado al modelo. `raw_output` es la salida cruda antes de parsear."""

    raw_output: str
    done_reason: str | None = None
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_duration_ms: float = 0.0
    load_duration_ms: float = 0.0
    prompt_eval_duration_ms: float = 0.0
    eval_duration_ms: float = 0.0
    wall_ms: float = 0.0
    parse_ok: bool = False
    parse_mode: str | None = None
    parse_error: str | None = None


class ModelOutput(BaseModel):
    """La parte de un resultado que depende solo del modelo (es lo que se cachea)."""

    status: CaseStatus
    parse_mode: str | None = None
    findings: list[Finding] = Field(default_factory=list)
    invalid_findings: list[dict[str, Any]] = Field(default_factory=list)
    normalizations: list[str] = Field(default_factory=list)
    attempts: list[Attempt] = Field(default_factory=list)
    error: str | None = None
    output_truncated: bool = False  # done_reason == "length": se cortó por num_predict
    context_saturated: bool = False  # prompt+salida llegaron a num_ctx: posible truncamiento


class CaseResult(ModelOutput):
    case_id: str
    meta: dict[str, Any]
    ground_truth: list[ExpectedFinding]
    files: dict[str, int]  # archivo -> cantidad de líneas
    case_hash: str
    messages_hash: str
    cached: bool = False

    @property
    def is_clean(self) -> bool:
        return not self.meta.get("cwe")

    @property
    def pair_id(self) -> str | None:
        return self.meta.get("par")

    @property
    def role(self) -> str | None:
        return self.meta.get("rol")


class RunConfig(BaseModel):
    temperature: float = 0.0
    seed: int = 42
    num_ctx: int = 8192
    num_predict: int = 2048
    json_mode: JsonMode = "none"
    lenient_parse: bool = True
    concurrency: int = 2
    line_tolerance: int = 3
    keep_alive: str = "10m"


class ModelRecord(BaseModel):
    name: str
    digest: str | None
    details: dict[str, Any] = Field(default_factory=dict)
    context_length: int | None = None
    ollama_version: str | None = None


class PromptRecord(BaseModel):
    id: str
    path: str
    sha256: str
    description: str = ""


class CorpusRecord(BaseModel):
    path: str
    hash: str
    n_cases: int
    n_vulnerable: int
    n_clean: int


class RunRecord(BaseModel):
    schema_version: int = 1
    run_id: str
    created_at: str
    tool_version: str
    corpus: CorpusRecord
    model: ModelRecord
    prompt: PromptRecord
    config: RunConfig
    wall_seconds: float = 0.0
    cases: list[CaseResult]
