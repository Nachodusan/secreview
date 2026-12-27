"""Formato del corpus: un directorio por caso con meta.yaml, code/ y ground_truth.yaml.

Las claves de los YAML están en español, como en la especificación
(id, lenguaje, cwe, fuente, descripcion / archivo, linea, cwe). En Python se exponen con
nombres en inglés vía alias de pydantic.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from scoring.cwe import normalize_cwe

Source = Literal["juliet", "cvefixes", "manual", "advisory"]
Role = Literal["vulnerable", "parcheado"]

DEFAULT_LINE_TOLERANCE = 3


def _normalize_cwe_list(values: list[str]) -> list[str]:
    out: list[str] = []
    for v in values:
        n = normalize_cwe(v)
        if n is None:
            raise ValueError(f"CWE inválido en el corpus: {v!r}")
        out.append(n)
    return out


class CaseMeta(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="allow")

    id: str
    language: str = Field(alias="lenguaje")
    cwe: list[str] = Field(default_factory=list)  # vacía = caso limpio
    source: Source = Field(alias="fuente")
    description: str = Field(default="", alias="descripcion")
    # Opcionales: vinculan cada caso vulnerable con su versión parcheada.
    pair_id: str | None = Field(default=None, alias="par")
    role: Role | None = Field(default=None, alias="rol")
    # Para casos limpios: el CWE que tenía la versión vulnerable del par. No es una
    # etiqueta (el caso sigue siendo limpio); sirve para desglosar falsos positivos.
    pair_cwe: list[str] = Field(default_factory=list, alias="cwe_del_par")
    origin: dict | None = Field(default=None, alias="origen")

    @field_validator("cwe", "pair_cwe")
    @classmethod
    def _norm(cls, v: list[str]) -> list[str]:
        return _normalize_cwe_list(v)

    @property
    def is_clean(self) -> bool:
        return not self.cwe


class Location(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    file: str = Field(alias="archivo")
    line: int = Field(alias="linea", ge=1)


class ExpectedFinding(BaseModel):
    """Un finding esperado. Si la misma falla tiene varias líneas legítimas (Juliet marca
    fuente y sumidero), las extra van en `alternativas`: cualquiera cuenta, pero la falla
    se cuenta una sola vez."""

    model_config = ConfigDict(populate_by_name=True)

    file: str = Field(alias="archivo")
    line: int = Field(alias="linea", ge=1)
    cwe: str
    tolerance: int | None = Field(default=None, alias="tolerancia")
    alternatives: list[Location] = Field(default_factory=list, alias="alternativas")

    @field_validator("cwe")
    @classmethod
    def _norm(cls, v: str) -> str:
        n = normalize_cwe(v)
        if n is None:
            raise ValueError(f"CWE inválido en ground truth: {v!r}")
        return n

    def locations(self) -> list[Location]:
        return [Location(file=self.file, line=self.line), *self.alternatives]


class Case(BaseModel):
    meta: CaseMeta
    files: dict[str, str]  # ruta relativa a code/ -> contenido
    ground_truth: list[ExpectedFinding]
    path: str | None = None

    @property
    def id(self) -> str:
        return self.meta.id

    def content_hash(self) -> str:
        """Hash de lo que ve el modelo: rutas + contenido de code/ + lenguaje."""
        h = hashlib.sha256()
        h.update(self.meta.language.encode())
        for name in sorted(self.files):
            h.update(b"\x00" + name.encode() + b"\x00" + self.files[name].encode())
        return h.hexdigest()


def _dump_yaml(data: object) -> str:
    return yaml.safe_dump(data, allow_unicode=True, sort_keys=False, width=100)


def write_case(case: Case, corpus_dir: Path) -> Path:
    case_dir = corpus_dir / case.meta.id
    code_dir = case_dir / "code"
    code_dir.mkdir(parents=True, exist_ok=True)
    for rel, content in case.files.items():
        target = code_dir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    meta = case.meta.model_dump(by_alias=True, exclude_none=True)
    if not meta.get("cwe_del_par"):
        meta.pop("cwe_del_par", None)
    (case_dir / "meta.yaml").write_text(_dump_yaml(meta), encoding="utf-8")
    gt = [
        g.model_dump(by_alias=True, exclude_none=True, exclude_defaults=False)
        for g in case.ground_truth
    ]
    for g in gt:
        if not g.get("alternativas"):
            g.pop("alternativas", None)
    (case_dir / "ground_truth.yaml").write_text(_dump_yaml(gt), encoding="utf-8")
    return case_dir


def load_case(case_dir: Path) -> Case:
    meta = CaseMeta.model_validate(yaml.safe_load((case_dir / "meta.yaml").read_text(encoding="utf-8")))
    gt_path = case_dir / "ground_truth.yaml"
    gt_raw = yaml.safe_load(gt_path.read_text(encoding="utf-8")) if gt_path.exists() else []
    ground_truth = [ExpectedFinding.model_validate(g) for g in (gt_raw or [])]
    code_dir = case_dir / "code"
    if not code_dir.is_dir():
        raise ValueError(f"{case_dir}: falta el directorio code/")
    files = {
        p.relative_to(code_dir).as_posix(): p.read_text(encoding="utf-8", errors="replace")
        for p in sorted(code_dir.rglob("*"))
        if p.is_file()
    }
    if not files:
        raise ValueError(f"{case_dir}: code/ está vacío")
    if meta.is_clean and ground_truth:
        raise ValueError(f"{case_dir}: caso limpio (cwe vacío) con findings esperados")
    if not meta.is_clean and not ground_truth:
        raise ValueError(f"{case_dir}: caso con cwe {meta.cwe} pero sin ground truth")
    for g in ground_truth:
        for loc in g.locations():
            if loc.file not in files:
                raise ValueError(f"{case_dir}: ground truth apunta a {loc.file!r}, que no está en code/")
            n_lines = len(files[loc.file].splitlines())
            if loc.line > n_lines:
                raise ValueError(f"{case_dir}: ground truth apunta a {loc.file}:{loc.line}, pero el archivo tiene {n_lines} líneas")
    return Case(meta=meta, files=files, ground_truth=ground_truth, path=str(case_dir))


def load_corpus(root: Path) -> list[Case]:
    """Carga todos los casos bajo `root` (cualquier directorio con meta.yaml)."""
    if (root / "meta.yaml").exists():
        return [load_case(root)]
    cases = [load_case(p.parent) for p in sorted(root.rglob("meta.yaml"))]
    ids = [c.id for c in cases]
    dupes = {i for i in ids if ids.count(i) > 1}
    if dupes:
        raise ValueError(f"ids de caso duplicados en {root}: {sorted(dupes)}")
    return cases


def corpus_hash(cases: list[Case]) -> str:
    h = hashlib.sha256()
    for c in sorted(cases, key=lambda c: c.id):
        h.update(c.id.encode() + b"\x00" + c.content_hash().encode())
        for g in c.ground_truth:
            h.update(g.model_dump_json().encode())
    return h.hexdigest()


# --- La reja de los sets congelados -------------------------------------------------------
#
# Vive acá, en la capa que carga corpus, porque la regla es del proyecto y no de un tier: un
# set congelado se corre una sola vez, con el código y los prompts congelados, y por separado.
# Un `--corpus` mal tipeado en una sesión larga no puede ser lo que la rompa. La usan el
# benchmark del MCP (fase 5) y el del agente (fase 3); los corredores de holdout la saltean a
# propósito, verificando hashes antes.
CONGELADOS = ("holdout",)


def refuse_frozen(corpus: Path) -> None:
    partes = [p.lower() for p in corpus.resolve().parts]
    if any(marca in parte for parte in partes for marca in CONGELADOS):
        raise ValueError(
            f"{corpus} parece un set congelado. Los benchmarks miden sobre sets dev; un set "
            "congelado se corre una sola vez, con el código y los prompts congelados, y por "
            "separado. Si de verdad es eso lo que querés, se hace a mano y se registra.")
