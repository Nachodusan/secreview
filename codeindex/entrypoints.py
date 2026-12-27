"""Perfiles de puntos de entrada (entrypoints.yaml) y su evaluación sobre los hechos
extraídos por tree-sitter. Ambos backends usan este motor para los patrones; el de
CodeQL suma además las fuentes de sus modelos de frameworks."""

from __future__ import annotations

import fnmatch
from pathlib import Path

import yaml
from pydantic import BaseModel, Field

from codeindex.models import EntrypointHit
from codeindex.ts_extract import FileFacts

DEFAULT_PROFILES = Path(__file__).with_name("entrypoints.yaml")
REPO_PROFILES = Path(".secreview") / "entrypoints.yaml"


class Pattern(BaseModel):
    attribute: str | None = None
    call: str | None = None
    route_param: bool = False


class Profile(BaseModel):
    name: str
    description: str = ""
    languages: dict[str, dict[str, list[Pattern]]] = Field(default_factory=dict)
    files: list[str] = Field(default_factory=list)
    text: dict[str, list[str]] = Field(default_factory=dict)


def _parse_profiles(data: dict) -> dict[str, Profile]:
    out: dict[str, Profile] = {}
    for name, raw in (data.get("profiles") or {}).items():
        langs: dict[str, dict[str, list[Pattern]]] = {}
        for lang in ("python", "javascript", "typescript"):
            if lang in raw:
                langs[lang] = {kind: [Pattern.model_validate(p) for p in pats or []]
                               for kind, pats in (raw[lang] or {}).items()}
        out[name] = Profile(name=name, description=str(raw.get("descripcion", "")), languages=langs,
                            files=list(raw.get("files") or []),
                            text={k: list(v or []) for k, v in (raw.get("text") or {}).items()})
    return out


def load_profiles(repo: Path | None = None, extra: Path | None = None) -> dict[str, Profile]:
    """Perfiles por defecto, pisados por los del repo (.secreview/entrypoints.yaml) y por `extra`."""
    profiles = _parse_profiles(yaml.safe_load(DEFAULT_PROFILES.read_text(encoding="utf-8")))
    for path in ([repo / REPO_PROFILES] if repo else []) + ([extra] if extra else []):
        if path is not None and path.exists():
            profiles.update(_parse_profiles(yaml.safe_load(path.read_text(encoding="utf-8")) or {}))
    return profiles


def _suffix_match(dotted: str, pattern: str) -> bool:
    d, p = dotted.split("."), pattern.split(".")
    return len(d) >= len(p) and d[-len(p):] == p


def match_file(facts: FileFacts, profile: Profile) -> list[EntrypointHit]:
    lang = facts.lang
    patterns = profile.languages.get(lang) or (
        profile.languages.get("javascript") if lang in ("typescript", "html") else None)
    if not patterns:
        return []
    hits: dict[tuple[int, str], EntrypointHit] = {}
    for kind, pats in patterns.items():
        entry_type = f"{profile.name}.{kind}"
        for p in pats:
            if p.route_param:
                for rp in facts.route_params:
                    hits.setdefault((rp.line, entry_type), EntrypointHit(
                        file=facts.path, line=rp.line, entry_type=entry_type,
                        expr=f"{rp.function}({rp.param}) ← {rp.route}"))
            target = p.attribute or p.call
            if not target:
                continue
            want = "attr" if p.attribute else "call"
            for atom in facts.atoms:
                if atom.kind == want and _suffix_match(atom.dotted, target):
                    hits.setdefault((atom.line, entry_type), EntrypointHit(
                        file=facts.path, line=atom.line, entry_type=entry_type, expr=atom.text))
    return list(hits.values())


def match_text_files(repo: Path, files: list[str], profile: Profile) -> list[EntrypointHit]:
    if not profile.text or not profile.files:
        return []
    out: list[EntrypointHit] = []
    for rel in files:
        if not any(fnmatch.fnmatch(rel, g) for g in profile.files):
            continue
        try:
            lines = (repo / rel).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for kind, needles in profile.text.items():
            for i, line in enumerate(lines, start=1):
                if any(n in line for n in needles):
                    out.append(EntrypointHit(file=rel, line=i, entry_type=f"{profile.name}.{kind}", expr=line.strip()[:200]))
    return out
