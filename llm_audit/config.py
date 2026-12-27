"""Configuraciones (perfiles) de llm_audit que se pueden correr y registrar por separado.

Un perfil fija TODO lo que decide el resultado además del modelo:
  - reglas de Semgrep (uno o más directorios de *.yaml),
  - queries de CodeQL (un directorio ql/<lenguaje>/*.ql),
  - el system prompt,
  - las funciones de contexto activadas (features) y el código que arma el contexto.

  v2  la versión medida en dev y corrida en el holdout 1: rules/, ql/, prompt v2, sin features.
  v4  v2 + sinks clásicos de XSS y deserialización en Python, XSS en JS/TS y queries CodeQL con XSS y
      deserialización (configs/v4/). Mismo prompt y mismo contexto que v2.

profile_hashes() da los hashes que se guardan en el registro antes de correr el holdout 2.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path

HERE = Path(__file__).parent

# Código que arma el contexto y decide qué ve el modelo. Si cambia, cambia el hash de contexto.
CONTEXT_SOURCES = ("context.py", "candidates.py", "llm.py", "pipeline.py", "schema.py", "prompt.py", "config.py")


@dataclass(frozen=True)
class Profile:
    name: str
    rules_dirs: tuple[Path, ...]
    ql_dir: Path
    prompt_extra: str = ""  # se agrega al final de las reglas del system prompt
    features: frozenset[str] = field(default_factory=frozenset)


PROFILES: dict[str, Profile] = {
    "v2": Profile(name="v2", rules_dirs=(HERE / "rules",), ql_dir=HERE / "ql"),
    # v4 = reglas y queries nuevas sobre el prompt y el contexto de v2. La evidencia de guardas de rutas
    # ("path_guards" + una regla extra en el prompt) se probó en dev_js y se REVIRTIÓ: subió los FP en
    # corregidos de 27 % a 55 % (el modelo pasó 14 veredictos de path traversal a VULNERABLE en versiones
    # corregidas). El código de path_guard_evidence queda en context.py, desactivado.
    "v4": Profile(
        name="v4",
        rules_dirs=(HERE / "rules", HERE / "configs" / "v4" / "rules"),
        ql_dir=HERE / "configs" / "v4" / "ql",
    ),
}
DEFAULT_PROFILE = "v2"


def get_profile(name: str | None) -> Profile:
    try:
        return PROFILES[name or DEFAULT_PROFILE]
    except KeyError:
        raise ValueError(f"perfil desconocido {name!r}; hay {sorted(PROFILES)}") from None


def _sha_files(files: list[Path], base: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(files):
        h.update(str(p.relative_to(base)).encode() + b"\x00" + p.read_bytes() + b"\x00")
    return h.hexdigest()


def profile_hashes(profile: Profile) -> dict[str, str]:
    from llm_audit.prompt import system_prompt, prompt_sha256

    rules = [p for d in profile.rules_dirs for p in d.glob("*.yaml")]
    queries = [p for p in profile.ql_dir.rglob("*") if p.suffix in (".ql", ".qll")]
    ctx = hashlib.sha256()
    for name in CONTEXT_SOURCES:
        ctx.update(name.encode() + b"\x00" + (HERE / name).read_bytes())
    ctx.update(("features=" + ",".join(sorted(profile.features))).encode())
    return {
        "reglas": _sha_files(rules, HERE),
        "queries": _sha_files(queries, HERE),
        "prompt": prompt_sha256(profile),
        "contexto": ctx.hexdigest(),
        "system_prompt_chars": str(len(system_prompt(profile))),
    }
