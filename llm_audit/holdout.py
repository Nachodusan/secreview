"""Guardas de los holdouts congelados.

  holdout   (holdout 1): una sola corrida, con --i-know-this-is-final. Ya se corrió.
  holdout2  exactamente DOS corridas: una con el perfil v2 y una con el perfil v4. Cada una exige
            --i-know-this-is-final y que los hashes actuales del perfil (reglas, queries, prompt y
            contexto) coincidan con los del registro (corpus/real_llm/configs.lock), que se escribe
            con `python -m llm_audit register` antes de tocar el holdout 2. Cualquier otro perfil,
            una segunda corrida del mismo perfil o hashes distintos se rechazan.
"""

from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

import yaml

LOCKS = Path(__file__).resolve().parent.parent / "corpus" / "real_llm"
REGISTRY = LOCKS / "configs.lock"
TWO_RUN_PARTS = {"holdout2": ("v2", "v4")}


def _err(msg: str) -> bool:
    print(msg, file=sys.stderr)
    return False


def write_registry(path: Path = REGISTRY) -> dict:
    """Registra los hashes de v2 y v4. Se hace una vez, con v4 cerrada, antes de correr el holdout 2."""
    from llm_audit.config import get_profile, profile_hashes

    if path.exists():
        raise SystemExit(f"{path.name} ya existe: las configuraciones ya están registradas")
    data = {"registrado": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "perfiles": {name: profile_hashes(get_profile(name)) for name in ("v2", "v4")}}
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return data


def check_registered(profile: str, registry: Path = REGISTRY) -> str | None:
    """None si los hashes actuales del perfil coinciden con el registro; si no, el motivo."""
    from llm_audit.config import get_profile, profile_hashes

    if not registry.exists():
        return "no hay registro de configuraciones (python -m llm_audit register)"
    reg = yaml.safe_load(registry.read_text(encoding="utf-8"))["perfiles"]
    if profile not in reg:
        return f"el perfil {profile!r} no está registrado ({sorted(reg)})"
    now = profile_hashes(get_profile(profile))
    diff = [k for k in ("reglas", "queries", "prompt", "contexto") if reg[profile].get(k) != now[k]]
    return f"los hashes de {profile} no coinciden con el registro: {', '.join(diff)}" if diff else None


def claim_holdout_run(final: bool, model: str, part: str = "holdout", profile: str = "v2", *,
                      locks: Path = LOCKS, registry: Path = REGISTRY) -> bool:
    lock_path = locks / f"{part}.lock"
    if not lock_path.exists():
        return _err(f"no hay {part} congelado")
    lock = yaml.safe_load(lock_path.read_text(encoding="utf-8"))
    allowed = TWO_RUN_PARTS.get(part)
    if allowed is None:  # holdout de una sola corrida
        if lock.get("corrido"):
            return _err(f"el {part} ya se corrió ({lock['corrido']}); no se vuelve a correr")
        if not final:
            return _err(f"el {part} se corre una sola vez: agregá --i-know-this-is-final")
        lock["corrido"] = {"fecha": datetime.now(timezone.utc).isoformat(timespec="seconds"), "modelo": model}
    else:
        if profile not in allowed:
            return _err(f"el {part} solo se corre con los perfiles {list(allowed)}, no con {profile!r}")
        runs = lock.get("corridas") or {}
        if profile in runs:
            return _err(f"el {part} ya se corrió con {profile} ({runs[profile]}); no se vuelve a correr")
        if not final:
            return _err(f"el {part} se corre una vez por perfil: agregá --i-know-this-is-final")
        if why := check_registered(profile, registry):
            return _err(why)
        runs[profile] = {"fecha": datetime.now(timezone.utc).isoformat(timespec="seconds"), "modelo": model}
        lock["corridas"] = runs
    lock_path.write_text(yaml.safe_dump(lock, sort_keys=False), encoding="utf-8")
    return True
