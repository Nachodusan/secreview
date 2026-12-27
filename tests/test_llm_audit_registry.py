"""Guarda de dos corridas del holdout 2: una con v2 y una con v4, con hashes verificados contra el
registro. Todo sobre locks y registros temporales: no toca los reales."""

from __future__ import annotations

import yaml

from llm_audit import holdout
from llm_audit.config import get_profile, profile_hashes


def _setup(tmp_path, *, register=True):
    (tmp_path / "holdout2.lock").write_text(yaml.safe_dump({"ids": [], "corridas": None}), encoding="utf-8")
    (tmp_path / "holdout.lock").write_text(yaml.safe_dump({"ids": [], "corrido": None}), encoding="utf-8")
    reg = tmp_path / "configs.lock"
    if register:
        holdout.write_registry(reg)
    return reg


def claim(tmp_path, reg, profile, final=True, part="holdout2"):
    return holdout.claim_holdout_run(final, "m", part, profile, locks=tmp_path, registry=reg)


def test_exactly_one_run_per_registered_profile(tmp_path):
    reg = _setup(tmp_path)
    assert claim(tmp_path, reg, "v2")
    assert not claim(tmp_path, reg, "v2")  # segunda corrida de v2
    assert claim(tmp_path, reg, "v4")
    assert not claim(tmp_path, reg, "v4")
    runs = yaml.safe_load((tmp_path / "holdout2.lock").read_text())["corridas"]
    assert set(runs) == {"v2", "v4"}


def test_rejects_without_final_flag_unknown_profile_or_registry(tmp_path):
    reg = _setup(tmp_path, register=False)
    assert not claim(tmp_path, reg, "v2")  # sin registro
    holdout.write_registry(reg)
    assert not claim(tmp_path, reg, "v2", final=False)
    assert not claim(tmp_path, reg, "v3")
    assert yaml.safe_load((tmp_path / "holdout2.lock").read_text())["corridas"] is None


def test_rejects_when_hashes_differ_from_registry(tmp_path):
    reg = _setup(tmp_path)
    data = yaml.safe_load(reg.read_text())
    data["perfiles"]["v4"]["prompt"] = "0" * 64
    reg.write_text(yaml.safe_dump(data))
    assert not claim(tmp_path, reg, "v4")
    assert holdout.check_registered("v4", reg).startswith("los hashes de v4 no coinciden")
    assert holdout.check_registered("v2", reg) is None and claim(tmp_path, reg, "v2")


def test_registry_is_written_once_and_matches_profiles(tmp_path):
    reg = _setup(tmp_path)
    data = yaml.safe_load(reg.read_text())
    assert data["perfiles"]["v2"] == profile_hashes(get_profile("v2"))
    assert data["perfiles"]["v4"] == profile_hashes(get_profile("v4"))
    try:
        holdout.write_registry(reg)
        raise AssertionError("tenía que negarse a registrar de nuevo")
    except SystemExit:
        pass


def test_single_run_holdout_keeps_its_rule(tmp_path):
    reg = _setup(tmp_path)
    assert claim(tmp_path, reg, "v4", part="holdout")
    assert not claim(tmp_path, reg, "v2", part="holdout")


def test_current_code_matches_the_real_registry():
    """Si alguien toca reglas, queries, prompt o el código de contexto, o coincide con el registro
    o la diferencia está DECLARADA en el lock. Un cambio a escondidas falla acá.

    Antes este test exigía coincidencia exacta, y era lo correcto mientras el holdout 2 tuviera
    corridas disponibles: cualquier cambio las habría hecho rechazar. Las dos se gastaron (D-046)
    y el arreglo de D-022 movió el hash de reglas a propósito. Reescribir `perfiles` para que
    volviera a coincidir sería borrar el registro de lo que se midió, así que el lock conserva
    los hashes originales y anota la divergencia aparte. Lo que este test exige ahora:

      - cada hash que se movió está declarado, con el valor registrado Y el nuevo;
      - la declaración dice que no quedaba ninguna corrida por hacer sobre un set congelado;
      - nada que NO esté declarado se movió.

    `check_registered` sigue siendo estricta y no mira las divergencias: una corrida sobre un set
    congelado se rechaza igual, que es lo que tiene que pasar.
    """
    import pytest
    import yaml

    from llm_audit.config import get_profile, profile_hashes

    if not holdout.REGISTRY.exists():
        pytest.skip("todavía no hay registro")

    lock = yaml.safe_load(holdout.REGISTRY.read_text(encoding="utf-8"))
    declarado: dict[tuple[str, str], dict] = {}
    for div in lock.get("divergencias") or []:
        assert div.get("se_podia_correr_algo") is False, (
            "una divergencia declarada mientras quedaba una corrida por hacer sobre un set "
            f"congelado no es aceptable: {div}")
        assert div.get("por_que") and div.get("como_se_verifico"), f"divergencia sin razón: {div}"
        for perfil, valores in (div.get("perfiles") or {}).items():
            declarado[(perfil, div["que_cambio"])] = valores

    for perfil in ("v2", "v4"):
        registrado = lock["perfiles"][perfil]
        ahora = profile_hashes(get_profile(perfil))
        for clave in ("reglas", "queries", "prompt", "contexto"):
            if registrado.get(clave) == ahora[clave]:
                continue
            valores = declarado.get((perfil, clave))
            assert valores, (f"{perfil}.{clave} cambió y no está declarado en configs.lock: "
                             f"registrado {registrado.get(clave)}, ahora {ahora[clave]}")
            assert valores["registrado"] == registrado[clave], (
                f"la divergencia de {perfil}.{clave} no cita el hash registrado")
            assert valores["ahora"] == ahora[clave], (
                f"la divergencia de {perfil}.{clave} cita {valores['ahora']} y el hash de hoy es "
                f"{ahora[clave]}: se movió otra vez sin declararlo")
