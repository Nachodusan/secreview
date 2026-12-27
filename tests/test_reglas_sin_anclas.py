"""Las reglas no pueden usar anclas de YAML, porque el motor rápido no las resuelve (D-022).

`yaml.safe_dump` emite un alias cuando el mismo objeto de Python aparece dos veces en el árbol,
y en un generador de reglas eso pasa siempre: `languages`, `pattern-sources`, `pattern-sinks` y
`pattern-sanitizers` son la MISMA lista reusada por todas las reglas. El YAML que sale es válido
y el parser de Python lo resuelve, así que todo parece andar. El motor en OCaml no lo resuelve y
hace una de dos cosas, las dos malas:

  - rechaza el config entero (código 7, cero reglas): ruidoso, y el tier lo reintenta con el
    legacy, que es ~3 veces más lento;
  - descarta regla por regla con `"Rule parse error"` y **sigue declarando éxito**: silencioso.

Lo que estos tests fijan: que ningún archivo de reglas vuelva a tener un ancla, que los
generados coincidan con su generador, que los cuatro conjuntos carguen enteros en el motor
rápido, y que una regla descartada se declare en vez de desaparecer.
"""

import json
import subprocess
import textwrap
from pathlib import Path

import pytest
import yaml

from triage.semgrep import ReglaIlegible, reglas_ilegibles, run_semgrep, sarif_to_origins

RAIZ = Path(__file__).resolve().parent.parent
CONJUNTOS = [RAIZ / "llm_audit" / "rules",
             RAIZ / "llm_audit" / "configs" / "v4" / "rules",
             RAIZ / "triage" / "semgrep_rules",
             RAIZ / "triage" / "semgrep_rules_experimental"]
GENERADORES = [RAIZ / "llm_audit" / "rules" / "gen_classic.py",
               RAIZ / "llm_audit" / "configs" / "v4" / "rules" / "gen_v4.py"]


def _yamls(d: Path) -> list[Path]:
    return sorted(p for p in d.rglob("*.y*ml"))


@pytest.mark.parametrize("conjunto", CONJUNTOS, ids=lambda p: p.name)
def test_ningun_archivo_de_reglas_usa_anclas(conjunto):
    """El pin de D-022: un ancla en cualquier regla rompe el motor rápido."""
    assert _yamls(conjunto), f"{conjunto} no tiene reglas: el test no estaría probando nada"
    for p in _yamls(conjunto):
        # Se revisa con los eventos del parser, no con texto: `Access-Control-Allow-Origin: *`
        # dentro de un patrón entre comillas NO es un alias, y un grep lo marcaría igual.
        malas = []
        for ev in yaml.parse(p.read_text()):
            if isinstance(ev, yaml.events.AliasEvent):
                malas.append(f"alias *{ev.anchor} en línea {ev.start_mark.line + 1}")
            elif getattr(ev, "anchor", None):
                malas.append(f"ancla &{ev.anchor} en línea {ev.start_mark.line + 1}")
        assert not malas, (f"{p.relative_to(RAIZ)} usa anclas de YAML y el motor rápido no las "
                           f"resuelve (D-022): {malas[:3]}")


@pytest.mark.parametrize("generador", GENERADORES, ids=lambda p: p.name)
def test_los_generados_coinciden_con_su_generador(generador, tmp_path):
    """Si alguien editó el YAML a mano, o cambió el generador sin regenerar, esto falla.

    Es lo que evita que el arreglo de D-022 se deshaga sin que nadie se dé cuenta: el generador
    es el que no emite anclas, así que el YAML tiene que venir de él.
    """
    antes = {p: p.read_bytes() for p in _yamls(generador.parent)}
    try:
        out = subprocess.run([str(RAIZ / ".venv" / "bin" / "python"), str(generador)],
                             capture_output=True, text=True, cwd=RAIZ, timeout=120)
        assert out.returncode == 0, f"{generador.name} falló: {out.stderr[-400:]}"
        for p, contenido in antes.items():
            assert p.read_bytes() == contenido, (
                f"{p.relative_to(RAIZ)} no coincide con lo que genera {generador.name}: "
                "correlo y commiteá el resultado")
    finally:
        for p, contenido in antes.items():
            p.write_bytes(contenido)


@pytest.mark.parametrize("conjunto", CONJUNTOS, ids=lambda p: p.name)
def test_el_motor_rapido_carga_el_conjunto_entero(conjunto, tmp_path):
    """Ninguna regla se cae al cargar, y el SARIF no trae notificaciones de parseo de reglas."""
    (tmp_path / "a.py").write_text("x = 1\n")
    sarif = run_semgrep(tmp_path, rules=conjunto, fast=True, timeout=300)
    caidas = reglas_ilegibles(sarif)
    assert not caidas, (f"{conjunto.name}: el motor rápido descartó "
                        f"{len(caidas)} regla(s): {[(c.rule_id, c.motivo) for c in caidas[:3]]}")
    cargadas = sarif["runs"][0]["tool"]["driver"]["rules"]
    assert cargadas, f"{conjunto.name}: el motor rápido no cargó ninguna regla"


def test_reglas_ilegibles_lee_la_notificacion():
    sarif = {"runs": [{"invocations": [{"executionSuccessful": True, "toolExecutionNotifications": [
        {"descriptor": {"id": "Rule parse error"},
         "level": "error",
         "message": {"text": "Rule parse error in rule v4-py-upload-to-xss:\n"
                             " Expected a list for pattern-sanitizers"}}]}]}]}
    out = reglas_ilegibles(sarif)
    assert out == [ReglaIlegible(rule_id="v4-py-upload-to-xss",
                                 motivo="Expected a list for pattern-sanitizers")]


def test_reglas_ilegibles_no_inventa_nada():
    assert reglas_ilegibles({}) == []
    assert reglas_ilegibles({"runs": []}) == []
    # una notificación de archivo ilegible no es una regla caída
    sarif = {"runs": [{"invocations": [{"toolExecutionNotifications": [
        {"descriptor": {"id": "Syntax error"}, "message": {"text": "Syntax error at line a/b.py:4"}}]}]}]}
    assert reglas_ilegibles(sarif) == []


def test_una_regla_caida_se_declara_en_el_tier(tmp_path, monkeypatch):
    """El agujero de D-035 del lado de las reglas: una regla que no corrió no puede salir igual
    que una regla que no encontró nada.

    Hoy ninguna malformación conocida llega acá en silencio: el motor rápido sale con código 2 y
    el tier reintenta con el legacy, que resuelve las anclas. El test fuerza el caso silencioso
    —SARIF con notificación de regla caída y éxito declarado— para fijar que, si aparece, se
    declara.
    """
    from mcp_server import engine

    (tmp_path / "a.py").write_text("eval(input())\n")
    reglas = tmp_path / "reglas"
    reglas.mkdir()
    (reglas / "r.yaml").write_text(textwrap.dedent("""
        rules:
          - id: sana-eval
            languages: [python]
            severity: ERROR
            message: eval con dato variable
            metadata: {cwe: ["CWE-94"], confidence: MEDIUM}
            patterns:
              - pattern: eval(...)
    """))

    real = engine.run_semgrep

    def con_regla_caida(*a, **kw):
        sarif = real(*a, **kw)
        sarif["runs"][0].setdefault("invocations", [{}])
        sarif["runs"][0]["invocations"][0].setdefault("toolExecutionNotifications", []).append(
            {"descriptor": {"id": "Rule parse error"},
             "message": {"text": "Rule parse error in rule inventada-para-el-test:\n Expected a list"}})
        return sarif

    monkeypatch.setattr(engine, "run_semgrep", con_regla_caida)

    from agent.whole import synthetic_diff
    diff = synthetic_diff(tmp_path, ["a.py"])
    out = engine.run_rules_tier(tmp_path, diff,
                                engine.RulesConfig(fast=True, rules=(reglas,), verify_fixes=False))

    assert [r.rule_id for r in out.reglas_caidas] == ["inventada-para-el-test"]
    nota = [n for n in out.notes if "no se pudieron leer" in n]
    assert nota, f"la regla caída no se declaró en las notas: {out.notes}"
    assert "inventada-para-el-test" in nota[0]
    # y los hallazgos de la regla que SÍ corrió no se pierden
    assert out.findings, "perder los hallazgos de las reglas sanas sería peor que el bug"


@pytest.mark.parametrize("conjunto", CONJUNTOS, ids=lambda p: p.name)
def test_rapido_y_legacy_dan_lo_mismo(conjunto, tmp_path):
    """La expansión de las anclas no cambió hallazgos, y los dos motores coinciden.

    Verificado en grande al hacer el cambio (D-022): 507 hallazgos en `cases/dev`, 147 en pyload
    y 0 en juliet, idénticos entre motor rápido y legacy y entre reglas con y sin anclas. Acá
    queda un caso chico que corre siempre.
    """
    (tmp_path / "a.py").write_text(
        "import os, pickle, subprocess\n"
        "def leer(path):\n"
        "    return open(os.path.join('/base', path)).read()\n"
        "def correr(cmd):\n"
        "    return subprocess.run(cmd, shell=True)\n"
        "def cargar(blob):\n"
        "    return pickle.loads(blob)\n"
        "def evaluar(expr):\n"
        "    return eval(expr)\n")
    (tmp_path / "a.js").write_text(
        "const cp = require('child_process');\n"
        "function run(cmd) { return cp.exec(cmd); }\n"
        "function show(el, txt) { el.innerHTML = txt; }\n")

    def huellas(fast):
        sarif = run_semgrep(tmp_path, rules=conjunto, fast=fast, timeout=300)
        return sorted((o.file, o.line, tuple(sorted(o.cwe or [])), o.severity, o.confidence)
                      for o in sarif_to_origins(sarif))

    assert huellas(True) == huellas(False), f"{conjunto.name}: los motores no coinciden"
