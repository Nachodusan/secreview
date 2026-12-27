"""El instalador de un comando: que escriba lo que dice, que no pise nada y que se verifique.

`scripts/instalar.py` es lo único del proyecto que corre **antes** de que exista el entorno, así
que no importa nada de terceros y estos tests tampoco lo hacen al cargarlo: se importa por ruta.

Lo que se cuida acá, en orden de cuánto dolería que se rompa:

  1. **No pisar.** La config de MCP de un usuario tiene otros servidores. Fusionar mal se lo
     lleva puesto y es la clase de error que no se perdona.
  2. **`PYTHONPATH` absoluto.** El proyecto no se instala como paquete, así que sin esa variable
     el servidor muere en el handshake cuando el cliente arranca en otro directorio.
  3. **Declarar lo que falta.** Un instalador que dice "listo" con Semgrep ausente miente: la
     tool contesta y no encuentra nada.
  4. **El handshake de verdad**, con el comando exacto que el instalador escribió.
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import stat
import sys
from pathlib import Path

import pytest

RAIZ = Path(__file__).resolve().parent.parent


def _instalador():
    spec = importlib.util.spec_from_file_location("instalar", RAIZ / "scripts" / "instalar.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


inst = _instalador()


def correr(home: Path, proyecto: Path | None = None, *, extra: list[str] | None = None) -> dict:
    """Corre el instalador en modo sólo-config y sin verificar, y devuelve su informe."""
    argv = ["--solo-config", "--sin-verificar", "--sin-claude-cli", "--home", str(home)]
    if proyecto:
        argv += ["--proyecto", str(proyecto)]
    argv += extra or []
    informe: dict = {}

    class Capturar:
        def write(self, s):
            informe.setdefault("salida", []).append(s)

        def flush(self):
            pass

    # El informe se pide en JSON para no leer el texto humano, que puede cambiar.
    import contextlib
    import io
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        inst.main([*argv, "--json"])
    return json.loads(buf.getvalue())


# --- lo que escribe -------------------------------------------------------------------------

def test_escribe_la_config_de_cursor_y_la_del_proyecto(tmp_path):
    home, proyecto = tmp_path / "home", tmp_path / "proyecto"
    proyecto.mkdir()
    correr(home, proyecto)
    for destino in (home / ".cursor" / "mcp.json",
                    proyecto / ".mcp.json",
                    proyecto / ".cursor" / "mcp.json"):
        assert destino.is_file(), f"no escribió {destino}"
        cfg = json.loads(destino.read_text(encoding="utf-8"))["mcpServers"]["secreview"]
        assert cfg["args"] == ["-m", "mcp_server", "serve"]


def test_la_entrada_lleva_pythonpath_absoluto_y_el_python_del_venv(tmp_path):
    """Las dos cosas que el README explica que no son opcionales."""
    cfg = inst.entrada(RAIZ, "modelo-x")
    assert cfg["env"]["PYTHONPATH"] == str(RAIZ)
    assert Path(cfg["env"]["PYTHONPATH"]).is_absolute()
    assert cfg["command"] == str(inst.venv_python(RAIZ))
    assert Path(cfg["command"]).is_absolute()
    assert cfg["env"]["SECREVIEW_MCP_PROVIDER"] == "local", "el default no se negocia (D-009)"
    assert cfg["env"]["SECREVIEW_MCP_MODEL"] == "modelo-x"


def test_no_pisa_otros_servidores(tmp_path):
    """El que más importa: la config de un usuario tiene otros servidores."""
    home = tmp_path / "home"
    destino = home / ".cursor" / "mcp.json"
    destino.parent.mkdir(parents=True)
    destino.write_text(json.dumps({
        "mcpServers": {"otro-servidor": {"command": "/usr/bin/otro", "args": ["x"]}},
        "algoMio": {"tema": "oscuro"}}), encoding="utf-8")

    correr(home)
    datos = json.loads(destino.read_text(encoding="utf-8"))
    assert datos["mcpServers"]["otro-servidor"]["command"] == "/usr/bin/otro"
    assert datos["algoMio"] == {"tema": "oscuro"}, "se perdió una clave que no era de MCP"
    assert "secreview" in datos["mcpServers"]


def test_correrlo_dos_veces_no_duplica_ni_rompe(tmp_path):
    home, proyecto = tmp_path / "home", tmp_path / "proyecto"
    proyecto.mkdir()
    correr(home, proyecto)
    primero = (home / ".cursor" / "mcp.json").read_text(encoding="utf-8")
    informe = correr(home, proyecto)
    assert (home / ".cursor" / "mcp.json").read_text(encoding="utf-8") == primero
    assert any("actualizado" in h["detalle"] for h in informe["registro"]), \
        "la segunda vez tiene que decir que actualizó, no que agregó"


def test_un_json_roto_no_se_pierde(tmp_path):
    """Si el archivo del usuario no es JSON válido, se mueve a un `.roto` y se dice."""
    home = tmp_path / "home"
    destino = home / ".cursor" / "mcp.json"
    destino.parent.mkdir(parents=True)
    destino.write_text("{ esto no es json", encoding="utf-8")
    informe = correr(home)
    assert destino.with_suffix(".json.roto").is_file(), "se perdió el archivo original"
    assert any("roto" in h["detalle"] for h in informe["registro"])
    assert "secreview" in json.loads(destino.read_text(encoding="utf-8"))["mcpServers"]


def test_usa_el_cli_de_claude_cuando_esta(tmp_path, monkeypatch):
    """Con el CLI presente usa `claude mcp add --scope user`, que es el camino soportado, y NO
    edita `~/.claude.json`, que es el archivo de estado de la aplicación."""
    falso = tmp_path / "bin"
    falso.mkdir()
    registro = tmp_path / "argv.txt"
    script = falso / "claude"
    script.write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" > {registro}\nexit 0\n', encoding="utf-8")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{falso}:{os.environ['PATH']}")

    home = tmp_path / "home"
    hechos = inst.registrar(RAIZ, "modelo-x", None, home, lambda s: None, permitir_cli=True)
    claude = [h for h in hechos if h["cliente"] == "claude-code"][0]
    assert claude["ok"] is True, claude["detalle"]
    argv = registro.read_text(encoding="utf-8").split("\n")
    assert argv[:2] == ["mcp", "add"] and "--scope" in argv and "user" in argv
    assert f"PYTHONPATH={RAIZ}" in argv, "no le pasó el PYTHONPATH al CLI"
    assert not (home / ".claude.json").exists(), "no se toca el estado de la aplicación"


# --- lo que declara -------------------------------------------------------------------------

def test_declara_cada_pieza_con_lo_que_deja_de_funcionar(tmp_path, monkeypatch):
    """Sin Semgrep, sin CodeQL y sin ollama: el informe tiene que decir qué se pierde con cada
    uno, y marcar como necesaria sólo la que lo es."""
    vacio = tmp_path / "bin-vacio"
    vacio.mkdir()
    monkeypatch.setenv("PATH", str(vacio))

    por_pieza = {p["pieza"]: p for p in inst.piezas(RAIZ)}
    semgrep = por_pieza["semgrep"]
    assert semgrep["necesaria"] is True and semgrep["encontrada"] is False
    assert "no hay hallazgos" in semgrep["sin_ella"]
    assert semgrep["como"]

    codeql = por_pieza["codeql"]
    assert codeql["necesaria"] is False, "CodeQL es opcional: el pase está apagado por default"
    assert "apagado por default" in codeql["sin_ella"]

    modelo = [p for p in por_pieza if p.startswith("ollama")][0]
    assert por_pieza[modelo]["necesaria"] is False
    assert "sigue contestando con las reglas" in por_pieza[modelo]["sin_ella"]


def test_las_dependencias_salen_del_pyproject_y_no_de_una_lista_a_mano(tmp_path, monkeypatch):
    """El paso 1 del instalador **no se corre de verdad acá**, y el motivo es honesto: bajaría
    paquetes de la red y, en un worktree con el `.venv` enlazado, tocaría el entorno compartido
    con las otras sesiones. Lo que sí se fija es la lógica: que las dependencias que le pasa a
    `pip` sean exactamente las del `pyproject.toml`, incluido el extra `mcp`, para que no haya
    una segunda lista que se desincronice.
    """
    llamadas: list[list[str]] = []

    class Res:
        returncode = 0
        stderr = ""

    def falso_run(cmd, *a, **kw):
        llamadas.append([str(c) for c in cmd])
        return Res()

    monkeypatch.setattr(inst.subprocess, "run", falso_run)
    monkeypatch.setattr(inst.shutil, "which", lambda n: None)        # sin uv: camino venv+pip
    monkeypatch.setattr(inst, "venv_python", lambda raiz: tmp_path / "bin" / "python")
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "python").write_text("", encoding="utf-8")   # finge que el venv ya está

    ok, como = inst.instalar_dependencias(RAIZ, lambda s: None)
    assert ok, como
    pip = [c for c in llamadas if "pip" in c][0]
    import tomllib
    cfg = tomllib.loads((RAIZ / "pyproject.toml").read_text(encoding="utf-8"))
    esperadas = set(cfg["project"]["dependencies"]) | set(
        cfg["project"]["optional-dependencies"]["mcp"])
    assert esperadas <= set(pip), f"no le pasó a pip todo lo del pyproject: faltan {esperadas - set(pip)}"
    assert any("mcp" in d for d in esperadas), "el extra mcp tiene que estar: es lo que habla el protocolo"


def test_la_lista_para_ci_no_trae_el_sdk_de_mcp():
    """El invariante que la primera corrida de la GitHub Action enseñó a golpes.

    **semgrep pinea `mcp==1.29.0`** y el proyecto pide `mcp>=2.3.0`. En el mismo entorno, el 2.x
    le rompe el CLI de semgrep, que importa `mcp.server.fastmcp`, un módulo que en 2.x no existe.
    El motor que corre en CI no necesita el SDK —lo necesita el servidor por stdio—, así que la
    lista `base` lo deja afuera. Si alguien la vuelve a incluir, la action se rompe en la nube y
    no acá; este test la rompe acá.
    """
    base = inst.dependencias_declaradas(RAIZ, con_extra_mcp=False)
    todas = inst.dependencias_declaradas(RAIZ, con_extra_mcp=True)
    assert not [d for d in base if d.startswith("mcp")], f"el SDK se coló en la lista de CI: {base}"
    assert [d for d in todas if d.startswith("mcp")], "la lista completa sí tiene que traerlo"
    assert set(base) < set(todas)


def test_prefiere_uv_cuando_esta(tmp_path, monkeypatch):
    llamadas: list[list[str]] = []

    class Res:
        returncode = 0
        stderr = ""

    monkeypatch.setattr(inst.subprocess, "run", lambda cmd, *a, **kw: (
        llamadas.append([str(c) for c in cmd]), Res())[1])
    monkeypatch.setattr(inst.shutil, "which", lambda n: "/usr/bin/uv" if n == "uv" else None)
    ok, como = inst.instalar_dependencias(RAIZ, lambda s: None)
    assert ok and "uv sync" in como
    assert llamadas[0][:3] == ["uv", "sync", "--extra"]
    assert not any("pip" in c for c in llamadas), "con uv no hace falta pip"


def test_no_dice_listo_si_falta_algo_necesario(tmp_path, monkeypatch):
    vacio = tmp_path / "bin-vacio"
    vacio.mkdir()
    monkeypatch.setenv("PATH", str(vacio))
    informe = correr(tmp_path / "home")
    assert informe["listo"] is False, "con Semgrep ausente no puede decir que está listo"


# --- el handshake de verdad -------------------------------------------------------------------

@pytest.mark.skipif(not inst.venv_python(RAIZ).exists(),
                    reason="hace falta el .venv del proyecto")
@pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep no está instalado")
def test_el_comando_que_escribe_arranca_y_habla_mcp(tmp_path):
    """Lo que de verdad prueba el paso: se levanta el servidor con el comando **exacto** que el
    instalador acaba de escribir en la config, y se le habla JSON-RPC por stdio.

    Si algo escribiera en stdout fuera del protocolo —un print, un log mal configurado— esto
    falla, igual que le fallaría al cliente.
    """
    if sys.platform == "win32":
        pytest.skip("el instalador se probó en POSIX")
    proyecto = tmp_path / "proyecto"
    proyecto.mkdir()
    correr(tmp_path / "home", proyecto)
    cfg = json.loads((proyecto / ".mcp.json").read_text(encoding="utf-8"))["mcpServers"]["secreview"]

    res = inst.verificar(cfg, proyecto)
    assert res.get("ok"), res
    assert res["tools"] == ["review_diff", "review_status"]
    assert res["servidor"] == "secreview"


# --- la versión de Semgrep está escrita en tres lugares y tienen que coincidir ---------------


def test_la_version_medida_de_semgrep_no_se_desincroniza():
    """La versión con la que se midió todo está en tres lugares, y eso se desincroniza.

    No se puede tener en uno solo: `scripts/instalar.py` **no importa nada del proyecto** porque
    corre antes de que exista el venv, y el README lo lee una persona. Así que se duplica a
    propósito y este test es el que lo sostiene.

    Y la versión importa de verdad: en 1.186 aparecen tres fallos de test por un cambio en el
    aviso de archivo ilegible, con el mismo código y las mismas reglas. Ya costó una corrida en
    el entorno de la nube.
    """
    import importlib.util
    from pathlib import Path

    from triage.semgrep import VERSION_MEDIDA

    raiz = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location("inst", raiz / "scripts" / "instalar.py")
    inst = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(inst)

    assert inst.VERSION_SEMGREP_MEDIDA == VERSION_MEDIDA, (
        "scripts/instalar.py y triage/semgrep.py declaran versiones distintas de Semgrep")
    readme = (raiz / "README.md").read_text(encoding="utf-8")
    assert VERSION_MEDIDA in readme, (
        f"el README no nombra la versión medida ({VERSION_MEDIDA}): quien instale no se va a "
        "enterar de cuál hace falta")
