#!/usr/bin/env python3
"""Instala el servidor MCP de secreview en Claude Code y en Cursor, con un solo comando.

    python3 scripts/instalar.py

Qué hace, en orden:

  1. **Las dependencias.** `uv sync --extra mcp` si hay `uv`; si no, crea `.venv` con el `venv`
     de la stdlib e instala con `pip` exactamente las dependencias declaradas en
     `pyproject.toml` (se leen con `tomllib`, no se duplican acá).
  2. **Registra el servidor.** En Cursor, escribiendo `~/.cursor/mcp.json`. En Claude Code, con
     `claude mcp add --scope user` si el CLI está; si no está, escribiendo el `.mcp.json` del
     proyecto que se le pase con `--proyecto`. En los dos casos **fusiona**: si el archivo ya
     tiene otros servidores, no se pierden.
  3. **Dice qué falta y qué se puede hacer igual.** Semgrep, CodeQL y el modelo local se
     comprueban por separado, y cada uno tiene escrito qué deja de funcionar si no está.
  4. **Se verifica a sí mismo.** Levanta el servidor con el comando exacto que acabó de escribir
     y hace el handshake MCP por stdin/stdout, a mano, con JSON-RPC y sin el SDK. Si algo
     escribiera en stdout fuera del protocolo, acá se ve.

**Este archivo no importa nada de terceros, a propósito.** Corre con cualquier Python 3.11+
antes de que exista el `.venv`, que es justamente el momento en que hace falta.

Opciones:

    --proyecto RUTA   además escribe `RUTA/.mcp.json` (Claude Code por proyecto) y
                      `RUTA/.cursor/mcp.json`. Sin esto, sólo se toca la config de usuario.
    --solo-config     no toca las dependencias. Para quien ya tiene el entorno, y para los tests.
    --sin-verificar   no levanta el servidor al final.
    --json            informe en JSON por stdout, para scripts y tests.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

# Duplicada a propósito de `triage.semgrep.VERSION_MEDIDA`: este script no importa nada del
# proyecto, porque corre **antes** de que exista el venv. `test_instalador.py` comprueba que los
# dos valores coincidan, así que si alguien mueve uno solo, se entera.
VERSION_SEMGREP_MEDIDA = "1.176.0"

RAIZ = Path(__file__).resolve().parent.parent
NOMBRE = "secreview"
MODELO_DEFAULT = "qwen2.5-coder:7b"
PROTOCOLO = "2025-06-18"


# --- dependencias ----------------------------------------------------------------------------

def venv_python(raiz: Path) -> Path:
    return raiz / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def dependencias_declaradas(raiz: Path, con_extra_mcp: bool = True) -> list[str]:
    """Las dependencias del `pyproject.toml`; con `con_extra_mcp=False`, sin el extra del SDK.

    Salen de ahí y no de una lista escrita acá: duplicarlas es garantizar que un día se
    desincronicen. La GitHub Action las pide por `--listar-dependencias base`, así que hay **una**
    fuente para el instalador y para CI.

    **Por qué CI las pide sin el extra, y no es una optimización.** El SDK de MCP lo necesita
    `mcp_server/server.py`, que es el servidor por stdio; el motor que corre en CI
    (`run_rules_tier`) no lo importa. Y **semgrep pinea `mcp==1.29.0`**: instalar el 2.x del
    proyecto en el mismo entorno le rompe el CLI de semgrep, que importa
    `mcp.server.fastmcp`, un módulo que en 2.x no existe. Lo encontró la primera corrida de la
    action de verdad; en una máquina no se ve porque ahí semgrep viene de brew o de pipx, con su
    entorno propio.
    """
    cfg = tomllib.loads((raiz / "pyproject.toml").read_text(encoding="utf-8"))
    deps = list(cfg["project"]["dependencies"])
    if con_extra_mcp:
        deps += list(cfg["project"].get("optional-dependencies", {}).get("mcp", []))
    return deps


def instalar_dependencias(raiz: Path, log) -> tuple[bool, str]:
    """(ok, cómo). Prefiere `uv`; si no hay, arma el venv con la stdlib y usa pip."""
    if shutil.which("uv"):
        out = subprocess.run(["uv", "sync", "--extra", "mcp"], cwd=raiz,
                             capture_output=True, text=True)
        if out.returncode == 0:
            return True, "uv sync --extra mcp"
        log(f"  uv falló ({out.returncode}): {out.stderr.strip()[-300:]}")
        log("  sigo con venv + pip")

    py = venv_python(raiz)
    if not py.exists():
        out = subprocess.run([sys.executable, "-m", "venv", str(raiz / ".venv")],
                             capture_output=True, text=True)
        if out.returncode != 0:
            return False, f"no se pudo crear el venv: {out.stderr.strip()[-300:]}"

    deps = dependencias_declaradas(raiz)
    out = subprocess.run([str(py), "-m", "pip", "install", "--quiet", *deps],
                         capture_output=True, text=True)
    if out.returncode != 0:
        return False, f"pip falló: {out.stderr.strip()[-300:]}"
    return True, f"venv + pip ({len(deps)} paquetes)"


# --- qué hay en la máquina -------------------------------------------------------------------

def piezas(raiz: Path) -> list[dict]:
    """Cada pieza externa, si está, y **qué deja de funcionar si no está**.

    El orden es el de cuánto duele: sin Semgrep no hay hallazgos; sin modelo hay hallazgos sin
    confirmar; sin CodeQL no cambia nada hoy.
    """
    out = []

    semgrep = shutil.which("semgrep")
    fila = {
        "pieza": "semgrep", "necesaria": True, "encontrada": bool(semgrep), "donde": semgrep,
        "version_medida": VERSION_SEMGREP_MEDIDA,
        "sin_ella": "no hay hallazgos: el tier de reglas devuelve state=error con el motivo, "
                    "así que la tool contesta pero no encuentra nada",
        "como": f"brew install semgrep@{VERSION_SEMGREP_MEDIDA}  (o "
                f"pipx install semgrep=={VERSION_SEMGREP_MEDIDA})"}
    if semgrep:
        # Sin importar nada del proyecto: este script corre ANTES de que exista el venv.
        r = subprocess.run([semgrep, "--version", "--disable-version-check"],
                           capture_output=True, text=True)
        tiene = (r.stdout.strip().splitlines() or [""])[-1]
        fila["version"] = tiene
        if tiene and tiene != VERSION_SEMGREP_MEDIDA:
            fila["aviso"] = (f"tenés {tiene} y los números del proyecto se midieron con "
                             f"{VERSION_SEMGREP_MEDIDA}. Funciona, pero una medición nueva tiene "
                             f"que decir con qué versión se hizo: el comportamiento de las reglas "
                             f"cambia entre versiones y ya costó una corrida.")
    out.append(fila)

    codeql = shutil.which("codeql")
    out.append({
        "pieza": "codeql", "necesaria": False, "encontrada": bool(codeql), "donde": codeql,
        "sin_ella": "no corre el pase de rastreo entre funciones, que **está apagado por "
                    "default**: hoy no cambia nada. Tampoco el índice de CodeQL de la fase 2",
        "como": "https://github.com/github/codeql-cli-binaries/releases"})

    ollama = shutil.which("ollama")
    modelos: list[str] = []
    if ollama:
        res = subprocess.run([ollama, "list"], capture_output=True, text=True, timeout=30)
        if res.returncode == 0:
            modelos = [l.split()[0] for l in res.stdout.splitlines()[1:] if l.strip()]
    out.append({
        "pieza": f"ollama + {MODELO_DEFAULT}", "necesaria": False,
        "encontrada": bool(ollama) and MODELO_DEFAULT in modelos,
        "donde": ollama, "modelos": modelos,
        "sin_ella": "`review_diff` sigue contestando con las reglas, pero el triaje no puede "
                    "confirmar nada: `review_status` va a devolver los hallazgos sin veredicto",
        "como": f"ollama pull {MODELO_DEFAULT}"})

    py = venv_python(raiz)
    tiene_sdk = False
    if py.exists():
        tiene_sdk = subprocess.run([str(py), "-c", "import mcp"],
                                   capture_output=True).returncode == 0
    out.append({
        "pieza": "SDK de MCP en el .venv", "necesaria": True, "encontrada": tiene_sdk,
        "donde": str(py) if py.exists() else None,
        "sin_ella": "el servidor no arranca: es lo que habla el protocolo",
        "como": "uv sync --extra mcp  (o correr este instalador sin --solo-config)"})
    return out


# --- registro en los clientes ----------------------------------------------------------------

def entrada(raiz: Path, modelo: str) -> dict:
    """La entrada de configuración. Rutas absolutas y `PYTHONPATH`, que no es opcional: el
    proyecto no se instala como paquete (`package = false`), así que sin esa variable
    `python -m mcp_server` no encuentra el módulo cuando el cliente arranca en otro directorio.
    """
    return {"command": str(venv_python(raiz)), "args": ["-m", "mcp_server", "serve"],
            "env": {"PYTHONPATH": str(raiz), "SECREVIEW_MCP_PROVIDER": "local",
                    "SECREVIEW_MCP_MODEL": modelo}}


def fusionar(destino: Path, cfg: dict) -> str:
    """Escribe `destino` dejando intacto cualquier otro servidor que ya esté ahí."""
    datos: dict = {}
    aviso = ""
    if destino.exists():
        try:
            datos = json.loads(destino.read_text(encoding="utf-8")) or {}
        except json.JSONDecodeError:
            # Se guarda el original y se sigue: la primera versión de esto cortaba acá con un
            # `return` que decía "se escribió de cero" y no escribía nada. Lo encontró el test.
            copia = destino.with_suffix(destino.suffix + ".roto")
            destino.replace(copia)
            aviso = f" (el anterior no era JSON válido; quedó en {copia.name})"
    servidores = datos.setdefault("mcpServers", {})
    nuevo = NOMBRE not in servidores
    servidores[NOMBRE] = cfg
    destino.parent.mkdir(parents=True, exist_ok=True)
    destino.write_text(json.dumps(datos, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    otros = sorted(k for k in servidores if k != NOMBRE)
    detalle = f"; convive con {', '.join(otros)}" if otros else ""
    return f"{'agregado' if nuevo else 'actualizado'} en {destino}{detalle}{aviso}"


def registrar(raiz: Path, modelo: str, proyecto: Path | None, home: Path, log,
              permitir_cli: bool = True) -> list[dict]:
    cfg = entrada(raiz, modelo)
    hechos: list[dict] = []

    # Cursor: `~/.cursor/mcp.json` es un archivo dedicado a MCP, así que fusionar ahí es seguro.
    hechos.append({"cliente": "cursor", "alcance": "usuario",
                   "detalle": fusionar(home / ".cursor" / "mcp.json", cfg)})

    # Claude Code: se usa SU CLI, que es el camino soportado. `~/.claude.json` NO se edita a
    # mano: es el archivo de estado de la aplicación y no es nuestro para tocarlo.
    claude = shutil.which("claude") if permitir_cli else None
    if claude:
        cmd = [claude, "mcp", "add", NOMBRE, "--scope", "user"]
        for k, v in cfg["env"].items():
            cmd += ["--env", f"{k}={v}"]
        cmd += ["--", cfg["command"], *cfg["args"]]
        res = subprocess.run(cmd, capture_output=True, text=True)
        ok = res.returncode == 0
        hechos.append({"cliente": "claude-code", "alcance": "usuario", "ok": ok,
                       "detalle": (f"claude mcp add --scope user: {'ok' if ok else 'falló'}"
                                   + ("" if ok else f" ({res.stderr.strip()[-200:]})"))})
    else:
        hechos.append({"cliente": "claude-code", "alcance": "usuario", "ok": False,
                       "detalle": "no encontré el CLI `claude`; no se toca `~/.claude.json` a "
                                  "mano porque es el archivo de estado de la aplicación. "
                                  "Con --proyecto queda el `.mcp.json` del proyecto, que Claude "
                                  "Code lee igual"})

    if proyecto:
        hechos.append({"cliente": "claude-code", "alcance": "proyecto",
                       "detalle": fusionar(proyecto / ".mcp.json", cfg)})
        hechos.append({"cliente": "cursor", "alcance": "proyecto",
                       "detalle": fusionar(proyecto / ".cursor" / "mcp.json", cfg)})
    return hechos


# --- verificación: el handshake MCP a mano ---------------------------------------------------

def verificar(cfg: dict, cwd: Path, timeout: float = 60.0) -> dict:
    """Levanta el servidor con el comando exacto de la config y habla JSON-RPC por stdio.

    A mano y sin el SDK para que el instalador no dependa de nada: lo que se quiere probar es que
    **ese comando** arranca y habla el protocolo. Si algo escribiera en stdout fuera del
    protocolo, el handshake falla acá, que es exactamente lo que le pasaría al cliente.
    """
    env = {**os.environ, **cfg["env"], "PYTHONUNBUFFERED": "1"}
    try:
        p = subprocess.Popen([cfg["command"], *cfg["args"]], cwd=cwd, env=env,
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True, bufsize=1)
    except OSError as exc:
        return {"ok": False, "motivo": f"no se pudo arrancar: {exc}"}

    def enviar(msg: dict) -> None:
        p.stdin.write(json.dumps(msg) + "\n")
        p.stdin.flush()

    def leer(id_esperado: int) -> dict | None:
        while True:
            linea = p.stdout.readline()
            if not linea:
                return None
            try:
                msg = json.loads(linea)
            except json.JSONDecodeError:
                return {"_basura": linea[:200]}
            if msg.get("id") == id_esperado:
                return msg

    try:
        enviar({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": PROTOCOLO, "capabilities": {},
                           "clientInfo": {"name": "instalador-secreview", "version": "1"}}})
        ini = leer(1)
        if ini is None:
            return {"ok": False, "motivo": "el servidor no contestó al initialize",
                    "stderr": (p.stderr.read() or "")[-400:]}
        if "_basura" in ini:
            return {"ok": False, "motivo": f"stdout con algo que no es el protocolo: {ini['_basura']!r}"}
        if "error" in ini:
            return {"ok": False, "motivo": f"initialize devolvió error: {ini['error']}"}

        enviar({"jsonrpc": "2.0", "method": "notifications/initialized"})
        enviar({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        lista = leer(2)
        if lista is None or "result" not in lista:
            return {"ok": False, "motivo": "no pude listar las tools",
                    "stderr": (p.stderr.read() or "")[-400:]}
        tools = sorted(t["name"] for t in lista["result"].get("tools", []))
        servidor = (ini.get("result") or {}).get("serverInfo", {})
        return {"ok": tools == ["review_diff", "review_status"], "tools": tools,
                "servidor": servidor.get("name"), "protocolo": (ini.get("result") or {}).get("protocolVersion")}
    finally:
        p.stdin.close() if p.stdin else None
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()


# --- informe ---------------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Instala el MCP de secreview en Claude Code y Cursor.")
    ap.add_argument("--proyecto", type=Path, help="proyecto donde además dejar la config por proyecto")
    ap.add_argument("--solo-config", action="store_true", help="no tocar las dependencias")
    ap.add_argument("--sin-verificar", action="store_true", help="no levantar el servidor al final")
    ap.add_argument("--modelo", default=MODELO_DEFAULT)
    ap.add_argument("--json", action="store_true", help="informe en JSON")
    ap.add_argument("--listar-dependencias", nargs="?", const="todas",
                    choices=["todas", "base"],
                    help="imprime las dependencias del pyproject, una por línea, y termina. "
                         "`base` deja afuera el extra del SDK de MCP, que es lo que pide la "
                         "GitHub Action: semgrep pinea mcp 1.x y el 2.x le rompe el CLI")
    ap.add_argument("--home", type=Path, default=Path.home(), help=argparse.SUPPRESS)
    ap.add_argument("--sin-claude-cli", action="store_true", help=argparse.SUPPRESS)
    a = ap.parse_args(argv)

    if a.listar_dependencias:
        print("\n".join(dependencias_declaradas(
            RAIZ, con_extra_mcp=a.listar_dependencias == "todas")))
        return 0

    informe: dict = {"raiz": str(RAIZ), "modelo": a.modelo}
    salida: list[str] = []
    log = salida.append

    if a.solo_config:
        informe["dependencias"] = {"ok": None, "como": "no se tocaron (--solo-config)"}
    else:
        log("Dependencias…")
        ok, como = instalar_dependencias(RAIZ, log)
        informe["dependencias"] = {"ok": ok, "como": como}
        log(f"  {'ok' if ok else 'FALLÓ'}: {como}")

    log("Registro en los clientes…")
    informe["registro"] = registrar(RAIZ, a.modelo, a.proyecto, a.home, log,
                                    permitir_cli=not a.sin_claude_cli)
    for h in informe["registro"]:
        log(f"  {h['cliente']} ({h['alcance']}): {h['detalle']}")

    log("Qué hay en la máquina…")
    informe["piezas"] = piezas(RAIZ)
    for p in informe["piezas"]:
        marca = "ok  " if p["encontrada"] else ("FALTA" if p["necesaria"] else "falta")
        log(f"  [{marca}] {p['pieza']}")
        if not p["encontrada"]:
            log(f"          sin ella: {p['sin_ella']}")
            log(f"          se instala: {p['como']}")

    if a.sin_verificar:
        informe["verificacion"] = {"ok": None, "motivo": "no se corrió (--sin-verificar)"}
    else:
        log("Verificación: levantando el servidor y hablando MCP…")
        informe["verificacion"] = verificar(entrada(RAIZ, a.modelo), a.proyecto or RAIZ)
        v = informe["verificacion"]
        log(f"  {'ok' if v.get('ok') else 'FALLÓ'}: " +
            (f"servidor {v.get('servidor')}, tools {v.get('tools')}" if v.get("ok")
             else str(v.get("motivo") or v)))

    faltan = [p["pieza"] for p in informe["piezas"] if p["necesaria"] and not p["encontrada"]]
    informe["listo"] = (not faltan
                        and informe["verificacion"].get("ok") is not False
                        and informe["dependencias"].get("ok") is not False)
    if a.json:
        print(json.dumps(informe, indent=1, ensure_ascii=False))
    else:
        print("\n".join(salida))
        print()
        if informe["listo"]:
            print("Listo. Reiniciá Claude Code o Cursor para que lo vean.")
        else:
            print("Queda usable pero incompleto: mirá los FALTA de arriba.")
        if faltan:
            print(f"Sin {', '.join(faltan)} la tool contesta pero no encuentra nada.")
    return 0 if informe["listo"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
