"""Modo híbrido: Semgrep como generador de candidatos (recall alto, precisión baja) y
conversión de su SARIF al esquema de findings.

Semgrep corre offline: reglas locales (triage/semgrep_rules/), --metrics=off y sin chequeo
de versión (el chequeo de versión hace una llamada de red).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from codeindex.sarif import parse_sarif
from scoring.cwe import normalize_cwe
from triage.models import Origin

RULES_DIR = Path(__file__).with_name("semgrep_rules")
_LEVEL_SEVERITY = {"error": "high", "warning": "medium", "note": "low", "none": "low"}
_CONFIDENCE = {"HIGH": 0.8, "MEDIUM": 0.5, "LOW": 0.3}


# Con el motor rápido y una lista de archivos, Semgrep revisa una copia temporal de esos
# archivos y no el repositorio (ver `run_semgrep`). Esta variable vuelve a la llamada de
# siempre: es la salida de emergencia, y es lo que usa el medidor para comparar los dos modos
# con el mismo código (`corpus_tools/latencia/medir.py`).
ENV_EN_SITIO = "SECREVIEW_SEMGREP_EN_SITIO"
_PRENDIDOS = {"1", "on", "true", "yes", "si", "sí"}


class SemgrepError(RuntimeError):
    pass


def rules_hash(rules: Path | Sequence[Path] = RULES_DIR) -> str:
    """sha256 del contenido de las reglas.

    Con un solo directorio el algoritmo es **exactamente** el de siempre: el hash que quedó
    registrado en las corridas ya medidas de la fase 4 tiene que seguir dando lo mismo, o
    parecería que las reglas cambiaron cuando no cambiaron. Con varios directorios se combinan
    sus hashes en orden, así una configuración con más de un conjunto tiene un hash propio.
    """
    if isinstance(rules, Path):
        h = hashlib.sha256()
        for p in sorted(rules.rglob("*.y*ml")):
            h.update(p.name.encode() + b"\x00" + p.read_bytes())
        return h.hexdigest()
    return hashlib.sha256("|".join(rules_hash(d) for d in rules).encode()).hexdigest()


# La versión con la que se midieron TODOS los números publicados del proyecto. No es un capricho:
# el comportamiento de las reglas cambia entre versiones de Semgrep, y ya costó una corrida. En
# 1.186 aparecieron tres fallos en el entorno de la nube de Codex por un cambio en el aviso de
# archivo ilegible, con el mismo código y las mismas reglas.
#
# No puede ir en `pyproject.toml`: **Semgrep pinea `mcp==1.29.0`** y el proyecto usa el 2.x, así
# que instalarlo en el mismo entorno le rompe el CLI (ver `scripts/instalar.py`). Viene de brew o
# de pipx, afuera del venv, y por eso la versión se declara acá y se verifica en el instalador.
VERSION_MEDIDA = "1.176.0"


def semgrep_version() -> str | None:
    exe = shutil.which("semgrep")
    if not exe:
        return None
    out = subprocess.run([exe, "--version", "--disable-version-check"], capture_output=True, text=True,
                         env={**os.environ, "SEMGREP_ENABLE_VERSION_CHECK": "0", "SEMGREP_SEND_METRICS": "off"})
    return (out.stdout.strip().splitlines() or [None])[-1]


@dataclass(frozen=True)
class CorteDeFlujo:
    """Semgrep dejó sin terminar el análisis de flujo de una función: ahí pueden faltar hallazgos.

    `file` y `line` son `None` cuando el aviso no se pudo leer; el corte existió igual.
    """

    file: str | None
    line: int | None = None
    reglas: int | None = None
    primera_regla: str | None = None


# "[01.35][WARNING]: Fixpoint timeout while performing taint analysis at backend/api/v1/studio.py:251:10
#  [rules: 1, first: classic-py-http-param-to-code]"
_CORTE = re.compile(r"Fixpoint timeout while performing.*? at (?P<file>.+?):(?P<line>\d+):\d+"
                    r"(?: \[rules: (?P<n>\d+), first: (?P<rule>[^\]]+)\])?")


def cortes_de_flujo(stderr: str) -> list[CorteDeFlujo]:
    """Los cortes por tiempo que Semgrep avisa en su salida de error, y en ningún otro lado.

    El análisis de flujo de cada función tiene un tiempo interno, **de reloj**. Si se acaba,
    Semgrep entrega lo que llegó a ver y sigue: no hay error, no hay notificación en el SARIF ni
    en el JSON, y el resultado depende de qué tan ocupada estaba la máquina. Medido sobre un repo
    de 400 archivos: cuatro corridas iguales dieron 419, 417, 416 y 419 resultados. El aviso sale
    sólo por stderr, y sólo en el motor rápido sin `--quiet`. Ver `results/estabilidad/criterio.md`.

    Una línea que dice «Fixpoint timeout» y no se deja leer cuenta igual, sin archivo: un corte
    que no se puede ubicar no es un corte que no pasó.
    """
    cortes: list[CorteDeFlujo] = []
    for linea in (stderr or "").splitlines():
        if "Fixpoint timeout" not in linea:
            continue
        m = _CORTE.search(linea)
        if m is None:
            cortes.append(CorteDeFlujo(file=None))
            continue
        archivo = m["file"]
        while archivo.startswith("./"):
            archivo = archivo[2:]
        cortes.append(CorteDeFlujo(file=archivo, line=int(m["line"]),
                                   reglas=int(m["n"]) if m["n"] else None, primera_regla=m["rule"]))
    return cortes


def _se_pueden_copiar(target: Path, paths: list[str]) -> bool:
    """¿Cada ruta de la lista es un archivo regular de adentro de `target`?

    Es la condición para revisar una copia en vez del repositorio. Cualquier cosa rara —una
    carpeta, una ruta absoluta o con `..`, un enlace simbólico, algo que resuelve afuera— deja
    la llamada de siempre: ante la duda se hace lo que ya se hacía.
    """
    raiz = target.resolve()
    for rel in paths:
        ruta = Path(rel)
        if ruta.is_absolute() or ".." in ruta.parts:
            return False
        aqui = target / ruta
        if aqui.is_symlink() or not aqui.is_file() or not aqui.resolve().is_relative_to(raiz):
            return False
    return True


def run_semgrep(target: Path, *, rules: Path = RULES_DIR, timeout: float = 600, paths: list[str] | None = None,
                fast: bool = False, cortes: list[CorteDeFlujo] | None = None) -> dict:
    """Corre Semgrep sobre `target` (con cwd=target, así las rutas del SARIF quedan relativas).

    `paths` acota el escaneo a esos archivos (relativos a `target`); sin él se escanea todo.

    `fast=True` usa el motor en OCaml (`--experimental`) en vez del wrapper en Python. Arranca
    en ~115 ms contra ~1.000 ms, y los hallazgos son idénticos: mismo archivo, línea, CWE,
    severidad, confianza y mensaje, verificado sobre pyload (89), corpus/juliet (71) y
    corpus/llm_audit (6). Lo único que cambiaba era el prefijo del `rule_id`, que ahora se
    normaliza más abajo. Queda apagado por default para que las corridas ya medidas de la
    fase 4 sigan ejecutando exactamente el mismo comando; el servidor MCP lo prende.

    Re-verificado al expandir las anclas de YAML de las reglas (D-022), con los conjuntos
    enteros cargando en los dos motores: 507 hallazgos en `corpus/real_llm/cases/dev`, 147 en
    `data/repos/pyload` y 0 en `corpus/juliet`, idénticos campo por campo.

    **Ojo con lo que este motor hace cuando no puede leer una regla**: a veces rechaza el
    config entero (código 7 o 2, que acá levanta `SemgrepError`) y a veces descarta regla por
    regla y sigue declarando éxito. Para lo segundo está `reglas_ilegibles`.

    Va junto con `--project-root=<target>`, y **sin eso el motor rápido puede ser 80 veces más
    lento**: sube por el filesystem buscando la raíz del repo git y trabaja en proporción a ese
    árbol. Medido sobre un único `server.js` de 30 líneas: 8.994 ms cuando arriba había un repo
    con 8 GB de descargas y caché, 115 ms con la raíz fijada al target. `--project-root` solo
    decide dónde se buscan `.gitignore` y `.semgrepignore`, y acá ya se pasa `--no-git-ignore`,
    así que fijarlo no cambia ningún hallazgo: lo vuelve determinista y lo despega de lo que haya
    por encima del directorio que se revisa. Ver `docs/decisiones.md`, D-010.

    **Y fijar la raíz no alcanza cuando la raíz es grande.** Para decidir qué revisar, el motor
    rápido recorre todo lo que hay *debajo* de la raíz del proyecto, archivo por archivo, aunque
    se le pase un solo archivo a mano: con `--debug` es un único hueco en «Computing the target
    candidates», y una muestra del proceso lo encuentra en `lstat` y `readdir`. Sobre un
    repositorio con más de un millón de archivos en carpetas ignoradas por git, un archivo
    tardaba 24,5 s, pasaba el timeout y el tier caía al legacy. Ni `--novcs`, ni el modo git, ni
    ignorar los `.semgrepignore` lo evitan: lo único que lo evita es que la raíz sea chica. Así
    que con el motor rápido y una lista de archivos se revisa **una copia temporal de esos
    archivos**, con sus mismas rutas relativas, y la raíz se fija ahí. Con archivos pasados a
    mano Semgrep no aplica ningún filtro de ignorados, de modo que lo que decide el resultado es
    el contenido y la ruta relativa, y la copia conserva las dos. Si la lista trae algo que no es
    un archivo regular de adentro de `target`, o con `SECREVIEW_SEMGREP_EN_SITIO=1`, la llamada
    es la de siempre. Criterio y medición: `results/latencia_arbol/`, D-192.

    `cortes`, si se pasa, recibe los cortes por tiempo del análisis de flujo que Semgrep avisó en
    esta corrida (ver `cortes_de_flujo`). Sólo se pueden leer con el motor rápido: por eso, con
    `fast=True`, ya no se le pasa `--quiet`, que los callaba. La salida estándar sigue siendo el
    SARIF y nada más.
    """
    exe = shutil.which("semgrep")
    if not exe:
        raise SemgrepError("no encuentro semgrep (brew install semgrep)")
    env = {**os.environ, "SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0"}

    def correr(donde: Path) -> subprocess.CompletedProcess:
        cmd = [exe, "scan", *(["--experimental", f"--project-root={donde.resolve()}"] if fast else []),
               "--config", str(rules.resolve()), "--sarif", *([] if fast else ["--quiet"]), "--metrics=off",
               "--disable-version-check", "--no-git-ignore", *(paths or ["."])]
        return subprocess.run(cmd, cwd=donde, capture_output=True, text=True, timeout=timeout, env=env)

    en_sitio = (os.environ.get(ENV_EN_SITIO) or "").strip().lower() in _PRENDIDOS
    out = None
    try:
        if fast and paths and not en_sitio and _se_pueden_copiar(target, paths):
            try:
                with tempfile.TemporaryDirectory(prefix="secreview-semgrep-") as tmp:
                    copia = Path(tmp).resolve()
                    for rel in paths:
                        (copia / rel).parent.mkdir(parents=True, exist_ok=True)
                        shutil.copyfile(target / rel, copia / rel)
                    out = correr(copia)
            except OSError:
                # No se pudo armar la copia (sin espacio, sin permiso de lectura): no es motivo
                # para no revisar. Si falló al limpiar, `out` ya tiene el resultado y vale.
                pass
        if out is None:
            out = correr(target)
    except subprocess.TimeoutExpired as exc:
        raise SemgrepError(f"semgrep superó {timeout:.0f}s") from exc
    if out.returncode not in (0, 1) or not out.stdout.strip():
        raise SemgrepError(f"semgrep falló ({out.returncode}): {out.stderr.strip()[-500:]}")
    if cortes is not None:
        cortes.extend(cortes_de_flujo(out.stderr))
    return json.loads(out.stdout)


@dataclass(frozen=True)
class ArchivoIlegible:
    """Un archivo que Semgrep no pudo parsear: NINGUNA regla corrió sobre él."""

    file: str
    motivo: str


# "Syntax error at line agixt/extensions/essential_abilities.py:4422:\n `page` was unexpected"
# Se exige una ruta sin espacios y seguida de `:numero`: con un patrón más flojo, cualquier
# mensaje con dos puntos y un número inventaría un archivo ilegible, y un archivo ilegible
# inventado deja el gate en amarillo para siempre.
_EN_ARCHIVO = re.compile(r"(?:at line|in|of|on)\s+(?P<file>[^\s:]+):(?P<line>\d+)")


def archivos_ilegibles(sarif: dict) -> list[ArchivoIlegible]:
    """Los archivos que Semgrep no pudo leer, sacados de las notificaciones del SARIF.

    Esto existe porque **un archivo que no parsea sale igual que un archivo limpio**: cero
    hallazgos. Semgrep lo avisa en `invocations[].toolExecutionNotifications` y deja
    `executionSuccessful` en `true`, así que si nadie mira esas notificaciones la herramienta
    contesta "no encontré nada" cuando la verdad es "no pude mirar". Medido sobre
    `corpus/path_traversal/cases/dev`: 1 de los 21 pares es exactamente eso, un archivo de
    11.056 líneas que Python parsea sin problema y el parser de Semgrep rechaza.

    Es el mismo principio que D-031 con los tiers: "falta y viene" no es lo mismo que "falta y
    no lo pediste", y ninguno de los dos es "está limpio". Ver D-035.
    """
    out: dict[str, ArchivoIlegible] = {}
    for run in (sarif or {}).get("runs") or []:
        for inv in run.get("invocations") or []:
            for noti in inv.get("toolExecutionNotifications") or []:
                texto = ((noti.get("message") or {}).get("text") or "").strip()
                clase = ((noti.get("descriptor") or {}).get("id") or "").strip()
                archivo = ""
                for loc in noti.get("locations") or []:
                    uri = (((loc.get("physicalLocation") or {}).get("artifactLocation") or {})
                           .get("uri") or "")
                    if uri:
                        archivo = uri
                        break
                if not archivo:
                    m = _EN_ARCHIVO.search(texto)
                    archivo = m.group("file") if m else ""
                if not archivo:
                    continue
                while archivo.startswith("./"):
                    archivo = archivo[2:]
                motivo = " ".join((clase or texto).split())[:200] or "sin motivo"
                out.setdefault(archivo, ArchivoIlegible(file=archivo, motivo=motivo))
    return sorted(out.values(), key=lambda a: a.file)


@dataclass(frozen=True)
class ReglaIlegible:
    """Una regla que Semgrep no pudo leer: NO corrió sobre ningún archivo."""

    rule_id: str
    motivo: str


def reglas_ilegibles(sarif: dict) -> list[ReglaIlegible]:
    """Las reglas que Semgrep descartó al parsear, sacadas de las notificaciones del SARIF.

    Es `archivos_ilegibles` del otro lado del escaneo, y existe por la misma razón: **una regla
    que no se pudo leer sale igual que una regla que no encontró nada**. El motor rápido (OCaml)
    descarta regla por regla con `"Rule parse error"`, deja `executionSuccessful` en `true` y
    sigue escaneando con las que le quedaron. Si nadie mira esas notificaciones, la herramienta
    contesta "no encontré nada" cuando la verdad es "no corrí esa regla".

    Medido: con las reglas de `llm_audit/rules/` como estaban (anclas de YAML), el motor rápido
    rechazaba el config entero con código 7 — ruidoso, y el tier lo reintentaba con el legacy. Las
    de `llm_audit/configs/v4/rules/` eran el caso silencioso: **4 de 7 reglas descartadas** con
    código 2 y éxito declarado. Las anclas se expandieron (D-022) y hoy ningún conjunto pierde
    reglas, pero el agujero de medición era el mismo de D-035 y se tapa igual: declarándolo.
    """
    out: dict[str, ReglaIlegible] = {}
    for run in (sarif or {}).get("runs") or []:
        for inv in run.get("invocations") or []:
            for noti in inv.get("toolExecutionNotifications") or []:
                clase = ((noti.get("descriptor") or {}).get("id") or "").strip()
                if "rule parse error" not in clase.lower():
                    continue
                texto = " ".join((((noti.get("message") or {}).get("text")) or "").split())
                # "Rule parse error in rule <id>: <motivo>"
                m = re.search(r"in rule ([^\s:]+):?\s*(.*)", texto)
                rid = m.group(1) if m else ""
                motivo = (m.group(2) if m else texto)[:200] or "sin motivo"
                out.setdefault(rid or motivo, ReglaIlegible(rule_id=rid, motivo=motivo))
    return sorted(out.values(), key=lambda r: (r.rule_id, r.motivo))


def _cwe_from_rule(rule: dict, fallback: str = "") -> str | None:
    props = rule.get("properties") or {}
    for tag in props.get("tags") or []:
        n = normalize_cwe(tag) if re.match(r"(?i)\s*CWE", str(tag)) else None
        if n:
            return n
    for key in ("cwe", "cwe2021-top25"):
        v = props.get(key)
        if v:
            n = normalize_cwe(v[0] if isinstance(v, list) else v)
            if n:
                return n
    return normalize_cwe(fallback)


def _confidence(rule: dict) -> float:
    tags = " ".join((rule.get("properties") or {}).get("tags") or []).upper()
    for key, value in _CONFIDENCE.items():
        if f"{key} CONFIDENCE" in tags:
            return value
    return 0.5


def sarif_to_origins(sarif: dict | str | Path, *, analyzer: str = "semgrep", strip_prefix: str = "") -> list[Origin]:
    """SARIF (Semgrep u otro) -> Origin en el esquema de findings. Un resultado sin CWE
    reconocible queda con CWE-UNKNOWN en vez de descartarse."""
    out: list[Origin] = []
    for run in parse_sarif(sarif if not isinstance(sarif, dict) else sarif):
        for res in run.results:
            if not res.locations:
                continue
            loc = res.locations[0]
            file = loc.file
            if strip_prefix and file.startswith(strip_prefix):
                file = file[len(strip_prefix):].lstrip("/")
            while file.startswith("./"):
                file = file[2:]
            # El motor legacy prefija el id de la regla con la ruta de la carpeta de reglas,
            # con puntos en vez de barras (`….triage.semgrep_rules.py-shell-command`, y
            # delante el home de la máquina), y el motor rápido da el nombre pelado. Se
            # normaliza acá, en el único lugar donde entran los dos: así el id no depende
            # del motor ni lleva el home de quien corrió el análisis.
            rule_short = res.rule_id.split(".")[-1]
            cwe = _cwe_from_rule(res.rule, rule_short) or "CWE-UNKNOWN"
            level = res.level or ((res.rule.get("defaultConfiguration") or {}).get("level")) or "warning"
            steps = ""
            if res.code_flows:
                steps = " Camino: " + " → ".join(f"{s.file}:{s.start_line}" for s in res.code_flows[0])
            out.append(Origin(analyzer=analyzer, file=file, line=loc.start_line, cwe=cwe,
                              severity=_LEVEL_SEVERITY.get(level, "medium"), confidence=_confidence(res.rule),
                              reasoning=f"{run.tool or 'SARIF'} {rule_short}: {res.message}.{steps}",
                              rule_id=rule_short))
    return out
