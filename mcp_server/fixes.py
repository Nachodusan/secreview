"""Parches sugeridos: lo único de la fase 5 que el motor no sabía hacer.

Las cuatro fases anteriores saben decir "esto está mal". Ninguna sabe escribir el arreglo. Acá se
escribe, con una regla de admisión estricta:

**Solo entra lo que se puede reescribir mecánicamente**, sin agregar imports y sin tener que
entender qué quiere hacer el código. Parametrizar una consulta SQL o elegir el sanitizador de una
ruta no entra: eso se queda en `fix.guidance`, que sale de los especialistas de la fase 3. Un
parche que aplica y deja la vulnerabilidad es peor que no dar parche, porque el agente que llama
lo va a aplicar sin leerlo.

Las plantillas viven en `fixes/*.yaml`, un archivo por lenguaje, y se agregan sin tocar código:
mismo patrón que los especialistas de la fase 3.

Dos verificaciones, y la segunda es la que importa:

- `applies_clean`: el parche pasa `git apply --check` contra el árbol actual. Dice que se puede
  aplicar, nada más.
- `removes_finding`: se aplica el parche en una copia temporal y **se vuelven a correr las
  reglas**. Si el hallazgo desaparece, el parche arregla lo que dijo que iba a arreglar. Esto es
  lo que separa "un parche que aplica" de "un parche que sirve", y es verificable sin modelo.
"""

from __future__ import annotations

import re
import subprocess
import tempfile
from functools import lru_cache
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field

from mcp_server.contract import SuggestedFix
from scoring.cwe import normalize_cwe, same_family
from triage.semgrep import SemgrepError, run_semgrep, sarif_to_origins

FIXES_DIR = Path(__file__).resolve().parent / "fixes"

# Extensión -> lenguaje, para saber qué plantillas pueden aplicar a un archivo.
LANG_BY_EXT: dict[str, str] = {
    ".py": "python", ".pyi": "python",
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "typescript", ".tsx": "typescript",
    ".java": "java", ".html": "html", ".htm": "html", ".php": "php",
    ".c": "c", ".h": "c", ".cpp": "cpp", ".cc": "cpp",
}


class FixTemplate(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    id: str
    cwe: list[str]
    languages: list[str] = Field(alias="lenguajes")
    find: str = Field(alias="buscar")
    replace: str = Field(alias="reemplazar")
    why: str = Field(alias="porque")
    changes_behavior: bool = Field(default=False, alias="cambia_comportamiento")
    skip_if: str = Field(default="", alias="no_si")

    def applies_to(self, cwe: str, language: str) -> bool:
        objetivo = normalize_cwe(cwe) or cwe
        propios = [normalize_cwe(c) or c for c in self.cwe]
        return language in self.languages and (objetivo in propios
                                               or any(same_family(c, objetivo) for c in propios))

    def rewrite(self, line: str) -> str | None:
        """La línea reescrita, o None si la plantilla no aplica a esta línea."""
        if self.skip_if and re.search(self.skip_if, line):
            return None
        nueva, n = re.subn(self.find, self.replace, line, count=1)
        return nueva if n and nueva != line else None


@lru_cache(maxsize=4)
def load_templates(directory: Path | None = None) -> tuple[FixTemplate, ...]:
    d = directory or FIXES_DIR
    salida: list[FixTemplate] = []
    for f in sorted(d.glob("*.yaml")):
        datos = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
        salida += [FixTemplate.model_validate(a) for a in datos.get("arreglos") or []]
    return tuple(salida)


def match_template(cwe: str, rel: str, line_text: str,
                   directory: Path | None = None) -> tuple[FixTemplate, str] | None:
    lang = LANG_BY_EXT.get(Path(rel).suffix.lower())
    if lang is None or not line_text.strip():
        return None
    for t in load_templates(directory):
        if not t.applies_to(cwe, lang):
            continue
        if (nueva := t.rewrite(line_text)) is not None:
            return t, nueva
    return None


# --- El parche ---------------------------------------------------------------------------


def _read(repo: Path, rel: str) -> tuple[list[str], bool] | None:
    try:
        texto = (repo / rel).read_text(encoding="utf-8")
    except OSError:
        return None
    return texto.splitlines(), texto.endswith("\n")


def unified_patch(rel: str, lines: list[str], line: int, new_line: str, *, ends_nl: bool = True,
                  context: int = 3) -> str:
    """Diff unificado de una línea por una, con contexto, para que `git apply` lo tome sin flags."""
    i = line - 1
    ini, fin = max(0, i - context), min(len(lines), i + context + 1)
    cuerpo: list[str] = []
    for n in range(ini, fin):
        if n == i:
            cuerpo += [f"-{lines[n]}", f"+{new_line}"]
        else:
            cuerpo.append(f" {lines[n]}")
        if n == len(lines) - 1 and not ends_nl:
            cuerpo.append("\\ No newline at end of file")
    cuantas = fin - ini
    return (f"--- a/{rel}\n+++ b/{rel}\n@@ -{ini + 1},{cuantas} +{ini + 1},{cuantas} @@\n"
            + "\n".join(cuerpo) + "\n")


def _applies_by_hand(repo: Path, rel: str, lines: list[str], line: int, old: str) -> bool:
    """Chequeo sin git: que la línea a reemplazar siga siendo la que el parche espera."""
    actual, _ = _read(repo, rel) or ([], True)
    return 1 <= line <= len(actual) and actual[line - 1] == old


def applies_clean(repo: Path, patch: str, *, rel: str = "", lines: list[str] | None = None,
                  line: int = 0) -> bool:
    """`git apply --check` contra el árbol actual, que es la herramienta que va a usar el agente.

    Si no hay git o el directorio no es un repo, cae a un chequeo propio: que la línea a
    reemplazar siga siendo la que el parche espera. Es lo mismo que verifica git para un parche
    de un solo hunk.
    """
    try:
        r = subprocess.run(["git", "apply", "--check", "-"], cwd=repo, input=patch,
                           capture_output=True, text=True, timeout=30)
        if r.returncode == 0:
            return True
        if "not a git repository" not in (r.stderr or "").lower():
            return False
    except (OSError, subprocess.SubprocessError):
        pass
    if lines is None or not rel or not line:
        return False
    return _applies_by_hand(repo, rel, lines, line, lines[line - 1])


# --- La verificación que importa ---------------------------------------------------------


@lru_cache(maxsize=8)
def _dir_of_rule(dirs: tuple[Path, ...]) -> dict[str, Path]:
    """rule_id -> directorio de reglas que lo define. Sirve para re-verificar corriendo solo el
    conjunto que produjo el hallazgo, en vez de todos."""
    salida: dict[str, Path] = {}
    for d in dirs:
        for f in d.glob("*.yaml"):
            for r in (yaml.safe_load(f.read_text(encoding="utf-8")) or {}).get("rules") or []:
                if isinstance(r, dict) and r.get("id"):
                    salida[str(r["id"])] = d
    return salida


def removes_finding(repo: Path, rel: str, lines: list[str], line: int, new_line: str, *,
                    rules: tuple[Path, ...], rule_id: str | None,
                    timeout: float = 20.0) -> bool | None:
    """¿Después del parche el hallazgo desaparece?

    Se escribe el archivo parcheado en un directorio temporal y se corre **solo el conjunto de
    reglas que produjo el hallazgo**. None cuando no se puede saber (no hay rule_id, o Semgrep
    falló): no se afirma que arregla algo sin haberlo comprobado.
    """
    if not rule_id:
        return None
    rules_dir = _dir_of_rule(tuple(rules)).get(rule_id)
    if rules_dir is None:
        return None
    parcheadas = [*lines[: line - 1], new_line, *lines[line:]]
    with tempfile.TemporaryDirectory() as tmp:
        destino = Path(tmp) / rel
        destino.parent.mkdir(parents=True, exist_ok=True)
        destino.write_text("\n".join(parcheadas) + "\n", encoding="utf-8")
        for fast in (True, False):
            try:
                sarif = run_semgrep(Path(tmp), rules=rules_dir, paths=[rel], timeout=timeout, fast=fast)
            except SemgrepError:
                continue
            # La reescritura es de una línea por una, así que la numeración no se mueve.
            return not any(o.rule_id == rule_id and o.line == line for o in sarif_to_origins(sarif))
    return None


# --- Lo que usa el engine ----------------------------------------------------------------


def suggest(cwe: str, *, repo: Path, rel: str, line: int, guidance: str,
            rules: tuple[Path, ...] = (), rule_id: str | None = None, verify: bool = True,
            timeout: float = 20.0, directory: Path | None = None) -> SuggestedFix:
    """El `fix` del contrato para un hallazgo. Sin plantilla, queda la indicación y `patch: None`."""
    leido = _read(repo, rel)
    if leido is None or not (1 <= line <= len(leido[0])):
        return SuggestedFix(kind="guidance_only", guidance=guidance)
    lines, ends_nl = leido
    hallada = match_template(cwe, rel, lines[line - 1], directory)
    if hallada is None:
        return SuggestedFix(kind="guidance_only", guidance=guidance)

    plantilla, nueva = hallada
    patch = unified_patch(rel, lines, line, nueva, ends_nl=ends_nl)
    aviso = (" OJO: este cambio hace algo distinto a propósito, leelo antes de aplicarlo."
             if plantilla.changes_behavior else "")
    return SuggestedFix(
        kind="template",
        guidance=" ".join(plantilla.why.split()) + aviso,
        patch=patch,
        applies_clean=applies_clean(repo, patch, rel=rel, lines=lines, line=line),
        removes_finding=(removes_finding(repo, rel, lines, line, nueva, rules=rules,
                                         rule_id=rule_id, timeout=timeout) if verify else None),
    )
