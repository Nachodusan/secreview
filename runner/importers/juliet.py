"""Importador de Juliet Test Suite 1.3 (NIST SARD), C/C++ y Java.

Cada test case de Juliet trae en el mismo archivo una versión con falla (`bad()`) y
versiones sin falla (`goodG2B()`, `goodB2G()`...). Este importador las separa en dos
casos del corpus: uno vulnerable y uno parcheado.

Lo más importante es lo que SACA, porque Juliet le regala la respuesta al modelo:
  - comentarios `/* POTENTIAL FLAW: ... */`, `/* FIX: ... */`, `@description ... CWE: 78`;
  - nombres de archivo, clases y funciones con el CWE (`CWE78_OS_Command_Injection__...`);
  - nombres `bad`, `good`, `goodG2B`, `badSink`...; guardas `#ifndef OMITBAD`;
  - `main()`, que llama a bad() y good() con printLine("Calling bad()...").
Después de transformar, un escaneo de fugas descarta el caso si queda algo de eso.

Pares mínimos (modo por defecto): la versión parcheada conserva UNA sola variante
buena, renombrada igual que la mala (`run`), para que ambas tengan la misma forma. Se
prefiere B2G (fuente mala + sumidero con sanitizador) sobre G2B (dato fijo), porque es
el negativo que mide si el modelo reconoce un sanitizador.

Ground truth: las líneas de falla del manifest.xml de Juliet, remapeadas a las líneas
del archivo transformado. Si el manifest marca varias líneas de la misma falla (en Java
suele marcar fuente y sumidero), se registran como un finding con alternativas.
"""

from __future__ import annotations

import hashlib
import random
import re
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from runner.corpus import Case, CaseMeta, ExpectedFinding, Location
from runner.importers.base import CasePair, CorpusImporter, ImportReport
from runner.importers.clike import Member, lex, segment_members
from scoring.cwe import normalize_cwe

GoodMode = Literal["minimal", "all"]
Prefer = Literal["b2g", "g2b"]

_SOURCE_EXT = {".c": "c", ".cpp": "cpp", ".h": "c", ".java": "java"}
_BASE_RE = re.compile(r"^(?P<base>CWE\d+_\w+?_(?P<flow>\d{2}))(?P<rest>[a-z]?(?:_\w+)?)$")
_LEAK_LOCAL_RE = re.compile(r"^(bad|good)(?![a-z])")
_LEAK_SCAN_RE = re.compile(
    r"CWE[-_ ]?\d|OMITBAD|OMITGOOD|INCLUDEMAIN|FLAW|INCIDENTAL|Benign|G2B|B2G"
    r"|(?<![A-Za-z])(bad|good)(?![a-z])",
)
_BENIGN_STRING = re.compile(r"Benign, fixed string")
_STRING_CWE = re.compile(r"CWE\d+\w*(?: Injection)?")
_STRING_BADGOOD = re.compile(r"bad|good")
_STRING_BADGOOD_CAP = re.compile(r"Bad|Good")


class SkipCase(Exception):
    """El test case no se puede convertir de forma confiable; el motivo va al reporte."""


# --------------------------------------------------------------------------- manifest

@dataclass
class ManifestFile:
    name: str
    flaws: list[tuple[int, str]] = field(default_factory=list)  # (línea, CWE canónico)


def parse_manifest(path: Path) -> list[list[ManifestFile]]:
    """Parser tolerante del manifest.xml de Juliet.

    El manifest de Java 1.3 no es XML válido (tiene un </testcase> suelto cerca de la
    línea 50084), así que se lee línea por línea en vez de con un parser XML.
    """
    testcases: list[list[ManifestFile]] = []
    current: list[ManifestFile] | None = None
    current_file: ManifestFile | None = None
    path_re = re.compile(r'path="([^"]+)"')
    flaw_re = re.compile(r'line="(\d+)"\s+name="([^"]+)"')
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        s = raw.strip()
        if s.startswith("<testcase"):
            current = []
            testcases.append(current)
            current_file = None
        elif s.startswith("</testcase"):
            current, current_file = None, None
        elif s.startswith("<file") and current is not None:
            m = path_re.search(s)
            if m:
                current_file = ManifestFile(m.group(1))
                current.append(current_file)
        elif s.startswith("<flaw") and current_file is not None:
            m = flaw_re.search(s)
            if m:
                cwe = normalize_cwe(m.group(2).split(":")[0])
                if cwe:
                    current_file.flaws.append((int(m.group(1)), cwe))
    return testcases


# --------------------------------------------------------------------------- modelo

@dataclass
class JulietTestcase:
    base: str
    cwe: str
    flow_variant: str
    language: str  # c | cpp | java
    files: list[tuple[Path, ManifestFile]]

    @property
    def n_files(self) -> int:
        return len(self.files)


def _read(path: Path) -> str:
    data = path.read_bytes()
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def _file_local(stem: str, base: str) -> tuple[str, str]:
    """('b', 'badSink') para 'CWE.._51b_badSink'; ('', '') para el archivo principal."""
    post = stem[len(base):] if stem.startswith(base) else stem
    m = re.match(r"^([a-z]?)(?:_(.*))?$", post)
    if not m:
        return "", post
    return m.group(1), m.group(2) or ""


def _is_leak_local(name: str) -> bool:
    return bool(_LEAK_LOCAL_RE.match(name.lstrip("_"))) or "G2B" in name or "B2G" in name


class _Renamer:
    """Renombra identificadores que filtran la etiqueta, de forma determinista."""

    def __init__(self, base: str, new_base: str, run_locals: set[str]) -> None:
        self.base = base
        self.new_base = new_base
        self.run_locals = run_locals
        self.explicit: dict[str, str] = {}
        self._locals: dict[str, str] = {}

    def local(self, name: str) -> str:
        if name in self.run_locals:
            return "run"
        # `_badStruct` y `badStruct` comparten número (_helper1 / helper1), como el idiom
        # de C `typedef struct _X {...} X;`.
        stripped = name.lstrip("_")
        prefix = name[: len(name) - len(stripped)]
        if stripped not in self._locals:
            self._locals[stripped] = f"helper{len(self._locals) + 1}"
        return prefix + self._locals[stripped]

    def ident(self, name: str) -> str:
        if name in self.explicit:
            return self.explicit[name]
        if self.base in name:
            pre, post = name.split(self.base, 1)
            m = re.match(r"^([a-z]?)(?:_(.*))?$", post)
            if not m:
                return pre + self.new_base + post
            letter, rest = m.group(1), m.group(2)
            new_rest = ""
            if rest is not None:
                new_rest = "_" + (self.local(rest) if _is_leak_local(rest) else rest)
            return pre + self.new_base + letter + new_rest
        if _is_leak_local(name):
            return self.local(name)
        return name

    def string(self, literal: str) -> str:
        """Neutraliza strings que delatan la variante ("goodSink.txt", "<br>bad(): data",
        rutas a "testcases/CWE643_Xpath Injection/..."). Ambas versiones del par reciben
        el mismo reemplazo, así que los strings no las distinguen."""
        s = literal.replace(self.base, self.new_base)
        s = _BENIGN_STRING.sub("fixed string", s)
        s = _STRING_CWE.sub("resource", s)
        s = s.replace("testcases", "app").replace("G2B", "").replace("B2G", "")
        s = _STRING_BADGOOD.sub("item", s)
        return _STRING_BADGOOD_CAP.sub("Item", s)


# --------------------------------------------------------------------------- guardas C

def _guard_deletions(text: str, drop_macro: str, keep_macro: str) -> set[int]:
    """Líneas a borrar según las guardas de Juliet para una variante.

    Borra los bloques `#ifndef <drop_macro>` y `#ifdef INCLUDEMAIN` completos, y las
    líneas de guarda (`#ifndef <keep_macro>` / su `#endif`) del bloque que se conserva.
    """
    deleted: set[int] = set()
    stack: list[str] = []
    directive = re.compile(r"^\s*#\s*(ifndef|ifdef|if|endif|else|elif)\b\s*(\w*)")
    for idx, raw in enumerate(text.split("\n"), start=1):
        in_drop = "drop" in stack
        m = directive.match(raw)
        if m:
            d, arg = m.group(1), m.group(2)
            if d in ("ifndef", "ifdef", "if"):
                if not in_drop and ((d == "ifndef" and arg == drop_macro) or (d == "ifdef" and arg == "INCLUDEMAIN")):
                    stack.append("drop")
                    deleted.add(idx)
                    continue
                if not in_drop and d == "ifndef" and arg == keep_macro:
                    stack.append("keep")
                    deleted.add(idx)
                    continue
                stack.append("other")
            elif d == "endif":
                kind = stack.pop() if stack else "other"
                if kind in ("drop", "keep"):
                    deleted.add(idx)
                    continue
        if in_drop:
            deleted.add(idx)
    return deleted


def _guard_block_lines(text: str, macro: str) -> set[int]:
    """Líneas dentro de bloques `#ifndef <macro>` (sin contar las líneas de guarda)."""
    inside: set[int] = set()
    stack: list[bool] = []
    directive = re.compile(r"^\s*#\s*(ifndef|ifdef|if|endif)\b\s*(\w*)")
    for idx, raw in enumerate(text.split("\n"), start=1):
        m = directive.match(raw)
        if m and m.group(1) in ("ifndef", "ifdef", "if"):
            stack.append(m.group(1) == "ifndef" and m.group(2) == macro)
            continue
        if m and m.group(1) == "endif":
            if stack:
                stack.pop()
            continue
        if any(stack):
            inside.add(idx)
    return inside


# --------------------------------------------------------------------------- conversión

@dataclass
class _SourceFile:
    path: Path
    manifest: ManifestFile
    text: str
    letter: str
    file_local: str
    members: list[Member]


@dataclass
class ConvertedVariant:
    files: dict[str, str]
    ground_truth: list[ExpectedFinding]
    snapped_lines: list[str] = field(default_factory=list)  # líneas del manifest acercadas a código


@dataclass
class ConvertedPair:
    vulnerable: ConvertedVariant
    patched: ConvertedVariant
    good_choice: str  # 'goodB2G', 'goodG2B', 'good1', ... o 'all'
    new_base: str


def _member_locals(name: str, base: str) -> list[str]:
    """Nombres 'locales' (sin el prefijo del test case) de cada parte de un nombre.

    'CWE78_..._51b_badSink' -> ['badSink']; 'CWE.._81_bad::action' -> ['bad', 'action'].
    """
    out = []
    for part in name.split("::"):
        if base in part:
            post = part.split(base, 1)[1]
            m = re.match(r"^([a-z]?)(?:_(.*))?$", post)
            out.append((m.group(2) or "") if m else post)
        else:
            out.append(part)
    return out


def _role(name: str, base: str, entries: list[str], chosen: str | None, good_mode: GoodMode) -> str:
    """bad | good_keep | good_drop | main | shared, para la variante parcheada/vulnerable."""
    locals_ = _member_locals(name, base)
    if name == "main" or locals_[-1:] == ["main"]:
        return "main"
    if any(l.startswith("bad") and _is_leak_local(l) for l in locals_):
        return "bad"
    good_locals = [l for l in locals_ if _is_leak_local(l) and not l.startswith("bad")]
    if not good_locals:
        return "shared"
    if good_mode == "all" or chosen is None:
        return "good_keep"
    local = good_locals[-1]
    if local == "good":
        return "good_drop"  # el wrapper good() que llama a todas las variantes
    owner = None
    for e in sorted(entries, key=len, reverse=True):
        if local == e or local.startswith(e):
            owner = e
            break
    if owner is None:
        return "good_keep"  # dato/helper bueno sin dueño claro: se conserva
    return "good_keep" if owner == chosen else "good_drop"


def _file_role(sf: _SourceFile, entries: list[str], chosen: str | None, good_mode: GoodMode) -> str:
    local = sf.file_local
    if not local:
        return "shared"
    return _role(local, "\x00", entries, chosen, good_mode)


def convert_testcase(tc: JulietTestcase, *, good_mode: GoodMode = "minimal", prefer: Prefer = "b2g") -> ConvertedPair:
    sources: list[_SourceFile] = []
    for path, mf in sorted(tc.files, key=lambda x: x[0].name):
        text = _read(path).replace("\r\n", "\n")
        letter, file_local = _file_local(path.stem, tc.base)
        lang = "java" if path.suffix == ".java" else ("cpp" if path.suffix in (".cpp", ".h") and tc.language == "cpp" else "c")
        sources.append(_SourceFile(path, mf, text, letter, file_local, segment_members(text, language=lang)))

    # Variantes buenas: las que llama el wrapper good().
    wrapper: Member | None = None
    wrapper_file: _SourceFile | None = None
    for sf in sources:
        for m in sf.members:
            if m.kind == "function" and m.body and _member_locals(m.name, tc.base)[-1] == "good":
                wrapper, wrapper_file = m, sf
                break
        if wrapper:
            break
    if wrapper is None or wrapper_file is None:
        raise SkipCase("sin función good()")
    entries = []
    for called in wrapper.called_names():
        local = _member_locals(called, tc.base)[-1]
        if _is_leak_local(local) and not local.startswith("bad") and local not in entries:
            entries.append(local)
    if not entries:
        raise SkipCase("good() no llama a ninguna variante buena")

    chosen: str | None = None
    if good_mode == "minimal":
        order = ("goodB2G", "goodG2B") if prefer == "b2g" else ("goodG2B", "goodB2G")
        chosen = next((e for p in order for e in entries if e.startswith(p)), entries[0])

    bad_entry = next(
        ((sf, m) for sf in sources for m in sf.members
         if m.kind == "function" and m.body and _member_locals(m.name, tc.base)[-1] == "bad"),
        None,
    )
    if bad_entry is None:
        raise SkipCase("sin función bad()")

    new_base = "Module_" + hashlib.sha1(tc.base.encode()).hexdigest()[:6]

    vulnerable = _build_variant(tc, sources, variant="bad", entries=entries, chosen=None,
                                good_mode=good_mode, new_base=new_base, bad_entry=bad_entry)
    patched = _build_variant(tc, sources, variant="good", entries=entries, chosen=chosen,
                             good_mode=good_mode, new_base=new_base, bad_entry=bad_entry)
    if not vulnerable.ground_truth:
        raise SkipCase("la versión vulnerable quedó sin líneas de falla")
    return ConvertedPair(vulnerable, patched, chosen or "all", new_base)


def _build_variant(tc: JulietTestcase, sources: list[_SourceFile], *, variant: str, entries: list[str],
                   chosen: str | None, good_mode: GoodMode, new_base: str,
                   bad_entry: tuple[_SourceFile, Member]) -> ConvertedVariant:
    if variant == "bad":
        run_locals = {"bad"}
    elif good_mode == "all":
        run_locals = {"good", "bad"}
    else:
        run_locals = {chosen or "good", "bad"}
    renamer = _Renamer(tc.base, new_base, run_locals)

    # En modo mínimo, la variante buena elegida toma exactamente el nombre y los
    # modificadores de bad(), para que ambas versiones tengan la misma firma.
    token_edits: dict[tuple[str, int], str] = {}
    chosen_member: tuple[_SourceFile, Member] | None = None
    if variant == "good" and good_mode == "minimal" and chosen:
        for sf in sources:
            for m in sf.members:
                if m.kind == "function" and m.body and _member_locals(m.name, tc.base)[-1] == chosen:
                    chosen_member = (sf, m)
        if chosen_member is None:
            raise SkipCase(f"no se encontró la definición de {chosen}()")
        renamer.explicit[chosen_member[1].name] = renamer.ident(bad_entry[1].name)
        _align_modifiers(chosen_member, bad_entry, token_edits)

    out_files: dict[str, str] = {}
    line_maps: dict[str, tuple[str, dict[int, int]]] = {}
    deleted_by_file: dict[str, set[int]] = {}
    for sf in sources:
        role = _file_role(sf, entries, chosen, good_mode)
        if variant == "bad" and role not in ("shared", "bad"):
            continue
        if variant == "good" and role in ("bad", "good_drop", "main"):
            continue

        deleted: set[int] = set()
        is_c = sf.path.suffix in (".c", ".cpp", ".h")
        good_block = _guard_block_lines(sf.text, "OMITGOOD") if is_c else set()
        if is_c:
            drop, keep = ("OMITGOOD", "OMITBAD") if variant == "bad" else ("OMITBAD", "OMITGOOD")
            deleted |= _guard_deletions(sf.text, drop, keep)
        for m in sf.members:
            r = _role(m.name, tc.base, entries, chosen, good_mode)
            if is_c:
                # En C/C++ las guardas OMITBAD/OMITGOOD ya separan las versiones; un tipo
                # compartido fuera de guardas (p. ej. `badStruct`) no se toca. Por nombre
                # solo se descartan las variantes buenas no elegidas, dentro de OMITGOOD.
                drop_member = variant == "good" and r == "good_drop" and m.start_line in good_block
            else:
                drop_member = (
                    r == "main"
                    or (variant == "bad" and r in ("good_keep", "good_drop"))
                    or (variant == "good" and r in ("bad", "good_drop"))
                )
            if drop_member:
                deleted.update(range(m.start_line, m.end_line + 1))

        deleted_by_file[sf.path.name] = deleted
        text = _transform(sf, renamer, token_edits, deleted)
        new_name = _new_file_name(sf, renamer)
        body, line_map = _assemble(text, deleted, java=sf.path.suffix == ".java", original=sf.text)
        if not body.strip():
            continue
        out_files[new_name] = body
        line_maps[sf.path.name] = (new_name, line_map)

    if variant == "good" and not out_files:
        raise SkipCase("la versión parcheada quedó vacía")

    # Nombres de archivo: #include "CWE..._81.h" ya se reescribió en _transform vía strings.
    ground_truth: list[ExpectedFinding] = []
    if variant == "bad":
        # Ubicaciones de la falla: las del manifest (autoritativas) más las líneas que
        # Juliet marca con "POTENTIAL FLAW" dentro del código malo. Hace falta sumar las
        # marcas porque el manifest es inconsistente: en los casos multiarchivo de Java
        # marca solo la fuente, y un modelo que señala el sumidero quedaría como FP+FN.
        manifest_locs: dict[str, list[tuple[str, int]]] = defaultdict(list)
        marker_locs: list[tuple[str, int]] = []
        snapped: list[str] = []
        for sf in sources:
            if sf.path.name not in line_maps:
                if sf.manifest.flaws:
                    raise SkipCase("el manifest marca fallas en un archivo que no quedó en la versión vulnerable")
                continue
            new_name, line_map = line_maps[sf.path.name]
            for line, cwe in sf.manifest.flaws:
                mapped = _snap(line, line_map)
                if mapped is None:
                    raise SkipCase("una línea de falla del manifest no sobrevivió a la transformación")
                if mapped != line_map.get(line):
                    snapped.append(f"{sf.path.name}:{line}")
                manifest_locs[cwe].append((new_name, mapped))
            for line in _flaw_marker_lines(sf.text, deleted_by_file[sf.path.name]):
                if line in line_map:
                    marker_locs.append((new_name, line_map[line]))
        for cwe, locs in manifest_locs.items():
            primary = sorted(set(locs))[-1]
            extra = set(locs) | (set(marker_locs) if cwe == tc.cwe else set())
            extra.discard(primary)
            ground_truth.append(ExpectedFinding(
                file=primary[0], line=primary[1], cwe=cwe,
                alternatives=[Location(file=f, line=ln) for f, ln in sorted(extra)],
            ))

    for name, content in out_files.items():
        leak = _LEAK_SCAN_RE.search(content) or _LEAK_SCAN_RE.search(name)
        if leak:
            raise SkipCase(f"fuga de etiqueta tras transformar: {leak.group(0)!r}")
    return ConvertedVariant(out_files, ground_truth, snapped if variant == "bad" else [])


def _snap(line: int, line_map: dict[int, int], reach: int = 3) -> int | None:
    """El manifest de Juliet a veces apunta a una línea en blanco o de comentario junto a
    la falla. Se acerca a la línea de código más próxima (primero hacia abajo), ±reach."""
    if line in line_map:
        return line_map[line]
    for d in range(1, reach + 1):
        if line + d in line_map:
            return line_map[line + d]
    for d in range(1, reach + 1):
        if line - d in line_map:
            return line_map[line - d]
    return None


_FLAW_COMMENT_RE = re.compile(r"POTENTIAL FLAW|(?<!INCIDENTAL )\bFLAW\b")


def _flaw_marker_lines(text: str, deleted: set[int]) -> list[int]:
    """Línea de código que sigue a cada comentario 'POTENTIAL FLAW'/'FLAW' que sobrevive."""
    tokens = lex(text)
    out: list[int] = []
    for i, t in enumerate(tokens):
        if t.kind != "comment" or t.line in deleted or "INCIDENTAL" in t.text or not _FLAW_COMMENT_RE.search(t.text):
            continue
        for nxt in tokens[i + 1:]:
            if nxt.kind in ("ws", "comment"):
                continue
            if nxt.line not in deleted:
                out.append(nxt.line)
            break
    return out


def _align_modifiers(chosen: tuple[_SourceFile, Member], bad: tuple[_SourceFile, Member],
                     edits: dict[tuple[str, int], str]) -> None:
    sf, member = chosen
    bad_words = {t.text for t in bad[1].header if t.kind == "ident"}
    tokens = lex(sf.text)
    by_start = {t.start: i for i, t in enumerate(tokens)}
    for t in member.header:
        if t.kind != "ident":
            continue
        if t.text in ("private", "protected") and "public" in bad_words:
            edits[(sf.path.name, t.start)] = "public"
        elif t.text == "static" and "static" not in bad_words:
            edits[(sf.path.name, t.start)] = ""
            nxt = by_start.get(t.start)
            if nxt is not None and nxt + 1 < len(tokens) and tokens[nxt + 1].kind == "ws" and "\n" not in tokens[nxt + 1].text:
                edits[(sf.path.name, tokens[nxt + 1].start)] = ""


def _transform(sf: _SourceFile, renamer: _Renamer, edits: dict[tuple[str, int], str], deleted: set[int]) -> str:
    """Quita comentarios y renombra; conserva exactamente la cantidad de líneas.

    Las líneas que se van a borrar no se renombran, para que la numeración de los
    helperN dependa solo del código que queda.
    """
    out: list[str] = []
    for t in lex(sf.text):
        key = (sf.path.name, t.start)
        if t.line in deleted and t.kind != "comment":
            out.append(t.text)
        elif key in edits:
            out.append(edits[key])
        elif t.kind == "comment":
            nl = t.text.count("\n")
            out.append("\n" * nl if nl else " ")
        elif t.kind == "ident":
            out.append(renamer.ident(t.text))
        elif t.kind == "string":
            out.append(renamer.string(t.text))
        else:
            out.append(t.text)
    text = "".join(out)
    if sf.path.suffix == ".java":
        text = re.sub(r"(?m)^(\s*)package\s+[\w.]+\s*;", r"\1package app;", text)
    return text


def _new_file_name(sf: _SourceFile, renamer: _Renamer) -> str:
    stem = sf.path.stem
    new_stem = renamer.ident(stem) if renamer.base in stem else stem
    return new_stem + sf.path.suffix


_IMPORT_RE = re.compile(r"^\s*import\s+(?:static\s+)?[\w.]+\.(\w+)\s*;\s*$")


def _assemble(text: str, deleted: set[int], *, java: bool, original: str) -> tuple[str, dict[int, int]]:
    """Arma el archivo final: saca líneas borradas, imports sin uso (Java) y blancos
    repetidos. Devuelve el contenido y el mapa línea original -> línea nueva.

    Una línea que era solo comentario desaparece del todo (no deja un blanco): si no, el
    hueco de un `/* FIX: ... */` marcaría sistemáticamente la versión parcheada."""
    lines = text.split("\n")
    orig_lines = original.split("\n")
    kept = [
        (i, lines[i - 1].rstrip()) for i in range(1, len(lines) + 1)
        if i not in deleted and (lines[i - 1].strip() or not orig_lines[i - 1].strip())
    ]
    if java:
        code = "\n".join(l for _, l in kept if not _IMPORT_RE.match(l))
        idents = {t.text for t in lex(code) if t.kind == "ident"}
        kept = [(i, l) for i, l in kept if not (_IMPORT_RE.match(l) and _IMPORT_RE.match(l).group(1) not in idents)]
    # Sin blancos repetidos, ni pegados a una llave: si no, borrar un miembro deja un
    # hueco que distingue la versión vulnerable de la parcheada.
    nonblank = [(i, l) for i, l in kept if l.strip()]
    blank_before: set[int] = set()
    seen_blank = False
    prev = ""
    for idx, (orig, line) in enumerate(kept):
        if not line.strip():
            seen_blank = True
            continue
        if seen_blank and prev and not prev.rstrip().endswith("{") and not line.lstrip().startswith("}"):
            blank_before.add(orig)
        seen_blank = False
        prev = line
    out: list[str] = []
    mapping: dict[int, int] = {}
    for orig, line in nonblank:
        if orig in blank_before:
            out.append("")
        out.append(line)
        mapping[orig] = len(out)
    return "\n".join(out) + "\n", mapping


# --------------------------------------------------------------------------- importador

class JulietImporter(CorpusImporter):
    name = "juliet"

    def __init__(self, src: Path, *, cwes: list[str] | None = None, flow_variants: list[str] | None = None,
                 per_cwe: int | None = 2, seed: int = 0, languages: list[str] | None = None,
                 max_files: int | None = None, good_mode: GoodMode = "minimal", prefer: Prefer = "b2g",
                 exclude: set[str] | None = None) -> None:
        self.src = src
        self.cwes = {normalize_cwe(c) for c in cwes} if cwes else None
        self.flow_variants = set(flow_variants) if flow_variants else None
        self.per_cwe = per_cwe
        self.seed = seed
        self.languages = set(languages) if languages else None
        self.max_files = max_files
        self.good_mode = good_mode
        self.prefer = prefer
        self.exclude = exclude or set()  # test cases ya usados en otro corpus (para armar un holdout)
        self.suite = "java" if (src / "src" / "testcases").is_dir() else "c"

    def _testcase_root(self) -> Path:
        for cand in (self.src / "src" / "testcases", self.src / "testcases"):
            if cand.is_dir():
                return cand
        raise FileNotFoundError(f"No encuentro testcases/ bajo {self.src}")

    def discover(self, report: ImportReport) -> list[JulietTestcase]:
        manifest = self.src / "manifest.xml"
        if not manifest.exists():
            raise FileNotFoundError(f"No encuentro {manifest}")
        index: dict[str, Path] = {}
        for p in self._testcase_root().rglob("*"):
            if p.suffix in _SOURCE_EXT and p.is_file():
                index[p.name] = p
        out: list[JulietTestcase] = []
        for entry in parse_manifest(manifest):
            src_files = [mf for mf in entry if Path(mf.name).suffix in _SOURCE_EXT]
            if not src_files:
                continue
            first = Path(src_files[0].name).stem
            m = _BASE_RE.match(first)
            if not m:
                report.skip("nombre de test case no reconocido", first)
                continue
            base, flow = m.group("base"), m.group("flow")
            flaws = [c for mf in src_files for _, c in mf.flaws]
            if not flaws:
                report.skip("sin líneas de falla en el manifest", base)
                continue
            # El CWE del test case es el de su nombre (convención de Juliet); si no está entre
            # las fallas, el más frecuente, con desempate en orden fijo. Ojo: max() sobre un set
            # de strings depende de PYTHONHASHSEED y hacía el muestreo no reproducible.
            by_name = normalize_cwe(base.split("_", 1)[0])
            cwe = by_name if by_name in flaws else max(sorted(set(flaws)), key=flaws.count)
            files: list[tuple[Path, ManifestFile]] = []
            missing = False
            for mf in src_files:
                p = index.get(mf.name)
                if p is None:
                    missing = True
                    break
                files.append((p, mf))
            if missing:
                report.skip("archivo del manifest no encontrado en testcases/", base)
                continue
            exts = {p.suffix for p, _ in files}
            language = "java" if ".java" in exts else ("cpp" if ".cpp" in exts else "c")
            out.append(JulietTestcase(base, cwe, flow, language, files))
        return out

    def _eligible(self, tc: JulietTestcase) -> bool:
        if self.cwes and tc.cwe not in self.cwes:
            return False
        if self.flow_variants and tc.flow_variant not in self.flow_variants:
            return False
        if self.languages and tc.language not in self.languages:
            return False
        if self.max_files and tc.n_files > self.max_files:
            return False
        return True

    def iter_pairs(self, report: ImportReport) -> Iterator[CasePair]:
        by_cwe: dict[str, list[JulietTestcase]] = defaultdict(list)
        for tc in self.discover(report):
            if self._eligible(tc):
                if tc.base in self.exclude:
                    report.skip("excluido: ya está en el corpus indicado con --exclude-corpus", tc.base)
                    continue
                by_cwe[tc.cwe].append(tc)
        rng = random.Random(self.seed)
        for cwe in sorted(by_cwe, key=lambda c: int(c.split("-")[1])):
            candidates = sorted(by_cwe[cwe], key=lambda t: t.base)
            rng.shuffle(candidates)
            taken = 0
            for tc in candidates:
                if self.per_cwe is not None and taken >= self.per_cwe:
                    break
                try:
                    pair = convert_testcase(tc, good_mode=self.good_mode, prefer=self.prefer)
                except SkipCase as exc:
                    report.skip(str(exc), tc.base)
                    continue
                taken += 1
                report.imported_pairs += 1
                yield self._to_cases(tc, pair)

    def _to_cases(self, tc: JulietTestcase, pair: ConvertedPair) -> CasePair:
        short = pair.new_base.split("_", 1)[1]
        num = tc.cwe.split("-")[1]
        pair_id = f"juliet-{tc.language}-cwe{num}-{short}"
        origin = {
            "suite": f"juliet-{self.suite}-1.3",
            "testcase": tc.base,
            "variante_de_flujo": tc.flow_variant,
            "archivos_originales": [p.name for p, _ in tc.files],
            "lineas_manifest": {mf.name: [ln for ln, _ in mf.flaws] for _, mf in tc.files if mf.flaws},
            "variante_buena": pair.good_choice,
        }
        if pair.vulnerable.snapped_lines:
            origin["lineas_manifest_ajustadas"] = pair.vulnerable.snapped_lines
        vuln = Case(
            meta=CaseMeta(
                id=f"{pair_id}-vuln", language=tc.language, cwe=[tc.cwe], source="juliet",
                description=f"Juliet {self.suite} 1.3, {tc.cwe}, flujo {tc.flow_variant}: versión vulnerable (bad).",
                pair_id=pair_id, role="vulnerable", origin=origin,
            ),
            files=pair.vulnerable.files,
            ground_truth=pair.vulnerable.ground_truth,
        )
        fixed = Case(
            meta=CaseMeta(
                id=f"{pair_id}-fixed", language=tc.language, cwe=[], source="juliet",
                description=f"Juliet {self.suite} 1.3, {tc.cwe}, flujo {tc.flow_variant}: versión parcheada ({pair.good_choice}).",
                pair_id=pair_id, role="parcheado", pair_cwe=[tc.cwe], origin=origin,
            ),
            files=pair.patched.files,
            ground_truth=[],
        )
        return CasePair(vuln, fixed)
