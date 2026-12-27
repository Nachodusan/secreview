"""Lexer y segmentador mínimos para C, C++ y Java.

No es un parser completo: alcanza para el código generado por plantillas de Juliet
(muy regular), que es donde se usa. Resuelve tres cosas:
  1. quitar comentarios sin tocar strings,
  2. encontrar los miembros de primer nivel (funciones, métodos, campos, tipos),
  3. renombrar identificadores sin tocar strings ni comentarios.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Token:
    kind: str  # comment | string | char | ident | number | punct | ws
    text: str
    start: int
    line: int  # línea (1-based) donde empieza


def lex(text: str) -> list[Token]:
    tokens: list[Token] = []
    i, n, line = 0, len(text), 1

    def emit(kind: str, j: int) -> None:
        nonlocal i, line
        chunk = text[i:j]
        tokens.append(Token(kind, chunk, i, line))
        line += chunk.count("\n")
        i = j

    while i < n:
        c = text[i]
        if text.startswith("//", i):
            j = text.find("\n", i)
            emit("comment", n if j < 0 else j)
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            emit("comment", n if j < 0 else j + 2)
        elif c in "\"'":
            j = i + 1
            while j < n and text[j] != c and text[j] != "\n":
                j += 2 if text[j] == "\\" else 1
            emit("string" if c == '"' else "char", min(j + 1, n))
        elif c.isalpha() or c in "_$":
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] in "_$"):
                j += 1
            emit("ident", j)
        elif c.isdigit():
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] in "._"):
                j += 1
            emit("number", j)
        elif c.isspace():
            j = i + 1
            while j < n and text[j].isspace():
                j += 1
            emit("ws", j)
        else:
            emit("punct", i + 1)
    return tokens


def directive_lines(text: str) -> set[int]:
    """Líneas de directivas del preprocesador C (incluye continuaciones con '\\')."""
    out: set[int] = set()
    continuing = False
    for idx, raw in enumerate(text.split("\n"), start=1):
        if continuing or raw.lstrip().startswith("#"):
            out.add(idx)
            continuing = raw.rstrip().endswith("\\")
        else:
            continuing = False
    return out


@dataclass
class Member:
    name: str  # identificador del miembro (para C++ puede venir calificado: Clase::metodo)
    kind: str  # function | field | type | block
    start_line: int
    end_line: int
    header: list[Token] = field(default_factory=list)
    body: list[Token] = field(default_factory=list)

    def called_names(self) -> list[str]:
        """Identificadores invocados en el cuerpo (ident seguido de '(')."""
        sig = [t for t in self.body if t.kind not in ("ws", "comment")]
        return [a.text for a, b in zip(sig, sig[1:]) if a.kind == "ident" and b.text == "("]


_TYPE_KEYWORDS = {"class", "struct", "union", "enum", "interface"}
_OPEN = {"(", "[", "{"}
_CLOSE = {")", "]", "}"}
_OPEN_ANGLE = {"(", "[", "<"}
_CLOSE_ANGLE = {")", "]", ">"}
_CONTAINER_KEYWORDS = {"namespace"}


def _significant(tokens: list[Token], skip_lines: set[int]) -> list[Token]:
    return [t for t in tokens if t.kind not in ("ws", "comment") and t.line not in skip_lines]


def _match(sig: list[Token], i: int, open_: str, close: str) -> int:
    depth = 0
    for j in range(i, len(sig)):
        if sig[j].text == open_:
            depth += 1
        elif sig[j].text == close:
            depth -= 1
            if depth == 0:
                return j
    return len(sig) - 1


def _strip_annotations(header: list[Token]) -> list[Token]:
    out: list[Token] = []
    i = 0
    while i < len(header):
        t = header[i]
        if t.text == "@" and i + 1 < len(header) and header[i + 1].kind == "ident":
            i += 2
            while i + 1 < len(header) and header[i].text == "." and header[i + 1].kind == "ident":
                i += 2
            if i < len(header) and header[i].text == "(":
                i = _match(header, i, "(", ")") + 1
            continue
        out.append(t)
        i += 1
    return out


def _member_name(header: list[Token], kind: str) -> str:
    h = _strip_annotations(header)
    if kind == "type":
        for a, b in zip(h, h[1:]):
            if a.text in _TYPE_KEYWORDS and b.kind == "ident":
                return b.text
    if kind in ("function",):
        depth = 0
        for idx, t in enumerate(h):
            if t.text == "(" and depth == 0:
                # identificador (posiblemente calificado con ::) justo antes del '('
                j = idx - 1
                parts: list[str] = []
                while j >= 0 and h[j].kind == "ident":
                    parts.insert(0, h[j].text)
                    if j >= 2 and h[j - 1].text == ":" and h[j - 2].text == ":":
                        j -= 3
                    else:
                        break
                return "::".join(parts)
            if t.text in _OPEN_ANGLE:
                depth += 1
            elif t.text in _CLOSE_ANGLE:
                depth -= 1
    # campo / declaración: identificador antes de '=', ';', ',' o '[' al nivel 0
    last_ident = ""
    depth = 0
    for t in h:
        if t.text in _OPEN:
            depth += 1
        elif t.text in _CLOSE:
            depth -= 1
        if depth == 0 and t.text in ("=", ";", ","):
            break
        if t.kind == "ident" and depth == 0:
            last_ident = t.text
    return last_ident


def segment_members(text: str, *, language: str) -> list[Member]:
    """Miembros de primer nivel del archivo.

    Contenedores que se abren (no son miembros, se segmenta su interior): `namespace X {}`
    en C++ y la clase de nivel superior en Java. Las directivas del preprocesador se
    ignoran y actúan como separadores.
    """
    skip = directive_lines(text) if language in ("c", "cpp") else set()
    sig = _significant(lex(text), skip)
    members: list[Member] = []
    _segment(sig, 0, len(sig), language, members, top_level=True, skip=skip)
    return members


def _segment(sig: list[Token], lo: int, hi: int, language: str, out: list[Member], *, top_level: bool, skip: set[int]) -> None:
    i = lo
    while i < hi:
        start = i
        # Si entre el inicio y el token actual cruzamos una directiva, el miembro arranca
        # después; como las directivas ya se filtraron, alcanza con avanzar.
        j = i
        saw_paren = False
        saw_eq = False
        paren_depth = 0
        while j < hi:
            t = sig[j]
            if t.text == "(":
                paren_depth += 1
                saw_paren = True
            elif t.text == ")":
                paren_depth -= 1
            elif t.text == "=" and paren_depth == 0:
                # '==' no aparece en encabezados de declaración
                saw_eq = True
            elif t.text == ";" and paren_depth == 0:
                header = sig[start : j + 1]
                kind = "function" if saw_paren and not saw_eq else "field"
                out.append(Member(_member_name(header, kind), kind, sig[start].line, t.line, header, []))
                i = j + 1
                break
            elif t.text == "{" and paren_depth == 0:
                k = _match(sig, j, "{", "}")
                header = sig[start:j]
                words = {x.text for x in _strip_annotations(header) if x.kind == "ident"}
                is_container = bool(words & _CONTAINER_KEYWORDS) or (
                    language == "java" and top_level and bool(words & _TYPE_KEYWORDS)
                )
                if is_container:
                    _segment(sig, j + 1, k, language, out, top_level=False, skip=skip)
                    i = k + 1
                    # en C++ puede venir un ';' suelto después de la llave
                    if i < hi and sig[i].text == ";":
                        i += 1
                    break
                if saw_eq:
                    # inicializador con llaves: el miembro termina en el ';'
                    j = k + 1
                    continue
                is_type = bool(words & _TYPE_KEYWORDS)
                if saw_paren and not is_type:
                    kind = "function"
                elif is_type:
                    kind = "type"
                else:
                    kind = "block"
                end = k
                if language in ("c", "cpp") and kind in ("type", "block"):
                    # struct/class/enum de C/C++: la declaración cierra con ';'
                    m = k + 1
                    while m < hi and sig[m].text != ";":
                        m += 1
                    end = min(m, hi - 1)
                out.append(Member(_member_name(header, kind), kind, sig[start].line, sig[end].line, header, sig[j + 1 : k]))
                i = end + 1
                break
            j += 1
        else:
            # tokens sueltos al final (p. ej. una llave de cierre de namespace)
            break
