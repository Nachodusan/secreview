"""Extracción sintáctica con tree-sitter: símbolos, llamadas, imports, asignaciones y
"átomos" (accesos a atributos y llamadas con nombre con puntos) de un archivo.

Los nombres calificados siguen la misma convención que las queries de CodeQL
(`Clase.metodo`, `externa.interna`, `<anonymous@LÍNEA>`), para que los ids de función
sean intercambiables entre backends.
"""

from __future__ import annotations

import re
from functools import lru_cache

import tree_sitter_javascript as tsjs
import tree_sitter_python as tspy
import tree_sitter_typescript as tsts
from pydantic import BaseModel, Field
from tree_sitter import Language, Node, Parser

EXTRACTOR_VERSION = "2"  # 2: HTML con JavaScript embebido


class TSymbol(BaseModel):
    name: str
    qualname: str
    kind: str
    line: int
    end_line: int
    signature: str
    decorated: bool = False
    params: list[str] = Field(default_factory=list)


class TCall(BaseModel):
    line: int
    callee: str  # texto con puntos ("os.path.join", "self.run") o "?"
    caller: str  # nombre calificado del contenedor, "<module>" o "<anonymous@L>"
    args: list[list[str]] = Field(default_factory=list)  # identificadores usados en cada argumento


class TImport(BaseModel):
    line: int
    module: str  # "app.db", ".util", "./greet"
    name: str | None  # nombre importado (None para `import x`)
    alias: str  # nombre local


class TAssign(BaseModel):
    line: int
    scope: str
    targets: list[str]
    uses: list[str]


class TAtom(BaseModel):
    kind: str  # attr | call
    dotted: str
    line: int
    text: str


class TRouteParam(BaseModel):
    line: int
    function: str
    param: str
    route: str


class TScope(BaseModel):
    qualname: str
    start: int
    end: int
    params: list[str] = Field(default_factory=list)


class FileFacts(BaseModel):
    path: str
    lang: str
    sha: str
    symbols: list[TSymbol] = Field(default_factory=list)
    calls: list[TCall] = Field(default_factory=list)
    imports: list[TImport] = Field(default_factory=list)
    assigns: list[TAssign] = Field(default_factory=list)
    atoms: list[TAtom] = Field(default_factory=list)
    route_params: list[TRouteParam] = Field(default_factory=list)
    scopes: list[TScope] = Field(default_factory=list)
    names_by_line: dict[int, list[str]] = Field(default_factory=dict)
    error: str | None = None


_SCRIPT_RE = re.compile(rb"<script\b([^>]*)>(.*?)</script\s*>", re.IGNORECASE | re.DOTALL)
_JS_TYPES = (b"javascript", b"babel", b"jsx", b"module", b"text/js", b"ecmascript")


def html_scripts(source: bytes) -> tuple[bytes, int]:
    """El JavaScript embebido de un HTML, con los números de línea del HTML intactos.

    Todo lo que no es cuerpo de un <script> se reemplaza por espacios (los saltos de línea
    se conservan), así el parser de JS ve solo código y cada línea sigue siendo la misma
    línea del archivo original. Se ignoran los <script src=...> (el código no está acá) y
    los que declaran un tipo que no es JavaScript (application/json, text/template).

    Lo que queda FUERA del análisis y hay que decirlo: atributos de evento en el HTML
    (onclick="..."), href="javascript:...", y el HTML mismo como estructura.
    """
    out = bytearray(b" " * len(source))
    for i, b in enumerate(source):
        if b in (10, 13):
            out[i] = b
    n = 0
    for m in _SCRIPT_RE.finditer(source):
        attrs = m.group(1).lower()
        if b"src=" in attrs:
            continue
        if b"type=" in attrs and not any(t in attrs for t in _JS_TYPES):
            continue
        start, end = m.start(2), m.end(2)
        out[start:end] = source[start:end]
        n += 1
    return bytes(out), n


@lru_cache(maxsize=None)
def _parser(lang: str, tsx: bool = False) -> Parser:
    if lang == "python":
        return Parser(Language(tspy.language()))
    if lang == "javascript":
        return Parser(Language(tsjs.language()))
    if lang == "typescript":
        return Parser(Language(tsts.language_tsx() if tsx else tsts.language_typescript()))
    raise ValueError(lang)


def _t(node: Node | None) -> str:
    return node.text.decode("utf-8", errors="replace") if node is not None and node.text is not None else ""


def _line(node: Node) -> int:
    return node.start_point[0] + 1


def _end(node: Node) -> int:
    return node.end_point[0] + 1


def _idents(node: Node | None) -> list[str]:
    """Identificadores (no nombres de atributo) dentro de un nodo."""
    if node is None:
        return []
    out: list[str] = []
    stack = [node]
    while stack:
        n = stack.pop()
        if n.type in ("identifier", "shorthand_property_identifier"):
            out.append(_t(n))
            continue
        for child in reversed(n.children):
            if n.type in ("attribute", "member_expression") and child == n.child_by_field_name(
                    "attribute" if n.type == "attribute" else "property"):
                continue
            stack.append(child)
    return out


def dotted(node: Node | None) -> str | None:
    """'a.b.c' para cadenas de identificadores/atributos; None si hay otra cosa en medio."""
    if node is None:
        return None
    if node.type in ("identifier", "this", "super", "property_identifier"):
        return _t(node)
    if node.type == "attribute":
        base = dotted(node.child_by_field_name("object"))
        attr = node.child_by_field_name("attribute")
        return f"{base}.{_t(attr)}" if base and attr is not None else None
    if node.type == "member_expression":
        base = dotted(node.child_by_field_name("object"))
        prop = node.child_by_field_name("property")
        return f"{base}.{_t(prop)}" if base and prop is not None else None
    return None


def _callee_text(fn: Node | None) -> str:
    d = dotted(fn)
    if d:
        return d
    if fn is not None and fn.type in ("attribute", "member_expression"):
        prop = fn.child_by_field_name("attribute" if fn.type == "attribute" else "property")
        return "?." + _t(prop)
    return "?"


class _Walker:
    def __init__(self, lang: str, src: bytes) -> None:
        self.lang = lang
        self.src = src
        self.facts = FileFacts(path="", lang=lang, sha="")
        self._names: dict[int, set[str]] = {}

    # ------------------------------------------------------------------ utilidades
    def scope_name(self, stack: list[str | None]) -> str:
        if not stack:
            return "<module>"
        return stack[-1] or "<module>"

    def add_scope(self, qual: str, node: Node, params: list[str]) -> None:
        self.facts.scopes.append(TScope(qualname=qual, start=_line(node), end=_end(node), params=params))

    # ------------------------------------------------------------------ Python
    def py_params(self, params: Node | None) -> list[str]:
        out: list[str] = []
        if params is None:
            return out
        for p in params.named_children:
            if p.type == "identifier":
                out.append(_t(p))
            elif p.type in ("typed_parameter", "list_splat_pattern", "dictionary_splat_pattern"):
                ident = next((c for c in p.named_children if c.type == "identifier"), None)
                if ident is not None:
                    prefix = "*" if p.type == "list_splat_pattern" else "**" if p.type == "dictionary_splat_pattern" else ""
                    if p.type == "typed_parameter" and p.children and p.children[0].type in ("*", "**"):
                        prefix = p.children[0].type
                    out.append(prefix + _t(ident))
            elif p.type in ("default_parameter", "typed_default_parameter"):
                out.append(_t(p.child_by_field_name("name")))
        return out

    def walk_py(self, node: Node, stack: list[str | None], class_stack: list[str], in_class_body: bool,
                decorators: list[Node]) -> None:
        t = node.type
        if t == "decorated_definition":
            decs = [c for c in node.named_children if c.type == "decorator"]
            definition = node.child_by_field_name("definition")
            for d in decs:
                self.walk_py(d, stack, class_stack, False, [])
            if definition is not None:
                self.walk_py(definition, stack, class_stack, in_class_body, decs)
            return
        if t == "function_definition":
            name = _t(node.child_by_field_name("name"))
            parent_qual = stack[-1] if stack else None
            if in_class_body and class_stack:
                qual = f"{class_stack[-1]}.{name}"
                kind = "method"
            else:
                qual = f"{parent_qual}.{name}" if parent_qual else name
                kind = "function"
            params = self.py_params(node.child_by_field_name("parameters"))
            clean = [p.lstrip("*") for p in params]
            self.facts.symbols.append(TSymbol(
                name=name, qualname=qual, kind=kind, line=_line(node), end_line=_end(node),
                signature=f"def {name}({', '.join(params)})", decorated=bool(decorators), params=clean))
            self.add_scope(qual, node, clean)
            for d in decorators:
                self.route_params(d, qual, clean, _line(node))
            body = node.child_by_field_name("body")
            if body is not None:
                for c in body.children:
                    self.walk_py(c, stack + [qual], class_stack, False, [])
            return
        if t == "class_definition":
            name = _t(node.child_by_field_name("name"))
            parent_qual = stack[-1] if stack else None
            qual = f"{parent_qual}.{name}" if parent_qual else name
            self.facts.symbols.append(TSymbol(name=name, qualname=qual, kind="class", line=_line(node),
                                              end_line=_end(node), signature=f"class {name}",
                                              decorated=bool(decorators)))
            self.add_scope(qual, node, [])
            supers = node.child_by_field_name("superclasses")
            if supers is not None:
                self.walk_py(supers, stack, class_stack, False, [])
            body = node.child_by_field_name("body")
            if body is not None:
                for c in body.children:
                    self.walk_py(c, stack + [qual], class_stack + [qual], True, [])
            return
        if t == "call":
            fn = node.child_by_field_name("function")
            args = node.child_by_field_name("arguments")
            arg_idents = [_idents(a) for a in (args.named_children if args is not None else [])]
            self.facts.calls.append(TCall(line=_line(node), callee=_callee_text(fn), caller=self.scope_name(stack),
                                          args=arg_idents))
            d = dotted(fn)
            if d:
                self.facts.atoms.append(TAtom(kind="call", dotted=d, line=_line(node), text=_t(node)[:200]))
        elif t == "attribute":
            d = dotted(node)
            if d:
                self.facts.atoms.append(TAtom(kind="attr", dotted=d, line=_line(node), text=_t(node)[:200]))
        elif t in ("import_statement", "import_from_statement"):
            self.py_import(node)
        elif t in ("assignment", "augmented_assignment"):
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            targets = _idents(left) if left is not None and left.type in ("identifier", "pattern_list", "tuple_pattern", "list_pattern") else []
            uses = _idents(right) + (_idents(left) if t == "augmented_assignment" else [])
            self.facts.assigns.append(TAssign(line=_line(node), scope=self.scope_name(stack), targets=targets, uses=uses))
            if not stack and left is not None and left.type == "identifier" and t == "assignment":
                name = _t(left)
                self.facts.symbols.append(TSymbol(name=name, qualname=name, kind="variable", line=_line(node),
                                                  end_line=_end(node), signature=f"{name} = ..."))
        elif t == "for_statement":
            self.facts.assigns.append(TAssign(line=_line(node), scope=self.scope_name(stack),
                                              targets=_idents(node.child_by_field_name("left")),
                                              uses=_idents(node.child_by_field_name("right"))))
        elif t == "as_pattern":
            alias = node.child_by_field_name("alias")
            value = node.named_children[0] if node.named_children else None
            self.facts.assigns.append(TAssign(line=_line(node), scope=self.scope_name(stack),
                                              targets=_idents(alias), uses=_idents(value)))
        elif t == "identifier":
            self._names.setdefault(_line(node), set()).add(_t(node))
        for c in node.children:
            self.walk_py(c, stack, class_stack, in_class_body and t in ("block", "expression_statement"), [])

    def py_import(self, node: Node) -> None:
        line = _line(node)
        if node.type == "import_statement":
            for n in node.named_children:
                if n.type == "dotted_name":
                    mod = _t(n)
                    self.facts.imports.append(TImport(line=line, module=mod, name=None, alias=mod.split(".")[0]))
                elif n.type == "aliased_import":
                    mod = _t(n.child_by_field_name("name"))
                    self.facts.imports.append(TImport(line=line, module=mod, name=None,
                                                      alias=_t(n.child_by_field_name("alias"))))
            return
        module_node = node.child_by_field_name("module_name")
        module = _t(module_node)
        for n in node.named_children:
            if n == module_node:
                continue
            if n.type == "dotted_name":
                name = _t(n)
                self.facts.imports.append(TImport(line=line, module=module, name=name, alias=name))
            elif n.type == "aliased_import":
                self.facts.imports.append(TImport(line=line, module=module, name=_t(n.child_by_field_name("name")),
                                                  alias=_t(n.child_by_field_name("alias"))))

    def route_params(self, decorator: Node, func_qual: str, params: list[str], line: int) -> None:
        call = next((c for c in decorator.named_children if c.type == "call"), None)
        if call is None:
            return
        fn = dotted(call.child_by_field_name("function")) or ""
        if fn.split(".")[-1] not in ("route", "get", "post", "put", "patch", "delete", "api_route", "websocket"):
            return
        args = call.child_by_field_name("arguments")
        first = next((a for a in (args.named_children if args is not None else []) if a.type == "string"), None)
        if first is None:
            return
        route = _t(first)
        for p in params:
            if f"<{p}>" in route or f":{p}>" in route or f"{{{p}}}" in route or f"{{{p}:" in route:
                self.facts.route_params.append(TRouteParam(line=line, function=func_qual, param=p, route=route.strip("'\"")))

    # ------------------------------------------------------------------ JS / TS
    def js_params(self, node: Node | None) -> list[str]:
        if node is None:
            return []
        if node.type == "identifier":
            return [_t(node)]
        out = []
        for p in node.named_children:
            if p.type == "identifier":
                out.append(_t(p))
            elif p.type in ("required_parameter", "optional_parameter"):
                pat = p.child_by_field_name("pattern")
                if pat is not None and pat.type == "identifier":
                    out.append(_t(pat))
            elif p.type == "assignment_pattern":
                left = p.child_by_field_name("left")
                if left is not None and left.type == "identifier":
                    out.append(_t(left))
            elif p.type == "rest_pattern":
                ident = next((c for c in p.named_children if c.type == "identifier"), None)
                if ident is not None:
                    out.append(_t(ident))
        return out

    _JS_FUNCS = ("function_declaration", "generator_function_declaration", "function_expression", "function",
                 "arrow_function", "generator_function")

    def walk_js(self, node: Node, stack: list[str | None], class_stack: list[str]) -> None:
        t = node.type
        if t in self._JS_FUNCS or t == "method_definition":
            self.js_function(node, stack, class_stack)
            return
        if t == "class_declaration" or t == "class":
            name_node = node.child_by_field_name("name")
            name = _t(name_node) if name_node is not None else None
            if name:
                self.facts.symbols.append(TSymbol(name=name, qualname=name, kind="class", line=_line(node),
                                                  end_line=_end(node), signature=f"class {name}"))
                self.add_scope(name, node, [])
            body = node.child_by_field_name("body")
            for c in node.children:
                if c == body:
                    for m in c.children:
                        self.walk_js(m, stack, class_stack + [name or f"<anonymous@{_line(node)}>"])
                else:
                    self.walk_js(c, stack, class_stack)
            return
        if t == "call_expression":
            fn = node.child_by_field_name("function")
            args = node.child_by_field_name("arguments")
            arg_idents = [_idents(a) for a in (args.named_children if args is not None else [])]
            self.facts.calls.append(TCall(line=_line(node), callee=_callee_text(fn), caller=self.scope_name(stack),
                                          args=arg_idents))
            d = dotted(fn)
            if d:
                self.facts.atoms.append(TAtom(kind="call", dotted=d, line=_line(node), text=_t(node)[:200]))
            if fn is not None and _t(fn) == "require" and args is not None:
                self.js_require(node, args)
        elif t == "new_expression":
            ctor = node.child_by_field_name("constructor")
            args = node.child_by_field_name("arguments")
            arg_idents = [_idents(a) for a in (args.named_children if args is not None else [])]
            self.facts.calls.append(TCall(line=_line(node), callee=_callee_text(ctor), caller=self.scope_name(stack),
                                          args=arg_idents))
        elif t == "member_expression":
            d = dotted(node)
            if d:
                self.facts.atoms.append(TAtom(kind="attr", dotted=d, line=_line(node), text=_t(node)[:200]))
        elif t == "import_statement":
            self.js_import(node)
        elif t == "variable_declarator":
            name, value = node.child_by_field_name("name"), node.child_by_field_name("value")
            self.facts.assigns.append(TAssign(line=_line(node), scope=self.scope_name(stack), targets=_idents(name),
                                              uses=_idents(value) if value is not None and value.type not in self._JS_FUNCS else []))
        elif t in ("assignment_expression", "augmented_assignment_expression"):
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            targets = _idents(left) if left is not None and left.type == "identifier" else []
            self.facts.assigns.append(TAssign(line=_line(node), scope=self.scope_name(stack), targets=targets,
                                              uses=_idents(right)))
        elif t == "identifier":
            self._names.setdefault(_line(node), set()).add(_t(node))
        for c in node.children:
            self.walk_js(c, stack, class_stack)

    def js_function(self, node: Node, stack: list[str | None], class_stack: list[str]) -> None:
        t = node.type
        name: str | None = None
        kind = "function"
        qual: str | None
        if t == "method_definition":
            name = _t(node.child_by_field_name("name"))
            kind = "method"
            qual = f"{class_stack[-1]}.{name}" if class_stack else name
        else:
            name_node = node.child_by_field_name("name")
            if name_node is not None:
                name = _t(name_node)
            elif node.parent is not None and node.parent.type == "variable_declarator":
                name = _t(node.parent.child_by_field_name("name")) or None
            parent_qual = stack[-1] if stack else "<module>"
            if name is None:
                qual = None
            elif parent_qual == "<module>" or not stack:
                qual = name
            elif parent_qual.startswith("<anonymous"):
                qual = None  # igual que CodeQL: un contenedor anónimo corta la cadena de nombres
            else:
                qual = f"{parent_qual}.{name}"
        params = self.js_params(node.child_by_field_name("parameters") or node.child_by_field_name("parameter"))
        container = qual or f"<anonymous@{_line(node)}>"
        if qual is not None and name is not None:
            self.facts.symbols.append(TSymbol(name=name, qualname=qual, kind=kind, line=_line(node), end_line=_end(node),
                                              signature=f"function {name}({', '.join(params)})", params=params))
        self.add_scope(container, node, params)
        for c in node.children:
            self.walk_js(c, stack + [container], class_stack)

    def js_require(self, call: Node, args: Node) -> None:
        first = next((a for a in args.named_children if a.type == "string"), None)
        if first is None:
            return
        module = _t(first).strip("'\"`")
        decl = call.parent
        if decl is None or decl.type != "variable_declarator":
            return
        name = decl.child_by_field_name("name")
        line = _line(call)
        if name is not None and name.type == "identifier":
            self.facts.imports.append(TImport(line=line, module=module, name=None, alias=_t(name)))
        elif name is not None and name.type == "object_pattern":
            for p in name.named_children:
                if p.type == "shorthand_property_identifier_pattern":
                    self.facts.imports.append(TImport(line=line, module=module, name=_t(p), alias=_t(p)))
                elif p.type == "pair_pattern":
                    key, val = p.child_by_field_name("key"), p.child_by_field_name("value")
                    self.facts.imports.append(TImport(line=line, module=module, name=_t(key), alias=_t(val)))

    def js_import(self, node: Node) -> None:
        source = node.child_by_field_name("source")
        module = _t(source).strip("'\"`")
        line = _line(node)
        clause = next((c for c in node.named_children if c.type == "import_clause"), None)
        if clause is None:
            return
        for c in clause.named_children:
            if c.type == "identifier":
                self.facts.imports.append(TImport(line=line, module=module, name="default", alias=_t(c)))
            elif c.type == "namespace_import":
                ident = next((x for x in c.named_children if x.type == "identifier"), None)
                if ident is not None:
                    self.facts.imports.append(TImport(line=line, module=module, name=None, alias=_t(ident)))
            elif c.type == "named_imports":
                for spec in c.named_children:
                    if spec.type == "import_specifier":
                        nm, al = spec.child_by_field_name("name"), spec.child_by_field_name("alias")
                        self.facts.imports.append(TImport(line=line, module=module, name=_t(nm), alias=_t(al or nm)))


def extract(path: str, lang: str, source: bytes, sha: str) -> FileFacts:
    note = None
    try:
        parse_lang = lang
        if lang == "html":
            source, n_scripts = html_scripts(source)
            parse_lang = "javascript"
            if n_scripts == 0:
                return FileFacts(path=path, lang=lang, sha=sha,
                                 error="sin <script> embebido analizable (solo scripts externos o no-JS)")
            note = (f"HTML: solo se analizan los {n_scripts} bloques <script> embebidos; "
                    f"los atributos de evento del HTML (onclick=...) quedan fuera")
        parser = _parser(parse_lang, tsx=path.endswith(".tsx"))
        tree = parser.parse(source)
        w = _Walker(parse_lang, source)
        if parse_lang == "python":
            w.walk_py(tree.root_node, [], [], False, [])
        else:
            w.walk_js(tree.root_node, [], [])
        facts = w.facts
        facts.names_by_line = {k: sorted(v) for k, v in w._names.items()}
        if tree.root_node.has_error:
            facts.error = "el parser encontró errores de sintaxis; la extracción puede estar incompleta"
        if note:
            facts.error = f"{facts.error}; {note}" if facts.error else note
    except Exception as exc:  # un archivo roto no tumba el índice
        facts = FileFacts(path=path, lang=lang, sha=sha, error=f"{type(exc).__name__}: {exc}")
    facts.path, facts.lang, facts.sha = path, lang, sha
    return facts
