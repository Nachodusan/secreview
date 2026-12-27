"""Las seis herramientas tal como las ve un agente LLM: especificaciones (nombre,
descripción, parámetros en JSON Schema) y un despachador que valida argumentos y aplica
el presupuesto de salida.

El texto de las descripciones está en inglés porque lo lee el modelo; lo esencial es que
explica `complete`: una lista vacía con complete=false NO es evidencia de ausencia.
"""

from __future__ import annotations

import json
from typing import Any

from pydantic import BaseModel

from codeindex.base import CodeIndex

COMPLETE_NOTE = (
    "Every response has 'backend' and 'complete'. complete=true: the backend analyzed with guarantees, so an empty "
    "result means 'there is none'. complete=false: the backend only approximated, so an empty result means "
    "'not found', NOT 'does not exist'. 'truncated'=true means the list was cut to fit the budget."
)

TOOL_SPECS: list[dict[str, Any]] = [
    {
        "name": "find_symbol",
        "description": "Find where a function, method, class or module variable is defined. Returns ids usable in "
                       "find_callers/find_callees, e.g. 'app/db.py::UserRepo.by_id'. " + COMPLETE_NOTE,
        "parameters": {"type": "object", "properties": {
            "name": {"type": "string", "description": "simple or qualified name, e.g. 'run_query' or 'UserRepo.by_id'"},
            "kind": {"type": "string", "enum": ["function", "method", "class", "variable"]},
        }, "required": ["name"]},
    },
    {
        "name": "get_source",
        "description": "Read lines start..end of a file, with line numbers. Use it to inspect code before claiming "
                       "anything about it.",
        "parameters": {"type": "object", "properties": {
            "file": {"type": "string"}, "start": {"type": "integer"}, "end": {"type": "integer"},
        }, "required": ["file", "start", "end"]},
    },
    {
        "name": "find_callers",
        "description": "List call sites of a function (who calls it). " + COMPLETE_NOTE,
        "parameters": {"type": "object", "properties": {
            "function_id": {"type": "string", "description": "function id from find_symbol, e.g. 'app/db.py::run_query'"},
        }, "required": ["function_id"]},
    },
    {
        "name": "find_callees",
        "description": "List the calls made inside a function. Unresolved calls appear as 'external::<name>'. "
                       + COMPLETE_NOTE,
        "parameters": {"type": "object", "properties": {
            "function_id": {"type": "string", "description": "function id from find_symbol, e.g. 'app/db.py::run_query'"},
        }, "required": ["function_id"]},
    },
    {
        "name": "trace_dataflow",
        "description": "Search for a taint path from one node to another. A node is 'path/file.py:LINE' (any expression "
                       "on that line, e.g. 'app/web.py:15') or a function id like 'app/db.py::run_query' (its parameters). Returns the "
                       "steps file:line:expr of each path. " + COMPLETE_NOTE,
        "parameters": {"type": "object", "properties": {
            "from_node": {"type": "string"}, "to_node": {"type": "string"},
        }, "required": ["from_node", "to_node"]},
    },
    {
        "name": "list_entrypoints",
        "description": "List places where untrusted data enters (request params, headers, argv, stdin, env, bot "
                       "messages, PR titles in CI). kind: a profile ('api_web', 'bot', 'ci', 'cli', 'generic'), a "
                       "specific type ('api_web.query_params') or omitted for all. " + COMPLETE_NOTE,
        "parameters": {"type": "object", "properties": {"kind": {"type": "string"}}, "required": []},
    },
]

TOOL_NAMES = [t["name"] for t in TOOL_SPECS]


def call_tool(index: CodeIndex, name: str, args: dict[str, Any], *, max_tokens: int | None = None) -> dict[str, Any]:
    """Ejecuta una herramienta y devuelve la respuesta como dict (lo que va al modelo).
    Los errores de argumentos vuelven como respuesta con `error`, no como excepción: el
    agente tiene que poder leerlos y corregirse."""
    budget = {"max_tokens": max_tokens} if max_tokens is not None else {}
    try:
        if name == "find_symbol":
            resp: BaseModel = index.find_symbol(str(args["name"]), args.get("kind"), **budget)
        elif name == "get_source":
            resp = index.get_source(str(args["file"]), int(args["start"]), int(args["end"]), **budget)
        elif name == "find_callers":
            resp = index.find_callers(str(args["function_id"]), **budget)
        elif name == "find_callees":
            resp = index.find_callees(str(args["function_id"]), **budget)
        elif name == "trace_dataflow":
            resp = index.trace_dataflow(str(args["from_node"]), str(args["to_node"]), **budget)
        elif name == "list_entrypoints":
            resp = index.list_entrypoints(args.get("kind"), **budget)
        else:
            return {"tool": name, "error": f"herramienta desconocida; usá una de {TOOL_NAMES}"}
    except KeyError as exc:
        return {"tool": name, "backend": index.backend, "complete": False, "error": f"falta el argumento {exc}"}
    except (ValueError, TypeError) as exc:
        return {"tool": name, "backend": index.backend, "complete": False, "error": str(exc)}
    return json.loads(resp.model_dump_json())
