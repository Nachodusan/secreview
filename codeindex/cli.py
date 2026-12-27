"""CLI de prueba del índice.

    python -m codeindex index --repo R --backend both
    python -m codeindex query --repo R --backend codeql find_callers --function-id 'app/db.py::run_query'
    python -m codeindex demo --repo R --symbol run_query --from app/web.py:15 --to app/db.py:23
    python -m codeindex capabilities
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from codeindex import DEFAULT_CACHE, open_index
from codeindex.codeql_backend import CAPABILITIES as CODEQL_CAPS
from codeindex.tools import TOOL_NAMES, call_tool
from codeindex.treesitter_backend import CAPABILITIES as TS_CAPS


def _open(repo: Path, backend: str, args: argparse.Namespace):
    t0 = time.monotonic()
    idx = open_index(repo, backend=backend, cache_dir=Path(args.cache) if args.cache else DEFAULT_CACHE,
                     entrypoints_file=Path(args.entrypoints) if args.entrypoints else None,
                     **({"ram_mb": args.ram, "query_timeout": args.query_timeout} if backend != "treesitter" else {}))
    return idx, time.monotonic() - t0


def cmd_index(args: argparse.Namespace) -> int:
    backends = ["codeql", "treesitter"] if args.backend == "both" else [args.backend]
    for b in backends:
        idx, secs = _open(Path(args.repo), b, args)
        fp = idx.fingerprint
        print(f"[{idx.backend}] {len(idx.files)} archivos · clave de caché {fp.key} · {secs:.1f}s · {idx.stats}")
        if getattr(idx, "fallback_reason", None):
            print(f"  fallback a tree-sitter: {idx.fallback_reason}")
    return 0


def _tool_args(args: argparse.Namespace) -> dict:
    out = {}
    for key, attr in (("name", "name"), ("kind", "kind"), ("file", "file"), ("start", "start"), ("end", "end"),
                      ("function_id", "function_id"), ("from_node", "from_node"), ("to_node", "to_node")):
        v = getattr(args, attr, None)
        if v is not None:
            out[key] = v
    return out


def cmd_query(args: argparse.Namespace) -> int:
    idx, _ = _open(Path(args.repo), args.backend, args)
    print(json.dumps(call_tool(idx, args.tool, _tool_args(args), max_tokens=args.max_tokens), ensure_ascii=False, indent=2))
    return 0


def _summary(resp: dict) -> str:
    if resp.get("error"):
        return f"error: {resp['error'][:60]}"
    if resp.get("tool") == "get_source":
        return f"{resp['end'] - resp['start'] + 1} líneas"
    flags = [f"complete={str(resp['complete']).lower()}"]
    if resp.get("truncated"):
        flags.append("truncado")
    if resp.get("timed_out"):
        flags.append("timeout")
    return f"{resp.get('total', 0)} resultados · " + " · ".join(flags)


def cmd_demo(args: argparse.Namespace) -> int:
    repo = Path(args.repo)
    calls: list[tuple[str, dict]] = [("find_symbol", {"name": args.symbol})]
    out_md: list[str] = [f"# Demo del índice sobre `{repo.resolve().name}`\n"]
    indexes = {}
    for b in ("codeql", "treesitter"):
        idx, secs = _open(repo, b, args)
        indexes[b] = idx
        out_md.append(f"- **{b}**: {len(idx.files)} archivos, índice listo en {secs:.1f}s ({idx.stats})")
    first = call_tool(indexes["codeql"], "find_symbol", {"name": args.symbol})
    if not first.get("results"):
        print(f"No encuentro el símbolo {args.symbol!r}", file=sys.stderr)
        return 2
    sym = first["results"][0]
    fid = args.function_id or sym["id"]
    calls += [
        ("get_source", {"file": sym["file"], "start": sym["line"], "end": sym["line"] + args.source_lines}),
        ("find_callers", {"function_id": fid}),
        ("find_callees", {"function_id": fid}),
    ]
    if args.from_node and args.to_node:
        calls.append(("trace_dataflow", {"from_node": args.from_node, "to_node": args.to_node}))
    calls.append(("list_entrypoints", {"kind": args.entrypoint_kind} if args.entrypoint_kind else {}))

    results: dict[str, dict[str, dict]] = {}
    out_md.append("\n| Herramienta | Argumentos | CodeQL | tree-sitter |\n|---|---|---|---|")
    for name, a in calls:
        results[name] = {}
        for b, idx in indexes.items():
            t0 = time.monotonic()
            resp = call_tool(idx, name, a, max_tokens=args.max_tokens)
            resp["_seconds"] = round(time.monotonic() - t0, 1)
            results[name][b] = resp
        arg_txt = ", ".join(f"{k}={v}" for k, v in a.items()) or "—"
        out_md.append(f"| `{name}` | `{arg_txt}` | {_summary(results[name]['codeql'])} ({results[name]['codeql']['_seconds']}s) "
                      f"| {_summary(results[name]['treesitter'])} ({results[name]['treesitter']['_seconds']}s) |")

    out_md.append("\n## Detalle\n")
    for name, per in results.items():
        out_md.append(f"### `{name}`\n")
        for b, resp in per.items():
            shown = {k: v for k, v in resp.items() if k not in ("_seconds",)}
            if name == "get_source":
                out_md.append(f"**{b}** (complete={resp.get('complete')}):\n\n```\n{resp.get('text', '')}\n```\n")
                continue
            res = shown.pop("results", [])
            out_md.append(f"**{b}**: `{json.dumps({k: shown[k] for k in ('complete', 'conclusive', 'truncated', 'total', 'notes') if k in shown}, ensure_ascii=False)}`\n")
            out_md.append("```json\n" + "\n".join(json.dumps(r, ensure_ascii=False) for r in res[: args.show]) + "\n```\n")
    text = "\n".join(out_md)
    print(text)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    return 0


def cmd_capabilities(args: argparse.Namespace) -> int:
    for caps in (CODEQL_CAPS, TS_CAPS):
        print(json.dumps(caps.model_dump(), ensure_ascii=False, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m codeindex", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--repo", required=True)
    common.add_argument("--cache", help=f"directorio de caché (default {DEFAULT_CACHE})")
    common.add_argument("--entrypoints", help="archivo de perfiles adicional")
    common.add_argument("--ram", type=int, default=2048, help="MB de RAM para CodeQL")
    common.add_argument("--query-timeout", type=float, default=180)
    common.add_argument("--max-tokens", type=int, default=1500)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("index", parents=[common])
    p.add_argument("--backend", choices=["codeql", "treesitter", "auto", "both"], default="both")
    p.set_defaults(func=cmd_index)

    p = sub.add_parser("query", parents=[common])
    p.add_argument("--backend", choices=["codeql", "treesitter", "auto"], default="auto")
    p.add_argument("tool", choices=TOOL_NAMES)
    for flag in ("--name", "--kind", "--file", "--function-id", "--from", "--to"):
        dest = {"--from": "from_node", "--to": "to_node"}.get(flag, flag[2:].replace("-", "_"))
        p.add_argument(flag, dest=dest)
    p.add_argument("--start", type=int)
    p.add_argument("--end", type=int)
    p.set_defaults(func=cmd_query)

    p = sub.add_parser("demo", parents=[common], help="las seis herramientas con los dos backends, lado a lado")
    p.add_argument("--symbol", required=True)
    p.add_argument("--function-id")
    p.add_argument("--from", dest="from_node")
    p.add_argument("--to", dest="to_node")
    p.add_argument("--entrypoint-kind")
    p.add_argument("--source-lines", type=int, default=15)
    p.add_argument("--show", type=int, default=8, help="resultados a mostrar por respuesta")
    p.add_argument("--out", help="escribir la demo en markdown")
    p.set_defaults(func=cmd_demo)

    p = sub.add_parser("capabilities")
    p.set_defaults(func=cmd_capabilities)
    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
