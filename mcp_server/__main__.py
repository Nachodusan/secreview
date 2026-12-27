"""CLI de la fase 5.

    .venv/bin/python -m mcp_server serve
    .venv/bin/python -m mcp_server bench-rules --repo data/repos/pyload

`serve` habla MCP por stdin/stdout: lo arranca el agente (Claude Code, Cursor), no una persona.
Necesita el extra: `uv sync --extra mcp`.
"""

from __future__ import annotations

import argparse
import logging
import os
import statistics
import sys
import time
from pathlib import Path

from agent.whole import scan_files, synthetic_diff
from mcp_server.engine import SUPPORTED_EXTS, RulesConfig, run_rules_tier


def _elegir(repo: Path, n: int) -> list[str]:
    """`n` archivos del repo, deterministas: los más grandes con reglas que los cubran.

    Los más grandes a propósito: es el caso desfavorable para el tier (más código que parsear
    y más líneas en alcance), así el número que se publica no sale de elegir archivos fáciles.
    """
    candidatos = [f for f in scan_files(repo)[0] if Path(f).suffix.lower() in SUPPORTED_EXTS]
    por_tamano = sorted(candidatos, key=lambda f: (-(repo / f).stat().st_size, f))
    return sorted(por_tamano[:n])


def cmd_bench(args: argparse.Namespace) -> int:
    repo: Path = args.repo.resolve()
    if not repo.is_dir():
        print(f"no existe el directorio {repo}", file=sys.stderr)
        return 2
    totales = len([f for f in scan_files(repo)[0] if Path(f).suffix.lower() in SUPPORTED_EXTS])
    print(f"repo: {repo}  ({totales} archivos con reglas)")
    print(f"repeticiones por medición: {args.repeats}  ·  mediana y peor caso\n")
    print("| archivos en el diff | motor | mediana | p. caso | hallazgos |")
    print("|---|---|---|---|---|")
    for n in args.counts:
        files = _elegir(repo, n)
        if len(files) < n:
            print(f"| {n} | — | el repo no tiene {n} archivos con reglas | | |")
            continue
        diff = synthetic_diff(repo, files)
        for etiqueta, fast in (("rápido", True), ("legacy", False)):
            tiempos, hallazgos = [], 0
            for _ in range(args.repeats):
                t0 = time.monotonic()
                out = run_rules_tier(repo, diff, RulesConfig(fast=fast, semgrep_timeout=args.timeout))
                tiempos.append((time.monotonic() - t0) * 1000)
                hallazgos = len(out.findings)
                if out.report.state == "error":
                    print(f"| {n} | {etiqueta} | error: {out.report.note[:60]} | | |")
                    tiempos = []
                    break
            if tiempos:
                print(f"| {n} | {etiqueta} | {statistics.median(tiempos):.0f} ms "
                      f"| {max(tiempos):.0f} ms | {hallazgos} |")
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    """El import va acá adentro a propósito: el SDK de MCP es un extra, y `bench-rules` tiene
    que seguir andando sin él."""
    try:
        from mcp_server.server import build_server
    except ModuleNotFoundError as exc:
        print(f"falta el SDK de MCP ({exc.name}). Instalalo con: uv sync --extra mcp", file=sys.stderr)
        return 2
    from mcp_server.engine import RulesConfig
    from mcp_server.jobs import JobStore
    from mcp_server.providers import from_env

    # En stdio, CUALQUIER byte en stdout rompe el protocolo: ahí va el JSON-RPC. httpx y otras
    # librerías loguean por `logging`, que sin configurar escribe a stderr, pero no se deja al
    # azar: se fija stderr explícito antes de levantar nada.
    logging.basicConfig(stream=sys.stderr, level=logging.WARNING,
                        format="%(levelname)s %(name)s: %(message)s", force=True)
    provider = from_env()
    print(f"secreview MCP por stdio · proveedor {provider.label} · "
          f"{'offline' if provider.offline else 'REMOTO: el código sale de la máquina'}",
          file=sys.stderr)
    from mcp_server.engine import RULE_SETS
    conjunto = os.environ.get("SECREVIEW_MCP_RULE_SET") or "all"
    if conjunto not in RULE_SETS:
        print(f"SECREVIEW_MCP_RULE_SET={conjunto!r} no existe; hay {sorted(RULE_SETS)}", file=sys.stderr)
        return 2
    server = build_server(store=JobStore(ttl_s=args.ttl, max_concurrent=args.concurrency),
                          config=RulesConfig(fast=not args.slow_semgrep, rules=RULE_SETS[conjunto]),
                          provider=provider)
    server.run(transport="stdio")
    return 0


def cmd_bench(args: argparse.Namespace) -> int:
    from mcp_server.evaluate import BenchConfig, evaluate

    cfg = BenchConfig(model=args.model, depth=args.depth, scope=args.scope, limit=args.limit,
                      rule_set=args.rule_set)
    try:
        evaluate(args.corpus, args.out, cfg, log=lambda s: print(s, file=sys.stderr))
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m mcp_server", description="Servidor MCP de secreview.")
    sub = p.add_subparsers(dest="cmd", required=True)
    sv = sub.add_parser("serve", help="servidor MCP por stdio (lo arranca el agente)")
    sv.add_argument("--ttl", type=float, default=900.0, help="segundos que se recuerda una revisión")
    sv.add_argument("--concurrency", type=int, default=1,
                    help="trabajos en background que le hablan al modelo a la vez (default 1)")
    sv.add_argument("--slow-semgrep", action="store_true",
                    help="usar el motor legacy de Semgrep en vez del rápido (ver D-010)")
    sv.set_defaults(func=cmd_serve)
    bm = sub.add_parser("bench", help="mide el MCP sobre un corpus con ground truth, por MCP real")
    bm.add_argument("--corpus", type=Path, required=True)
    bm.add_argument("--out", type=Path, required=True)
    bm.add_argument("--model", default="qwen2.5-coder:7b")
    bm.add_argument("--depth", choices=["rules", "triage"], default="triage",
                    help="rules mide solo la respuesta rápida, sin modelo (segundos en vez de horas)")
    bm.add_argument("--scope", choices=["lines", "functions", "files"], default="functions")
    bm.add_argument("--limit", type=int, help="primeros N casos, para una prueba corta")
    bm.add_argument("--rule-set", choices=["classic", "llm", "all", "experimental"], default="all",
                    help="classic = reglas de la fase 4; llm = las de llm_audit; all = las dos; "
                         "experimental = all + las que todavía no pasaron un holdout")
    bm.set_defaults(func=cmd_bench)

    b = sub.add_parser("bench-rules", help="latencia del tier de reglas según cuántos archivos cambiaron")
    b.add_argument("--repo", type=Path, required=True)
    b.add_argument("--counts", type=lambda s: [int(x) for x in s.split(",")], default=[1, 3, 10],
                   help="cantidades de archivos a medir (default 1,3,10)")
    b.add_argument("--repeats", type=int, default=5)
    b.add_argument("--timeout", type=float, default=60.0)
    b.set_defaults(func=cmd_bench)
    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
