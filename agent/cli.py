"""CLI del agente de PRs.

    # un diff ya generado, sobre un repo que está en el commit del PR
    python -m agent review --repo R --diff pr.diff --out results/agent/mi_pr

    # dos commits de un repo git: arma un worktree del head y el diff base..head
    python -m agent review --repo data/repos/pyload --base a6e29b378^ --head a6e29b378 --out results/agent/pyload

    # repo entero, sin PR: todo archivo de código cuenta como agregado
    python -m agent review --repo ~/sitio --all --out results/agent/sitio
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from agent.evaluate import AgentBenchConfig
from agent.evaluate import evaluate as bench_evaluate
from agent.run import ReviewConfig, git_diff, git_worktree, review, write_outputs
from agent.whole import scan_files, synthetic_diff
from runner.corpus import refuse_frozen
from runner.ollama import OllamaClient, RemoteHostRefused


def cmd_review(args: argparse.Namespace) -> int:
    repo = Path(args.repo)
    refs = {}
    omitted = []
    if args.all:
        files, omitted = scan_files(repo, include=args.include, include_ignored=args.include_ignored)
        if not files:
            print("No hay archivos de código para revisar", file=sys.stderr)
            return 2
        diff_text = synthetic_diff(repo, files)
        target = repo
        refs = {"modo": "repo completo", "archivos": str(len(files))}
        print(f"Modo repo completo: {len(files)} archivos, {len(diff_text.splitlines())} líneas")
        for o in omitted:
            print(f"  omitido: {o.path} — {o.reason}")
    elif args.diff:
        diff_text = Path(args.diff).read_text(encoding="utf-8")
        target = repo
    elif args.base and args.head:
        diff_text = git_diff(repo, args.base, args.head)
        target = git_worktree(repo, args.head)
        refs = {"base": args.base, "head": args.head}
    else:
        print("Pasá --all, o --diff, o --base y --head", file=sys.stderr)
        return 2
    if not diff_text.strip():
        print("El diff está vacío", file=sys.stderr)
        return 2
    cfg = ReviewConfig(model=args.model, backend=args.backend,
                       specialists=[s.strip() for s in args.specialists.split(",")] if args.specialists else None,
                       specialists_dir=Path(args.specialists_dir) if args.specialists_dir else None,
                       max_llm_calls=args.max_llm_calls, max_steps=args.max_steps, seed=args.seed,
                       num_ctx=args.num_ctx)
    try:
        client = OllamaClient(args.ollama_url, timeout=args.timeout)
    except RemoteHostRefused as exc:
        print(str(exc), file=sys.stderr)
        return 2
    result = review(target, diff_text, cfg, client=client, refs=refs)
    if omitted:
        result.trace.add("archivos_omitidos", n=len(omitted),
                         items=[{"path": o.path, "reason": o.reason} for o in omitted])
        result.stats["files_skipped"] = len(omitted)
    out = Path(args.out)
    paths = write_outputs(result, out)
    (out / "pr.diff").write_text(diff_text, encoding="utf-8")
    print(json.dumps(result.stats, ensure_ascii=False, indent=2))
    for f, spec in zip(result.findings, result.sources):
        print(f"\n[{spec}] {f.file}:{f.line} {f.cwe} {f.severity} conf={f.confidence}\n  {f.reasoning}")
    print(f"\nfindings: {paths['findings']}\ntraza:    {paths['trace']}")
    return 0


def cmd_bench(args: argparse.Namespace) -> int:
    """Mide el tier del agente sobre un corpus de pares. Ver agent/evaluate.py."""
    cfg = AgentBenchConfig(
        model=args.model, backend=args.backend,
        specialists=[s.strip() for s in args.specialists.split(",")] if args.specialists else None,
        max_llm_calls=args.max_llm_calls, max_steps=args.max_steps, seed=args.seed,
        num_ctx=args.num_ctx, timeout=args.timeout, limit=args.limit,
        guardar_trazas=not args.sin_trazas,
        pares=[l.strip() for l in Path(args.pares).read_text(encoding="utf-8").splitlines() if l.strip()]
        if args.pares else None)
    try:
        # La reja de los sets congelados corta antes de levantar el cliente: así se niega
        # igual con Ollama apagado, y no se entera de qué casos hay adentro.
        refuse_frozen(Path(args.corpus))
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    try:
        client = OllamaClient(args.ollama_url, timeout=args.timeout)
    except RemoteHostRefused as exc:
        print(str(exc), file=sys.stderr)
        return 2
    try:
        bench_evaluate(Path(args.corpus), Path(args.out), cfg, client=client, rehacer=args.rehacer)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m agent", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("review", help="analiza un PR")
    p.add_argument("--repo", required=True)
    p.add_argument("--all", action="store_true",
                   help="revisar el repo entero (sin PR): cada archivo cuenta como agregado")
    p.add_argument("--include", action="append",
                   help="con --all, limitar a los archivos que matcheen este glob; repetible")
    p.add_argument("--include-ignored", action="store_true",
                   help="con --all, incluir también lo que .gitignore excluye")
    p.add_argument("--diff")
    p.add_argument("--base")
    p.add_argument("--head")
    p.add_argument("--out", required=True)
    p.add_argument("--model", default="qwen2.5-coder:7b")
    p.add_argument("--backend", choices=["auto", "codeql", "treesitter"], default="auto")
    p.add_argument("--specialists", help="subconjunto separado por comas (injection,authz,secrets,...)")
    p.add_argument("--specialists-dir")
    p.add_argument("--max-llm-calls", type=int, default=60, help="límite global de llamadas al modelo por PR")
    p.add_argument("--max-steps", type=int, help="pisa el presupuesto de pasos de cada especialista")
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--num-ctx", type=int, default=16384)
    p.add_argument("--timeout", type=float, default=600.0)
    p.add_argument("--ollama-url")
    p.set_defaults(func=cmd_review)

    b = sub.add_parser("bench", help="mide el tier del agente sobre un corpus de pares")
    b.add_argument("--corpus", required=True)
    b.add_argument("--out", required=True)
    b.add_argument("--model", default="qwen2.5-coder:7b")
    b.add_argument("--backend", choices=["auto", "codeql", "treesitter"], default="auto")
    b.add_argument("--specialists")
    b.add_argument("--max-llm-calls", type=int, default=60)
    b.add_argument("--max-steps", type=int)
    b.add_argument("--seed", type=int, default=42)
    b.add_argument("--num-ctx", type=int, default=16384)
    b.add_argument("--timeout", type=float, default=900.0)
    b.add_argument("--limit", type=int, help="primeros N casos (para un piloto)")
    b.add_argument("--pares", help="archivo con un id de par por línea: mide solo esa muestra, "
                                   "en ese orden (ver corpus_tools/agente/muestra.py)")
    b.add_argument("--rehacer", action="store_true", help="volver a correr los casos ya guardados")
    b.add_argument("--sin-trazas", action="store_true", help="no guardar trace.json por caso")
    b.add_argument("--ollama-url")
    b.set_defaults(func=cmd_bench)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
