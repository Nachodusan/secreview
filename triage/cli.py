"""CLI de triaje y reporte (fase 4).

    # triaje de los findings del agente + candidatos de Semgrep, acotado al diff del PR
    python -m triage run --repo R --base A --head B --findings agent=results/agent/x/findings.json --semgrep --out results/triage/x

    # marcar un falso positivo (el id es el hash semántico que muestra el reporte)
    python -m triage ignore --repo R --id 3f2a9c1d0e4b5a6c --reason "lista de argumentos, sin shell"

    # medir Semgrep solo / Semgrep+triaje / modelo solo sobre el corpus de la fase 1
    python -m triage eval --corpus corpus/juliet --out results --with-run results/qwen2.5-coder-7b_v1.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from agent.diff import parse_unified_diff
from agent.run import git_diff, git_worktree
from runner.ollama import OllamaClient, RemoteHostRefused
from runner.schema import FindingsResponse
from triage.evaluate import evaluate
from triage.pipeline import TriageConfig, findings_to_origins, run_triage
from triage.report import write_outputs
from triage.semgrep import run_semgrep, sarif_to_origins
from triage.suppress import add_ignore


def _client(args):
    try:
        return OllamaClient(args.ollama_url)
    except RemoteHostRefused as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(2)


def cmd_run(args: argparse.Namespace) -> int:
    repo = Path(args.repo)
    diff = None
    if args.diff:
        diff = parse_unified_diff(Path(args.diff).read_text(encoding="utf-8"))
    elif args.base and args.head:
        diff = parse_unified_diff(git_diff(repo, args.base, args.head))
        repo = git_worktree(repo, args.head)
    origins = []
    for spec in args.findings or []:
        name, _, path = spec.partition("=") if "=" in spec else (Path(spec).stem, "", spec)
        data = FindingsResponse.model_validate_json(Path(path).read_text(encoding="utf-8"))
        origins += findings_to_origins(data.findings, name)
    if args.semgrep_sarif:
        origins += sarif_to_origins(Path(args.semgrep_sarif))
    if args.semgrep:
        files = sorted({f.path for f in diff if not f.deleted}) if diff and not args.semgrep_all else None
        origins += sarif_to_origins(run_semgrep(repo, paths=files))
    if not (args.findings or args.semgrep or args.semgrep_sarif):
        print("Pasá al menos una entrada: --findings, --semgrep o --semgrep-sarif", file=sys.stderr)
        return 2
    cfg = TriageConfig(model=args.model, prompt=args.prompt, use_llm=not args.no_llm, pr_scope=args.scope,
                       ignore_file=Path(args.ignore_file) if args.ignore_file else None,
                       extra_meta={"refs": {"base": args.base, "head": args.head} if args.head else None,
                                   "inputs": args.findings or [], "semgrep": bool(args.semgrep or args.semgrep_sarif)})
    run = run_triage(repo, origins, cfg, client=None if args.no_llm else _client(args), diff=diff)
    paths = write_outputs(run, Path(args.out), title=args.title, link_base=args.link_base, repo_hint=args.repo)
    m = run.metrics
    print(json.dumps(m.model_dump() | {"noise_reduction": round(m.noise_reduction, 3)}, ensure_ascii=False, indent=2))
    for k, p in paths.items():
        print(f"{k:<8} {p}")
    return 0


def cmd_scan_model(args: argparse.Namespace) -> int:
    """El "modelo solo" de la fase 1 como analizador: el prompt del harness sobre cada archivo
    cambiado por el PR, completo. Es la línea base ruidosa contra la que se mide el triaje."""
    from runner.corpus import Case, CaseMeta
    from runner.prompts import load_prompt, render_messages
    from runner.records import RunConfig
    from runner.run import query_model

    repo = Path(args.repo)
    files = []
    if args.base and args.head:
        diff = parse_unified_diff(git_diff(repo, args.base, args.head))
        repo = git_worktree(repo, args.head)
        files = sorted({f.path for f in diff if not f.deleted and f.path.endswith((".py", ".js", ".ts"))})
    files += args.file or []
    prompt = load_prompt(args.prompt)
    cfg = RunConfig(num_ctx=args.num_ctx, json_mode="none")
    client = _client(args)
    findings = []
    for rel in files:
        lang = {"py": "python", "js": "javascript", "ts": "typescript"}[rel.rsplit(".", 1)[1]]
        case = Case(meta=CaseMeta(id=rel, language=lang, source="manual"),
                    files={rel: (repo / rel).read_text(encoding="utf-8", errors="replace")}, ground_truth=[])
        out = query_model(client, args.model, prompt, render_messages(prompt, case), cfg, default_file=rel)
        print(f"{rel}: {out.status}, {len(out.findings)} findings", file=sys.stderr)
        findings += out.findings
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(FindingsResponse(findings=findings).model_dump_json(indent=2), encoding="utf-8")
    print(args.out)
    return 0


def cmd_ignore(args: argparse.Namespace) -> int:
    path = add_ignore(Path(args.repo), args.id, args.reason, where=args.where or "")
    print(f"agregado a {path}")
    return 0


def cmd_eval(args: argparse.Namespace) -> int:
    cfg = TriageConfig(model=args.model, prompt=args.prompt)
    paths = evaluate(Path(args.corpus), Path(args.out), config=cfg,
                     with_runs=[Path(p) for p in args.with_run or []], semgrep=not args.no_semgrep,
                     client=_client(args), log=lambda s: print(s, file=sys.stderr, flush=True))
    print("\n".join(str(p) for p in paths))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m triage", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ollama-url")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("run", help="triaje + reporte de los findings de un PR")
    p.add_argument("--repo", required=True)
    p.add_argument("--findings", action="append", help="nombre=archivo.json en el esquema del harness (repetible)")
    p.add_argument("--semgrep", action="store_true", help="correr Semgrep con las reglas locales")
    p.add_argument("--semgrep-all", action="store_true", help="con --semgrep: todo el repo, no solo los archivos del diff")
    p.add_argument("--semgrep-sarif", help="SARIF de Semgrep (u otra herramienta) ya generado")
    p.add_argument("--diff")
    p.add_argument("--base")
    p.add_argument("--head")
    p.add_argument("--out", required=True)
    p.add_argument("--model", default="qwen2.5-coder:7b")
    p.add_argument("--prompt", default="triage_v2")
    p.add_argument("--no-llm", action="store_true", help="sin triaje: dedupe + supresión (línea base 'sin triar')")
    p.add_argument("--scope", choices=["lines", "functions", "files"], default="functions",
                   help="qué cuenta como parte del PR: líneas cambiadas ±3, funciones modificadas, o archivos tocados")
    p.add_argument("--ignore-file")
    p.add_argument("--link-base", default="", help="prefijo para los enlaces archivo:línea (p. ej. URL de blob del commit)")
    p.add_argument("--title", default="Revisión de seguridad")
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("scan-model", help="findings del modelo solo (prompt de la fase 1) sobre los archivos del PR")
    p.add_argument("--repo", required=True)
    p.add_argument("--base")
    p.add_argument("--head")
    p.add_argument("--file", action="append")
    p.add_argument("--model", default="qwen2.5-coder:7b")
    p.add_argument("--prompt", default="v1")
    p.add_argument("--num-ctx", type=int, default=16384)
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_scan_model)

    p = sub.add_parser("ignore", help="marcar un finding como falso positivo en .secreview-ignore")
    p.add_argument("--repo", required=True)
    p.add_argument("--id", required=True)
    p.add_argument("--reason", required=True)
    p.add_argument("--where", help="referencia opcional (archivo:línea, PR)")
    p.set_defaults(func=cmd_ignore)

    p = sub.add_parser("eval", help="medir Semgrep / Semgrep+triaje / modelo solo contra el corpus")
    p.add_argument("--corpus", required=True)
    p.add_argument("--out", default="results")
    p.add_argument("--model", default="qwen2.5-coder:7b")
    p.add_argument("--prompt", default="triage_v2")
    p.add_argument("--with-run", action="append", help="corrida de la fase 1 cuyos findings también se triaje")
    p.add_argument("--no-semgrep", action="store_true")
    p.set_defaults(func=cmd_eval)
    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
