"""CLI de llm_audit.

    # auditar un repo local: escribe findings.json y findings.md
    python -m llm_audit data/repos/mi-app --out results/llm_audit/mi-app

    # medir precisión y recall sobre el corpus de pares escritos a mano
    python -m llm_audit eval --corpus corpus/llm_audit --out results/llm_audit
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from llm_audit.context import DEFAULT_MAX_TOKENS
from llm_audit.llm import DEFAULT_MODEL
from llm_audit.pipeline import AuditConfig, run_audit
from llm_audit.report import write_reports
from runner.ollama import OllamaClient, OllamaError, RemoteHostRefused
from triage.semgrep import SemgrepError


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--model", default=DEFAULT_MODEL, help=f"modelo de Ollama (default {DEFAULT_MODEL})")
    p.add_argument("--backend", default="auto", choices=["auto", "codeql", "treesitter", "none"],
                   help="índice de la fase 2 para el contexto (auto: CodeQL y, si no puede, tree-sitter)")
    p.add_argument("--max-ctx-tokens", type=int, default=DEFAULT_MAX_TOKENS,
                   help="presupuesto de tokens del código que se le muestra al modelo")
    p.add_argument("--num-ctx", type=int, default=8192, help="ventana de contexto de Ollama")
    p.add_argument("--ollama-url", default=None, help="solo loopback; default http://localhost:11434")
    p.add_argument("--llm-backend", default="ollama", choices=["ollama", "deepinfra"],
                   help="dónde corre el modelo: Ollama local o la API de DeepInfra (OpenAI-compatible). "
                        "--backend sigue siendo el índice de código (CodeQL/tree-sitter), que corre siempre local")
    p.add_argument("--no-thinking", action="store_true", help="deepinfra: desactiva el modo de razonamiento de Qwen3")
    p.add_argument("--max-tokens", type=int, default=8192, help="deepinfra: tope de tokens de salida (razonamiento incluido)")
    p.add_argument("--max-cost", type=float, default=None, help="deepinfra: tope de gasto en USD de esta ejecución")
    p.add_argument("--profile", default="v2", choices=["v2", "v4"],
                   help="configuración de reglas, queries, prompt y contexto (llm_audit/config.py)")


def _config(args) -> AuditConfig:
    return AuditConfig(model=args.model, backend=args.backend, max_ctx_tokens=args.max_ctx_tokens,
                       num_ctx=args.num_ctx, use_llm=not getattr(args, "no_llm", False), profile=args.profile)


def _client(args) -> OllamaClient:
    try:
        client = OllamaClient(args.ollama_url)
    except RemoteHostRefused as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(2)
    try:
        client.model_info(args.model)
    except OllamaError as exc:
        print(f"{exc}\nBajalo con: ollama pull {args.model}", file=sys.stderr)
        sys.exit(2)
    return client


def _api_client(args):
    from llm_audit.openai_compat import OpenAICompatClient

    try:
        client = OpenAICompatClient(log_dir=args.out, thinking=not args.no_thinking, max_tokens=args.max_tokens,
                                    max_cost_usd=args.max_cost)
        client.model_info(args.model)
    except OllamaError as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(2)
    return client


def _write_api_meta(args, client) -> None:
    """Resumen de la corrida remota: modelo, fecha, parámetros, tokens y costo. Sin la clave."""
    import json
    from datetime import datetime, timezone

    meta = {"provider": client.provider, "base_url": client.base_url, "model": args.model,
            "fecha_fin": datetime.now(timezone.utc).isoformat(timespec="seconds"), "profile": args.profile,
            "params": {"temperature": 0.1, "seed": 42, "max_tokens": client.max_tokens, "thinking": client.thinking},
            "totales_esta_ejecucion": client.totals, "log_completo": str(client.log_path)}
    calls = [json.loads(x) for x in client.log_path.read_text(encoding="utf-8").splitlines()] if client.log_path.exists() else []
    meta["totales_corrida"] = {"calls": len(calls), "prompt_tokens": sum(c["prompt_tokens"] or 0 for c in calls),
                               "completion_tokens": sum(c["completion_tokens"] or 0 for c in calls),
                               "cost_usd": round(sum(c["cost_usd"] or 0 for c in calls), 4)}
    (args.out / "api_run.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"{client.provider}: {meta['totales_corrida']}", file=sys.stderr)


def cmd_audit(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="python -m llm_audit", description="Audita un repo local que usa LLMs.")
    p.add_argument("repo", type=Path)
    p.add_argument("--out", type=Path, default=None, help="directorio de salida (default <repo>/.llm_audit)")
    p.add_argument("--no-llm", action="store_true", help="solo candidatos, sin modelo (todo queda NEEDS_REVIEW)")
    _common(p)
    args = p.parse_args(argv)
    if not args.repo.is_dir():
        print(f"no existe el directorio {args.repo}", file=sys.stderr)
        return 2
    client = None if args.no_llm else _client(args)
    try:
        findings, meta = run_audit(args.repo, _config(args), client=client, log=lambda s: print(s, file=sys.stderr))
    except SemgrepError as exc:
        print(f"semgrep: {exc}", file=sys.stderr)
        return 2
    paths = write_reports(findings, meta, args.out or args.repo / ".llm_audit")
    print(f"{paths['md']}\n{paths['json']}")
    return 0


def cmd_eval(argv: list[str]) -> int:
    from llm_audit.evaluate import evaluate

    p = argparse.ArgumentParser(prog="python -m llm_audit eval", description="Precisión y recall sobre el corpus.")
    p.add_argument("--corpus", type=Path, default=Path("corpus/llm_audit"))
    p.add_argument("--out", type=Path, default=Path("results/llm_audit"))
    p.add_argument("--no-llm", action="store_true", help="solo candidatos (recall antes del modelo)")
    p.add_argument("--i-know-this-is-final", dest="final", action="store_true",
                   help="obligatorio para correr sobre el holdout congelado; se puede hacer una sola vez")
    _common(p)
    args = p.parse_args(argv)
    part = next((x for x in args.corpus.parts if x.startswith("holdout")), None)
    if part and args.llm_backend != "ollama":
        print(f"el modelo de {args.llm_backend} no está registrado para los holdouts: no se corre sobre {part}",
              file=sys.stderr)
        return 2
    if part:
        from llm_audit.holdout import claim_holdout_run
        if not claim_holdout_run(args.final, args.model, part, args.profile):
            return 2
    client = None if args.no_llm else (_api_client(args) if args.llm_backend != "ollama" else _client(args))
    from llm_audit.openai_compat import RunMustStop

    try:
        evaluate(args.corpus, args.out, _config(args), client=client)
    except RunMustStop as exc:
        print(f"corrida detenida: {exc}. Se retoma con el mismo comando (los casos y llamadas hechos quedan guardados).",
              file=sys.stderr)
        if client is not None and hasattr(client, "totals"):
            _write_api_meta(args, client)
        return 3
    if client is not None and hasattr(client, "totals"):
        _write_api_meta(args, client)
    return 0


def cmd_register(argv: list[str]) -> int:
    """Registra los hashes de v2 y v4 (reglas, queries, prompt y contexto) antes de correr el holdout 2."""
    from llm_audit.holdout import write_registry

    data = write_registry()
    for name, h in data["perfiles"].items():
        print(name, {k: v[:16] for k, v in h.items() if k != "system_prompt_chars"})
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == "eval":
        return cmd_eval(argv[1:])
    if argv and argv[0] == "register":
        return cmd_register(argv[1:])
    return cmd_audit(argv)
