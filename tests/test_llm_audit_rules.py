"""llm_audit: reglas Semgrep sobre el corpus de pares y sobre fragmentos de cada librería.
Se saltean si Semgrep no está instalado."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from llm_audit.candidates import RULES_DIR, SOURCE_KINDS, collect, rule_metadata
from llm_audit.report import AuditedFinding, render_markdown
from runner.corpus import load_corpus
from scoring.cwe import same_family
from triage.semgrep import run_semgrep, sarif_to_origins

ROOT = Path(__file__).resolve().parent.parent
CORPUS = ROOT / "corpus" / "llm_audit"

pytestmark = pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep no está instalado")


@pytest.fixture(scope="module")
def corpus_hits():
    origins = sarif_to_origins(run_semgrep(CORPUS, rules=RULES_DIR))
    by_case: dict[str, list] = {}
    for o in origins:
        case, _, rest = o.file.partition("/code/")
        by_case.setdefault(case, []).append(o.model_copy(update={"file": rest}))
    return by_case


def test_every_rule_has_metadata():
    meta = rule_metadata()
    assert len(meta) >= 20
    for rid, m in meta.items():
        assert m["cwe"], rid
        assert m["llm_class"] in {"prompt_injection", "insecure_output_handling", "excessive_agency",
                                  "sensitive_data_leakage", "insecure_model_loading",
                                  # flujo clásico (python_classic.yaml / javascript_classic.yaml)
                                  "code_injection", "path_traversal", "ssrf", "deserialization"}, rid
        assert m["source_kind"] in SOURCE_KINDS, rid


def test_corpus_shape():
    cases = load_corpus(CORPUS)
    vuln = [c for c in cases if not c.meta.is_clean]
    assert len(vuln) >= 10 and len(cases) - len(vuln) >= 10
    assert {c.meta.language for c in cases} >= {"python", "javascript", "typescript"}


def test_every_vulnerable_case_is_a_candidate(corpus_hits):
    for case in load_corpus(CORPUS):
        if case.meta.is_clean:
            continue
        gt = case.ground_truth[0]
        hits = corpus_hits.get(case.id, [])
        assert any(o.file == gt.file and abs(o.line - gt.line) <= 3 and same_family(o.cwe, gt.cwe) for o in hits), \
            (case.id, [(o.line, o.cwe) for o in hits])


def test_clean_cases_without_sink_are_not_flagged(corpus_hits):
    # estos fixes sacan el sumidero (o lo cambian por uno seguro): la regla no tiene que disparar
    for case in ("llm-py-prompt-injection-fixed", "llm-py-llm-exec-fixed", "llm-py-llm-sql-fixed",
                 "llm-py-hardcoded-key-fixed", "llm-py-torch-load-fixed", "llm-py-trust-remote-code-fixed",
                 "llm-js-llm-xss-fixed", "llm-ts-llm-eval-fixed", "llm-ts-rag-prompt-injection-fixed"):
        assert not corpus_hits.get(case), (case, corpus_hits.get(case))


SNIPPETS = {
    "lc.py": ("""
from langchain_openai import ChatOpenAI
import subprocess
llm = ChatOpenAI()
def go(q):
    out = llm.invoke(q).content
    subprocess.run(out, shell=True)
""", "llm-py-output-to-shell", 7),
    "li.py": ("""
from llama_index.core import VectorStoreIndex
def go(index, q):
    resp = index.as_query_engine().query(q)
    return eval(resp.response)
""", "llm-py-output-to-code-exec", 5),
    "hf.py": ("""
from transformers import pipeline
import requests
gen = pipeline("text-generation")
def go(p):
    url = gen(p)[0]["generated_text"]
    return requests.get(url)
""", "llm-py-output-to-http", 7),
    "ant.py": ("""
import anthropic, os
c = anthropic.Anthropic()
def go(q):
    return c.messages.create(model="m", max_tokens=10, messages=[{"role": "user", "content": q + os.environ["DB_PASSWORD"]}])
""", "llm-py-secret-sent-to-model", 5),
    "ol.py": ("""
import ollama, pickle, base64
def go(q):
    r = ollama.generate(model="m", prompt=q)
    return pickle.loads(base64.b64decode(r["response"]))
""", "llm-py-output-to-deserialization", 5),
    "pkl.py": ("""
import joblib
def load(path):
    return joblib.load(path)
""", "llm-py-unsafe-model-deserialization", 4),
    "mcp.py": ("""
import os
@mcp.tool()
def wipe(path: str) -> str:
    os.remove(path)
    return "ok"
""", "llm-py-agent-tool-destructive-action", 5),
    "flask_pi.py": ("""
from flask import request
from langchain_core.messages import SystemMessage
def go(llm):
    msg = SystemMessage(content="You are a bot. User bio: " + request.form["bio"])
    return llm.invoke([msg])
""", "llm-py-untrusted-input-in-prompt", 5),
    "sql.ts": ("""
import OpenAI from "openai";
const openai = new OpenAI();
export async function go(db: any, q: string) {
  const r = await openai.chat.completions.create({ model: "m", messages: [{ role: "user", content: q }] });
  return db.query(r.choices[0].message.content);
}
""", "llm-js-output-to-sql", 6),
    "lcjs.js": ("""
const { ChatOpenAI } = require("@langchain/openai");
const { execSync } = require("child_process");
const llm = new ChatOpenAI();
async function go(q) {
  const out = await llm.invoke(q);
  return execSync(out.content);
}
""", "llm-js-output-to-shell", 7),
    "dom.js": ("""
async function show(el, ollama, q) {
  const r = await ollama.chat({ model: "m", messages: [{ role: "user", content: q }] });
  el.innerHTML = r.message.content;
}
""", "llm-js-output-to-html", 4),
    "keys.ts": ("""
import Anthropic from "@anthropic-ai/sdk";
const client = new Anthropic({ apiKey: "sk-ant-api03-abcdefghijklmnopqrstuvwxyz" });
""", "llm-js-hardcoded-api-key", 3),
    "tool.ts": ("""
import { tool } from "@langchain/core/tools";
import fs from "fs";
export const del = tool(async ({ p }) => { fs.rmSync(p, { recursive: true }); return "ok"; }, { name: "del" });
""", "llm-js-agent-tool-destructive-action", 4),
}


@pytest.fixture(scope="module")
def snippet_hits(tmp_path_factory):
    d = tmp_path_factory.mktemp("snips")
    for name, (code, _, _) in SNIPPETS.items():
        (d / name).write_text(code, encoding="utf-8")  # la línea 1 es el salto inicial del literal
    return {(o.file, short(o.rule_id), o.line) for o in sarif_to_origins(run_semgrep(d, rules=RULES_DIR))}


def short(rule_id):
    return (rule_id or "").split(".")[-1]


@pytest.mark.parametrize("name", sorted(SNIPPETS))
def test_library_snippets(snippet_hits, name):
    _, rule, line = SNIPPETS[name]
    assert (name, rule, line) in snippet_hits, sorted(h for h in snippet_hits if h[0] == name)


def test_collect_groups_and_report_hides_not_vulnerable(tmp_path):
    repo = CORPUS / "llm-py-llm-path-vuln" / "code"
    cands, notes = collect(repo, None)
    assert sorted((c.line, c.cwe) for c in cands) == [(13, "CWE-1427"), (14, "CWE-22")]
    assert all(len(c.id) == 16 for c in cands)
    base = dict(rules=[], analyzers=["semgrep"], llm_class="x", valid_output=True)
    res = lambda v, s, conf: {"verdict": v, "class": "x", "cwe": "CWE-22", "severity": s, "confidence": conf,
                              "location": "notes.py:14", "source": "", "sink": "", "data_flow": "",
                              "attack_scenario": "", "poc_input": None, "fix": "", "missing_context": None}
    findings = [AuditedFinding(id="a", file="notes.py", line=14, candidate_cwe="CWE-22", result=res("NEEDS_REVIEW", "high", 0.4), **base),
                AuditedFinding(id="b", file="notes.py", line=13, candidate_cwe="CWE-1427", result=res("NOT_VULNERABLE", "critical", 0.9), **base),
                AuditedFinding(id="c", file="notes.py", line=20, candidate_cwe="CWE-22", result=res("VULNERABLE", "high", 0.8), **base),
                AuditedFinding(id="d", file="notes.py", line=30, candidate_cwe="CWE-22", result=res("VULNERABLE", "low", 0.99), **base)]
    md = render_markdown(findings, {"counts": {"VULNERABLE": 2, "NEEDS_REVIEW": 1, "NOT_VULNERABLE": 1},
                                    "candidates": 4, "repo": "r"})
    table = [ln for ln in md.splitlines() if ln.startswith("| ") and "notes.py" in ln]
    assert [ln.split("`")[1] for ln in table] == ["notes.py:20", "notes.py:14", "notes.py:30"]  # severidad, confianza
    assert "notes.py:13`" not in md
    json.dumps([f.model_dump() for f in findings])
