"""llm_audit: reglas de flujo clásico (fuente no LLM → sumidero). Fragmentos escritos a mano por
tipo de fuente y sumidero, y casos de corpus/real_llm/cases/dev. Nunca casos del holdout."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from llm_audit.candidates import RULES_DIR, collect, rule_metadata
from llm_audit.context import ContextBuilder
from scoring.cwe import same_family
from triage.semgrep import run_semgrep, sarif_to_origins

ROOT = Path(__file__).resolve().parent.parent
DEV = ROOT / "corpus" / "real_llm" / "cases" / "dev"

pytestmark = pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep no está instalado")

# nombre -> (código, regla esperada, línea esperada). La línea 1 es el salto inicial del literal.
SNIPPETS = {
    "flask_eval.py": ("""
from flask import request
def calc():
    expr = request.args.get("expr")
    return str(eval(expr))
""", "classic-py-http-param-to-code", 5),
    "fastapi_file.py": ("""
from fastapi import FastAPI
app = FastAPI()
@app.get("/read")
def read(name: str):
    return open("/data/" + name).read()
""", "classic-py-http-param-to-path", 6),
    "upload_pickle.py": ("""
import pickle
from fastapi import UploadFile
async def load(f: UploadFile):
    raw = await f.read()
    return pickle.loads(raw)
""", "classic-py-upload-to-deser", 6),
    "api_url.py": ("""
import requests
def fetch_document(url, timeout=10):
    return requests.get(url, timeout=timeout).text
""", "classic-py-api-arg-to-ssrf", 4),
    "private_run.py": ("""
class Tool:
    def _run(self, command):
        import subprocess
        return subprocess.run(command, shell=True)
""", "classic-py-api-arg-to-cmd", 5),
    "cfg_cmd.py": ("""
import json, subprocess
def build(fh):
    cfg = json.load(fh)
    subprocess.call(cfg["build_cmd"], shell=True)
""", "classic-py-config-to-cmd", 5),
    "model_load.py": ("""
import torch
def load_adapter(adapter_path):
    return torch.load(adapter_path)
""", "classic-py-model-path-to-deser", 4),
    "jinja_tpl.py": ("""
import jinja2
def render(tpl_text, **kw):
    return jinja2.Environment().from_string(tpl_text).render(**kw)
""", "classic-py-sink-template-from-string", 4),
    "dyn_import.py": ("""
import importlib
def load_plugin(spec_name):
    return importlib.import_module(spec_name)
""", "classic-py-sink-dynamic-import", 4),
    "zmq_pickle.py": ("""
def recv(sock):
    return sock.recv_pyobj()
""", "classic-py-sink-pickle-socket", 3),
    "express_fs.js": ("""
const fs = require("fs");
app.get("/f", (req, res) => {
  res.send(fs.readFileSync(req.query.name));
});
""", "classic-js-http-param-to-path", 4),
    "loader.ts": ("""
export class Loader {
  async load(url: string) {
    return fetch(url);
  }
}
""", "classic-js-api-arg-to-ssrf", 4),
    "cfg_exec.js": ("""
const fs = require("fs");
const { execSync } = require("child_process");
function deploy() { execSync(JSON.parse(fs.readFileSync("deploy.json")).cmd); }
""", "classic-js-config-to-cmd", 4),
}

# Fragmentos que NO tienen que disparar: sanitizados o con argumentos literales.
CLEAN = {
    "safe_name.py": """
import os
from flask import request
def read():
    return open(os.path.join("/data", os.path.basename(request.args["name"]))).read()
""",
    "literal_eval.py": """
def f():
    return eval("1 + 1")
""",
    "env_only.py": """
import os, subprocess
def build():
    subprocess.call(os.environ["BUILD_CMD"], shell=True)
""",
    "weights_only.py": """
import torch
def load(checkpoint_path):
    return torch.load(checkpoint_path, weights_only=True)
""",
}


@pytest.fixture(scope="module")
def hits(tmp_path_factory):
    d = tmp_path_factory.mktemp("classic")
    for name, (code, _, _) in SNIPPETS.items():
        (d / name).write_text(code, encoding="utf-8")
    for name, code in CLEAN.items():
        (d / name).write_text(code, encoding="utf-8")
    return [(o.file, o.rule_id.split(".")[-1], o.line) for o in sarif_to_origins(run_semgrep(d, rules=RULES_DIR))]


@pytest.mark.parametrize("name", sorted(SNIPPETS))
def test_classic_snippet(hits, name):
    _, rule, line = SNIPPETS[name]
    assert (name, rule, line) in hits, sorted(h for h in hits if h[0] == name)


@pytest.mark.parametrize("name", sorted(CLEAN))
def test_classic_clean(hits, name):
    classic = [h for h in hits if h[0] == name and h[1].startswith("classic-")]
    assert not classic, classic


def test_classic_rules_declare_source_kind():
    meta = rule_metadata()
    classic = {k: v for k, v in meta.items() if k.startswith("classic-")}
    assert len(classic) >= 40
    assert {v["source_kind"] for v in classic.values()} == {"http_param", "api_arg", "upload", "config", "model_path",
                                                            "pattern"}


DEV_CASES = [  # (caso de dev, archivo, línea del sink, CWE)
    ("ghsa-655w-fm8m-m478-vuln", "libs/langchain/langchain/document_loaders/recursive_url_loader.py", 133, "CWE-918"),
    ("ghsa-x32c-59v5-h7fg-vuln", "langchain/utilities/jira.py", 192, "CWE-94"),
    ("ghsa-hc5w-c9f8-9cc4-vuln", "langchain/src/storage/file_system.ts", 47, "CWE-22"),
    ("ghsa-x3m8-f7g5-qhm7-vuln", "vllm/distributed/kv_transfer/kv_pipe/mooncake_pipe.py", 247, "CWE-502"),
]


@pytest.mark.skipif(not DEV.exists(), reason="corpus real_llm no generado")
@pytest.mark.parametrize("case,file,line,cwe", DEV_CASES)
def test_dev_case_is_candidate(case, file, line, cwe):
    cands, _ = collect(DEV / case / "code", None)
    assert any(c.file == file and abs(c.line - line) <= 3 and same_family(c.cwe, cwe) for c in cands), \
        [(c.file, c.line, c.cwe) for c in cands if c.file == file]


@pytest.mark.skipif(not DEV.exists(), reason="corpus real_llm no generado")
def test_deserialization_context_shows_data_origin():
    repo = DEV / "ghsa-37q5-v5qm-c9v8-vuln" / "code"
    cands, _ = collect(repo, None)
    c = next(c for c in cands if c.cwe == "CWE-502" and c.line == 1401)
    notes = ContextBuilder(repo, None).build(c).notes
    origin = next(n for n in notes if n.startswith("Origin of the deserialized data"))
    assert "extra_data_file" in origin and ":1393" in origin
