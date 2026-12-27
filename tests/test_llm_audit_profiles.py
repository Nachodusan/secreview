"""llm_audit: perfiles v2/v4, evidencia de guardas de rutas y reglas de v4. Fragmentos escritos a
mano; nunca casos de los holdouts."""

from __future__ import annotations

import shutil

import pytest

from llm_audit.config import PROFILES, get_profile, profile_hashes
from llm_audit.context import path_guard_evidence
from llm_audit.prompt import SYSTEM_PROMPT, prompt_sha256, system_prompt
from triage.semgrep import run_semgrep, sarif_to_origins


def test_v2_and_v4_share_prompt_and_context():
    # la evidencia de guardas de rutas (path_guards) se revirtió: v4 solo cambia reglas y queries
    v2, v4 = get_profile("v2"), get_profile("v4")
    assert system_prompt(v2) == SYSTEM_PROMPT == system_prompt(v4)
    assert prompt_sha256(v2) == prompt_sha256() == prompt_sha256(v4)
    assert not v4.features and not v4.prompt_extra


def test_profiles_hash_differently():
    h2, h4 = profile_hashes(get_profile("v2")), profile_hashes(get_profile("v4"))
    assert set(h2) == {"reglas", "queries", "prompt", "contexto", "system_prompt_chars"}
    for key in ("reglas", "queries"):
        assert h2[key] != h4[key], key
    for key in ("prompt", "contexto"):
        assert h2[key] == h4[key], key
    assert profile_hashes(get_profile("v2")) == h2  # determinista
    with pytest.raises(ValueError):
        get_profile("v3")
    assert set(PROFILES) == {"v2", "v4"}


@pytest.mark.parametrize("code,expected", [
    (["p = os.path.realpath(os.path.join(BASE, name))", "if not p.startswith(BASE):", "    raise ValueError()",
      "open(p)"], "normalization followed by a containment"),
    (["name = secure_filename(name)", "open(os.path.join(BASE, name))"], "reduced to a plain file name"),
    (["p = os.path.abspath(os.path.join(BASE, name))", "open(p)"], "NO containment check"),
    (["if p.startswith(BASE):", "    open(p)"], "WITHOUT normalizing"),
    (["const full = path.resolve(root, key);", "if (!full.startsWith(root)) throw new Error();",
      "return fs.readFile(full);"], "normalization followed by a containment"),
    (["open(os.path.join(BASE, name))"], "no path validation"),
])
def test_path_guard_evidence(code, expected):
    summary, lines = path_guard_evidence(code, [(1, len(code))], len(code))
    assert expected in summary, (summary, lines)


@pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep no está instalado")
def test_v4_rules_fire_on_hand_written_cases(tmp_path):
    files = {
        "xss.py": 'from flask import request, Markup\ndef f():\n    return Markup("<b>%s</b>" % request.args["n"])\n',
        "safe_xss.py": 'import html\nfrom flask import request, Markup\ndef f():\n'
                       '    return Markup("<b>%s</b>" % html.escape(request.args["n"]))\n',
        "yaml_load.py": "import yaml\ndef load(fh):\n    return yaml.load(fh, Loader=yaml.UnsafeLoader)\n",
        "yaml_safe.py": "import yaml\ndef load(fh):\n    return yaml.safe_load(fh)\n",
        "comp.tsx": "export function C(props) {\n  return <div innerHTML={props.html} />;\n}\n",
        "link.tsx": "export function L(props) {\n  return <a href={props.url}>x</a>;\n}\n",
        "dom.ts": "export function show(el: HTMLElement, content: string) {\n  el.innerHTML = content;\n}\n",
    }
    for name, code in files.items():
        (tmp_path / name).write_text(code, encoding="utf-8")
    hits = {(o.file, o.rule_id.split(".")[-1], o.line)
            for d in get_profile("v4").rules_dirs[1:] for o in sarif_to_origins(run_semgrep(tmp_path, rules=d))}
    assert ("xss.py", "v4-py-http-param-to-xss", 3) in hits
    assert ("yaml_load.py", "v4-py-sink-unsafe-deser", 3) in hits
    assert ("comp.tsx", "v4-js-api-arg-props-to-xss", 2) in hits
    assert ("link.tsx", "v4-js-api-arg-props-to-xss", 2) in hits
    assert ("dom.ts", "v4-js-api-arg-to-xss", 2) in hits
    assert not {h for h in hits if h[0] in ("safe_xss.py", "yaml_safe.py")}, hits
