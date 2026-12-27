"""Parser SARIF 2.1 a objetos Python.

Lo usan el backend CodeQL (caminos de flujo de `trace_dataflow`) y la fase 4 (findings
de Semgrep). Solo se lee lo que hace falta: resultados, ubicaciones y codeFlows.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from pydantic import BaseModel, Field


class SarifLocation(BaseModel):
    file: str
    start_line: int
    start_column: int | None = None
    end_line: int | None = None
    end_column: int | None = None
    message: str = ""


class SarifResult(BaseModel):
    rule_id: str
    message: str
    level: str | None = None
    locations: list[SarifLocation] = Field(default_factory=list)
    code_flows: list[list[SarifLocation]] = Field(default_factory=list)  # cada camino, en orden
    properties: dict[str, Any] = Field(default_factory=dict)
    rule: dict[str, Any] = Field(default_factory=dict)  # metadatos de la regla (tags, CWE, severidad)


class SarifRun(BaseModel):
    tool: str
    results: list[SarifResult]


def _uri_to_path(uri: str) -> str:
    uri = unquote(uri)
    if uri.startswith("file://"):
        uri = uri[len("file://"):]
    return uri


def _location(raw: dict[str, Any], message: str = "") -> SarifLocation | None:
    phys = raw.get("physicalLocation") or {}
    art = phys.get("artifactLocation") or {}
    region = phys.get("region") or {}
    if "uri" not in art or "startLine" not in region:
        return None
    return SarifLocation(
        file=_uri_to_path(art["uri"]),
        start_line=int(region["startLine"]),
        start_column=region.get("startColumn"),
        end_line=region.get("endLine"),
        end_column=region.get("endColumn"),
        message=message or (raw.get("message") or {}).get("text", ""),
    )


def parse_sarif(data: dict[str, Any] | str | Path) -> list[SarifRun]:
    if isinstance(data, Path):
        data = json.loads(data.read_text(encoding="utf-8"))
    elif isinstance(data, str):
        data = json.loads(data)
    runs: list[SarifRun] = []
    for run in data.get("runs") or []:
        driver = ((run.get("tool") or {}).get("driver") or {})
        rules = {r.get("id"): r for r in driver.get("rules") or [] if r.get("id")}
        results: list[SarifResult] = []
        for r in run.get("results") or []:
            locs = [l for l in (_location(x) for x in r.get("locations") or []) if l]
            flows: list[list[SarifLocation]] = []
            for cf in r.get("codeFlows") or []:
                for tf in cf.get("threadFlows") or []:
                    steps = []
                    for step in tf.get("locations") or []:
                        loc = step.get("location") or {}
                        parsed = _location(loc, (loc.get("message") or {}).get("text", ""))
                        if parsed:
                            steps.append(parsed)
                    if steps:
                        flows.append(steps)
            rule_id = r.get("ruleId") or (r.get("rule") or {}).get("id") or ""
            results.append(SarifResult(
                rule_id=rule_id,
                message=(r.get("message") or {}).get("text", ""),
                level=r.get("level"),
                locations=locs,
                code_flows=flows,
                properties=r.get("properties") or {},
                rule=rules.get(rule_id, {}),
            ))
        runs.append(SarifRun(tool=driver.get("name", ""), results=results))
    return runs
