#!/usr/bin/env python3
"""Corre el review sobre el diff de un pull request y deja los hallazgos como comentarios.

Lo usa la GitHub Action de este repo (`action.yml`), y se puede correr a mano:

    python3 scripts/pr_review.py --repo . --base origin/main --head HEAD --salida hallazgos.json
    python3 scripts/pr_review.py --repo . --base origin/main --head HEAD --pr 7 --publicar

**Cuatro decisiones que vale leer antes del código.**

1. **En CI corre sólo el tier de reglas.** En un runner de GitHub no hay modelo local, y la
   promesa del proyecto es que el código no sale de la máquina: mandar el diff a un proveedor
   remoto sería romperla justo donde nadie está mirando. Así que la revisión de CI es
   `depth=rules` y **el comentario lo dice**: hallazgos sin veredicto confirmado.

2. **Idempotente.** Un PR se vuelve a correr en cada push. El resumen es un comentario *sticky*
   que se edita en su lugar, y los comentarios de línea se publican sólo si no están ya: se leen
   los existentes y se comparan por (archivo, línea, regla). Sin eso, cinco pushes son cinco
   copias de todo.

3. **No falla el check por default.** Un CI que se pone rojo con cada hallazgo de confianza baja
   se ignora en una semana, y un hallazgo ignorado es peor que ninguno. Con `--fallar-si alto`
   se puede pedir lo contrario.

4. **En un pull request que viene de un fork no puede comentar, y no falla por eso.** A esos
   GitHub les da a los workflows un token de sólo lectura, diga lo que diga `permissions:`. No
   es un error de quien mandó el aporte ni algo que pueda arreglar, así que los hallazgos van
   al log y al resumen de la corrida, con un aviso. **Sólo en ese caso:** si el que no puede
   escribir es un pull request del mismo repositorio, falta `pull-requests: write`, y eso
   sigue fallando para que alguien lo vea (D-190).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

MARCA = "<!-- secreview:resumen -->"
_CABECERA = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")

# Lo que contesta la API cuando el token no tiene el permiso que hace falta: «Resource not
# accessible by integration» con el token del runner, «…by personal access token» con uno fino.
_SIN_PERMISO = re.compile(r"Resource not accessible by", re.IGNORECASE)


class SinPermisoDeEscritura(RuntimeError):
    """GitHub rechazó la llamada porque el token con el que corre esto no puede hacerla."""


def _api(metodo: str, ruta: str, cuerpo: dict | None = None) -> dict | list:
    """Llamada a la API de GitHub con `gh`, que ya trae el token del runner.

    Se usa `gh` y no httpx a propósito: en el runner el token vive en el entorno de `gh` y no
    hay que pasarlo por la línea de comandos, donde quedaría en un log.
    """
    cmd = ["gh", "api", "-X", metodo, ruta]
    if cuerpo is not None:
        cmd += ["--input", "-"]
    out = subprocess.run(cmd, input=json.dumps(cuerpo) if cuerpo else None,
                         capture_output=True, text=True)
    if out.returncode != 0:
        detalle = f"gh api {metodo} {ruta}: {out.stderr.strip()[-400:]}"
        # `gh` deja el mensaje de la API en stderr y el cuerpo de la respuesta en stdout.
        if _SIN_PERMISO.search(out.stderr or "") or _SIN_PERMISO.search(out.stdout or ""):
            raise SinPermisoDeEscritura(detalle)
        raise RuntimeError(detalle)
    return json.loads(out.stdout) if out.stdout.strip() else {}


def diff_del_pr(repo: Path, base: str, head: str) -> str:
    """El diff del PR, con `git` y no con la API: el checkout ya está en el runner.

    Una base que empieza con `-` se rechaza antes de llamar a git, que la leería como una opción
    (`--output=…` escribe un archivo). Git no deja que una ref empiece así, de modo que no se
    pierde ninguna ref de verdad. La rama del PR va detrás de los tres puntos, en el mismo
    argumento, y ahí no puede ser una opción; se mira igual, para que el error sea el mismo.
    """
    for nombre, ref in (("base", base), ("head", head)):
        if not ref or ref.startswith("-"):
            raise ValueError(f"--{nombre} tiene que ser una ref o un sha, y llegó {ref!r}")
    out = subprocess.run(["git", "diff", f"{base}...{head}"], cwd=repo,
                         capture_output=True, text=True)
    if out.returncode != 0:
        raise RuntimeError(f"git diff {base}...{head}: {out.stderr.strip()[-300:]}")
    return out.stdout


def lineas_comentables(diff: str) -> dict[str, set[int]]:
    """(archivo -> líneas) que GitHub acepta para un comentario de línea.

    Sólo las líneas **agregadas o de contexto** del lado nuevo entran: la API rechaza un
    comentario sobre una línea que no está en el diff, y un rechazo tira toda la review, no sólo
    ese comentario. Por eso se filtra acá y no se espera el error.
    """
    out: dict[str, set[int]] = {}
    archivo: str | None = None
    n, en_hunk = 0, False
    for linea in diff.splitlines():
        if linea.startswith("+++ "):
            destino = linea[4:].strip()
            archivo = None if destino == "/dev/null" else destino.removeprefix("b/")
            if archivo:
                out.setdefault(archivo, set())
            en_hunk = False
        elif linea.startswith(("diff --git", "--- ", "index ", "similarity ", "rename ",
                               "new file", "deleted file", "old mode", "new mode")):
            en_hunk = False
        elif (m := _CABECERA.match(linea)):
            n, en_hunk = int(m.group(1)), True
        elif en_hunk and archivo:
            if linea.startswith("\\"):            # "\ No newline at end of file"
                continue
            if linea.startswith("-"):             # sólo del lado viejo: no se puede comentar
                continue
            # Una línea de contexto vacía se escribe " ", pero editores y APIs recortan el
            # espacio final todo el tiempo y queda "". `git apply` la trata como contexto, y acá
            # hay que hacer lo mismo: tratarla como fin de hunk corre la numeración de todo lo
            # que sigue, y un comentario en una línea corrida es un comentario en otro lugar.
            if linea.startswith("+") or linea.startswith(" ") or linea == "":
                out[archivo].add(n)
                n += 1
            else:
                en_hunk = False
    return out


def revisar(repo: Path, diff: str) -> dict:
    """El tier de reglas sobre el diff. Importa el motor acá para que `--ayuda` no lo necesite."""
    from mcp_server.engine import RulesConfig, run_rules_tier

    out = run_rules_tier(repo, diff, RulesConfig(fast=True))
    # `state` vive en el `report` del tier, no en el outcome: "error" ahí significa que la
    # revisión no pudo correr entera, y eso tiene que llegar al comentario del PR.
    notas = list(out.notes)
    if out.report.note:
        notas.append(out.report.note)
    return {"state": out.report.state, "notas": notas,
            "hallazgos": [{"archivo": f.file, "linea": f.line, "cwe": f.cwe,
                           "titulo": f.title, "severidad": f.severity,
                           "confianza": f.confidence, "regla": f.rule_id,
                           "explicacion": getattr(f, "explanation", "") or ""}
                          for f in out.findings]}


def cuerpo_del_comentario(h: dict) -> str:
    partes = [f"**{h['cwe']}** · {h['titulo']}", ""]
    if h.get("explicacion"):
        partes += [h["explicacion"], ""]
    partes.append(f"<sub>`{h['regla']}` · severidad {h['severidad']} · "
                  f"confianza {h['confianza']} · secreview, sólo reglas</sub>")
    return "\n".join(partes)


def resumen(res: dict, dentro: int, fuera: list[dict], *, sin_comentar: bool = False) -> str:
    """El comentario de resumen. Con `sin_comentar`, el mismo texto para cuando no se pudo dejar
    nada en el pull request: ahí `fuera` son todos los hallazgos, porque ninguno fue a su línea."""
    n = len(res["hallazgos"])
    cabeza = (f"**secreview**: {n} hallazgo{'s' if n != 1 else ''} en este diff."
              if n else "**secreview**: sin hallazgos en este diff.")
    partes = [MARCA, cabeza, ""]
    if res["state"] == "error":
        partes += ["⚠️ La revisión **no pudo correr entera**, así que esto no es luz verde:", ""]
        partes += [f"- {nota}" for nota in res["notas"]] + [""]
    if sin_comentar:
        partes += ["⚠️ **Esto no se pudo dejar como comentario en el pull request.** Viene de un "
                   "fork, y a esos GitHub les da a los workflows un token de sólo lectura. No es "
                   "un error de quien mandó el aporte, y el check no falla por eso.", ""]
        if fuera:
            partes += ["Los hallazgos van todos acá, porque no pudieron ir a sus líneas:", ""]
    elif fuera:
        partes += [f"{len(fuera)} hallazgo(s) fuera de las líneas del diff, así que no pueden ir "
                   "como comentario de línea:", ""]
    if fuera:
        partes += [f"- `{h['archivo']}:{h['linea']}` — **{h['cwe']}** {h['titulo']} "
                   f"(`{h['regla']}`)" for h in fuera] + [""]
    if dentro:
        partes += [f"{dentro} hallazgo(s) quedaron como comentarios de línea.", ""]
    partes += [
        "<sub>Esta revisión corrió **sólo con reglas**: en un runner no hay modelo local, y "
        "mandar el código a un proveedor remoto rompería la promesa del proyecto. O sea que los "
        "hallazgos **no están confirmados por el triaje** y la confianza es la de la regla. "
        "Un hallazgo acá no es una certeza, y la ausencia tampoco.</sub>"]
    return "\n".join(partes)


def publicar(repo_slug: str, pr: int, res: dict, comentables: dict[str, set[int]],
             log=print) -> dict:
    dentro, fuera = [], []
    for h in res["hallazgos"]:
        (dentro if h["linea"] in comentables.get(h["archivo"], set()) else fuera).append(h)

    # Los de línea, sólo los que no están ya: un PR se vuelve a correr en cada push.
    existentes = _api("GET", f"/repos/{repo_slug}/pulls/{pr}/comments?per_page=100")
    ya = {(c.get("path"), c.get("line"), (c.get("body") or "").split("\n")[0])
          for c in existentes if isinstance(c, dict)}
    nuevos = [h for h in dentro
              if (h["archivo"], h["linea"], cuerpo_del_comentario(h).split("\n")[0]) not in ya]
    if nuevos:
        _api("POST", f"/repos/{repo_slug}/pulls/{pr}/reviews",
             {"event": "COMMENT", "body": "secreview dejó los hallazgos en las líneas.",
              "comments": [{"path": h["archivo"], "line": h["linea"], "side": "RIGHT",
                            "body": cuerpo_del_comentario(h)} for h in nuevos]})
    log(f"comentarios de línea: {len(nuevos)} nuevos, {len(dentro) - len(nuevos)} ya estaban")

    # El resumen es sticky: se edita el de antes en vez de apilar uno por push.
    cuerpo = resumen(res, len(dentro), fuera)
    previos = _api("GET", f"/repos/{repo_slug}/issues/{pr}/comments?per_page=100")
    mio = next((c for c in previos if isinstance(c, dict) and MARCA in (c.get("body") or "")), None)
    if mio:
        _api("PATCH", f"/repos/{repo_slug}/issues/comments/{mio['id']}", {"body": cuerpo})
        log(f"resumen: editado el comentario {mio['id']}")
    else:
        _api("POST", f"/repos/{repo_slug}/issues/{pr}/comments", {"body": cuerpo})
        log("resumen: comentario nuevo")
    return {"linea_nuevos": len(nuevos), "linea_ya": len(dentro) - len(nuevos),
            "fuera_del_diff": len(fuera)}


def viene_de_un_fork(entorno=None) -> bool:
    """¿El pull request viene de otro repositorio? Lo dice el evento que deja el runner.

    Importa por una sola cosa: a un `pull_request` que viene de un fork GitHub le da un token de
    **sólo lectura**, así que ahí no poder comentar es lo esperado y no una falla. Sin evento
    —una corrida a mano— o con uno que no se entiende, contesta False: ante la duda, no poder
    publicar se sigue viendo como lo que es.
    """
    entorno = os.environ if entorno is None else entorno
    ruta = entorno.get("GITHUB_EVENT_PATH") or ""
    if not ruta:
        return False
    try:
        pr = json.loads(Path(ruta).read_text(encoding="utf-8"))["pull_request"]
        return pr["head"]["repo"]["full_name"] != pr["base"]["repo"]["full_name"]
    except (OSError, ValueError, KeyError, TypeError):
        return False


def avisar_sin_comentar(res: dict, motivo: str, log=print, entorno=None) -> dict:
    """No se pudo comentar: que los hallazgos no se pierdan y que quede dicho por qué.

    Van al log y al resumen de la corrida (`GITHUB_STEP_SUMMARY`), que es lo que ven en la
    pestaña de checks tanto quien mandó el aporte como quien lo revisa.
    """
    entorno = os.environ if entorno is None else entorno
    cuerpo = resumen(res, 0, res["hallazgos"], sin_comentar=True)
    log("::warning title=secreview::No se pudo comentar en el pull request: viene de un fork y "
        "el token es de sólo lectura. Los hallazgos están en el resumen de esta corrida.")
    log(cuerpo)
    destino = entorno.get("GITHUB_STEP_SUMMARY") or ""
    if destino:
        with open(destino, "a", encoding="utf-8") as f:
            f.write(cuerpo + "\n")
    return {"publicado": False, "motivo": motivo, "en_el_resumen": len(res["hallazgos"])}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Revisa el diff de un PR y comenta los hallazgos.")
    ap.add_argument("--repo", type=Path, default=Path("."))
    ap.add_argument("--base", required=True, help="ref o sha base del PR")
    ap.add_argument("--head", default="HEAD", help="ref o sha de la rama del PR")
    ap.add_argument("--pr", type=int, help="número del PR (hace falta para publicar)")
    ap.add_argument("--repo-slug", default=os.environ.get("GITHUB_REPOSITORY", ""),
                    help="owner/nombre; por default el del runner")
    ap.add_argument("--publicar", action="store_true", help="dejar los comentarios de verdad")
    ap.add_argument("--salida", type=Path, help="escribir el informe JSON acá")
    ap.add_argument("--fallar-si", choices=["nunca", "alto"], default="nunca",
                    help="'alto' hace fallar el check si hay un hallazgo de severidad high")
    a = ap.parse_args(argv)

    repo = a.repo.resolve()
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    diff = diff_del_pr(repo, a.base, a.head)
    if not diff.strip():
        print("el diff está vacío: nada que revisar")
        if a.salida:
            a.salida.write_text(json.dumps({"hallazgos": [], "state": "ok", "notas": [],
                                            "vacio": True}, indent=1), encoding="utf-8")
        return 0

    res = revisar(repo, diff)
    comentables = lineas_comentables(diff)
    print(f"{len(res['hallazgos'])} hallazgo(s), state={res['state']}")
    for nota in res["notas"]:
        print(f"  nota: {nota}")

    if a.publicar:
        if not (a.pr and a.repo_slug):
            print("para publicar hacen falta --pr y --repo-slug (o GITHUB_REPOSITORY)",
                  file=sys.stderr)
            return 2
        try:
            res["publicacion"] = publicar(a.repo_slug, a.pr, res, comentables)
        except SinPermisoDeEscritura as exc:
            # Se perdona en un solo caso: el pull request viene de un fork, donde el token de
            # sólo lectura es de GitHub y no se arregla desde el workflow. En cualquier otro
            # falta `pull-requests: write`, y taparlo con un check verde sería mentir.
            if not viene_de_un_fork():
                raise
            res["publicacion"] = avisar_sin_comentar(res, str(exc))
    else:
        dentro = sum(1 for h in res["hallazgos"]
                     if h["linea"] in comentables.get(h["archivo"], set()))
        print(resumen(res, dentro, [h for h in res["hallazgos"]
                                    if h["linea"] not in comentables.get(h["archivo"], set())]))

    if a.salida:
        a.salida.write_text(json.dumps(res, indent=1, ensure_ascii=False), encoding="utf-8")

    if a.fallar_si == "alto" and any(h["severidad"] == "high" for h in res["hallazgos"]):
        print("hay hallazgos de severidad high y --fallar-si alto: el check falla", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
