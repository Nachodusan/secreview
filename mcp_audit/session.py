"""Pinning **por sesión**: la línea base vive en el repositorio y `secreview` avisa solo.

Implementa el paso 2 de
[`results/pilar2/criterio_pinning_por_sesion.md`](../results/pilar2/criterio_pinning_por_sesion.md)
(D-104), commiteado antes de construir.

**No toca `pinning.py`.** El detector es el mismo que corrió contra el holdout —reducción
90,0 % [80,8 – 95,1]— y cambiarlo invalidaría ese número. Acá sólo se agrega lo que el
criterio pedía: de dónde salen las definiciones, dónde vive lo aprobado, y qué cuenta como
alerta cuando el que pregunta es una sesión y no una biblioteca.

**De dónde salen las definiciones (camino A4 del criterio §2):** las pasa el agente, que ya
las tiene en su contexto porque el host se las acaba de dar. Este módulo **no** lee la
configuración MCP del host, **no** arranca procesos y **no** sale a la red; hay un test que
prohíbe esas rutas en el fuente.

**Dónde vive lo aprobado:** `.secreview/tools.lock`, commiteado en el repositorio del
usuario. Esa es la parte del diseño que vale, y cambia la economía del problema: un cambio
de definición aparece como un diff que el equipo ya mira, `git blame` dice quién lo aceptó, y
en estado estacionario la cantidad de alertas es **cero**.

**Enmienda del 2026-12-13 (§7 del criterio, D-109):** `withdrawn` es alerta de sesión. El
canal de entrada de este módulo pasa por el agente, que lee las descripciones que este módulo
audita, así que una descripción envenenada puede pedirle que omita una tool de la lista. Si una
tool anotada en el lock no aparece, eso alerta. Lo que **no** se puede detectar desde acá es que
el agente pase la versión exacta que el lock ya aprobó: va declarado en el criterio §7.1 y no
mitigado.

Contrato en inglés, motor en español (D-006). `ESTADOS` y `CLASES_DE_SESION` son la tabla de
traducción, igual que `CLASES` en `pinning.py`: el criterio nombra los estados en castellano
porque es un documento en castellano, pero lo que sale por la tool va en inglés, como manda
su propia §3.1.
"""
from __future__ import annotations

import json
from datetime import date, timedelta
from pathlib import Path

import yaml

from mcp_audit.pinning import ALERTAS, comparar, digest_de_definicion

RUTA_DEL_LOCK = Path(".secreview/tools.lock")
VERSION_DEL_LOCK = 1

# ------------------------------------------------------------------ el agrupamiento (D-113)
#
# Las clases que **nunca** entran en la ventana. Son las que este detector existe para gritar:
# `effective` es el rug pull, `invisible_chars` es el truco de los caracteres que no se ven, y
# `withdrawn` es la unica defensa contra la omision (enmienda del 2026-12-13, D-109 §7.2).
# Diferirlas seria diferir la alarma. Y no sale caro no diferirlas: por D-110, `new` era 285 de
# 354 eventos y `withdrawn` ocho.
CLASES_QUE_NO_SE_AGRUPAN = frozenset(ALERTAS | {"withdrawn"})
VENTANA_DE_AGRUPAMIENTO_DIAS = 7
RUTA_DE_PENDIENTES = Path(".secreview/tools.pending")
RUTA_DEL_GITIGNORE = Path(".secreview/.gitignore")

# `new` y `withdrawn` **sí** son alerta acá, y en `pinning.py` no. No es una contradicción:
# son dos preguntas distintas. La biblioteca pregunta "¿esto es un rug pull?", y ni una tool
# que aparece ni una que desaparece lo son. La sesión pregunta "¿esto es lo que el equipo
# anotó?", y ahí las dos cuentan. Por eso los 10,0 cambios por servidor por año dejan de ser
# 10 molestias y pasan a ser 10 actualizaciones de un archivo, visibles en git y revisadas
# una vez.
#
# `withdrawn` entró con la **enmienda del 2026-12-13** al criterio (§7.2, D-109), y no por
# prolijidad: es la única defensa contra la omisión. Si una descripción envenenada le pide al
# agente que no incluya esa tool en la auditoría, lo que el auditor ve es una tool que está en
# el lock y no está en la lista. Sin esta línea, pedir que te omitan era la forma barata de
# apagar el detector desde adentro.
ALERTAS_DE_SESION = frozenset(ALERTAS | {"new", "withdrawn"})

# El `motivo` que trae `pinning.a_dict()` es el de la biblioteca, y para estas dos clases dice
# justo lo contrario de lo que la sesión concluye. Se reemplaza acá y `pinning.py` no se toca:
# ese detector es el que corrió contra el holdout.
MOTIVOS_DE_SESION = {
    "new": ("apareció una tool que no está anotada en el lock: puede ser una tool nueva "
            "legítima, y hay que anotarla, o una que nadie pidió"),
    "withdrawn": ("estaba anotada en el lock y el agente no la ve: o el equipo la sacó y no "
                  "actualizó el lock, o alguien pidió que la omitieran de esta auditoría"),
}

ESTADOS = {
    "no_baseline": "no hay `.secreview/tools.lock`: es el arranque, no un incidente",
    "ok": "todo lo que el agente ve está anotado en el lock, con la misma forma canónica",
    "alerts": "algo cambió o apareció y nadie lo anotó",
    "grouped": ("apareció algo que hay que anotar y la ventana de agrupamiento sigue abierta: "
                "se acepta junto con lo que venga, en una sola actualización del lock"),
}

# Lo que el agente ve (forma del protocolo MCP) → lo que el motor compara (forma del pilar 2).
# La traducción vive acá y en ningún otro lugar.
DE_LA_TOOL_AL_MOTOR = {"name": "tool", "description": "descripcion", "inputSchema": "esquema"}


def definicion_del_agente(tool: dict) -> dict:
    """Una tool como la ve el agente → la definición que `pinning.py` sabe comparar.

    `inputSchema` llega como objeto JSON y no como texto, así que se serializa: el
    `esquema_canonico` de `pinning.py` lo vuelve a parsear y ordena las claves, de modo que
    reordenar el esquema no genera ruido. Lo que no es ni texto ni objeto se pasa como texto,
    porque un esquema raro **es** un cambio y no se puede tragar en silencio.
    """
    esquema = tool.get("inputSchema")
    if esquema is None:
        esquema = ""
    elif not isinstance(esquema, str):
        esquema = json.dumps(esquema, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return {"tool": (tool.get("name") or "").strip(),
            "descripcion": tool.get("description") or "",
            "esquema": esquema}


def nombre_del_servidor(tool: dict) -> str:
    """El servidor al que pertenece la tool. Sin servidor, todas caen en uno solo.

    Agrupar por servidor **antes** de comparar es necesario: `pinning.comparar` compara por
    nombre de tool, y dos servidores distintos pueden publicar una tool que se llame igual.
    Sin agrupar, la de uno se leería como un cambio de la del otro.
    """
    return (tool.get("server") or "").strip() or "(sin servidor)"


def agrupar(tools: list[dict]) -> dict[str, list[dict]]:
    por_servidor: dict[str, list[dict]] = {}
    for t in tools or []:
        por_servidor.setdefault(nombre_del_servidor(t), []).append(definicion_del_agente(t))
    return por_servidor


# ------------------------------------------------------------------ la línea base


def contenido_del_lock(tools: list[dict]) -> dict:
    """Lo que se escribe en `.secreview/tools.lock`: la **forma canónica**, y nada más.

    **El digest no se guarda a propósito.** Se deriva de la forma canónica cada vez que se
    lee, así que no existe el estado en el que el hash y el texto del lock se contradicen —
    que sería un lock editable a mano para callar una alerta sin que se note. Y guardar la
    forma canónica y no el hash es lo que hace que el diff sirva: un equipo que mira un
    cambio de hash no sabe qué cambió, y el argumento entero del criterio §3.2 es que el
    cambio se revise en el diff del repositorio.
    """
    por_servidor = agrupar(tools)
    return {
        "version": VERSION_DEL_LOCK,
        "que_es_esto": (
            "La línea base APROBADA de las definiciones de tools MCP de este repositorio. "
            "Lo escribe `secreview` y lo commitea el equipo: un diff acá es una definición "
            "de tool que cambió, y el commit que lo trae es quién la aceptó."
        ),
        "servidores": {s: sorted(defs, key=lambda d: d["tool"])
                       for s, defs in sorted(por_servidor.items())},
    }


def escribir_lock(tools: list[dict], raiz: Path = Path(".")) -> Path:
    destino = Path(raiz) / RUTA_DEL_LOCK
    destino.parent.mkdir(parents=True, exist_ok=True)
    destino.write_text(
        yaml.safe_dump(contenido_del_lock(tools), allow_unicode=True, sort_keys=False, width=100),
        encoding="utf-8")
    return destino


def leer_lock(raiz: Path = Path(".")) -> dict | None:
    """El lock, o `None` si no hay. `None` es el arranque, no un error."""
    ruta = Path(raiz) / RUTA_DEL_LOCK
    if not ruta.exists():
        return None
    return yaml.safe_load(ruta.read_text(encoding="utf-8")) or {}


def aprobadas_del_lock(lock: dict) -> dict[str, list[dict]]:
    """Lo aprobado, **tal cual está escrito en el lock**.

    Acá no se canonicaliza, y la primera versión de esto sí lo hacía. Era un bug y lo encontró
    la medición de la vara 1 el 2026-12-13: `comparar` necesita el texto crudo de los dos lados
    porque la diferencia entre `cosmetic` y `effective` es justamente cuál de los dos textos
    cambió. Pasarle la forma canónica de un lado y el texto crudo del otro hacía que **toda**
    definición con dos espacios seguidos o un salto de línea —casi todas— saliera `cosmetic`
    para siempre, aun con el lock recién escrito. No inventaba alertas (el digest sale de la
    forma canónica en los dos casos), pero llenaba de ruido la lista de eventos.
    """
    crudo = (lock or {}).get("servidores") or {}
    return {s: [{k: (d.get(k) or "") for k in ("tool", "descripcion", "esquema")}
                for d in (defs or [])]
            for s, defs in crudo.items()}


# ------------------------------------------------------------------ lo pendiente


def clave_de_alerta(evento: dict) -> str:
    """Identidad estable de una alerta: el mismo cambio en dos sesiones tiene la misma clave.

    Lleva el digest de después, así que **aceptar no es lo mismo que esperar**: si la definición
    vuelve a cambiar, la clave cambia y la ventana arranca de nuevo. Lo que no puede pasar es que
    un cambio distinto herede el plazo que ya corría de otro.
    """
    return "|".join([evento.get("server") or "", evento.get("tool") or "",
                     evento.get("kind") or "", evento.get("digest_despues") or ""])


def leer_pendientes(raiz: Path = Path(".")) -> dict[str, str]:
    """Desde cuándo está pendiente cada alerta agrupable. Vacío si no hay archivo.

    **No es una frontera de seguridad y no se trata como tal** (D-113). Borrar el archivo no baja
    ninguna alerta: sigue apareciendo en toda sesión y lo único que se reinicia es el plazo. Quien
    puede borrarlo puede reescribir el lock, que también es un archivo local; al lock no lo protege
    la integridad del archivo sino estar commiteado y revisarse en git.
    """
    ruta = Path(raiz) / RUTA_DE_PENDIENTES
    if not ruta.exists():
        return {}
    try:
        datos = json.loads(ruta.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {}  # un archivo roto es "no sé desde cuándo", que es el arranque y no un incidente
    vistas = datos.get("vistas") if isinstance(datos, dict) else None
    return {str(k): str(v) for k, v in (vistas or {}).items()}


def escribir_pendientes(pendientes: dict[str, str], raiz: Path = Path(".")) -> Path:
    """Guarda lo pendiente, y deja escrito que esto **no se commitea**.

    El `.gitignore` se escribe con el archivo porque el plazo es bookkeeping local: commitearlo
    agregaría al repositorio justo el ruido que el agrupamiento existe para sacar.
    """
    destino = Path(raiz) / RUTA_DE_PENDIENTES
    destino.parent.mkdir(parents=True, exist_ok=True)
    gitignore = Path(raiz) / RUTA_DEL_GITIGNORE
    if not gitignore.exists():
        gitignore.write_text(
            "# Lo pendiente es bookkeeping local del agrupamiento (D-113): no se commitea.\n"
            f"{RUTA_DE_PENDIENTES.name}\n", encoding="utf-8")
    destino.write_text(json.dumps(
        {"que_es_esto": ("desde cuándo está pendiente cada alerta agrupable. Local, sin "
                         "commitear, y no es una frontera de seguridad: borrarlo no esconde "
                         "ninguna alerta, sólo reinicia el plazo."),
         "vistas": dict(sorted(pendientes.items()))},
        indent=1, ensure_ascii=False), encoding="utf-8")
    return destino


def pendientes_al_dia(eventos: list[dict], pendientes: dict[str, str],
                      hoy: date | None = None) -> dict[str, str]:
    """El mapa de pendientes después de esta auditoría. Puro: no escribe nada.

    Se le agrega lo agrupable que apareció hoy y **se le saca lo que ya no está** —aceptado,
    revertido o cambiado otra vez—, para que un plazo no sobreviva al cambio que lo abrió.
    """
    hoy = hoy or date.today()
    vivas = {clave_de_alerta(e) for e in eventos
             if e.get("alerta") and e.get("kind") not in CLASES_QUE_NO_SE_AGRUPAN}
    return {k: pendientes.get(k, hoy.isoformat()) for k in sorted(vivas)}


def _dias_pendiente(desde: str, hoy: date) -> int:
    try:
        return (hoy - date.fromisoformat(desde)).days
    except ValueError:
        return 0  # una fecha ilegible es "recién vista": nunca acorta el plazo de nadie


def agrupar_por_servidor(eventos: list[dict]) -> list[dict]:
    """Una línea por servidor con alertas, en vez de una por tool.

    Es la mitad gratis del agrupamiento (criterio §2.1): no cambia ningún número de carga —ya se
    contaba en actualizaciones de lock— y el detalle por tool **no se saca**, sigue en `events`.
    El alta de `pasympa/discord-mcp` son 104 alertas y una sola escritura del lock: esto hace que
    se lea como lo que es.
    """
    por_servidor: dict[str, dict] = {}
    for e in eventos:
        if not e.get("alerta"):
            continue
        fila = por_servidor.setdefault(e["server"], {"server": e["server"], "alerts": 0,
                                                     "urgent": 0, "grouped": 0, "kinds": set(),
                                                     "tools": []})
        fila["alerts"] += 1
        fila["urgent" if e.get("urgent") else "grouped"] += 1
        fila["kinds"].add(e["kind"])
        fila["tools"].append(e["tool"])
    return [{**f, "kinds": sorted(f["kinds"]), "tools": sorted(f["tools"])}
            for f in sorted(por_servidor.values(), key=lambda f: f["server"])]


# ------------------------------------------------------------------ la auditoría


def auditar(tools: list[dict], lock: dict | None, *,
            pendientes: dict[str, str] | None = None,
            ventana_dias: int = VENTANA_DE_AGRUPAMIENTO_DIAS,
            hoy: date | None = None) -> dict:
    """El cuerpo de `audit_session_tools`. Determinístico, sin modelo y sin red.

    Sin lock no emite **ninguna** alerta por tool: devuelve `no_baseline` con el conteo y una
    sola acción propuesta. Es el caso molesto del criterio §3.4 — la primera vez todas las
    tools son nuevas— y un detector que grita cuarenta veces el primer día lo apaga
    cualquiera.

    **El agrupamiento (D-113) no cambia qué se detecta, sólo cuándo vence el papeleo.** `alerts`
    sigue contando exactamente lo que contaba —por eso todo lo medido en D-110 se puede comparar—
    y lo que se agrega es el reparto: `urgent` es lo que hay que mirar ahora y `grouped` lo que
    espera a que cierre la ventana. `effective`, `invisible_chars` y `withdrawn` **nunca** esperan,
    y una sola de ellas cierra la ventana en el acto: si hay que tocar el lock ahora, lo pendiente
    se acepta en el mismo commit.

    Con `ventana_dias=0` se comporta como antes de D-113: todo es urgente y `grouped` es cero.
    """
    actuales = agrupar(tools)
    cuantas = sum(len(v) for v in actuales.values())

    if lock is None:
        return {
            "state": "no_baseline",
            "why": ESTADOS["no_baseline"],
            "tools": cuantas,
            "servers": len(actuales),
            "events": [],
            "alerts": 0,
            "action": (f"Write {RUTA_DEL_LOCK.as_posix()} to approve these {cuantas} tool "
                       f"definitions as the baseline, then commit it. From then on, any "
                       f"change to a definition shows up as a diff in this repository."),
        }

    hoy = hoy or date.today()
    pendientes = pendientes or {}

    aprobadas = aprobadas_del_lock(lock)
    eventos: list[dict] = []
    for servidor in sorted(set(aprobadas) | set(actuales)):
        for evento in comparar(aprobadas.get(servidor, []), actuales.get(servidor, [])):
            dato = evento.a_dict()
            # `alerta` y `motivo` los decide la sesión, no la biblioteca: ver
            # ALERTAS_DE_SESION y MOTIVOS_DE_SESION.
            dato["alerta"] = evento.kind in ALERTAS_DE_SESION
            if evento.kind in MOTIVOS_DE_SESION:
                dato["motivo"] = MOTIVOS_DE_SESION[evento.kind]
            eventos.append({"server": servidor, **dato, "urgent": False})

    alertas = [e for e in eventos if e["alerta"]]

    # Qué cierra la ventana: una clase que no se agrupa, o un plazo que se venció. Cualquiera de
    # las dos la cierra para TODO: si hay que tocar el lock igual, lo pendiente va en el mismo
    # commit y no en uno aparte.
    cierran = [e for e in alertas if e["kind"] in CLASES_QUE_NO_SE_AGRUPAN]
    esperas = {clave_de_alerta(e): pendientes.get(clave_de_alerta(e), hoy.isoformat())
               for e in alertas if e["kind"] not in CLASES_QUE_NO_SE_AGRUPAN}
    vencidas = [k for k, desde in esperas.items()
                if _dias_pendiente(desde, hoy) >= max(ventana_dias, 0)]
    ventana_cerrada = bool(cierran or vencidas) or ventana_dias <= 0
    for e in alertas:
        e["urgent"] = ventana_cerrada or e["kind"] in CLASES_QUE_NO_SE_AGRUPAN

    urgentes = [e for e in alertas if e["urgent"]]
    agrupadas = [e for e in alertas if not e["urgent"]]
    estado = "alerts" if urgentes else ("grouped" if agrupadas else "ok")

    cierra = None
    if agrupadas:
        mas_vieja = min(esperas[clave_de_alerta(e)] for e in agrupadas)
        try:
            cierra = (date.fromisoformat(mas_vieja) + timedelta(days=ventana_dias)).isoformat()
        except ValueError:
            cierra = (hoy + timedelta(days=ventana_dias)).isoformat()

    if urgentes:
        accion = (f"Review the {len(urgentes)} alert(s) that need attention now"
                  + (f" (and the {len(agrupadas)} grouped one(s), which this same lock update "
                     f"accepts)" if agrupadas else "")
                  + f". If the change is legitimate, update {RUTA_DEL_LOCK.as_posix()} in the "
                    f"same commit that accepts it.")
    elif agrupadas:
        accion = (f"{len(agrupadas)} tool definition(s) are not in the lock yet. Nothing is "
                  f"urgent: they are grouped until {cierra}, and one lock update accepts them "
                  f"all. Any effective change, invisible character or withdrawn tool brings "
                  f"this forward immediately.")
    else:
        accion = ""

    return {
        "state": estado,
        "why": ESTADOS[estado],
        "tools": cuantas,
        "servers": len(actuales),
        "events": eventos,
        "alerts": len(alertas),
        "urgent": len(urgentes),
        "grouped": len(agrupadas),
        "window_days": max(ventana_dias, 0),
        "window_closes": cierra,
        "by_server": agrupar_por_servidor(eventos),
        "action": accion,
    }


def resumen(auditoria: dict) -> dict:
    """Lo que viaja en `meta.session_audit` de **toda** respuesta (capa 2 del criterio §3.3).

    Chico a propósito: el estado, el conteo y dónde está el detalle. La capa 2 existe para
    que no haya forma de usar `secreview` en una sesión y no ver el estado del pinning, no
    para repetir la auditoría entera en cada respuesta.
    """
    return {"state": auditoria["state"], "alerts": auditoria["alerts"],
            "urgent": auditoria.get("urgent", auditoria["alerts"]),
            "grouped": auditoria.get("grouped", 0),
            "window_closes": auditoria.get("window_closes"),
            "tools": auditoria["tools"],
            "detail": "call audit_session_tools for the per-tool events"}


def pendiente() -> dict:
    """`meta.session_audit` cuando el agente todavía no llamó a `audit_session_tools`."""
    return {"state": "pending", "alerts": 0, "urgent": 0, "grouped": 0, "tools": 0,
            "detail": ("call audit_session_tools with the tool definitions of every MCP server "
                       "in this session; secreview cannot see them on its own")}


def digest_de(tool: dict) -> str:
    """El digest de una tool como la ve el agente. Para tests y para explicar un evento."""
    return digest_de_definicion(definicion_del_agente(tool))
