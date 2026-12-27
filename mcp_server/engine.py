"""Tier de reglas: la primera respuesta de `review_diff`, en menos de 200 ms.

Qué hace, en orden:

1. Saca del diff los archivos que vale la pena escanear (descarta borrados, binarios y
   extensiones que las reglas no cubren).
2. Corre Semgrep **solo sobre esos archivos**, con el motor rápido (D-010).
3. Pasa los hallazgos por el pipeline de la fase 4 con el modelo apagado: eso da el filtrado
   al alcance del cambio, la deduplicación, el id semántico estable y `.secreview-ignore`,
   todo sin escribir lógica nueva (D-011).
4. Los traduce al contrato del paso 1.

Lo que este tier **no** puede decir: que algo sea explotable. Semgrep solo acierta 4 de cada
10 y marca la mitad de las versiones ya corregidas, así que todo sale como `uncertain` y el
semáforo nunca llega a rojo acá; el rojo lo habilita el triaje (D-012). Y nunca llega a verde,
porque los tiers profundos quedan pendientes.
"""

from __future__ import annotations

import secrets
import time
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from agent.diff import FileDiff, parse_unified_diff
from agent.run import ReviewConfig as AgentConfig
from agent.run import review as agent_review
from agent.specialists import load_specialists
from codeindex.sarif import SarifLocation, parse_sarif
from mcp_server import TOOL_VERSION
from mcp_server.avisos import aviso_de, explicacion
from mcp_server.contract import (
    MAX_EXPLANATION,
    MAX_TITLE,
    VERDICT_FROM_ENGINE,
    ChainStep,
    Depth,
    Pending,
    ReviewFinding,
    ReviewMeta,
    ReviewRequest,
    ReviewResponse,
    Scope,
    SuggestedFix,
    TierReport,
    gate_for,
)
from mcp_server.fixes import suggest
from mcp_server.providers import ProviderConfig, ProviderError, build_client, from_env
from scoring.cwe import normalize_cwe, same_family
from triage.models import Origin, TriagedFinding
from triage.models import TriageDecision
from triage.pipeline import TriageConfig, findings_to_origins, origins_key, run_triage
from triage.atribucion import mover_a_la_composicion
from triage.semgrep import (ArchivoIlegible, CorteDeFlujo, RULES_DIR, ReglaIlegible, SemgrepError,
                            archivos_ilegibles, reglas_ilegibles,
                            rules_hash, run_semgrep, sarif_to_origins)
from triage.suppress import line_text

# Extensiones que cubren las reglas de triage/semgrep_rules/. Las claves son los `languages:`
# que declaran las reglas; hay un test que verifica que no quede ninguno sin extensiones, para
# que agregar un lenguaje a las reglas y olvidarse de acá no lo saltee en silencio.
RULE_LANGUAGES: dict[str, tuple[str, ...]] = {
    "python": (".py", ".pyi"),
    "js": (".js", ".jsx", ".mjs", ".cjs"),
    "ts": (".ts", ".tsx"),
    "java": (".java",),
    "c": (".c", ".h"),
    "cpp": (".cpp", ".cc", ".cxx", ".hpp", ".hh"),
    "php": (".php", ".phtml"),
    "generic": (".html", ".htm"),  # las reglas de HTML miran atributos del marcado
}
SUPPORTED_EXTS = frozenset(e for exts in RULE_LANGUAGES.values() for e in exts)

# Conjuntos de reglas que el tier puede correr. `classic` son las de la fase 4 (patrones
# clásicos: SQL, shell, rutas, deserialización, XSS). `llm` son las de llm_audit (salida del
# modelo hacia un sumidero, tools destructivas, secretos, carga de modelos). Se corre un Semgrep
# por directorio, igual que llm_audit. Cuál conviene por default lo decidió el benchmark del
# paso 5: ver D-021.
LLM_RULES_DIR = Path(__file__).resolve().parent.parent / "llm_audit" / "rules"
# Reglas escritas pero todavía no medidas. `all` NO las incluye a propósito: `all` es lo que
# corre por default y lo que midieron todas las corridas registradas, así que meter ahí una
# regla sin corpus cambiaría números ya publicados por algo que nadie midió. Se prenden a mano
# con `--rule-set experimental`, y se mudan a RULES_DIR recién cuando pasan un holdout.
EXPERIMENTAL_RULES_DIR = Path(__file__).resolve().parent.parent / "triage" / "semgrep_rules_experimental"
RULE_SETS: dict[str, tuple[Path, ...]] = {
    "classic": (RULES_DIR,),
    "llm": (LLM_RULES_DIR,),
    "all": (RULES_DIR, LLM_RULES_DIR),
    "experimental": (RULES_DIR, LLM_RULES_DIR, EXPERIMENTAL_RULES_DIR),
}

_SEVERITIES = ("low", "medium", "high")
_CHAIN_EXPR_CHARS = 160


@dataclass
class RulesConfig:
    scope: Scope = "functions"
    semgrep_timeout: float = 20.0
    fast: bool = True           # motor rápido de Semgrep (D-010)
    rules: tuple[Path, ...] = RULE_SETS["all"]
    # Verificar cada parche sugerido volviendo a correr la regla que disparó el hallazgo. Cuesta
    # una corrida de Semgrep por parche, y solo se paga cuando hay plantilla (D-029).
    # Seguimiento del dato entre funciones para CWE-22, con CodeQL. APAGADO por default hasta
    # pasar el holdout de corpus/ruta2 (criterio en corpus/ruta2/criterio.md). Prendido cuesta
    # 53 s por repo en frío para construir la base, y corre DESPUÉS del triaje.
    pase_profundo: bool = False
    verify_fixes: bool = True
    ignore_file: Path | None = None
    max_findings: int = 50      # tope de la respuesta; el resto se cuenta en `notes`
    # Los hallazgos de archivos de test van al FINAL, así el tope se gasta en código de producto.
    # Prendido por default por decisión del usuario (D-061): sobre la prueba de campo saca el 51 %
    # del ruido, y no puede mover ningún número publicado porque de los 957 archivos de los corpus
    # ninguno es de test. Degrada, no excluye.
    degradar_tests: bool = True
    # Excluir en vez de degradar es una opción del cliente y NO el default: un hallazgo degradado
    # que resulte real sigue estando y alguien lo encuentra; uno excluido se perdió y nadie se
    # entera.
    excluir_tests: bool = False
    # Reubicar los hallazgos de ruta en la línea donde se arma la ruta en vez de donde se usa.
    # Se puede apagar para medir el efecto por separado, que es cómo se midió (D-033).
    atribuir_composicion: bool = True
    # El modo MCP del pase de rastreo, APAGADO por default. No es la corrección de un bug: es
    # una afirmación sobre el modelo de amenazas del repo que se mira —los parámetros de las
    # tools de un servidor MCP vienen de un cliente que no se controla—, y por eso lo decide
    # quien audita. Su veredicto está pendiente del corpus MCP (`COORDINACION.md`).
    # Hubo un `modo_libreria` (la API pública del paquete como frontera): medido y RECHAZADO,
    # ver D-049 y `results/rastreo/modo_libreria_57.md`. No volver a agregarlo sin leer eso.
    modo_mcp: bool = False


@dataclass
class TierOutcome:
    """Lo que produjo un tier, listo para armar la respuesta."""

    report: TierReport
    findings: list[ReviewFinding] = field(default_factory=list)
    discarded: list[ReviewFinding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    # Los candidatos crudos y sus caminos: el tier de abajo los reusa en vez de volver a
    # correr Semgrep sobre los mismos archivos.
    origins: list[Origin] = field(default_factory=list)
    chains: dict = field(default_factory=dict)
    extra: dict[str, str] = field(default_factory=dict)   # modelo y digest, para `meta`
    # Archivos del cambio que Semgrep no pudo parsear. Van al gate: cero hallazgos sobre un
    # archivo ilegible no es un archivo limpio (D-035).
    ilegibles: list[ArchivoIlegible] = field(default_factory=list)
    # regla ilegible no es una regla que no encontró nada: el motor rápido descarta regla por
    # regla y sigue declarando éxito (D-022).
    reglas_caidas: list[ReglaIlegible] = field(default_factory=list)
    # Cortes por tiempo del análisis de flujo de Semgrep: cuántos avisó y cuáles siguieron ahí
    # después de repetir el archivo solo. Los segundos van a `notes`: ahí puede faltar algo.
    cortes_detectados: int = 0
    cortes_sin_resolver: list[CorteDeFlujo] = field(default_factory=list)
    # Veredictos ya calculados, por `origins_key`: el tier del agente reusa los grupos que no
    # cambiaron en vez de volver a preguntarle al modelo lo mismo.
    verdicts: dict[str, TriageDecision] = field(default_factory=dict)


# --- Qué escanear ------------------------------------------------------------------------


def changed_targets(diff: list[FileDiff]) -> tuple[list[str], list[str]]:
    """(archivos a escanear, notas de lo que quedó afuera y por qué).

    Nada se descarta en silencio, igual que en la fase 4: lo que no se revisa se dice.
    """
    targets: list[str] = []
    deleted = binary = 0
    sin_reglas: dict[str, int] = {}
    for fd in diff:
        if fd.deleted:
            deleted += 1
            continue
        if fd.binary:
            binary += 1
            continue
        ext = Path(fd.path).suffix.lower()
        if ext not in SUPPORTED_EXTS:
            sin_reglas[ext or "(sin extensión)"] = sin_reglas.get(ext or "(sin extensión)", 0) + 1
            continue
        targets.append(fd.path)

    notes: list[str] = []
    if deleted:
        notes.append(f"{deleted} archivo(s) borrado(s) por el diff: no se revisan")
    if binary:
        notes.append(f"{binary} archivo(s) binario(s): no se revisan")
    if sin_reglas:
        detalle = ", ".join(f"{n}× {ext}" for ext, n in sorted(sin_reglas.items()))
        notes.append(f"sin reglas para estas extensiones, quedaron sin revisar: {detalle}")
    return sorted(set(targets)), notes


# --- Traducción al contrato --------------------------------------------------------------


def _severity(value: str) -> str:
    """El contrato solo admite low|medium|high. Un valor raro no tira la respuesta: queda en
    medium y se nota en el campo, nunca se inventa `high` ni se descarta el finding."""
    return value if value in _SEVERITIES else "medium"


def _title(reasoning: str) -> str:
    """El mensaje de la regla, sin el prefijo del analizador ni el camino."""
    body = reasoning.split(": ", 1)[1] if ": " in reasoning else reasoning
    body = body.split(" Camino: ")[0].strip().rstrip(".")
    return (body[: MAX_TITLE - 1] + "…") if len(body) > MAX_TITLE else (body or "Patrón sospechoso")


def _explanation(tf: TriagedFinding, title: str) -> str:
    """Por qué es peligroso, más lo que los analizadores agreguen al `title`. Ver `avisos.py`."""
    return explicacion(tf.cwe, [o.reasoning for o in tf.origins], title, tope=MAX_EXPLANATION)


@lru_cache(maxsize=1)
def _guidance_by_cwe() -> dict[str, str]:
    """CWE → qué sanitizador corresponde, tomado de los especialistas de la fase 3.

    No se escribe una tabla nueva: ese texto ya existe, está curado y es el que usa el agente.
    Es la única fuente de `fix.guidance` hasta que el paso 7 agregue las plantillas de parche.
    """
    out: dict[str, str] = {}
    # Catálogo completo: un especialista apagado sigue sabiendo cuál es el sanitizador de su
    # CWE, y sin él esos CWE perderían el texto de `fix.guidance`.
    for spec in load_specialists(incluir_apagados=True):
        for sink in spec.sinks:
            if not sink.sanitizers:
                continue
            cwe = normalize_cwe(sink.cwe) or sink.cwe
            out.setdefault(cwe, " ".join(sink.sanitizers.split()))
    return out


def _guidance_for(cwe: str) -> str:
    """Qué sanitizador corresponde a este sumidero: una línea, y después el detalle curado.

    La línea corta sale del catálogo de `avisos.py` y cubre todos los CWE que las reglas pueden
    emitir; el texto largo sale de los sumideros de los especialistas y existe sólo para algunos.
    Antes, un CWE sin especialista salía con "revisalo a mano": 149 de 748 hallazgos medidos,
    todos CWE-918 (`results/mcp/criterio_avisos.md`).
    """
    tabla = _guidance_by_cwe()
    largo = tabla.get(cwe) or next((g for c, g in tabla.items() if same_family(c, cwe)), "")
    aviso = aviso_de(cwe)
    corto = aviso.fix if aviso else ""
    if corto and largo:
        return f"{corto} In detail: {largo}"
    return corto or largo or (f"No curated guidance for {cwe}: there is no template and no "
                              "specialist for this sink class, so judge it by hand.")


def _fix_for(cwe: str, *, repo: Path, rel: str, line: int, rules: tuple[Path, ...],
             rule_id: str | None, verify: bool, timeout: float) -> SuggestedFix:
    """El `fix` del contrato: plantilla verificada si hay, indicación curada si no (D-029)."""
    return suggest(cwe, repo=repo, rel=rel, line=line, guidance=_guidance_for(cwe), rules=rules,
                   rule_id=rule_id, verify=verify, timeout=timeout)


def _rel(path: str) -> str:
    while path.startswith("./"):
        path = path[2:]
    return path


def _chains_by_location(sarif: dict) -> dict[tuple[str, int], list[SarifLocation]]:
    """Primer camino de datos que reporta el SARIF para cada (archivo, línea).

    Medido: el SARIF de Semgrep **no trae caminos**, ni con `--dataflow-traces` (que solo
    afecta su salida JSON) ni con las reglas en `mode: taint`. Los dos motores coinciden en
    cero `codeFlows`. Así que en el tier de reglas la cadena sale vacía y no se inventa.

    Esto igual no es código muerto: `sarif_to_origins` acepta SARIF de otras herramientas
    (`triage --semgrep-sarif`), y el de CodeQL sí trae caminos. Y los tiers de abajo
    (triaje y agente) llenan la cadena con la que reconstruye el agente. Hay un test con un
    SARIF sintético que verifica el armado.
    """
    out: dict[tuple[str, int], list[SarifLocation]] = {}
    for run in parse_sarif(sarif):
        for res in run.results:
            if not res.locations or not res.code_flows:
                continue
            out.setdefault((_rel(res.locations[0].file), res.locations[0].start_line), res.code_flows[0])
    return out


def _chain_steps(repo: Path, locs: list[SarifLocation]) -> list[ChainStep]:
    """El camino con la expresión real de cada línea, leída del archivo. Si Semgrep no dio
    camino, la cadena va vacía: no se inventa una."""
    pasos: list[ChainStep] = []
    for i, loc in enumerate(locs):
        rel = _rel(loc.file)
        expr = line_text(repo, rel, loc.start_line).strip()[:_CHAIN_EXPR_CHARS]
        rol = "sink" if i == len(locs) - 1 else ("source" if i == 0 else "hop")
        pasos.append(ChainStep(file=rel, line=loc.start_line, expr=expr, role=rol))
    return pasos


def _verdict_of(tf: TriagedFinding) -> str:
    """El veredicto del contrato. Si el modelo opinó, se traduce el suyo; si no opinó, nadie
    puede decir "explotable", así que queda `uncertain` aunque el estado sea `mostrado`
    (eso en el tier de reglas es el modo sin modelo). Ver D-012."""
    if tf.triage is not None:
        return VERDICT_FROM_ENGINE[tf.triage.verdict]
    return "not_exploitable" if tf.status in ("suprimido", "descartado") else "uncertain"


def _motive_of(tf: TriagedFinding) -> str:
    """El motivo del motor, menos el que solo nombra un flag interno del CLI."""
    return "" if tf.motive.startswith("sin triaje") else tf.motive


def _to_review_finding(tf: TriagedFinding, *, repo: Path, chains: dict, verdict: str,
                       tier: Depth = "rules", motive: str = "",
                       config: RulesConfig | None = None) -> ReviewFinding:
    config = config or RulesConfig()
    rep = max(tf.origins, key=lambda o: o.confidence)
    return ReviewFinding(
        id=tf.id, severity=_severity(tf.severity), cwe=tf.cwe, cwe_family=tf.family,
        file=tf.file, line=tf.line, function=tf.function,
        title=(titulo := _title(rep.reasoning)), explanation=_explanation(tf, titulo),
        chain=_chain_steps(repo, chains.get((tf.file, tf.line), [])),
        fix=_fix_for(tf.cwe, repo=repo, rel=tf.file, line=tf.line, rules=config.rules,
                     rule_id=rep.rule_id, verify=config.verify_fixes,
                     timeout=config.semgrep_timeout),
        confidence=round(min(max(tf.confidence, 0.0), 1.0), 3),
        verdict=verdict, found_by=tf.analyzers, tier=tier,
        rule_id=rep.rule_id, motive=motive,
    )


def _tier_of(tf: TriagedFinding) -> Depth:
    """De qué tier salió la evidencia más profunda de este finding.

    Si el agente lo reportó, es suyo aunque Semgrep también lo haya visto: el agente verificó la
    cadena contra el código. Si no, y el modelo lo triajeó, es del triaje. Si no, es de reglas.
    """
    if any(o.analyzer == "agent" for o in tf.origins):
        return "agent"
    return "triage" if tf.triage is not None else "rules"


def _split_run(run, *, repo: Path, chains: dict, scope: str,
               config: RulesConfig | None = None) -> tuple[list, list, list]:
    """Un `TriageRun` partido en lo que se muestra y lo que no, con una nota por cada cosa que
    no se muestra. Es el único lugar donde se traduce el estado del motor al contrato, así los
    tiers no pueden divergir."""
    findings: list[ReviewFinding] = []
    discarded: list[ReviewFinding] = []
    fuera = 0
    for tf in run.findings:
        if tf.status == "fuera_del_pr":
            fuera += 1
            continue
        f = _to_review_finding(tf, repo=repo, chains=chains, verdict=_verdict_of(tf),
                               tier=_tier_of(tf), motive=_motive_of(tf), config=config)
        (discarded if tf.status in ("suprimido", "descartado") else findings).append(f)
    notas: list[str] = []
    if fuera:
        notas.append(f"{fuera} hallazgo(s) quedaron fuera del alcance del cambio (--scope {scope})")
    # De dónde salió cada supresión. El motor lo cuenta en `meta`: acá no se adivina mirando
    # textos. Nada se silencia sin que la respuesta lo diga (`results/mcp/criterio_silenciar.md`).
    por_archivo = run.meta.get("suprimidos_por_archivo", 0)
    por_marca = run.meta.get("suprimidos_por_marca", 0)
    suprimidos = sum(1 for tf in run.findings if tf.status == "suprimido")
    if por_archivo:
        notas.append(f"{por_archivo} hallazgo(s) suprimido(s) por .secreview-ignore")
    if por_marca:
        notas.append(f"{por_marca} hallazgo(s) silenciado(s) por una marca `secreview: ignore` en "
                     "el código; pedí include_discarded para verlos con el motivo que escribió "
                     "quien los silenció")
    if not por_archivo and not por_marca and suprimidos:
        notas.append(f"{suprimidos} hallazgo(s) suprimido(s)")
    for aviso in run.meta.get("marcas_sin_efecto", []):
        notas.append(f"marca sin efecto en {aviso}")
    descartados = sum(1 for tf in run.findings if tf.status == "descartado")
    if descartados:
        notas.append(f"{descartados} hallazgo(s) descartado(s) por el triaje; pedí "
                     "include_discarded para verlos con su justificación")
    return findings, discarded, notas


def _usos_por_linea(origins) -> dict[tuple[str, int], int]:
    """De la línea que se REPORTA —donde se arma la ruta— a la línea donde la ruta se USA.

    Es lo que el pase de rastreo necesita para preguntarle a CodeQL por donde CodeQL tiene el
    sumidero, sin mover la línea que ve el usuario.

    Si dos hallazgos caen en la misma línea reportada con usos distintos, la atribución es
    ambigua y la entrada se saca: sin línea de uso el pase contesta `sin_sumidero` con
    `completo=False`, que es el lado seguro. Elegir una de las dos sería adivinar.
    """
    usos: dict[tuple[str, int], int] = {}
    ambiguas: set[tuple[str, int]] = set()
    for o in origins:
        if getattr(o, "linea_de_uso", None) is None:
            continue
        clave = (o.file, o.line)
        if usos.setdefault(clave, o.linea_de_uso) != o.linea_de_uso:
            ambiguas.add(clave)
    return {k: v for k, v in usos.items() if k not in ambiguas}


def _rastrear(repo: Path, findings: list[ReviewFinding], config: RulesConfig,
              usos: dict[tuple[str, int], int] | None = None):
    """El pase de rastreo, detrás de `pase_profundo`. Devuelve (se muestran, se suprimen, notas).

    `usos` dice, para los hallazgos que la atribución movió, dónde se USA la ruta. Las reglas
    marcan la composición y CodeQL pone el sumidero en el uso; sin esto el pase le pregunta a
    CodeQL por una línea donde no tiene nada. No cambia la línea que se reporta.

    Corre acá y no antes del triaje a propósito: así una sola corrida de un conjunto congelado da
    los dos brazos de la comparación —prendido es apagado menos lo suprimido—, perfectamente
    pareados y con los mismos veredictos del modelo. Ver `corpus/ruta2/criterio.md`.

    Necesita CodeQL, y este tier corre con tree-sitter por default (D-002). Si no hay base, el
    pase lo dice y no suprime nada.
    """
    from codeindex import open_index
    from rastreo.cwe22 import aplicar, rastrear_repo

    try:
        index = open_index(repo, backend="codeql")
    except Exception as exc:  # noqa: BLE001 - cualquier falla del índice es "no se pudo rastrear"
        nota = (f"el pase de rastreo no pudo abrir el índice de CodeQL ({str(exc)[:120]}): "
                "ningún hallazgo de ruta se suprimió y todos quedan con rastreo_completo=false")
        from scoring.cwe import same_family
        for f in findings:
            # `cwe_family` es el NOMBRE de la familia ("path_traversal"), no un CWE: compararlo
            # con "CWE-22" no matchea nunca y el campo quedaría en None justo cuando hay que
            # declarar que no se pudo rastrear. Lo encontró un test.
            if same_family(f.cwe, "CWE-22"):
                f.rastreo_completo, f.rastreo_motivo = False, "no se pudo construir el índice de CodeQL"
        return findings, [], [nota]

    mapa, fallaron, notas, topes = rastrear_repo(
        index, modo_mcp=config.modo_mcp)
    muestran, suprimen = aplicar(findings, mapa, fallaron=fallaron, usos=usos, topes=topes)
    if topes:
        notas.append(f"{len(topes)} tool(s) de MCP tienen más parámetros de los que el modelo "
                     "cubre; sus hallazgos quedan con rastreo_completo=false")
    if suprimen:
        notas.append(f"{len(suprimen)} hallazgo(s) de ruta se suprimieron porque el dato llega de "
                     "una entrada externa pero una validación válida corta el flujo; pedí "
                     "include_discarded para verlos con su rastreo")
    return muestran, suprimen, notas


def _marcar_tests(findings: list[ReviewFinding], config: RulesConfig
                  ) -> tuple[list[ReviewFinding], list[str]]:
    """Marca los hallazgos de archivos de test y los manda al final. Opcionalmente los saca.

    El orden importa por el tope: `_cap` se queda con los primeros, así que con los tests al final
    el cupo se gasta en código de producto. Sobre la prueba de campo eso cambia mucho —
    `pal-mcp-server` pasa de 228 avisos a 30— y no puede mover ningún número publicado, porque
    ninguno de los 957 archivos de los corpus es de test (D-061).

    El reparto es **estable**: dentro de producto y dentro de test, el orden original no cambia.
    """
    from triage.es_test import es_archivo_de_test

    if not config.degradar_tests:
        return findings, []
    producto, de_test = [], []
    for f in findings:
        if es_archivo_de_test(f.file):
            de_test.append(f.model_copy(update={"en_test": True}))
        else:
            producto.append(f)
    if not de_test:
        return producto, []
    if config.excluir_tests:
        return producto, [f"{len(de_test)} hallazgo(s) en archivos de test, excluidos por "
                          f"configuración del cliente"]
    return producto + de_test, [
        f"{len(de_test)} de {len(findings)} hallazgo(s) están en archivos de test y van al final, "
        f"marcados con `en_test`. No se excluyen: si alguno resulta real, sigue estando"]


def _cap(findings: list[ReviewFinding], tope: int) -> tuple[list[ReviewFinding], list[str]]:
    """Corta en `tope`. Se queda con los PRIMEROS, que es por lo que el orden de arriba importa.

    La nota dice "los primeros" y no "los de mayor prioridad", que es lo que decía antes y era
    falso: no hay ningún orden por severidad en el motor. Prometer una prioridad que no existe es
    peor que no prometer nada, y queda anotado como pendiente en vez de disimulado.
    """
    if len(findings) <= tope:
        return findings, []
    return findings[:tope], [f"se devuelven los primeros {tope} de {len(findings)} "
                             f"(producto antes que tests; dentro de cada grupo, sin ordenar)"]


# --- El tier -----------------------------------------------------------------------------


def _ms(t0: float) -> float:
    return round((time.monotonic() - t0) * 1000, 1)


# Cuántas veces se repite, solo, un archivo cuyo análisis de flujo Semgrep cortó por tiempo.
REINTENTOS_POR_CORTE = 2


def _uri(resultado: dict) -> str:
    try:
        return _rel(resultado["locations"][0]["physicalLocation"]["artifactLocation"]["uri"])
    except (KeyError, IndexError, TypeError):
        return ""


def _orden_de_semgrep(resultado: dict) -> tuple:
    """La clave con la que Semgrep ordena sus resultados cuando nada lo apura: archivo, inicio,
    fin y nombre de regla. Medido: de 139 listas de dev y de la prueba de campo (1.004 resultados),
    las 139 venían así. Ver `results/estabilidad/criterio_v2.md`."""
    try:
        region = resultado["locations"][0]["physicalLocation"].get("region") or {}
    except (KeyError, IndexError, TypeError):
        region = {}
    return (_uri(resultado), region.get("startLine", 0), region.get("startColumn", 0),
            region.get("endLine", 0), region.get("endColumn", 0), str(resultado.get("ruleId", "")),
            str((resultado.get("message") or {}).get("text", "")))


def _ordenar_como_semgrep(sarif: dict) -> dict:
    """Deja los resultados en el orden habitual de Semgrep, sea cual sea el orden en que llegaron.

    Los desempates del motor son «el primero que llegó» (`triage/dedupe.py::representative`,
    `_to_review_finding`), y se quedan así: lo que se fija acá es quién llega primero. En un repo
    grande Semgrep no siempre entrega en su orden, y los archivos que se repiten solos entran al
    final; sin esto, dos corridas del mismo código podían nombrar distinto al mismo hallazgo.
    Cuando Semgrep ya entregó en orden —todo dev— esto no mueve nada.
    """
    for run in sarif.get("runs") or []:
        run["results"] = sorted(run.get("results") or [], key=_orden_de_semgrep)
    return sarif


def _repetir_cortados(repo: Path, rules_dir: Path, sarif: dict, cortes: list[CorteDeFlujo],
                      config: RulesConfig) -> tuple[dict, list[CorteDeFlujo]]:
    """Vuelve a analizar, solos y de a uno, los archivos donde Semgrep cortó el análisis de flujo.

    El corte es por tiempo de reloj y aparece cuando muchos archivos se analizan en paralelo: el
    mismo archivo, solo, termina. Así que para cada archivo afectado se descartan sus resultados
    de la corrida grande —que pueden estar incompletos— y se ponen en su lugar los de una corrida
    propia. Devuelve el SARIF con esos reemplazos y los cortes que **siguieron ahí** después de
    `REINTENTOS_POR_CORTE` intentos.

    Lo que queda sin resolver no se calla: `run_rules_tier` lo pone en las notas. Es D-035 otra
    vez: lo que no se pudo mirar entero no se hace pasar por limpio.
    """
    pendientes = [c for c in cortes if not c.file]
    afectados = sorted({_rel(c.file) for c in cortes if c.file})
    runs = sarif.get("runs") or []
    if not afectados or not runs:
        return sarif, pendientes + [c for c in cortes if c.file and not runs]
    nuevos_resultados: list[dict] = []
    reemplazados: set[str] = set()
    for archivo in afectados:
        ultimo, quedan = None, [c for c in cortes if c.file and _rel(c.file) == archivo]
        for _ in range(REINTENTOS_POR_CORTE):
            nuevos: list[CorteDeFlujo] = []
            try:
                ultimo = run_semgrep(repo, rules=rules_dir, timeout=config.semgrep_timeout,
                                     paths=[archivo], fast=True, cortes=nuevos)
            except SemgrepError:
                continue
            quedan = nuevos
            if not nuevos:
                break
        if ultimo is not None:
            reemplazados.add(archivo)
            nuevos_resultados += [r for run in ultimo.get("runs") or [] for r in run.get("results") or []
                                  if _uri(r) == archivo]
        pendientes += quedan
    for run in runs:
        run["results"] = [r for r in run.get("results") or [] if _uri(r) not in reemplazados]
    # Mismas reglas, mismo conjunto: los resultados repetidos se leen con los metadatos del SARIF
    # grande, que busca cada regla por su id.
    runs[0]["results"] = [*runs[0]["results"], *nuevos_resultados]
    return sarif, pendientes


def _semgrep_one_set(repo: Path, rules_dir: Path, targets: list[str],
                     config: RulesConfig) -> tuple[dict | None, str, int, list[CorteDeFlujo]]:
    """Semgrep sobre UN conjunto de reglas, con caída al motor legacy si el rápido no puede.

    Devuelve `(sarif, nota, cortes_detectados, cortes_sin_resolver)`; `sarif` es `None` si el
    conjunto no corrió. El SARIF sale siempre **en el orden habitual de Semgrep**
    (`_ordenar_como_semgrep`), con los archivos donde Semgrep cortó el análisis de flujo ya
    repetidos solos (`_repetir_cortados`).

    El reintento con el legacy existe porque hay reglas que el motor rápido no sabe leer. El
    caso que lo motivó eran las **anclas de YAML** de `llm_audit/rules/` (`languages: *id001`,
    que emitía `yaml.safe_dump`): el parser en OCaml no las resuelve y rechazaba el config
    entero con código 7 y cero reglas. Eso **ya está arreglado** —las anclas se expandieron y
    los cuatro conjuntos cargan enteros en el motor rápido, con los mismos hallazgos—, así que
    hoy ningún conjunto del repo cae al legacy: el tier bajó de p50 1714 ms a 521 ms sobre 30
    casos de dev. Ver D-022.

    El reintento se queda igual, porque la próxima regla que el motor rápido no sepa leer no
    tiene por qué venir de este repo, y perder sus hallazgos en silencio sería mucho peor que
    pagar ~1 s más por conjunto. Para el caso que NO levanta excepción —el motor descarta regla
    por regla y declara éxito— está `reglas_ilegibles`, más abajo.

    Con el legacy los cortes no se pueden ver (no los avisa): ahí no hay ni detección ni
    repetición, y queda dicho.
    """
    def correr(fast: bool, cortes: list[CorteDeFlujo] | None = None) -> dict:
        return run_semgrep(repo, rules=rules_dir, timeout=config.semgrep_timeout,
                           paths=targets, fast=fast, cortes=cortes)

    try:
        if not config.fast:
            return _ordenar_como_semgrep(correr(False)), "", 0, []
        cortes: list[CorteDeFlujo] = []
        sarif = correr(True, cortes)
        pendientes: list[CorteDeFlujo] = []
        if cortes:
            sarif, pendientes = _repetir_cortados(repo, rules_dir, sarif, cortes, config)
        return _ordenar_como_semgrep(sarif), "", len(cortes), pendientes
    except SemgrepError as exc:
        if not config.fast:
            return None, f"{rules_dir.name}: {exc}", 0, []
        primera = exc
    try:
        return _ordenar_como_semgrep(correr(False)), (
            f"el motor rápido no pudo leer las reglas de {rules_dir.name} "
            f"({primera}); se usó el legacy, que es más lento"), 0, []
    except SemgrepError as exc:
        return None, f"{rules_dir.name}: {exc}", 0, []


def run_rules_tier(repo: Path, diff_text: str, config: RulesConfig | None = None) -> TierOutcome:
    """Semgrep acotado al diff, traducido al contrato. No levanta excepciones: una falla de
    Semgrep vuelve como `state="error"` con el motivo, para que la respuesta siga sirviendo."""
    config = config or RulesConfig()
    t0 = time.monotonic()
    repo = Path(repo).resolve()

    diff = parse_unified_diff(diff_text)
    if not diff:
        return TierOutcome(report=TierReport(state="skipped", ms=_ms(t0),
                                             note="el diff no declara ningún archivo"),
                           notes=["el diff no declara ningún archivo: no hay nada que revisar"])

    targets, notes = changed_targets(diff)
    faltantes = [t for t in targets if not (repo / t).is_file()]
    if faltantes:
        targets = [t for t in targets if t not in set(faltantes)]
        notes.append(f"{len(faltantes)} archivo(s) del diff no están en disco bajo {repo.name}: "
                     f"{', '.join(faltantes[:3])}{'…' if len(faltantes) > 3 else ''}")
    if not targets:
        return TierOutcome(report=TierReport(state="skipped", ms=_ms(t0),
                                             note="ningún archivo del diff es revisable"),
                           notes=notes or ["ningún archivo del diff es revisable"])

    origins: list[Origin] = []
    chains: dict = {}
    fallos: list[str] = []
    ilegibles: dict[str, ArchivoIlegible] = {}
    caidas: dict[str, ReglaIlegible] = {}
    cortes_detectados = 0
    cortes_sin_resolver: list[CorteDeFlujo] = []
    for rules_dir in config.rules:
        sarif, nota, n_cortes, pendientes = _semgrep_one_set(repo, rules_dir, targets, config)
        if sarif is None:
            fallos.append(nota)
            continue
        if nota:
            notes.append(nota)
        cortes_detectados += n_cortes
        cortes_sin_resolver += pendientes
        origins += sarif_to_origins(sarif)
        chains |= _chains_by_location(sarif)
        for il in archivos_ilegibles(sarif):
            ilegibles.setdefault(il.file, il)
        for rl in reglas_ilegibles(sarif):
            caidas.setdefault(rl.rule_id or rl.motivo, rl)
    if fallos and len(fallos) == len(config.rules):
        return TierOutcome(report=TierReport(state="error", ms=_ms(t0), note="; ".join(fallos)),
                           notes=[*notes, f"la revisión rápida no corrió ({'; '.join(fallos)}): esta "
                                          "respuesta no dice que el código esté bien, dice que no se "
                                          "pudo revisar"])
    # Que falle un conjunto de reglas no puede tirar los hallazgos de los otros.
    notes += [f"un conjunto de reglas no corrió y sus hallazgos faltan: {f}" for f in fallos]

    # Los hallazgos de ruta apuntan a donde se arma la ruta, no a donde se usa: ahí va la
    # guarda y ahí cae el arreglo de upstream en 14 de los 21 pares de dev (D-033).
    usos: dict[tuple[str, int], int] = {}
    if config.atribuir_composicion:
        origins, movidos = mover_a_la_composicion(origins, repo)
        if movidos:
            notes.append(f"{movidos} hallazgo(s) de ruta se reubicaron en la línea donde se "
                         "arma la ruta; la línea donde se usa queda dicha en el motivo")
        usos = _usos_por_linea(origins)

    run = run_triage(repo, origins,
                     TriageConfig(use_llm=False, pr_scope=config.scope, ignore_file=config.ignore_file),
                     diff=diff)

    if ilegibles:
        detalle = ", ".join(f"{i.file} ({i.motivo})" for i in list(ilegibles.values())[:3])
        notes.append(f"{len(ilegibles)} archivo(s) del cambio no se pudieron parsear y ninguna "
                     f"regla corrió sobre ellos: {detalle}"
                     f"{'…' if len(ilegibles) > 3 else ''}. Cero hallazgos ahí no quiere decir "
                     "que estén limpios, quiere decir que no se pudieron revisar")

    if cortes_sin_resolver:
        archivos = sorted({c.file or "un archivo que Semgrep no nombró" for c in cortes_sin_resolver})
        notes.append(f"en {len(archivos)} archivo(s) el análisis de flujo no terminó: Semgrep lo cortó "
                     f"por tiempo, también con el archivo solo ({', '.join(archivos[:3])}"
                     f"{'…' if len(archivos) > 3 else ''}). Ahí puede faltar algún hallazgo, y dos "
                     "corridas pueden no dar lo mismo")

    if caidas:
        detalle = ", ".join(f"{r.rule_id or '?'} ({r.motivo})" for r in list(caidas.values())[:3])
        notes.append(f"{len(caidas)} regla(s) no se pudieron leer y no corrieron sobre ningún "
                     f"archivo: {detalle}{'…' if len(caidas) > 3 else ''}. Lo que esas reglas "
                     "buscan no se revisó en este cambio")

    findings, discarded, notas = _split_run(run, repo=repo, chains=chains, scope=config.scope, config=config)

    if config.pase_profundo:
        findings, suprimidos, notas_rastreo = _rastrear(repo, findings, config, usos)
        discarded += suprimidos
        notas += notas_rastreo
    notes.append(f"revisión rápida sobre {len(targets)} archivo(s) del diff: "
                 f"{len(origins)} hallazgo(s) de regla, {run.metrics.after_dedupe} tras deduplicar")
    notes += notas
    findings, nota_tests = _marcar_tests(findings, config)
    findings, nota_tope = _cap(findings, config.max_findings)
    nota_tope = nota_tests + nota_tope
    return TierOutcome(report=TierReport(state="done", ms=_ms(t0)), findings=findings,
                       discarded=discarded, notes=notes + nota_tope, origins=origins, chains=chains,
                       ilegibles=list(ilegibles.values()), reglas_caidas=list(caidas.values()),
                       cortes_detectados=cortes_detectados, cortes_sin_resolver=cortes_sin_resolver)


def run_triage_tier(repo: Path, diff_text: str, tier0: TierOutcome, config: RulesConfig,
                    provider: ProviderConfig, *, client=None, deadline: float | None = None,
                    prompt: str = "triage_v2") -> TierOutcome:
    """Triaje de la fase 4 sobre los candidatos que ya juntó el tier de reglas.

    Acá el semáforo gana el derecho a ponerse rojo: el modelo decide, finding por finding, si
    es explotable. No se vuelve a correr Semgrep: se reusan `tier0.origins`.

    Si algo falla —no hay cliente, el proveedor se cae, el presupuesto se agota— la respuesta
    vuelve con los hallazgos del tier de reglas intactos y el motivo en el `note`. Nunca se
    devuelve menos de lo que ya se tenía.
    """
    t0 = time.monotonic()
    degradado = dict(findings=tier0.findings, discarded=tier0.discarded, origins=tier0.origins,
                     chains=tier0.chains)
    try:
        client = client or build_client(provider)
    except ProviderError as exc:
        return TierOutcome(report=TierReport(state="error", ms=_ms(t0), note=str(exc)), **degradado,
                           notes=[f"el triaje no corrió ({exc}): los hallazgos siguen sin confirmar"])
    try:
        run = run_triage(repo, tier0.origins,
                         TriageConfig(use_llm=True, model=provider.model, prompt=prompt,
                                      pr_scope=config.scope, ignore_file=config.ignore_file),
                         client=client, diff=parse_unified_diff(diff_text), deadline=deadline)
    except Exception as exc:  # noqa: BLE001 - un servidor MCP tiene que contestar siempre
        return TierOutcome(report=TierReport(state="error", ms=_ms(t0),
                                             note=f"{type(exc).__name__}: {exc}"), **degradado,
                           notes=[f"el triaje falló ({type(exc).__name__}: {exc}): los hallazgos "
                                  "siguen sin confirmar"])

    findings, discarded, notas = _split_run(run, repo=repo, chains=tier0.chains, scope=config.scope, config=config)
    m = run.metrics
    notes = [f"triaje sobre {m.after_dedupe} candidato(s) con {provider.label}: {m.explotable} "
             f"explotable(s), {m.incierto} incierto(s), {m.descartado} descartado(s)"]
    if m.invalid_llm_outputs:
        notes.append(f"{m.invalid_llm_outputs} respuesta(s) del modelo no validaron; esos "
                     "hallazgos quedaron inciertos, no descartados")
    if m.untriaged:
        notes.append(f"{m.untriaged} hallazgo(s) se quedaron sin triar por el presupuesto de "
                     "tiempo y salen como inciertos")
    notes += notas
    findings, nota_tests = _marcar_tests(findings, config)
    findings, nota_tope = _cap(findings, config.max_findings)
    nota_tope = nota_tests + nota_tope
    info = run.meta.get("model") or {}
    return TierOutcome(report=TierReport(state="done", ms=_ms(t0)), findings=findings,
                       discarded=discarded, notes=notes + nota_tope, origins=tier0.origins,
                       chains=tier0.chains,
                       verdicts={origins_key(f): f.triage for f in run.findings if f.triage},
                       extra={"model": str(info.get("name") or provider.model),
                              "model_digest": str(info.get("digest") or ""),
                              "prompt_sha256": str((run.meta.get("prompt") or {}).get("sha256") or "")})


# --- La respuesta completa ---------------------------------------------------------------

# Qué tier queda pendiente después de cada uno. El tier de reglas nunca cierra la revisión:
# aunque el pedido traiga depth="rules", los tiers profundos no corrieron, así que el
# semáforo no puede dar verde (D-012).
NEXT_TIER = {"rules": "triage", "triage": "agent"}
RESERVE_S = 0.5


def run_agent_tier(repo: Path, diff_text: str, tier0: TierOutcome, tier1: TierOutcome,
                   config: RulesConfig, provider: ProviderConfig, *, client=None,
                   max_llm_calls: int = 60, max_steps: int | None = None,
                   prompt: str = "triage_v2") -> TierOutcome:
    """El agente de la fase 3 sobre el mismo diff, y después un triaje sobre todo junto.

    Los findings del agente entran como **otro analizador** (`Origin(analyzer="agent")`), igual
    que en `triage run --findings agent=...`: la dedupe de la fase 4 los fusiona con los de
    Semgrep cuando caen en la misma línea y familia, y el triaje decide sobre el grupo completo.
    Por eso hay que triar de nuevo: un grupo que ganó el origen del agente es otra pregunta, con
    la cadena que el agente verificó contra el código metida en el prompt. Los grupos que **no**
    cambiaron reusan su veredicto (`known`), así no se paga dos veces lo mismo (D-026).

    Este es el tier que puede cerrar la revisión: cuando termina bien, no queda nada pendiente y
    el semáforo recién ahí puede dar verde.

    Qué aporta que los otros tiers no pueden: el agente sigue el dato **entre archivos** y cita
    el código de cada salto, con la política de confianza de la fase 3 castigando las citas que
    no coinciden. Qué cuesta: entre 60 y 214 s por diff con un modelo de 7B, medido sobre PRs
    reales. Por eso es opt-in (`depth="agent"`) y siempre en background.

    Nunca levanta: si el agente explota o se queda sin presupuesto, vuelve lo que ya había.
    """
    t0 = time.monotonic()
    previo = tier1 if tier1.report.state == "done" else tier0
    degradado = dict(findings=previo.findings, discarded=previo.discarded, origins=tier0.origins,
                     chains=tier0.chains, verdicts=previo.verdicts, extra=previo.extra)
    try:
        client = client or build_client(provider)
    except ProviderError as exc:
        return TierOutcome(report=TierReport(state="error", ms=_ms(t0), note=str(exc)), **degradado,
                           notes=[f"el agente no corrió ({exc}): vale lo del triaje"])
    try:
        resultado = agent_review(repo, diff_text,
                                 AgentConfig(model=provider.model, backend="treesitter",
                                             max_llm_calls=max_llm_calls, max_steps=max_steps),
                                 client=client)
    except Exception as exc:  # noqa: BLE001 - un servidor MCP tiene que contestar siempre
        return TierOutcome(report=TierReport(state="error", ms=_ms(t0),
                                             note=f"{type(exc).__name__}: {exc}"), **degradado,
                           notes=[f"el agente falló ({type(exc).__name__}: {exc}): vale lo del triaje"])

    del_agente = findings_to_origins(resultado.findings, "agent")
    st = resultado.stats
    notes = [f"el agente aportó {len(del_agente)} hallazgo(s) en {st.get('seconds', 0)} s "
             f"({st.get('llm_calls', 0)} llamadas al modelo, {st.get('tool_calls', 0)} al índice)"]
    if st.get("cost_limit_reached"):
        notes.append("el agente alcanzó su límite de llamadas al modelo: puede faltar algo, y lo "
                     "que investigaba quedó como hallazgo parcial")
    try:
        run = run_triage(repo, tier0.origins + del_agente,
                         TriageConfig(use_llm=True, model=provider.model, prompt=prompt,
                                      pr_scope=config.scope, ignore_file=config.ignore_file),
                         client=client, diff=parse_unified_diff(diff_text),
                         known=tier1.verdicts if tier1.report.state == "done" else None)
    except Exception as exc:  # noqa: BLE001
        return TierOutcome(report=TierReport(state="error", ms=_ms(t0),
                                             note=f"triaje final: {type(exc).__name__}: {exc}"),
                           **degradado,
                           notes=[*notes, f"el triaje final falló ({exc}): vale lo del triaje anterior"])

    findings, discarded, notas = _split_run(run, repo=repo, chains=tier0.chains, scope=config.scope, config=config)
    m = run.metrics
    notes.append(f"triaje final sobre {m.after_dedupe} grupo(s): {m.explotable} explotable(s), "
                 f"{m.incierto} incierto(s), {m.descartado} descartado(s); {m.reused} veredicto(s) "
                 f"reusados del triaje anterior")
    if m.untriaged:
        notes.append(f"{m.untriaged} hallazgo(s) sin triar por presupuesto, salen inciertos")
    notes += notas
    findings, nota_tests = _marcar_tests(findings, config)
    findings, nota_tope = _cap(findings, config.max_findings)
    nota_tope = nota_tests + nota_tope
    info = run.meta.get("model") or {}
    return TierOutcome(report=TierReport(state="done", ms=_ms(t0)), findings=findings,
                       discarded=discarded, notes=notes + nota_tope,
                       origins=tier0.origins + del_agente, chains=tier0.chains,
                       verdicts={origins_key(f): f.triage for f in run.findings if f.triage},
                       extra={"model": str(info.get("name") or provider.model),
                              "model_digest": str(info.get("digest") or ""),
                              "prompt_sha256": str((run.meta.get("prompt") or {}).get("sha256") or "")})


TIER_ORDER: dict[str, int] = {"rules": 0, "triage": 1, "agent": 2}

ESPERANDO: tuple[str, ...] = ("running", "pending")


def hay_mas_en_camino(tiers: dict[str, TierReport], deepest: Depth) -> bool:
    """True si algún tier más profundo que el que ya terminó va a producir algo.

    Es la distinción que el contrato no hacía: "falta y viene" contra "falta y no lo
    pediste". Un tier `skipped` o en `error` no viene; uno `running` o `pending` sí. Se
    calcula acá, desde el diccionario de tiers, para que los dos caminos (la revisión
    sincrónica y la del servidor con background) no puedan contestar cosas distintas.
    """
    return any(r.state in ESPERANDO for nombre, r in tiers.items()
               if TIER_ORDER.get(nombre, -1) > TIER_ORDER[deepest])


PENDING_NOTE: dict[str, str] = {
    "rules": "el triaje y el agente no corrieron: ningún hallazgo está confirmado y puede haber más",
    "triage": "el agente no corrió todavía: puede haber caminos entre archivos que las reglas no ven",
}


def new_review_id() -> str:
    return "rv_" + secrets.token_hex(4)


def build_response(request: ReviewRequest, *, review_id: str, tiers: dict[str, TierReport],
                   findings: list[ReviewFinding], discarded: list[ReviewFinding], notes: list[str],
                   deepest: Depth, provider: ProviderConfig, config: RulesConfig,
                   elapsed_ms: float, extra: dict[str, str] | None = None,
                   budgeted: bool = True, ilegibles: int = 0) -> ReviewResponse:
    """Arma la respuesta final.

    La usan los dos caminos: la revisión sincrónica (`review`, que es la que mide el harness) y
    la del servidor, que contesta con el tier de reglas y sigue en background
    (`jobs.start_review`). Tenerlo en una sola función es lo que garantiza que las dos digan
    exactamente lo mismo; si cada camino armara su respuesta, se irían separando.

    `status` sale de `pending`: mientras falte un tier es `partial`, y recién cuando el más
    profundo termine pasa a `complete`. Por eso el semáforo no puede dar verde antes (D-012).

    `budgeted=False` es para el trabajo en background, que **no tiene** presupuesto: compararlo
    con `timeout_ms` y avisar que se pasó sería un aviso sin sentido. El presupuesto acota la
    respuesta que el agente está esperando, no el trabajo que corre solo.
    """
    extra = extra or {}
    notes = list(notes)
    excedido = elapsed_ms - request.context.timeout_ms
    if budgeted and excedido > 0:
        notes.append(f"la respuesta tardó {excedido:.0f} ms más que el presupuesto: el plazo se "
                     "chequea entre hallazgos y triar uno puede llevar hasta 3 llamadas al modelo")
    # `pending` promete que algo viene: solo se pone si de verdad hay un tier en marcha.
    viene = hay_mas_en_camino(tiers, deepest)
    pending = (Pending(tier=NEXT_TIER[deepest], note=PENDING_NOTE[deepest])
               if deepest in NEXT_TIER and viene else None)
    # El análisis está completo cuando corrió el tier más profundo, no cuando nadie espera.
    # Una revisión puede ser parcial y definitiva a la vez: pediste solo reglas y ya está.
    incompleto = deepest != "agent"
    # Nada salió de la máquina si el triaje no llegó a correr, aunque el proveedor sea remoto.
    offline = True if deepest == "rules" else provider.offline
    return ReviewResponse(
        status="partial" if incompleto else "complete",
        review_id=review_id,
        gate=gate_for(findings, pending=pending is not None,
                      shallow=incompleto and pending is None, ilegibles=ilegibles),
        tiers=tiers,
        findings=findings,
        discarded=discarded if request.context.include_discarded else [],
        pending=pending,
        notes=notes,
        meta=ReviewMeta(engine=f"secreview {TOOL_VERSION}", offline=offline, backend="treesitter",
                        model=extra.get("model", ""), model_digest=extra.get("model_digest", ""),
                        prompt_sha256=extra.get("prompt_sha256", ""),
                        rules_sha256=rules_hash(config.rules),
                        timeout_ms=request.context.timeout_ms, elapsed_ms=elapsed_ms),
    )


def review(request: ReviewRequest, *, config: RulesConfig | None = None,
           provider: ProviderConfig | None = None, client=None) -> ReviewResponse:
    """`review_diff` con los tiers de reglas y de triaje.

    El presupuesto manda: primero corre el tier de reglas (~200 ms) y después, si queda
    tiempo y el pedido lo permite, el triaje. Lo que no entra en el presupuesto queda
    `pending` y sale como incierto, nunca como confirmado. El paso 4 agrega el servidor y los
    trabajos en background para que lo pendiente se siga calculando y se recupere con
    `review_status`; hasta entonces, lo pendiente simplemente no corrió.
    """
    t0 = time.monotonic()
    limite = t0 + request.context.timeout_ms / 1000 - RESERVE_S
    config = config or RulesConfig(scope=request.context.scope)
    provider = provider or from_env()
    repo = Path(request.context.repo or Path.cwd())

    # El agente arranca `skipped` salvo que lo pidan: es opt-in y acá no hay background que
    # lo levante después, así que decirlo `pending` sería prometer algo que nadie va a correr.
    tiers = {"rules": TierReport(state="pending"), "triage": TierReport(state="pending"),
             "agent": (TierReport(state="pending") if request.context.depth == "agent"
                       else TierReport(state="skipped",
                                       note=f'no se pidió (depth="{request.context.depth}")'))}
    tier0 = run_rules_tier(repo, request.diff, config)
    tiers["rules"] = tier0.report
    notes = list(tier0.notes)
    findings, discarded, extra = tier0.findings, tier0.discarded, {}
    hondo: Depth = "rules"

    if request.context.depth == "rules":
        tiers["triage"] = TierReport(state="skipped", note='no se pidió (depth="rules")')
        tiers["agent"] = TierReport(state="skipped", note='no se pidió (depth="rules")')
    elif tier0.report.state != "done":
        tiers["triage"] = TierReport(state="skipped",
                                     note=f"el tier de reglas no pudo correr ({tier0.report.state})")
    elif not tier0.origins:
        tiers["triage"] = TierReport(state="skipped", note="el tier de reglas no dejó candidatos")
    elif time.monotonic() >= limite:
        # `skipped` y no `pending`: en el camino sincrónico no hay background que lo retome.
        tiers["triage"] = TierReport(state="skipped",
                                     note="se agotó el presupuesto en el tier de reglas")
        notes.append(f"el triaje no entró en los {request.context.timeout_ms} ms de presupuesto: "
                     "los hallazgos salen sin confirmar")
    else:
        tier1 = run_triage_tier(repo, request.diff, tier0, config, provider, client=client,
                                deadline=limite)
        tiers["triage"] = tier1.report
        notes += tier1.notes
        findings, discarded, extra = tier1.findings, tier1.discarded, tier1.extra
        if tier1.report.state == "done":
            hondo = "triage"
        if request.context.depth == "agent" and tier1.report.state == "done":
            tier2 = run_agent_tier(repo, request.diff, tier0, tier1, config, provider, client=client)
            tiers["agent"] = tier2.report
            notes += tier2.notes
            findings, discarded, extra = tier2.findings, tier2.discarded, tier2.extra
            if tier2.report.state == "done":
                hondo = "agent"
        elif request.context.depth == "agent":
            tiers["agent"] = TierReport(state="skipped", note="el triaje no pudo correr")

    return build_response(request, review_id=new_review_id(), tiers=tiers, findings=findings,
                          discarded=discarded, notes=notes, deepest=hondo, provider=provider,
                          config=config, elapsed_ms=_ms(t0), extra=extra,
                          ilegibles=len(tier0.ilegibles))
