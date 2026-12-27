"""Los avisos explicables: por qué es peligroso y cómo se arregla, una línea de cada cosa.

Criterio escrito antes de implementar: `results/mcp/criterio_avisos.md`. Lo que estos tests
sostienen son sus condiciones, no mi gusto:

  1. ningún CWE que las reglas puedan emitir se queda sin consejo (antes: 149 de 748 hallazgos,
     todos CWE-918, salían con "revisalo a mano");
  2. `explanation` no es el eco del `title` (antes: 723 de 748, el 97 %);
  3. una línea es una línea (≤ 160 caracteres) y ningún texto es genérico;
  4. el catálogo corto no contradice al texto largo de los especialistas.
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).parent))
from pr_fixture import make_pr_repo, pr_diff  # noqa: E402

from mcp_server.avisos import aviso_de, catalogo, explicacion  # noqa: E402
from mcp_server.contract import MAX_EXPLANATION, ReviewRequest  # noqa: E402
from mcp_server.engine import RULE_SETS, RulesConfig, _guidance_by_cwe, _guidance_for, review  # noqa: E402
from scoring.cwe import normalize_cwe  # noqa: E402

necesita_semgrep = pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep no está instalado")

TOPE_LINEA = 160
SIN_CONSEJO = ("No curated guidance", "No hay indicación curada")
SIN_PELIGRO = "No curated description"

RAIZ = Path(__file__).resolve().parents[1]


def cwes_de_las_reglas() -> dict[str, list[str]]:
    """CWE → reglas que lo emiten, leído de `llm_audit/rules/`.

    Se lee el directorio en vez de escribir una lista acá a propósito: la lista se desactualiza
    en silencio y el directorio no. `llm_audit/rules/` es de la sesión 2 (`COORDINACION.md`):
    este test lo **lee**, no lo toca, y si ella agrega una regla con un CWE nuevo, este test la
    obliga a que el CWE tenga aviso antes de mergear.
    """
    out: dict[str, list[str]] = {}
    for archivo in sorted((RAIZ / "llm_audit" / "rules").rglob("*.y*ml")):
        datos = yaml.safe_load(archivo.read_text(encoding="utf-8")) or {}
        for regla in datos.get("rules", []):
            md = regla.get("metadata") or {}
            crudo = md.get("cwe")
            for c in (crudo if isinstance(crudo, list) else [crudo]):
                if c:
                    out.setdefault(normalize_cwe(str(c)) or str(c), []).append(regla.get("id", "?"))
    return out


# --- Las condiciones del criterio --------------------------------------------------------


def test_todo_cwe_que_las_reglas_pueden_emitir_tiene_consejo():
    """Condición 1 y 2. Era la dura: 149 de 748 hallazgos salían sin ningún consejo."""
    reglas = cwes_de_las_reglas()
    assert reglas, "no se leyó ninguna regla: el test se quedaría verde sin mirar nada"
    sin = {c: rs for c, rs in reglas.items()
           if aviso_de(c) is None or _guidance_for(c).startswith(SIN_CONSEJO)}
    assert not sin, (
        "estos CWE los emiten reglas y no tienen aviso en mcp_server/avisos.yaml: "
        + ", ".join(f"{c} ({len(rs)} reglas, ej. {rs[0]})" for c, rs in sorted(sin.items())))


def test_una_linea_es_una_linea():
    """Condición 4. Un párrafo no es un aviso de una línea."""
    largos = {f"{c}.{campo}": len(txt)
              for c, a in catalogo().items()
              for campo, txt in (("danger", a.danger), ("fix", a.fix))
              if len(txt) > TOPE_LINEA}
    assert not largos, f"pasan de {TOPE_LINEA} caracteres: {largos}"


def test_ningun_aviso_es_generico():
    """Condición: dos CWE distintos no pueden compartir la línea del peligro.

    Si dos clases de sumidero merecen el mismo texto, el texto no está diciendo nada de ninguna.
    """
    vistos: dict[str, str] = {}
    for cwe, aviso in sorted(catalogo().items()):
        duenio = vistos.setdefault(aviso.danger, cwe)
        assert duenio == cwe, f"{cwe} y {duenio} comparten la línea del peligro"
    for cwe, aviso in catalogo().items():
        assert not aviso.fix.startswith(SIN_CONSEJO), f"{cwe} tiene el texto de respaldo escrito a mano"


def test_el_catalogo_no_contradice_a_los_especialistas():
    """Anti-deriva: el sanitizador está en dos lugares y tiene que decir lo mismo.

    Ya se desincronizó una vez un número escrito en dos lados (el tope de parámetros del modo
    MCP, paso 4). Acá el término clave tiene que aparecer en la línea corta **y** en el texto
    largo del especialista; si alguien cambia uno solo, esto falla.
    """
    largos = _guidance_by_cwe()
    revisados = 0
    for cwe, aviso in sorted(catalogo().items()):
        if not aviso.key or cwe not in largos:
            continue
        revisados += 1
        for termino in aviso.key:
            t = termino.lower()
            assert t in aviso.fix.lower(), f"{cwe}: '{termino}' no está en la línea corta"
            assert t in largos[cwe].lower(), f"{cwe}: '{termino}' no está en el texto del especialista"
    # Hoy son 18. El piso está para que el test no quede verde sin mirar nada si el cruce se
    # rompe —una clave vacía, un lookup que falla—, no para congelar el número exacto.
    assert revisados >= 15, f"sólo se comprobaron {revisados} CWE de 18: el test quedó sin dientes"


# --- Que el aviso no afirme lo que no sabe -----------------------------------------------


def test_el_peligro_es_de_la_clase_de_sumidero_y_no_del_hallazgo():
    """El mismo CWE con dos reglas distintas da el mismo peligro.

    Es la forma mecánica de sostener la decisión del criterio: la línea dice qué consigue un
    atacante SI controla el valor, y no afirma que ESTE hallazgo sea explotable. En el tier de
    reglas todos llegan `uncertain`, así que afirmar explotación sería mentir.
    """
    peligro = aviso_de("CWE-22").danger
    a = explicacion("CWE-22", ["Semgrep OSS regla-a: Un título. Y algo que la regla a agrega."],
                    "Un título", tope=MAX_EXPLANATION)
    b = explicacion("CWE-22", ["Semgrep OSS regla-b: Otro título. Y algo que la regla b agrega."],
                    "Otro título", tope=MAX_EXPLANATION)
    assert a.startswith(peligro) and b.startswith(peligro), "el peligro no depende de la regla"
    assert a != b, "lo que cambia es lo que agrega el analizador, no el peligro"
    assert "regla a agrega" in a and "regla b agrega" in b


def test_un_cwe_sin_catalogo_dice_que_no_sabe_y_no_rellena():
    """Lo mismo que el resto del motor: lo que no se sabe se declara, no se rellena."""
    assert aviso_de("CWE-9999") is None
    assert _guidance_for("CWE-9999").startswith(SIN_CONSEJO)
    solo = explicacion("CWE-9999", [], "", tope=MAX_EXPLANATION)
    assert solo.startswith(SIN_PELIGRO), solo


# --- Que `explanation` deje de ser el eco del `title` ------------------------------------


def test_la_explicacion_no_repite_el_titulo_y_conserva_lo_nuevo():
    """Condición 3, y el caso real que la hacía fallar.

    Las reglas de ruta mandan el mensaje y después la nota de la línea de uso, y el `title` se
    corta en 120 caracteres: el mensaje entero empezaba con el `title`. Lo repetido se recorta;
    lo que la nota agrega se queda.
    """
    titulo = "Dato de configuración o entorno llega a una ruta de archivo"
    nota = "La ruta se usa en la línea 98; el hallazgo apunta acá, que es donde se arma."
    texto = explicacion("CWE-22", [f"Semgrep OSS classic-py-config-to-path: {titulo}. {nota}"],
                        titulo, tope=MAX_EXPLANATION)
    assert titulo not in texto, f"volvió el eco del título: {texto}"
    assert "línea 98" in texto, f"se comió la nota de la línea de uso: {texto}"
    assert texto.startswith(aviso_de("CWE-22").danger)


def test_el_mensaje_de_una_segunda_regla_distinta_se_conserva():
    """Dos reglas que ven la misma línea dicen cosas distintas: la segunda no se tira."""
    texto = explicacion(
        "CWE-78",
        ["Semgrep OSS py-shell-command: Comando por shell con un argumento no literal.",
         "Semgrep OSS llm-py-output-to-shell: Salida de un LLM llega a un comando del sistema."],
        "Comando por shell con un argumento no literal", tope=MAX_EXPLANATION)
    assert "Salida de un LLM" in texto
    assert "Comando por shell con un argumento no literal" not in texto


def test_la_explicacion_respeta_el_tope_del_contrato():
    """El contrato dice `max_length`; pasarse es un ValidationError, no un texto largo."""
    texto = explicacion("CWE-22", [f"Semgrep OSS r: {'x' * 2000}"], "corto", tope=MAX_EXPLANATION)
    assert len(texto) <= MAX_EXPLANATION


# --- Que llegue al contrato de verdad ----------------------------------------------------


@necesita_semgrep
def test_todo_hallazgo_del_pr_de_ejemplo_sale_con_las_dos_lineas(tmp_path_factory):
    """De punta a punta: el aviso tiene que estar en el contrato, no sólo en el catálogo."""
    repo = make_pr_repo(tmp_path_factory.mktemp("avisos") / "pr")
    revision = review(ReviewRequest(diff=pr_diff(repo),
                                    context={"repo": str(repo), "depth": "rules"}),
                      config=RulesConfig(rules=RULE_SETS["classic"]))
    assert revision.findings, "sin hallazgos no se comprueba nada"
    for f in revision.findings:
        assert f.explanation and not f.explanation.startswith(SIN_PELIGRO), f"{f.cwe}: {f.explanation}"
        assert f.fix.guidance and not f.fix.guidance.startswith(SIN_CONSEJO), f"{f.cwe}: {f.fix.guidance}"
        titulo = f.title.rstrip("…").strip().rstrip(".")
        assert titulo not in f.explanation, f"{f.rule_id}: la explicación repite el título"
        assert f.explanation.startswith(aviso_de(f.cwe).danger), f"{f.cwe}: no arranca con el peligro"
