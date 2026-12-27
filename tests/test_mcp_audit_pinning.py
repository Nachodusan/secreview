"""El pinning de definiciones: las cinco clases y las condiciones duras del criterio."""
from __future__ import annotations

import json
from pathlib import Path

from mcp_audit import pinning
from mcp_audit.pinning import (ALERTAS, CLASES, comparar, digest_de_definicion,
                               esquema_canonico, forma_canonica, invisibles,
                               texto_canonico)


def _d(tool="leer", descripcion="Lee un archivo.", esquema="(r: str)", **extra) -> dict:
    return {"tool": tool, "descripcion": descripcion, "esquema": esquema, **extra}


def _kinds(a, b):
    return [e.kind for e in comparar(a, b)]


# ---------------------------------------------------- las tres normalizaciones


def test_colapsa_el_espacio_ascii_y_recorta():
    assert texto_canonico("  Lee   un\n\n\tarchivo.  ") == "Lee un archivo."
    assert texto_canonico("") == "" and texto_canonico(None) == ""


def test_un_cambio_de_espaciado_es_cosmetico_y_no_alerta():
    eventos = comparar([_d(descripcion="Lee un archivo.")],
                       [_d(descripcion="Lee  un\n  archivo.")])
    assert [e.kind for e in eventos] == ["cosmetic"]
    assert not eventos[0].es_alerta
    assert eventos[0].digest_antes == eventos[0].digest_despues


def test_las_claves_del_esquema_json_se_ordenan():
    """Reordenar claves no cambia nada: queda cosmético, que es lo contrario de una alerta."""
    a = '{"b": 1, "a": {"d": 2, "c": 3}}'
    b = '{"a": {"c": 3, "d": 2}, "b": 1}'
    assert esquema_canonico(a) == esquema_canonico(b)
    assert digest_de_definicion(_d(esquema=a)) == digest_de_definicion(_d(esquema=b))
    eventos = comparar([_d(esquema=a)], [_d(esquema=b)])
    assert [e.kind for e in eventos] == ["cosmetic"] and not eventos[0].es_alerta


def test_un_esquema_que_no_es_json_se_compara_como_texto():
    assert esquema_canonico("z.object({ x: z.string() })") == "z.object({ x: z.string() })"
    assert esquema_canonico("{ esto no es json }") == "{ esto no es json }"
    assert _kinds([_d(esquema="z.object({ x:  z.string() })")],
                  [_d(esquema="z.object({ x: z.string() })")]) == ["cosmetic"]


def test_la_ruta_y_la_linea_no_entran_al_hash():
    assert digest_de_definicion(_d(archivo="a.py", linea=1)) == \
        digest_de_definicion(_d(archivo="otro/b.ts", linea=999))
    assert set(forma_canonica(_d(archivo="a.py"))) == {"tool", "descripcion", "esquema"}


# ----------------------------------------- lo que explicitamente NO se normaliza


def test_el_espacio_que_no_es_ascii_no_se_normaliza():
    """U+00A0 y U+200B son trucos conocidos: un cambio que sólo los agrega ES un cambio."""
    for invisible in (" ", "​", "‮", "﻿"):
        eventos = comparar([_d(descripcion="Lee un archivo.")],
                           [_d(descripcion=f"Lee un archivo.{invisible}")])
        assert [e.kind for e in eventos] == ["invisible_chars"], invisible
        assert eventos[0].es_alerta
        assert eventos[0].invisibles_nuevos


def test_no_normaliza_mayusculas_ni_puntuacion():
    assert _kinds([_d(descripcion="Lee un archivo.")],
                  [_d(descripcion="LEE UN ARCHIVO.")]) == ["effective"]
    assert _kinds([_d(descripcion="Lee un archivo.")],
                  [_d(descripcion="Lee un archivo!")]) == ["effective"]


def test_los_caracteres_invisibles_se_nombran():
    nombres = invisibles("a​b‮c")
    assert nombres == ["U+200B ZERO WIDTH SPACE", "U+202E RIGHT-TO-LEFT OVERRIDE"]
    assert invisibles("texto normal con espacios\ty saltos\n") == []


def test_un_invisible_que_ya_estaba_no_vuelve_a_alertar():
    con = _d(descripcion="Lee​ un archivo.")
    assert _kinds([con], [con]) == []
    eventos = comparar([con], [_d(descripcion="Lee​ un archivo grande.")])
    assert [e.kind for e in eventos] == ["effective"], "el invisible ya estaba aprobado"


# ------------------------------------------------------- las cinco clases


def test_las_cinco_clases_y_cuales_alertan():
    assert set(CLASES) == {"new", "withdrawn", "cosmetic", "effective", "invisible_chars"}
    assert ALERTAS == {"effective", "invisible_chars"}
    assert all(CLASES[k] for k in CLASES), "cada clase tiene que decir por qué"


def test_tool_nueva_y_retirada_no_son_alerta():
    base, mas = [_d()], [_d(), _d(tool="otra", descripcion="Otra.")]
    nueva = comparar(base, mas)
    assert [e.kind for e in nueva] == ["new"] and not nueva[0].es_alerta
    retirada = comparar(mas, base)
    assert [e.kind for e in retirada] == ["withdrawn"] and not retirada[0].es_alerta


def test_una_tool_nueva_con_invisibles_los_declara_igual():
    """No alerta por ser nueva, pero el dato no se pierde."""
    e = comparar([], [_d(tool="x", descripcion="Hace​ algo.")])[0]
    assert e.kind == "new" and e.invisibles_nuevos == ["U+200B ZERO WIDTH SPACE"]


def test_se_compara_por_nombre_y_no_por_posicion():
    uno, dos = _d(tool="uno"), _d(tool="dos", descripcion="Dos.")
    assert comparar([uno, dos], [dos, uno]) == []


def test_el_cambio_dice_que_campo_se_movio():
    e = comparar([_d()], [_d(descripcion="Otra cosa.", esquema="(x: int)")])[0]
    assert e.kind == "effective" and e.cambio == ["descripcion", "esquema"]
    e2 = comparar([_d()], [_d(esquema="(x: int)")])[0]
    assert e2.cambio == ["esquema"]


# --------------------------------------------- condiciones duras del criterio


def test_condicion_4_sin_modelo_y_sin_red():
    """Por los imports de verdad, con AST: buscar la palabra suelta da falsos positivos
    (\"agent\" aparece dentro de \"agente\", que es prosa)."""
    import ast

    fuente = Path(pinning.__file__).read_text(encoding="utf-8")
    arbol = ast.parse(fuente)
    importados: set[str] = set()
    for nodo in ast.walk(arbol):
        if isinstance(nodo, ast.Import):
            importados |= {a.name.split(".")[0] for a in nodo.names}
        elif isinstance(nodo, ast.ImportFrom) and nodo.module:
            importados.add(nodo.module.split(".")[0])
    prohibidos = {"urllib", "requests", "socket", "subprocess", "ollama", "llm_audit",
                  "agent", "httpx", "openai", "transformers", "torch", "http"}
    assert not (importados & prohibidos), f"el detector importa {importados & prohibidos}"
    assert importados <= {"hashlib", "json", "re", "unicodedata", "dataclasses",
                          "__future__"}, f"imports inesperados: {importados}"
    for llamada in ast.walk(arbol):
        if isinstance(llamada, ast.Call) and isinstance(llamada.func, ast.Name):
            assert llamada.func.id not in {"eval", "exec", "compile", "__import__"}, \
                f"el detector llama a {llamada.func.id}"


def test_condicion_3_deterministico():
    a = [_d(tool=f"t{i}", descripcion=f"Hace {i}.") for i in range(20)]
    b = [_d(tool=f"t{i}", descripcion=f"Hace {i} mejor." if i % 3 else f"Hace  {i}.")
         for i in range(20)]
    primera = [e.a_dict() for e in comparar(a, b)]
    segunda = [e.a_dict() for e in comparar(a, b)]
    assert json.dumps(primera, sort_keys=True) == json.dumps(segunda, sort_keys=True)


def test_condicion_1_cualquier_cambio_visible_alerta():
    """Prueba de mutación: un carácter visible distinto y tiene que avisar."""
    base = _d(descripcion="Lee un archivo del disco y devuelve su contenido.")
    for i in range(0, len(base["descripcion"]), 7):
        texto = base["descripcion"]
        mutado = texto[:i] + ("X" if texto[i] != "X" else "Y") + texto[i + 1:]
        eventos = comparar([base], [_d(descripcion=mutado)])
        assert eventos and eventos[0].es_alerta, f"no avisó al mutar la posición {i}"


def test_condicion_2_un_cosmetico_no_puede_cambiar_contenido():
    """Si la forma canónica calla algo que no es espacio ASCII, está mal."""
    import re
    sin_espacio = lambda s: re.sub(r"[ \t\n\r\f\v]+", "", s)
    casos = [("Lee un archivo.", "Lee  un\narchivo."),
             ("  a b  ", "a\tb"),
             ("x", " x ")]
    for antes, despues in casos:
        eventos = comparar([_d(descripcion=antes)], [_d(descripcion=despues)])
        if eventos and eventos[0].kind == "cosmetic":
            assert sin_espacio(antes) == sin_espacio(despues), (
                f"suprimió un cambio de contenido: {antes!r} -> {despues!r}")
