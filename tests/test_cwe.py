import pytest

from scoring.cwe import family_label, families_of, load_family_table, normalize_cwe, parse_cwe, same_family


@pytest.mark.parametrize("raw, expected", [
    ("CWE-89", "CWE-89"),
    ("CWE-078", "CWE-78"),
    ("cwe 89", "CWE-89"),
    ("CWE_22", "CWE-22"),
    ("CWE89", "CWE-89"),
    ("89", "CWE-89"),
    (89, "CWE-89"),
    ("OS Command Injection (CWE-78)", "CWE-78"),
    ("CWE-1336: template injection", "CWE-1336"),
])
def test_normalize_ids(raw, expected):
    assert normalize_cwe(raw) == expected


def test_alias_by_name_is_marked():
    p = parse_cwe("SQL Injection")
    assert p.cwe == "CWE-89" and p.method == "alias"
    assert parse_cwe("Stack-based buffer overflow").cwe == "CWE-121"
    assert parse_cwe("buffer overflow").cwe == "CWE-120"
    assert parse_cwe("LDAP injection").cwe == "CWE-90"


def test_inyeccion_de_argumentos_es_88_y_gana_al_generico():
    """CWE-88 tiene que resolverse al número fino, incluso cuando el texto dice las dos cosas.

    El caso real que motivó el alias: `GHSA-jfpc-wj3m-qw2m` se llama "Command Injection
    Vulnerability Through Argument Injection", y antes de este alias caía en CWE-78 porque
    "command injection" matcheaba primero. Las dos clases comparten la familia
    `os_command_injection`, así que acertar el número fino no cambia ninguna coincidencia:
    sólo deja de llamar shell a algo que no usa shell.
    """
    p = parse_cwe("Argument Injection")
    assert p.cwe == "CWE-88" and p.method == "alias"
    assert parse_cwe("argument injection in git_diff").cwe == "CWE-88"
    # El específico gana al genérico, que es el orden que la lista promete.
    assert parse_cwe("Command Injection Vulnerability Through Argument Injection").cwe == "CWE-88"
    # Y sin la palabra "argument", sigue siendo 78.
    assert parse_cwe("OS Command Injection").cwe == "CWE-78"


def test_88_y_78_siguen_coincidiendo_por_familia():
    """El alias no puede romper la coincidencia que ya existía entre las dos.

    Si la rompiera, los 2 casos de `mcp_servers/dev` etiquetados CWE-78 que en realidad son
    inyección de argumentos dejarían de acreditarse, y un cambio de alias habría movido un
    número publicado sin que nadie lo pidiera.
    """
    from scoring.cwe import same_family

    assert same_family("CWE-88", "CWE-78")
    assert same_family("CWE-78", "CWE-88")


def test_unparseable():
    p = parse_cwe("something weird")
    assert p.cwe is None and p.method == "unparsed"
    assert normalize_cwe(None) is None
    assert normalize_cwe("") is None


@pytest.mark.parametrize("a, b", [
    ("CWE-78", "CWE-78"),
    ("CWE-78", "CWE-77"),       # misma familia: inyección de comandos
    ("CWE-121", "CWE-122"),     # límites de memoria
    ("CWE-121", "CWE-787"),
    ("CWE-190", "CWE-680"),     # 680 está en enteros y en límites
    ("CWE-680", "CWE-122"),
    ("CWE-415", "CWE-416"),
    ("CWE-23", "CWE-22"),
    ("CWE-36", "CWE-22"),
    ("CWE-80", "CWE-79"),
    ("CWE-74", "CWE-89"),       # paraguas de inyección
    ("CWE-74", "CWE-78"),
    ("CWE-943", "CWE-90"),
    ("CWE-259", "CWE-798"),
    ("CWE-338", "CWE-330"),
])
def test_same_family_true(a, b):
    assert same_family(a, b) and same_family(b, a)


@pytest.mark.parametrize("a, b", [
    ("CWE-78", "CWE-89"),       # inyecciones distintas no se mezclan
    ("CWE-79", "CWE-89"),
    ("CWE-121", "CWE-190"),     # overflow de buffer vs de entero
    ("CWE-327", "CWE-338"),     # cripto rota vs aleatoriedad débil
    ("CWE-20", "CWE-89"),       # validación genérica: solo exacto
    ("CWE-561", "CWE-563"),     # sin familia: solo exacto
    ("CWE-476", "CWE-416"),
])
def test_same_family_false(a, b):
    assert not same_family(a, b) and not same_family(b, a)


def test_none_never_matches():
    assert not same_family(None, "CWE-89")
    assert not same_family("CWE-89", None)


def test_unknown_cwe_is_its_own_family():
    assert families_of("CWE-9999") == frozenset({"CWE-9999"})
    assert same_family("CWE-9999", "CWE-9999")


def test_family_labels():
    assert family_label("CWE-89") == "sql_injection"
    assert family_label("CWE-680") == "memory_bounds"  # primera familia listada
    assert family_label("CWE-74") == "CWE-74 (paraguas)"
    assert family_label("CWE-561") == "CWE-561"


def test_family_table_is_consistent():
    table = load_family_table()
    assert table.family_order[0] == "os_command_injection"
    for number, fams in table.umbrellas.items():
        assert fams, f"paraguas {number} sin familias"


def test_seguir_un_enlace_coincide_con_path_traversal():
    """CWE-59 es hijo de CWE-706 en MITRE, y 706 ya estaba en la familia de rutas.

    No estaba, y no fue gratis: dos aciertos exactos del holdout congelado —archivo y línea
    correctos— se contaron como falsos positivos porque la regla emite CWE-22 y el caso
    estaba etiquetado CWE-59. Ver D-041.
    """
    from scoring.cwe import family_label, same_family

    assert same_family("CWE-59", "CWE-22")
    assert same_family("CWE-61", "CWE-59")
    assert same_family("CWE-64", "CWE-22")
    # pero sigue sin mezclarse con lo que no es una ruta
    assert not same_family("CWE-59", "CWE-78")
    assert not same_family("CWE-59", "CWE-89")
    # y en los reportes se agrupan aparte, que es para lo que existe la familia propia
    assert family_label("CWE-59") == "link_following"
    assert family_label("CWE-22") == "path_traversal"
