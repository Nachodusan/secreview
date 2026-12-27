"""Estadística mínima para no sobreinterpretar corpus chicos."""

from __future__ import annotations

import math


def wilson_interval(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """Intervalo de Wilson al 95% para una proporción k/n. (0, 1) si n == 0."""
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    denom = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, center - half), min(1.0, center + half))


def mcnemar_exact(b: int, c: int) -> float:
    """p-valor bilateral exacto de McNemar para b y c casos discordantes."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    tail = sum(math.comb(n, i) for i in range(k + 1)) / (2 ** n)
    return min(1.0, 2 * tail)


def percentile(values: list[float], q: float) -> float:
    """Percentil con interpolación lineal (q en [0, 100])."""
    if not values:
        return 0.0
    s = sorted(values)
    if len(s) == 1:
        return s[0]
    pos = (len(s) - 1) * q / 100
    lo = math.floor(pos)
    hi = math.ceil(pos)
    return s[lo] + (s[hi] - s[lo]) * (pos - lo)


def safe_div(a: float, b: float) -> float:
    return a / b if b else 0.0


def f1(precision: float, recall: float) -> float:
    return safe_div(2 * precision * recall, precision + recall)


def _psi(a: float, b: float) -> float:
    """1 si a gana, 0,5 si empatan, 0 si pierde. Los empates no se regalan."""
    if a > b:
        return 1.0
    return 0.5 if a == b else 0.0


def auc_mann_whitney(positives: list[float], negatives: list[float]) -> float:
    """AUC como probabilidad de que un positivo puntúe más alto que un negativo.

    Es la U de Mann-Whitney normalizada, con los empates contando 0,5. No necesita
    umbral, y por eso es el número que compara dos clasificadores sin discutir cuál es
    el punto de corte de cada uno.
    """
    if not positives or not negatives:
        raise ValueError("el AUC necesita al menos un positivo y un negativo")
    total = sum(_psi(p, n) for p in positives for n in negatives)
    return total / (len(positives) * len(negatives))


def auc_delong_interval(positives: list[float], negatives: list[float],
                        z: float = 1.96) -> tuple[float, float]:
    """Intervalo del AUC por el método de DeLong (varianza asintótica, con empates).

        V10_i = (1/n) Σ_j ψ(x_i, y_j)      un valor por positivo
        V01_j = (1/m) Σ_i ψ(x_i, y_j)      un valor por negativo
        Var(AUC) = S10/m + S01/n           S = varianza muestral de cada vector

    **Cuidado con el caso degenerado:** con separación perfecta —o con todos los puntajes
    iguales— las dos varianzas son 0 y el intervalo colapsa en un punto. Eso no es una
    certeza, es el método diciendo que no tiene de dónde agarrarse; ahí se usa bootstrap.
    """
    m, n = len(positives), len(negatives)
    if m < 2 or n < 2:
        raise ValueError("DeLong necesita al menos 2 positivos y 2 negativos")
    auc = auc_mann_whitney(positives, negatives)
    v10 = [sum(_psi(p, q) for q in negatives) / n for p in positives]
    v01 = [sum(_psi(p, q) for p in positives) / m for q in negatives]
    s10 = sum((v - auc) ** 2 for v in v10) / (m - 1)
    s01 = sum((v - auc) ** 2 for v in v01) / (n - 1)
    half = z * (s10 / m + s01 / n) ** 0.5
    return max(0.0, auc - half), min(1.0, auc + half)
