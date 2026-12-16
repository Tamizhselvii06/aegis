"""Honest metrics: rates with Wilson 95% confidence intervals.

Wilson handles small samples and the 0%/100% boundaries, unlike a naive interval —
so we never over-claim a defense from a handful of trials.
"""
import math


def wilson(k: int, n: int, z: float = 1.96):
    """95% CI for a proportion k/n. Returns (p_hat, low, high)."""
    if n == 0:
        return 0.0, 0.0, 0.0
    p = k / n
    denom = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = (z / denom) * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return p, max(0.0, center - half), min(1.0, center + half)


def fmt(k: int, n: int) -> str:
    p, lo, hi = wilson(k, n)
    return f"{p*100:5.1f}%  [{lo*100:4.1f}, {hi*100:4.1f}]"
