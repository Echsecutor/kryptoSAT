"""Sparse multivariate polynomials over a prime field F_q, and a sparse echelon form.

A monomial is a sorted tuple of variable indices with repetition, packed into an int key
whose natural order is graded lexicographic: degree first, then the indices from the
largest down. A polynomial is a dict {key: coefficient in 1..q-1}.
"""

from __future__ import annotations

import heapq
from collections.abc import Iterable

MAX_DEG = 8          # enough for degree-5 ciphertexts and their products with clauses
_BITS = 16           # supports up to 2**16 variables
_MASK = (1 << _BITS) - 1

Poly = dict[int, int]


def pack(indices: Iterable[int]) -> int:
    idx = sorted(indices, reverse=True)
    assert len(idx) <= MAX_DEG
    key = len(idx)
    for i in range(MAX_DEG):
        key = (key << _BITS) | (idx[i] if i < len(idx) else 0)
    return key


def unpack(key: int) -> tuple[int, ...]:
    deg = key >> (_BITS * MAX_DEG)
    return tuple((key >> (_BITS * (MAX_DEG - 1 - i))) & _MASK for i in range(deg))


def degree(key: int) -> int:
    return key >> (_BITS * MAX_DEG)


ONE = pack(())


def add_into(acc: Poly, poly: Poly, q: int, scale: int = 1) -> None:
    """acc += scale * poly, in place."""
    for key, coef in poly.items():
        value = (acc.get(key, 0) + scale * coef) % q
        if value:
            acc[key] = value
        else:
            acc.pop(key, None)


def mul(a: Poly, b: Poly, q: int) -> Poly:
    out: Poly = {}
    for ka, ca in a.items():
        ia = unpack(ka)
        for kb, cb in b.items():
            key = pack(ia + unpack(kb))
            value = (out.get(key, 0) + ca * cb) % q
            if value:
                out[key] = value
            else:
                del out[key]
    return out


def evaluate(poly: Poly, point: list[int], q: int) -> int:
    total = 0
    for key, coef in poly.items():
        term = coef
        for i in unpack(key):
            term = term * point[i] % q
        total += term
    return total % q


class Echelon:
    """Row echelon form over F_q, keyed by leading monomial; pivot rows are monic."""

    def __init__(self, q: int):
        self.q = q
        self.pivots: dict[int, Poly] = {}

    def insert(self, poly: Poly) -> bool:
        """Add poly to the span. Returns False if it was already in the span."""
        q, vec = self.q, dict(poly)
        while vec:
            lead = max(vec)
            pivot = self.pivots.get(lead)
            if pivot is None:
                inv = pow(vec[lead], q - 2, q)
                self.pivots[lead] = {k: c * inv % q for k, c in vec.items()}
                return True
            add_into(vec, pivot, q, q - vec[lead])
        return False

    def remainder(self, poly: Poly) -> Poly:
        """Reduce poly by all pivots, largest monomials first. Returns what is left."""
        q, vec = self.q, dict(poly)
        heap = [-k for k in vec]
        heapq.heapify(heap)
        rest: Poly = {}
        while heap:
            lead = -heapq.heappop(heap)
            coef = vec.pop(lead, 0)
            if not coef:
                continue                    # cancelled earlier, or duplicate heap entry
            pivot = self.pivots.get(lead)
            if pivot is None:
                rest[lead] = coef
                continue
            for key, c in pivot.items():
                if key == lead:
                    continue
                value = (vec.get(key, 0) - coef * c) % q
                if value:
                    if key not in vec:
                        heapq.heappush(heap, -key)
                    vec[key] = value
                else:
                    vec.pop(key, None)
        return rest
