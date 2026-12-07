"""GF(2) polynomials in algebraic normal form (ANF).

A monomial is an int bit mask (bit v set <=> x_v occurs, 0 = constant 1).
A polynomial is a set of monomials (XOR of its terms).
Clauses are tuples of non-zero ints in DIMACS convention (v+1 or -(v+1)).
"""

from __future__ import annotations

from collections.abc import Iterable

Poly = set[int]


def mul(p: Iterable[int], q: Iterable[int]) -> Poly:
    """Product of two ANF polynomials (x*x = x)."""
    out: Poly = set()
    q = list(q)
    for a in p:
        for b in q:
            out ^= {a | b}
    return out


def clause_mask(clause: Iterable[int]) -> int:
    return sum(1 << (abs(lit) - 1) for lit in clause)


def negated_clause(clause: Iterable[int]) -> Poly:
    """ANF of NOT(clause) = prod over literals of (literal XOR 1).

    Positive literal x  -> factor (x + 1); negative literal NOT x -> factor x.
    """
    poly: Poly = {0}
    for lit in clause:
        bit = 1 << (abs(lit) - 1)
        poly = mul(poly, {bit, 0} if lit > 0 else {bit})
    return poly


def evaluate(poly: Iterable[int], assignment_mask: int) -> int:
    """Value of the polynomial at the point whose true variables form assignment_mask."""
    return sum(1 for mono in poly if mono & assignment_mask == mono) & 1


def submasks(mask: int) -> Iterable[int]:
    """All submasks of mask, including 0 and mask itself."""
    sub = mask
    while True:
        yield sub
        if sub == 0:
            return
        sub = (sub - 1) & mask
