"""Ideal-membership attack on the Levy-dit-Vehel--Perret SAT-based Polly Cracker.

A ciphertext is c = M + sum_l h_l p_{j_l} with clause polynomials p_j and quadratic h_l.
Every element of V = span_Fq{ t * p_j } vanishes at the secret y, so the constant 1 is
not in V and M is the unique constant with c - M in V. Reducing c by an echelon basis of
V in graded order therefore leaves exactly the constant M, once V contains all the
products t * p_j used by the sender. No polynomial division and no Groebner basis.

V is restricted to multipliers read off the ciphertext support:
1. direct: p_j is monic of degree 3 with leading monomial x_a x_b x_c (its variables), so
   the leading monomial of t * p_j is t * x_a x_b x_c. Every monomial mu of c whose
   variables contain those of clause j proposes t = mu / (x_a x_b x_c), if deg t <= 2.
2. repair: a leading monomial can cancel against lower terms of other products (with
   probability about 1/q per collision). Every monomial mu left over after reduction
   proposes t = mu / S for every clause j and every subset S of var(c_j) inside mu with
   deg t <= 2, i.e. all ways mu can be a term of t * p_j. Repeat.
The sender's choice of m' < m clauses does not matter: all m clauses are candidates.
"""

from __future__ import annotations

import itertools
import time
from collections import Counter, defaultdict
from dataclasses import dataclass

from fq import ONE, Echelon, Poly, degree, mul, pack, unpack
from lp_scheme import PublicKey

MAX_T_DEG = 2


@dataclass
class AttackResult:
    message: int | None      # recovered plaintext, None if c - M is outside V for all M
    columns: int             # number of multiplier columns t * p_j
    rank: int
    remainder: int           # non-constant terms left after reducing c
    rounds: int              # repair rounds used
    seconds: float


def _divide(mu: tuple[int, ...], s: tuple[int, ...]) -> tuple[int, ...] | None:
    """mu / s as monomials (multisets of variables), None if s does not divide mu."""
    rest = Counter(mu)
    rest.subtract(s)
    if min(rest.values(), default=0) < 0:
        return None
    return tuple(rest.elements())


class _Index:
    def __init__(self, pub: PublicKey):
        self.vars = [tuple(sorted(abs(lit) - 1 for lit in c)) for c in pub.clauses]
        self.by_triple: dict[tuple[int, ...], list[int]] = defaultdict(list)
        self.by_var: dict[int, list[int]] = defaultdict(list)
        for j, vs in enumerate(self.vars):
            self.by_triple[vs].append(j)
            for v in vs:
                self.by_var[v].append(j)

    def direct(self, mu: tuple[int, ...]):
        """(j, t) with t * x_a x_b x_c = mu for clause j on variables a, b, c."""
        for triple in itertools.combinations(sorted(set(mu)), 3):
            t = _divide(mu, triple)
            if t is not None and len(t) <= MAX_T_DEG:
                for j in self.by_triple.get(triple, ()):
                    yield j, t

    def producers(self, mu: tuple[int, ...]):
        """(j, t) such that mu is a term of t * p_j (T, F non-zero: all 8 terms occur)."""
        need = len(mu) - MAX_T_DEG            # |S| >= need so that deg t <= 2
        for j in {j for v in set(mu) for j in self.by_var[v]}:
            shared = [v for v in self.vars[j] if v in mu]
            for size in range(max(need, 0), len(shared) + 1):
                for s in itertools.combinations(shared, size):
                    t = _divide(mu, s)
                    if t is not None:
                        yield j, t


def attack(pub: PublicKey, cipher: Poly, max_rounds: int = 10) -> AttackResult:
    start = time.perf_counter()
    q = pub.params.q
    index = _Index(pub)
    clause_polys: dict[int, Poly] = {}
    ech = Echelon(q)
    used: set[tuple[int, tuple[int, ...]]] = set()

    def add(j: int, t: tuple[int, ...]) -> None:
        if (j, t) in used:
            return
        used.add((j, t))
        if j not in clause_polys:
            clause_polys[j] = pub.clause_poly(pub.clauses[j])
        ech.insert(mul({pack(t): 1}, clause_polys[j], q))

    for key in cipher:
        if degree(key) >= 3:
            for j, t in index.direct(unpack(key)):
                add(j, t)
    rest = ech.remainder(cipher)
    rounds = 0
    while set(rest) - {ONE} and rounds < max_rounds:
        rounds += 1
        before = len(used)
        for key in set(rest) - {ONE}:
            for j, t in index.producers(unpack(key)):
                add(j, t)
        if len(used) == before:
            break
        rest = ech.remainder(cipher)
    leftover = len(set(rest) - {ONE})
    message = rest.get(ONE, 0) if not leftover else None
    return AttackResult(message, len(used), len(ech.pivots), leftover, rounds,
                        time.perf_counter() - start)
