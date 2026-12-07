"""Reference model of the SAT-based Polly Cracker of Levy-dit-Vehel and Perret.

Source: F. Levy-dit-Vehel, L. Perret, "A Polly Cracker system based on satisfiability",
INRIA RR-4698, 2003, https://inria.hal.science/inria-00071888/document.

- Field F_q with q >= 3 and public non-zero T != F (Sect. 2.2). The report never states the
  q, T, F of its experiments; q is a parameter here.
- Secret key y in {T, F}^n (Sect. 3).
- Public key: m doubly-balanced 3-clauses satisfied by y. The report uses Hirsch's hgen2,
  which is unpublished ("private communication"). We reconstruct it from Sect. 2.1 and 3:
  the balanced literal bag, naive planting by discarding clauses that y falsifies, and the
  hgen2 rule that no two clauses share two literals.
- Clause polynomial: x - T for a positive literal, x - F for a negative one, multiplied.
- Encryption of M in F_q: pick m' = beta*m clauses, multiply each clause polynomial by its
  own random quadratic h with `terms` monomials (lg n or sqrt n in the report), add M.
- Decryption: evaluate at y.
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass

from fq import ONE, Poly, add_into, evaluate, mul, pack

Clause = tuple[int, int, int]      # literals +v / -v with 1-based variables, as in model.py


@dataclass
class Params:
    n: int
    q: int = 65521
    ratio: float = 3.5               # m / n, Sect. 5
    beta: float = 1 / 3              # m' / m, Sect. 5
    terms: str = "lg"                # monomials per multiplier: "lg", "sqrt" (Sect. 3) or
                                     # "ln", which matches the ciphertext sizes of Sect. 5.2

    @property
    def m(self) -> int:
        return int(self.ratio * self.n)

    @property
    def h_terms(self) -> int:
        f = {"lg": math.log2, "ln": math.log, "sqrt": math.sqrt}[self.terms]
        return max(1, round(f(self.n)))


@dataclass
class PublicKey:
    params: Params
    T: int
    F: int
    clauses: list[Clause]

    def clause_poly(self, clause: Clause) -> Poly:
        poly: Poly = {ONE: 1}
        for lit in clause:
            root = self.T if lit > 0 else self.F
            poly = mul(poly, {pack((abs(lit) - 1,)): 1, ONE: -root % self.params.q},
                       self.params.q)
        return poly


def _satisfied(clause: Clause, truth: list[bool]) -> bool:
    return any(truth[abs(lit) - 1] == (lit > 0) for lit in clause)


def _balanced_bag(n: int, clauses_left: int, rng: random.Random) -> list[int]:
    """floor(3r/2n) copies of each of the 2n literals, padded with distinct random literals
    to exactly 3r (Sect. 2.1, r = clauses still to build)."""
    literals = [v for v in range(1, n + 1)] + [-v for v in range(1, n + 1)]
    bag = literals * (3 * clauses_left // (2 * n))
    bag += rng.sample(literals, 3 * clauses_left - len(bag))
    rng.shuffle(bag)
    return bag


def keygen(params: Params, rng: random.Random) -> tuple[list[int], PublicKey]:
    """Returns (y as field values, public key)."""
    n, q = params.n, params.q
    T, F = rng.sample(range(1, q), 2)
    truth = [rng.random() < 0.5 for _ in range(n)]
    clauses: list[Clause] = []
    used_pairs: set[tuple[int, int]] = set()
    bag: list[int] = []
    while len(clauses) < params.m:
        if len({abs(lit) for lit in bag}) < 3:
            bag = _balanced_bag(n, params.m - len(clauses), rng)
        lits: list[int] = []
        clashes = 0
        while len(lits) < 3:                       # three literals on distinct variables
            lit = bag.pop(rng.randrange(len(bag)))
            if any(abs(lit) == abs(o) for o in lits):
                bag.append(lit)
                clashes += 1
                if clashes > len(bag):             # only used variables left: add fresh ones
                    bag += _balanced_bag(n, 1, rng)
                continue
            lits.append(lit)
        clause = tuple(sorted(lits, key=abs))
        pairs = {(a, b) for i, a in enumerate(clause) for b in clause[i + 1:]}
        if _satisfied(clause, truth) and not pairs & used_pairs:
            clauses.append(clause)                 # falsified or overlapping: thrown away
            used_pairs |= pairs
    y = [T if t else F for t in truth]
    return y, PublicKey(params, T, F, clauses)


def random_quadratic(n: int, terms: int, q: int, rng: random.Random) -> Poly:
    """`terms` distinct monomials of degree <= 2, each degree weighted by its number of
    monomials, with uniform non-zero coefficients. The report does not specify more."""
    counts = (1, n, n * (n + 1) // 2)
    poly: Poly = {}
    while len(poly) < terms:
        deg = rng.choices((0, 1, 2), weights=counts)[0]
        poly[pack(rng.randrange(n) for _ in range(deg))] = rng.randrange(1, q)
    return poly


def encrypt(pub: PublicKey, message: int, rng: random.Random) -> Poly:
    p = pub.params
    cipher: Poly = {}
    for j in rng.sample(range(len(pub.clauses)), int(p.beta * len(pub.clauses))):
        h = random_quadratic(p.n, p.h_terms, p.q, rng)
        add_into(cipher, mul(h, pub.clause_poly(pub.clauses[j]), p.q), p.q)
    add_into(cipher, {ONE: message % p.q}, p.q)
    return cipher


def decrypt(cipher: Poly, y: list[int], q: int) -> int:
    return evaluate(cipher, y, q)
