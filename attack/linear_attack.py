"""Linear-algebra (ideal membership) attack on kryptoSAT ciphertexts.

Every ciphertext is g = y + sum_j NOT(c_j) * R_j. All elements of
V = span_GF(2){ t * NOT(c_j) } vanish at the private key, so the constant 1 is not in V,
and y is decided by checking whether g (y=0) or g + 1 (y=1) lies in V.
This needs no polynomial division, only Gaussian elimination over GF(2).

V is restricted to multipliers read off the ciphertext support:
1. direct: the top monomial of NOT(c_j) * t is var(c_j) | t, so every monomial M of g
   with var(c_j) subset of M proposes t = M minus var(c_j).
2. windows: var(c_j) plus its direct multipliers is its neighbourhood (fallback: all
   monomials of g sharing two variables with c_j). Clauses lying entirely inside it
   are its likely tuple mates, and all monomials over the variables of any beta-1 of
   them become multipliers of NOT(c_j).
3. repair: lower terms of one clause product can cancel top terms of another (the
   "collisions" of the 2015 paper), hiding multipliers. Every monomial M left over
   after reduction proposes all t subset of M minus var(c_j) for each clause c_j that
   could have produced it, i.e. whose negative literals all lie in M. Repeat.
Multipliers are normalised modulo the clause: t * NOT(c) only depends on t minus var(c).
"""

from __future__ import annotations

import heapq
import itertools
import time
from collections import defaultdict
from dataclasses import dataclass

from anf import Poly, clause_mask, mul, negated_clause, submasks

Clause = tuple[int, ...]


@dataclass
class AttackResult:
    bit: int | None          # recovered cleartext bit, None if g and g+1 are both outside V
    columns: int             # number of multiplier columns t * NOT(c_j)
    rank: int                # rank of V
    remainder: int           # number of terms left after reducing g
    rounds: int              # repair rounds used
    seconds: float


class _Echelon:
    """Sparse GF(2) row echelon form keyed by leading monomial (graded order)."""

    def __init__(self, n: int):
        self.n = n
        self.pivots: dict[int, frozenset[int]] = {}

    def key(self, mono: int) -> int:
        return (mono.bit_count() << self.n) | mono

    def mono(self, key: int) -> int:
        return key & ((1 << self.n) - 1)

    def insert(self, poly: Poly) -> None:
        vec = {self.key(mono) for mono in poly}
        while vec:
            lead = max(vec)
            pivot = self.pivots.get(lead)
            if pivot is None:
                self.pivots[lead] = frozenset(vec)
                return
            vec ^= pivot

    def remainder(self, poly: Poly) -> set[int]:
        """Reduce poly by all pivots, largest terms first. Returns the remaining monomials."""
        vec = {self.key(mono) for mono in poly}
        heap = [-key for key in vec]
        heapq.heapify(heap)
        rest: set[int] = set()
        while heap:
            lead = -heapq.heappop(heap)
            if lead not in vec:
                continue                    # cancelled earlier, or duplicate heap entry
            pivot = self.pivots.get(lead)
            if pivot is None:
                vec.discard(lead)
                rest.add(self.mono(lead))
                continue
            for key in pivot:
                if key in vec:
                    vec.discard(key)
                else:
                    vec.add(key)
                    heapq.heappush(heap, -key)
        return rest


def _bits(mask: int) -> list[int]:
    """Single-bit masks of the set bits, in O(popcount) rather than O(bit length)."""
    out = []
    while mask:
        low = mask & -mask
        out.append(low)
        mask ^= low
    return out


class _PublicKey:
    def __init__(self, clauses: list[Clause]):
        self.k = len(clauses[0])
        self.masks = [clause_mask(c) for c in clauses]
        self.negvars = [clause_mask(lit for lit in c if lit < 0) for c in clauses]
        self.neg = [negated_clause(c) for c in clauses]
        self.by_vars: dict[int, list[int]] = defaultdict(list)
        self.by_var: dict[int, list[int]] = defaultdict(list)
        self.by_pair: dict[int, list[int]] = defaultdict(list)
        for j, cmask in enumerate(self.masks):
            self.by_vars[cmask].append(j)
            for bit in _bits(cmask):
                self.by_var[bit].append(j)
            for pair in itertools.combinations(_bits(cmask), 2):
                self.by_pair[sum(pair)].append(j)

    def inside(self, mono: int):
        """Clauses whose variables all lie in mono."""
        for combo in itertools.combinations(_bits(mono), self.k):
            yield from self.by_vars.get(sum(combo), ())

    def sharing_pair(self, mono: int) -> set[int]:
        """Clauses sharing at least two variables with mono."""
        return {j for pair in itertools.combinations(_bits(mono), 2)
                for j in self.by_pair.get(sum(pair), ())}

    def producers(self, mono: int):
        """Clauses c with a multiplier t such that mono is a term of t * NOT(c)."""
        touched = {j for bit in _bits(mono) for j in self.by_var[bit]}
        return (j for j in touched if self.negvars[j] & mono == self.negvars[j])


def candidate_multipliers(pub: _PublicKey, cipher: Poly, beta: int,
                          wide: bool = False) -> dict[int, set[int]]:
    """Steps 1 and 2 of the module docstring: clause index -> multiplier monomials.

    The neighbourhood of c_j is var(c_j) plus its direct multipliers, or with wide=True
    every monomial of g sharing two variables with c_j (catches hidden tuple mates).
    """
    cands: dict[int, set[int]] = defaultdict(set)
    hood = list(pub.masks)
    for mono in cipher:
        if mono.bit_count() >= pub.k:
            for j in pub.inside(mono):
                cands[j].add(mono & ~pub.masks[j])
                hood[j] |= mono
        if wide:
            for j in pub.sharing_pair(mono):
                hood[j] |= mono
    for j in range(len(pub.masks)):
        mates = [b for b in pub.inside(hood[j]) if b != j]
        for window in itertools.combinations(mates, beta - 1):
            union = 0
            for b in window:
                union |= pub.masks[b]
            cands[j].update(submasks(union & ~pub.masks[j]))
    return cands


def attack(clauses: list[Clause], cipher: Poly, n: int, beta: int = 3,
           max_rounds: int = 10) -> AttackResult:
    """Steps 1-3 with the cheap neighbourhood, then once more with the wide one if needed."""
    start = time.perf_counter()
    pub = _PublicKey(clauses)
    ech = _Echelon(n)
    used: set[tuple[int, int]] = set()

    def add(j: int, t: int) -> None:
        if (j, t) not in used:
            used.add((j, t))
            ech.insert(mul({t}, pub.neg[j]))

    rounds = 0
    for wide in (False, True):
        for j, ts in candidate_multipliers(pub, cipher, beta, wide).items():
            for t in ts:
                add(j, t)
        rest = ech.remainder(cipher)
        for _ in range(max_rounds):
            if not rest - {0}:
                break
            rounds += 1
            before = len(used)
            for mono in rest - {0}:
                for j in pub.producers(mono):
                    for t in submasks(mono & ~pub.masks[j]):
                        add(j, t)
            if len(used) == before:
                break
            rest = ech.remainder(cipher)
        if not rest - {0}:
            break
    bit = 0 if not rest else 1 if rest == {0} else None
    return AttackResult(bit, len(used), len(ech.pivots), len(rest), rounds,
                        time.perf_counter() - start)
