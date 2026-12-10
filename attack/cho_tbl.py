"""Reference model of the TBL-MSE key generation of Cho's topology-induced equilibrium SAT.

Source: K.-B. Cho, "Topology-Induced Equilibrium-SAT-Based Post-Quantum Cryptography",
arXiv:2612.12393, 2026 (Supplementary Note 1, Fig. SI1; E-4SAT/E-5SAT in "Structural
Generalization of TBL-MSE"). Only the clause selection is new; encryption is that of
cho_scheme.py. This model exists solely for research (see attack/README.md).

- Toroidal Binomial Lattice (TBL): n = levels * cols nodes on a torus. The dominant
  literals D(l, c) are a random arrangement of the n literals true (or, for every other
  TBL, false) under x. Node (l, c) yields the clauses
      A = D(l, c) v -D(l+1, c) v aux,      B = D(l, c) v -D(l+1, c+1) v aux,
  so before MSE each clause has exactly one true literal (Fig. SI1b).
- Modular Stride Encapsulation (MSE), clause width k >= 3: node (l, c) draws k - 2
  dominant literals and k - 2 complemented dominant literals, one of each from each column
  c - s - r, r = 0..k-3 (one random permutation per column and offset). Clause B gets
  ceil((k-2)/2) of the true and clause A floor((k-2)/2) of them ("TRUE literals placed on
  the right"), the false ones fill up, so for odd k B has ceil(k/2) and A floor(k/2) true
  literals, for even k both have k/2.
- t TBLs (t = 2: Dual-TBL) on the same variables, alternately built from the true and the
  false literals; 2 t n clauses, every literal used t k times. Clause and literal order are
  shuffled. For odd k the two clause types are published as groups (partitioned
  encryption), which is what `PublicKey.ntrue` records.
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from math import gcd

from cho_scheme import PublicKey


@dataclass
class TblParams:
    levels: int
    cols: int
    k: int = 5                     # clause width
    t: int = 4                     # number of TBLs (Table 1: E-5SAT, t = 4)
    s: int | None = None           # MSE stride; default: smallest valid stride >= 2

    @property
    def n(self) -> int:
        return self.levels * self.cols

    def stride(self) -> int:
        valid = [s for s in range(2, self.cols) if gcd(s, self.cols) == 1
                 and s + self.k - 3 <= self.cols - 2]   # aux columns avoid columns c, c + 1
        s = self.s if self.s is not None else (valid or [0])[0]
        if s not in valid:
            raise ValueError(f"no valid stride {self.s} for {self.cols} columns, k = {self.k}")
        return s


def _tbl(D: list[list[int]], k: int, s: int, dominant_true: bool,
         rng: random.Random) -> list[list[int]]:
    """Clauses of one TBL with dominant literals D[level][column]."""
    levels, cols, aux = len(D), len(D[0]), k - 2
    perm = {}                    # (column, offset) -> permutations for dominant / complement
    for c in range(cols):
        for r in range(aux):
            p = rng.sample(range(levels), levels)
            q = p
            while any(a == b for a, b in zip(p, q)):    # SN 1 step 4: no x and -x side by side
                q = rng.sample(range(levels), levels)
            perm[c, r] = p, q
    hi = (aux + 1) // 2          # clause B: true aux from offsets < hi, false from the rest
    clauses = []
    for lv in range(levels):
        for c in range(cols):
            dom, comp = [], []
            for r in range(aux):
                cc = (c - s - r) % cols
                p, q = perm[cc, r]
                dom.append(D[p[lv]][cc])
                comp.append(-D[q[lv]][cc])
            true, false = (dom, comp) if dominant_true else (comp, dom)
            below = D[(lv + 1) % levels]
            clauses.append([D[lv][c], -below[(c + 1) % cols]] + true[:hi] + false[hi:])  # B
            clauses.append([D[lv][c], -below[c]] + false[:hi] + true[hi:])               # A
    return clauses


def keygen(params: TblParams, rng: random.Random) -> tuple[list[int], PublicKey]:
    n, k = params.n, params.k
    s = params.stride()
    x = [rng.randrange(2) for _ in range(n)]
    true_lit = [(v + 1) if x[v] else -(v + 1) for v in range(n)]
    clauses = []
    for tau in range(params.t):
        lits = [lit if tau % 2 == 0 else -lit for lit in true_lit]
        rng.shuffle(lits)
        D = [lits[i * params.cols:(i + 1) * params.cols] for i in range(params.levels)]
        for clause in _tbl(D, k, s, tau % 2 == 0, rng):
            rng.shuffle(clause)
            clauses.append(tuple(clause))
    rng.shuffle(clauses)
    ntrue = [sum(x[abs(lit) - 1] == (lit > 0) for lit in c) for c in clauses]
    return x, PublicKey(n, k // 2, clauses, ntrue)
