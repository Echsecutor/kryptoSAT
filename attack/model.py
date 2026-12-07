"""Reference model of the kryptoSAT scheme (arXiv 1507.08094) plus PoC file I/O.

Key generation follows src/kryptoSAT.h::generatePublicKey (naive planting).
Encryption follows the paper (eq. "encryption", J(i,a) = sigma(i+a-1), alpha = m).
variant="poc" reproduces src/encrypt.h, which multiplies every R_{i,a} of tuple i
with the clause sigma(i+beta) instead of sigma(i+a).
"""

from __future__ import annotations

import random
from pathlib import Path

from anf import Poly, clause_mask, evaluate, mul, negated_clause, submasks

Clause = tuple[int, ...]


def keygen(n: int, m: int, k: int = 3,
           rng: random.Random | None = None) -> tuple[int, list[Clause]]:
    """Return (private key as bit mask, list of m distinct planted k-clauses)."""
    rng = rng or random.Random()
    priv = rng.getrandbits(n)
    clauses: list[Clause] = []
    seen: set[frozenset[int]] = set()
    while len(clauses) < m:
        variables = rng.sample(range(1, n + 1), k)
        while True:
            clause = tuple(v if rng.getrandbits(1) else -v for v in variables)
            if any((priv >> (abs(lit) - 1) & 1) == (lit > 0) for lit in clause):
                break
        if frozenset(clause) not in seen:
            seen.add(frozenset(clause))
            clauses.append(clause)
    return priv, clauses


def random_function(var_mask: int, rng: random.Random) -> Poly:
    """Random ANF over the variables in var_mask, every monomial with probability 1/2."""
    return {mono for mono in submasks(var_mask) if rng.getrandbits(1)}


def encrypt(clauses: list[Clause], bit: int, beta: int = 3,
            rng: random.Random | None = None, variant: str = "paper") -> Poly:
    rng = rng or random.Random()
    m = len(clauses)
    sigma = list(range(m))
    rng.shuffle(sigma)
    masks = [clause_mask(c) for c in clauses]
    neg = [negated_clause(c) for c in clauses]
    cipher: Poly = {0} if bit else set()
    for i in range(m):
        tup = [sigma[(i + a) % m] for a in range(beta)]
        for a in range(beta):
            r_vars = 0
            for b in range(beta):
                if b != a:
                    r_vars |= masks[tup[b]]
            factor = neg[tup[a]] if variant == "paper" else neg[sigma[(i + beta) % m]]
            cipher ^= mul(random_function(r_vars, rng), factor)
    return cipher


def decrypt(cipher: Poly, priv: int) -> int:
    return evaluate(cipher, priv)


# ---------------------------------------------------------------- PoC file I/O

def _data_lines(path: Path):
    for line in Path(path).read_text().splitlines():
        if line and not line.startswith("c"):
            yield line.split()


def read_public_key(path: Path) -> tuple[int, list[Clause]]:
    """DIMACS CNF as written by kryptoSAT -> (n, clauses)."""
    n, clauses = 0, []
    for tok in _data_lines(path):
        if tok[0] == "p":
            n = int(tok[2])
        else:
            clauses.append(tuple(int(t) for t in tok[:-1]))
    return n, clauses


def read_private_key(path: Path) -> int:
    bits = "".join("".join(tok) for tok in _data_lines(path))
    return sum(1 << v for v, ch in enumerate(bits) if ch == "1")


def read_ciphers(path: Path) -> list[Poly]:
    """'p anf' blocks as written by kryptoSAT -> one polynomial per encrypted bit."""
    ciphers: list[Poly] = []
    for tok in _data_lines(path):
        if tok[0] == "p":
            ciphers.append(set())
        elif tok[0] != "s":
            mono = sum(1 << (int(v) - 1) for v in tok if v != "0")
            ciphers[-1] ^= {mono}
    return ciphers


def read_cleartext(path: Path) -> list[int]:
    return [int(ch) for tok in _data_lines(path) for ch in "".join(tok)]
