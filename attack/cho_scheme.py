"""Reference model of the equilibrium-SAT public key scheme of Cho.

Source: K.-B. Cho, "Equilibrium SAT based PQC: New aegis against quantum computing",
arXiv:2512.02598, 2025. This model exists solely for research (testing the attack in
cho_attack.py); see attack/README.md.

- Private key x in {0,1}^n. Each of the 2n literals is used m times; the 2mn occurrences
  are split into those true and those false under x ("Public key and private key
  generation procedure", steps 1-6).
- Public key: clauses of 2k literals on distinct variables, exactly k of them true
  ("k-TRUE-clauses"). For Method 4, clauses of 2k+1 literals with k or k+1 true, published
  as two separate groups (`ntrue[j]` is public).
- Ciphertext: the literal spectrum (a_v, b_v) = occurrences of x_v and of NOT x_v among e
  drawn clauses. Satisfiability measure mu_x = sum_v a_v x_v + b_v (1 - x_v).
- Method 3 (b bits, p < 2^b): 2^b selected variables y_i get count difference |a - b| = i,
  the remaining clauses avoid them; swap the counts of y_p; decrypt p = |mu_x - k e|.
  Method 2 (one bit) is the case b = 1: bit 1 swaps the variable with equal counts
  (p = 0, no change), bit 0 one with different counts.
- Method 4: p clauses from the k-TRUE group and e - p from the (k+1)-TRUE group;
  decrypt p = (k+1) e - mu_x.
Method 1 is announced in the paper but not specified.
"""

from __future__ import annotations

import random
from dataclasses import dataclass

Clause = tuple[int, ...]           # literals +v / -v with 1-based variables, as in model.py


@dataclass
class Params:
    n: int
    m: int = 20                    # uses of each literal (Table 1)
    k: int = 2                     # true literals per clause; clause length 2k (+1 if split)
    split: bool = False            # Method 4 key: alternating k- and (k+1)-TRUE clauses


@dataclass
class PublicKey:
    n: int
    k: int
    clauses: list[Clause]
    ntrue: list[int]               # public only for split keys; k for every clause otherwise


Spectrum = tuple[list[int], list[int]]


def is_true(lit: int, x: list[int]) -> bool:
    return x[abs(lit) - 1] == (lit > 0)


def keygen(params: Params, rng: random.Random) -> tuple[list[int], PublicKey]:
    n, m, k = params.n, params.m, params.k
    x = [rng.randrange(2) for _ in range(n)]
    pools = {}
    for truth in (True, False):
        pool = [(v + 1) if (x[v] == 1) == truth else -(v + 1) for v in range(n) for _ in range(m)]
        rng.shuffle(pool)
        pools[truth] = pool
    clauses, ntrue = [], []
    while True:
        t = k + len(clauses) % 2 if params.split else k
        need = {True: t, False: (2 * k + 1 - t) if params.split else k}
        clause: list[int] = []
        for truth in (True, False):
            pool = pools[truth]
            for _ in range(need[truth]):
                used = {abs(lit) for lit in clause}
                # draw from the end of the shuffled pool, skipping variables already used
                idx = next((i for i in range(len(pool) - 1, max(-1, len(pool) - 200), -1)
                            if abs(pool[i]) not in used), None)
                if idx is None:            # pools (nearly) exhausted
                    return x, PublicKey(n, k, clauses, ntrue)
                clause.append(pool.pop(idx))
        clauses.append(tuple(clause))
        ntrue.append(t)


def spectrum(pub: PublicKey, selected: list[int]) -> Spectrum:
    a, b = [0] * pub.n, [0] * pub.n
    for j in selected:
        for lit in pub.clauses[j]:
            (a if lit > 0 else b)[abs(lit) - 1] += 1
    return a, b


def measure(spec: Spectrum, x: list[int]) -> int:
    a, b = spec
    return sum(a[v] if x[v] else b[v] for v in range(len(x)))


def encrypt_swap(pub: PublicKey, p: int, bits: int, e: int, rng: random.Random,
                 tries: int = 100) -> Spectrum:
    """Method 3 (Method 2 for bits = 1, p = 1 - bit): encode p < 2^bits. Variable y_i gets
    count difference i from i clauses holding the same literal of y_i and no other
    selected variable; the largest differences go to the variables with most such
    clauses. A new variable set is drawn if one falls short."""
    count = 2 ** bits
    for _ in range(tries):
        sel_vars = set(rng.sample(range(1, pub.n + 1), count))
        cand = {}
        for y in sel_vars:
            others = sel_vars - {y}
            by_sign = [[j for j, c in enumerate(pub.clauses)
                        if s * y in c and not others & {abs(lit) for lit in c}] for s in (1, -1)]
            cand[y] = max(by_sign, key=len)
        order = sorted(sel_vars, key=lambda y: len(cand[y]))     # y_0, ..., y_{count-1}
        if all(len(cand[y]) >= i for i, y in enumerate(order)):
            break
    else:
        raise ValueError("not enough clauses for the requested count differences")
    chosen = [j for i, y in enumerate(order) for j in rng.sample(cand[y], i)]
    rest = [j for j, c in enumerate(pub.clauses) if not sel_vars & {abs(lit) for lit in c}]
    chosen += rng.sample(rest, e - len(chosen))
    a, b = spectrum(pub, chosen)
    v = order[p] - 1
    a[v], b[v] = b[v], a[v]
    return a, b


def decrypt_swap(spec: Spectrum, x: list[int], k: int) -> int:
    e = sum(map(sum, spec)) // (2 * k)
    return abs(measure(spec, x) - k * e)


def encrypt_split(pub: PublicKey, p: int, e: int, rng: random.Random) -> Spectrum:
    """Method 4: p clauses from the k-TRUE group, e - p from the (k+1)-TRUE group."""
    low = [j for j, t in enumerate(pub.ntrue) if t == pub.k]
    high = [j for j, t in enumerate(pub.ntrue) if t == pub.k + 1]
    return spectrum(pub, rng.sample(low, p) + rng.sample(high, e - p))


def decrypt_split(spec: Spectrum, x: list[int], k: int) -> int:
    e = sum(map(sum, spec)) // (2 * k + 1)
    return (k + 1) * e - measure(spec, x)
