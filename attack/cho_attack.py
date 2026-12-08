"""Key recovery for the equilibrium-SAT scheme of Cho from the public key alone.

A clause c_j with exactly t_j true literals under x is the linear equation
    sum_{+v in c_j} x_v + sum_{-v in c_j} (1 - x_v) = t_j          over the integers,
so it also holds modulo 2:  sum_{v in var(c_j)} x_v = t_j + #negative literals (mod 2).
Gaussian elimination over GF(2) (rows as int bit masks) solves the system. For clauses
of length 2k the all-ones vector is in the kernel (x and its complement both satisfy
every clause, and both decrypt), so the rank is at most n - 1; for the split keys of
Method 4 it can be n. A candidate is returned only if it satisfies every clause over the
integers, so a returned key is always a valid private key.
"""

from __future__ import annotations

import time
from dataclasses import dataclass

from cho_scheme import PublicKey, is_true


@dataclass
class AttackResult:
    key: list[int] | None          # a valid private key, None if elimination left it open
    rank: int                      # GF(2) rank of the clause system
    seconds: float


def _rows(pub: PublicKey):
    for clause, t in zip(pub.clauses, pub.ntrue):
        mask = 0
        for lit in clause:
            mask |= 1 << (abs(lit) - 1)
        rhs = (t + sum(lit < 0 for lit in clause)) & 1
        yield mask | rhs << pub.n


def recover_key(pub: PublicKey) -> AttackResult:
    t0 = time.perf_counter()
    n, low = pub.n, (1 << pub.n) - 1
    pivots: dict[int, int] = {}            # leading (highest) variable bit -> row
    for row in _rows(pub):
        while row & low:
            lead = (row & low).bit_length() - 1
            if lead not in pivots:
                pivots[lead] = row
                break
            row ^= pivots[lead]
        else:
            if row:                        # 0 = 1: inconsistent, cannot happen for a valid key
                return AttackResult(None, len(pivots), time.perf_counter() - t0)
    free = [v for v in range(n) if v not in pivots]
    key = None
    if len(free) <= 1:
        for lam in (0, 1):
            # back substitution in increasing order of the leading variable: every other
            # variable of a pivot row is smaller and therefore already assigned
            value = [0] * n
            if free:
                value[free[0]] = lam
            for lead in sorted(pivots):
                row = pivots[lead]
                bit = row >> n & 1
                rest = row & low & ~(1 << lead)
                while rest:
                    v = rest.bit_length() - 1
                    bit ^= value[v]
                    rest &= ~(1 << v)
                value[lead] = bit
            if all(sum(is_true(lit, value) for lit in c) == t
                   for c, t in zip(pub.clauses, pub.ntrue)):
                key = value
                break
    return AttackResult(key, len(pivots), time.perf_counter() - t0)
