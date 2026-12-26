"""Identification and Fiat-Shamir signature of kryptoSAT (arXiv 1507.08094 v2/v3, Sec. V).

One round proves knowledge of a satisfying assignment priv of the public k-CNF pub
(clauses of signed 1-based variables, as in model.py):

1. Alice draws phi(x) = sigma(x) XOR theta, a permutation of the variables followed by a
   bit flip, and commits (salted SHA-256) to xi = phi^-1(priv) and to every pulled-back
   literal phi^*L_{i,a}, which she places at the slot (pi(i), tau_i(a)).
2. Challenge 0: she opens sigma, theta, pi, the tau_i and all literal salts; Bob
   recomputes every commitment. Challenge 1: she opens xi and, in every slot clause, one
   literal that is true at xi; Bob checks these openings and the truth values.

`hide` says how the slots relate to the public positions (i, a):
  "full"      pi and the tau_i are uniform: challenge 1 shows xi (uniform) and the opened
              literals, i.e. how many slot clauses select each renamed variable
  "literals"  pi = id: the clause order is public, so intersections of the public clauses
              identify the opened variables (see `extract`)
  "none"      slot = position, the ordered list of the 2015 text taken literally:
              challenge 1 reveals priv on every opened variable
"""

from __future__ import annotations

import argparse
import hashlib
import random
import secrets
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from model import keygen  # noqa: E402

Lit = tuple[int, int]  # (u, s) = the literal x_u XOR s on 0-based variable u: true iff x_u != s
HIDES = ("full", "literals", "none")


def to_lit(signed: int) -> Lit:
    return abs(signed) - 1, int(signed < 0)


def commit(data: bytes) -> tuple[bytes, bytes]:
    salt = secrets.token_bytes(16)
    return hashlib.sha256(salt + data).digest(), salt


def opens(digest: bytes, data: bytes, salt: bytes) -> bool:
    return hashlib.sha256(salt + data).digest() == digest


def encode(lit: Lit) -> bytes:
    return f"{lit[0]},{lit[1]}".encode()


def is_permutation(p: list[int], size: int) -> bool:
    return sorted(p) == list(range(size))


def slot_literals(pub: list[tuple[int, ...]], sigma: list[int], theta: list[int],
                  pi: list[int], tau: list[list[int]]) -> list[list[Lit]]:
    """phi^*L_{i,a} = x_{sigma^-1(u)} XOR theta_u XOR s at slot (pi(i), tau_i(a))."""
    sigma_inv = [0] * len(sigma)
    for v, image in enumerate(sigma):
        sigma_inv[image] = v
    slots: list[list[Lit]] = [[(0, 0)] * len(c) for c in pub]
    for i, clause in enumerate(pub):
        for a, signed in enumerate(clause):
            u, s = to_lit(signed)
            slots[pi[i]][tau[i][a]] = (sigma_inv[u], s ^ theta[u])
    return slots


@dataclass
class Round:
    """Alice's secret state of one round; `commitment` is what she sends to Bob."""
    sigma: list[int]
    theta: list[int]
    pi: list[int]
    tau: list[list[int]]
    xi: list[int]
    xi_salt: bytes
    literals: list[list[Lit]]
    salts: list[list[bytes]]
    commitment: tuple[bytes, list[list[bytes]]]


def commit_round(pub: list[tuple[int, ...]], priv: int, n: int, hide: str = "full",
                 rng: random.Random | None = None, sigma: list[int] | None = None,
                 theta: list[int] | None = None) -> Round:
    rng = rng or random.Random()
    sigma = sigma or rng.sample(range(n), n)
    theta = theta or [rng.getrandbits(1) for _ in range(n)]
    m = len(pub)
    pi = rng.sample(range(m), m) if hide == "full" else list(range(m))
    tau = [rng.sample(range(len(c)), len(c)) if hide != "none" else list(range(len(c)))
           for c in pub]
    xi = [(priv >> u & 1) ^ theta[u] for u in sigma]  # xi_v = priv_u XOR theta_u, u = sigma(v)
    literals = slot_literals(pub, sigma, theta, pi, tau)
    xi_digest, xi_salt = commit(bytes(xi))
    opened = [[commit(encode(lit)) for lit in clause] for clause in literals]
    return Round(sigma, theta, pi, tau, xi, xi_salt, literals,
                 [[salt for _, salt in clause] for clause in opened],
                 (xi_digest, [[digest for digest, _ in clause] for clause in opened]))


def respond(rnd: Round, challenge: int, rng: random.Random | None = None) -> dict:
    if challenge == 0:
        return {"sigma": rnd.sigma, "theta": rnd.theta, "pi": rnd.pi, "tau": rnd.tau,
                "salts": rnd.salts}
    rng = rng or random.Random()
    opened = []
    for clause, salts in zip(rnd.literals, rnd.salts):
        b = rng.choice([b for b, (w, s) in enumerate(clause) if rnd.xi[w] != s])
        opened.append((b, clause[b], salts[b]))
    return {"xi": rnd.xi, "xi_salt": rnd.xi_salt, "opened": opened}


def verify(pub: list[tuple[int, ...]], n: int, commitment: tuple[bytes, list[list[bytes]]],
           challenge: int, resp: dict) -> bool:
    xi_digest, digests = commitment
    if set(resp) != ({"sigma", "theta", "pi", "tau", "salts"} if challenge == 0
                     else {"xi", "xi_salt", "opened"}):
        return False
    if challenge == 0:
        sigma, theta, pi, tau = resp["sigma"], resp["theta"], resp["pi"], resp["tau"]
        if not (is_permutation(sigma, n) and is_permutation(pi, len(pub)) and len(theta) == n
                and set(theta) <= {0, 1}
                and all(is_permutation(t, len(c)) for t, c in zip(tau, pub))):
            return False
        literals = slot_literals(pub, sigma, theta, pi, tau)
        return all(opens(d, encode(lit), salt)
                   for ds, lits, salts in zip(digests, literals, resp["salts"])
                   for d, lit, salt in zip(ds, lits, salts))
    xi = resp["xi"]
    return (len(xi) == n and opens(xi_digest, bytes(xi), resp["xi_salt"])
            and len(resp["opened"]) == len(digests)
            and all(0 <= b < len(ds) and opens(ds[b], encode((w, s)), salt) and xi[w] != s
                    for ds, (b, (w, s), salt) in zip(digests, resp["opened"])))


def extract(pub: list[tuple[int, ...]], resp: dict, hide: str) -> dict[int, int]:
    """Values of priv that Bob reads off a challenge-1 response (empty for hide="full").

    "none": slot j, b holds the pull-back of the public literal pub[j][b], true under priv.
    "literals": a renamed variable w opened in the slot clauses j_1, j_2, ... is one of
    the variables common to pub[j_1], pub[j_2], ...; a unique candidate u identifies w,
    and the public sign of u in pub[j] gives priv_u.
    """
    found: dict[int, int] = {}
    if hide == "none":
        for j, (b, _, _) in enumerate(resp["opened"]):
            u, s = to_lit(pub[j][b])
            found[u] = 1 ^ s
    elif hide == "literals":
        candidates: dict[int, set[int]] = {}
        for j, (_, (w, _), _) in enumerate(resp["opened"]):
            variables = {to_lit(signed)[0] for signed in pub[j]}
            candidates[w] = candidates.get(w, variables) & variables
        changed = True
        while changed:  # an identified variable is no candidate for another one
            known = {next(iter(c)) for c in candidates.values() if len(c) == 1}
            changed = False
            for c in candidates.values():
                if len(c) > 1 and c & known:
                    c -= known
                    changed = True
        for j, (_, (w, _), _) in enumerate(resp["opened"]):
            if len(candidates[w]) == 1:
                u = next(iter(candidates[w]))
                found[u] = 1 ^ next(s for v, s in map(to_lit, pub[j]) if v == u)
    return found


def selection_profile(resp: dict) -> list[int]:
    """What a fully hidden challenge-1 response shows besides xi: the sorted numbers of
    slot clauses that select each opened renamed variable."""
    return sorted(Counter(w for _, (w, _), _ in resp["opened"]).values(), reverse=True)


def challenge_bits(message: bytes, commitments: list, rounds: int) -> list[int]:
    h = hashlib.shake_256(message)
    for xi_digest, digests in commitments:
        h.update(xi_digest + b"".join(d for ds in digests for d in ds))
    stream = int.from_bytes(h.digest((rounds + 7) // 8), "big")
    return [stream >> r & 1 for r in range(rounds)]


def sign(message: bytes, pub: list[tuple[int, ...]], priv: int, n: int, rounds: int = 128,
         hide: str = "full", rng: random.Random | None = None) -> tuple[list, list]:
    rng = rng or random.Random()
    states = [commit_round(pub, priv, n, hide, rng) for _ in range(rounds)]
    commitments = [s.commitment for s in states]
    bits = challenge_bits(message, commitments, rounds)
    return commitments, [respond(s, e, rng) for s, e in zip(states, bits)]


def verify_signature(message: bytes, pub: list[tuple[int, ...]], n: int,
                     signature: tuple[list, list]) -> bool:
    commitments, responses = signature
    bits = challenge_bits(message, commitments, len(commitments))
    return len(responses) == len(commitments) and all(
        verify(pub, n, c, e, r) for c, e, r in zip(commitments, bits, responses))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--n", type=int, nargs="+", default=[256, 1024])
    parser.add_argument("--ratio", type=float, default=5.0, help="clauses per variable")
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--seed", type=int, default=1)
    args = parser.parse_args()
    rng = random.Random(args.seed)
    print("| n | m | hide | trials | verified | mean priv bits read off | "
          "all clauses covered | profile, first key (largest counts) |\n"
          "|---|---|---|---|---|---|---|---|")
    for n in args.n:
        m = round(args.ratio * n)
        keys = [keygen(n, m, rng=rng) for _ in range(args.trials)]
        for hide in HIDES:
            ok, bits, covered, profiles = 0, [], 0, []
            for priv, pub in keys:
                rnd = commit_round(pub, priv, n, hide, rng)
                resp = respond(rnd, 1, rng)
                ok += verify(pub, n, rnd.commitment, 1, resp)
                found = extract(pub, resp, hide)
                assert all(priv >> u & 1 == value for u, value in found.items())
                bits.append(len(found))
                covered += all(any(found.get(u) == 1 ^ s for u, s in map(to_lit, c))
                               for c in pub)
                profiles.append(selection_profile(resp)[:5])
            print(f"| {n} | {m} | {hide} | {args.trials} | {ok} | {sum(bits) / len(bits):.1f} "
                  f"| {covered} | {profiles[0]} |")


if __name__ == "__main__":
    main()
