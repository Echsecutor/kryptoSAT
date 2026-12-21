"""Reproducible experiments for the linear-algebra attack.

  python3 -I attack/experiments.py sim --n 64 128 256 512 1024 --beta 2 3 --trials 10
  python3 -I attack/experiments.py sim --n 64 128 --beta log --tsv runs.tsv  # per-trial data
  python3 -I attack/experiments.py poc --n 256 1024 --bits 8      # attacks bin/kryptoSAT output
  python3 -I attack/experiments.py lp --n 100 500 600 --terms lg sqrt --trials 10
                                       # Levy-dit-Vehel--Perret SAT-based Polly Cracker
  python3 -I attack/experiments.py cho --n 512 1024 --trials 5   # Cho equilibrium SAT
  python3 -I attack/experiments.py tbl --shape 16x16 16x32 --k 5 4 3 --t 4 5 2
                                       # Cho TBL-MSE keys (topology-induced equilibrium SAT)

Prints one markdown table row per parameter set.
"""

from __future__ import annotations

import argparse
import math
import random
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import cho_attack  # noqa: E402
import cho_scheme  # noqa: E402
import cho_tbl  # noqa: E402
import lp_attack  # noqa: E402
import lp_scheme  # noqa: E402
from linear_attack import attack  # noqa: E402
from model import (decrypt, encrypt, keygen, read_ciphers, read_cleartext,  # noqa: E402
                   read_public_key)

ROOT = Path(__file__).resolve().parent.parent
HEADER = ("| source | n | m | beta | trials | broken | mean terms of g | mean columns "
          "| mean encrypt s | mean attack s |\n|---|---|---|---|---|---|---|---|---|---|")


def row(source, n, m, beta, results):
    broken = sum(ok for ok, *_ in results)
    mean = lambda i: statistics.mean(r[i] for r in results)  # noqa: E731
    return (f"| {source} | {n} | {m} | {beta} | {len(results)} | {broken}/{len(results)} "
            f"| {mean(1):.0f} | {mean(2):.0f} | {mean(3):.2f} | {mean(4):.2f} |")


def tuple_length(beta: str, m: int, k: int = 3) -> int:
    """beta as given, or "log" for the 2015 suggestion ceil(log2(m) / k)."""
    return math.ceil(math.log2(m) / k) if beta == "log" else int(beta)


def simulate(args) -> None:
    print(HEADER)
    for beta_arg in args.beta:
        for n in args.n:
            m = args.ratio * n
            beta = tuple_length(beta_arg, m)
            rng = random.Random(args.seed + 1000 * beta + n)
            results = []
            for _ in range(args.trials):
                priv, clauses = keygen(n, m, 3, rng)
                bit = rng.getrandbits(1)
                t0 = time.perf_counter()
                cipher = encrypt(clauses, bit, beta, rng, args.variant)
                t_enc = time.perf_counter() - t0
                assert decrypt(cipher, priv) == bit
                res = attack(clauses, cipher, n, beta)
                results.append((res.bit == bit, len(cipher), res.columns, t_enc, res.seconds))
                if args.tsv:
                    with open(args.tsv, "a") as out:
                        out.write("\t".join(map(str, (n, m, beta, *results[-1]))) + "\n")
            print(row(f"model ({args.variant})", n, m, beta, results), flush=True)


def poc(args) -> None:
    binary = ROOT / "bin" / "kryptoSAT"
    if not binary.exists():
        sys.exit("bin/kryptoSAT missing: run make first")
    print(HEADER)
    for n in args.n:
        with tempfile.TemporaryDirectory() as tmp:
            run = lambda *a: subprocess.run([str(binary), "-b", *a], check=True,  # noqa: E731
                                            capture_output=True)
            run("-n", str(args.bits), "-m", "1", "-o", f"{tmp}/text")
            run("-g", "-n", str(n), "-m", str(args.ratio * n), "-o", f"{tmp}/key")
            t0 = time.perf_counter()
            run("-t", f"{tmp}/text.priv", "-k", f"{tmp}/key.pub", "-be", str(args.poc_beta),
                "-o", f"{tmp}/cipher")
            t_enc = (time.perf_counter() - t0) / args.bits
            _, clauses = read_public_key(Path(f"{tmp}/key.pub"))
            clear = read_cleartext(Path(f"{tmp}/text.priv"))
            results = []
            for bit, cipher in zip(clear, read_ciphers(Path(f"{tmp}/cipher.cipher"))):
                res = attack(clauses, cipher, n, args.poc_beta)
                results.append((res.bit == bit, len(cipher), res.columns, t_enc, res.seconds))
        print(row("kryptoSAT PoC binary", n, len(clauses), args.poc_beta, results), flush=True)


def levy_perret(args) -> None:
    print("| q | n | m | m' | h terms | trials | broken | mean terms of c | mean columns "
          "| mean repair rounds | mean encrypt s | mean attack s |\n"
          "|---|---|---|---|---|---|---|---|---|---|---|---|")
    for q in args.q:
        for terms in args.terms:
            for beta in args.beta:
                for n in args.n:
                    params = lp_scheme.Params(n, q=q, beta=beta, terms=terms)
                    rng = random.Random(args.seed + n + q)
                    res = []
                    for _ in range(args.trials):
                        y, pub = lp_scheme.keygen(params, rng)
                        msg = rng.randrange(q)
                        t0 = time.perf_counter()
                        cipher = lp_scheme.encrypt(pub, msg, rng)
                        t_enc = time.perf_counter() - t0
                        assert lp_scheme.decrypt(cipher, y, q) == msg
                        r = lp_attack.attack(pub, cipher)
                        res.append((r.message == msg, len(cipher), r.columns, r.rounds,
                                    t_enc, r.seconds))
                    mean = lambda i: statistics.mean(x[i] for x in res)  # noqa: E731
                    print(f"| {q} | {n} | {params.m} | {int(beta * params.m)} "
                          f"| {terms} ({params.h_terms}) | {len(res)} "
                          f"| {sum(x[0] for x in res)}/{len(res)} | {mean(1):.0f} "
                          f"| {mean(2):.0f} | {mean(3):.1f} | {mean(4):.2f} | {mean(5):.2f} |",
                          flush=True)


def _cho_run(pub, x, args, rng) -> tuple:
    """Key recovery, then `args.cts` ciphertexts decrypted with the recovered key: Method 4
    (partitioned, e = 2^split_bits, capped by the smaller clause group) for split keys,
    else Method 3 (e = 0.3 * clauses)."""
    r = cho_attack.recover_key(pub)
    split = len(pub.clauses[0]) % 2 == 1
    group = min(pub.ntrue.count(pub.k), pub.ntrue.count(pub.k + 1))
    ok_key = r.key in (x, [1 - v for v in x])
    ok_cts = 0
    for _ in range(args.cts if r.key else 0):
        if split:
            e = 2 ** min(args.split_bits, group.bit_length() - 1)
            p = rng.randrange(e)
            spec = cho_scheme.encrypt_split(pub, p, e, rng)
            assert cho_scheme.decrypt_split(spec, x, pub.k) == p
            ok_cts += cho_scheme.decrypt_split(spec, r.key, pub.k) == p
        else:
            p = rng.randrange(2 ** args.bits)
            spec = cho_scheme.encrypt_swap(pub, p, args.bits, int(0.3 * len(pub.clauses)), rng)
            assert cho_scheme.decrypt_swap(spec, x, pub.k) == p
            ok_cts += cho_scheme.decrypt_swap(spec, r.key, pub.k) == p
    return ok_key, ok_cts, r.rank, r.seconds, len(pub.clauses)


def _cho_rows(label: str, keys, args, rng) -> None:
    """Print one table row for the (x, pub) pairs produced lazily by `keys` (sharing `rng`)."""
    res = [_cho_run(pub, x, args, rng) for x, pub in keys]
    ranks = [r[2] for r in res]
    print(f"| {label} | {res[0][4]} | {len(res)} | {sum(r[0] for r in res)}/{len(res)} "
          f"| {sum(r[1] for r in res)}/{args.cts * len(res)} | {min(ranks)}-{max(ranks)} "
          f"| {statistics.mean(r[3] for r in res):.2f} |", flush=True)


def _cho_header(*cols: str) -> None:
    cols += ("clauses", "trials", "keys recovered", "ciphertexts decrypted", "GF(2) rank",
             "mean attack s")
    print("| " + " | ".join(cols) + " |\n" + "|---" * len(cols) + "|")


def cho(args) -> None:
    """Cho 2025: defaults are its Table 1, m = 20, clause length 4 with b = 4 (Methods
    2/3) and clause length 5 split with b = 10, e = 2^10 (Method 4)."""
    _cho_header("method", "clause length", "n")
    for n in args.n:
        for clause_len in args.clause_len:
            split = clause_len % 2 == 1
            params = cho_scheme.Params(n, m=args.m, k=clause_len // 2, split=split)
            rng = random.Random(args.seed + n + clause_len)
            _cho_rows(f"{'4' if split else '2/3'} | {clause_len} | {n}",
                      (cho_scheme.keygen(params, rng) for _ in range(args.trials)), args, rng)


def tbl(args) -> None:
    """Cho 2026 TBL-MSE keys (E-kSAT with t TBLs, levels x cols torus). Defaults: its
    Table 1, E-5SAT with t = 4, partitioned encryption with b = 10."""
    _cho_header("k", "t", "levels x cols", "n")
    for shape in args.shape:
        levels, cols = map(int, shape.split("x"))
        for k, t in zip(args.k, args.t):
            params = cho_tbl.TblParams(levels, cols, k=k, t=t)
            rng = random.Random(args.seed + params.n + k)
            _cho_rows(f"{k} | {t} | {shape} | {params.n}",
                      (cho_tbl.keygen(params, rng) for _ in range(args.trials)), args, rng)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="mode", required=True)
    for name in ("sim", "poc"):
        p = sub.add_parser(name)
        p.add_argument("--n", type=int, nargs="+", default=[64, 128, 256])
        p.add_argument("--ratio", type=int, default=5, help="clauses per variable, m/n")
    sim = sub.choices["sim"]
    sim.add_argument("--beta", nargs="+", default=["2", "3"],
                     help='tuple lengths; "log" means ceil(log2(m) / 3)')
    sim.add_argument("--tsv", help="append one tab-separated line per trial: n, m, beta, "
                     "broken, terms, columns, encrypt s, attack s")
    sim.add_argument("--trials", type=int, default=10)
    sim.add_argument("--seed", type=int, default=2026)
    sim.add_argument("--variant", choices=["paper", "poc"], default="paper")
    pc = sub.choices["poc"]
    pc.add_argument("--bits", type=int, default=8)
    pc.add_argument("--poc-beta", type=int, default=3)
    lp = sub.add_parser("lp")
    lp.add_argument("--n", type=int, nargs="+", default=[100, 500])
    lp.add_argument("--q", type=int, nargs="+", default=[65521])
    lp.add_argument("--terms", nargs="+", choices=["lg", "ln", "sqrt"], default=["lg"])
    lp.add_argument("--beta", type=float, nargs="+", default=[1 / 3])
    lp.add_argument("--trials", type=int, default=10)
    lp.add_argument("--seed", type=int, default=2003)
    ch = sub.add_parser("cho")
    ch.add_argument("--n", type=int, nargs="+", default=[512, 1024])
    ch.add_argument("--m", type=int, default=20, help="uses of each literal")
    ch.add_argument("--clause-len", type=int, nargs="+", default=[4, 8, 5],
                    help="even: Methods 2/3; odd: split key of Method 4")
    ch.add_argument("--seed", type=int, default=2025)
    tb = sub.add_parser("tbl")
    tb.add_argument("--shape", nargs="+", default=["16x16", "16x32"],
                    help="levels x columns of the torus, n = levels * columns")
    tb.add_argument("--k", type=int, nargs="+", default=[5, 4, 3], help="clause widths")
    tb.add_argument("--t", type=int, nargs="+", default=[4, 5, 2], help="TBLs, one per k")
    tb.add_argument("--seed", type=int, default=2026)
    for p in (ch, tb):
        p.add_argument("--bits", type=int, default=4, help="b of Method 3 (even k)")
        p.add_argument("--split-bits", type=int, default=10,
                       help="b of Method 4 / partitioned encryption, e = 2^b")
        p.add_argument("--trials", type=int, default=5)
        p.add_argument("--cts", type=int, default=10, help="ciphertexts per key")
    args = parser.parse_args()
    {"sim": simulate, "poc": poc, "lp": levy_perret, "cho": cho, "tbl": tbl}[args.mode](args)


if __name__ == "__main__":
    main()
