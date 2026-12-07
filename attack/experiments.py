"""Reproducible experiments for the linear-algebra attack.

  python3 -I attack/experiments.py sim --n 64 128 256 512 1024 --beta 2 3 --trials 10
  python3 -I attack/experiments.py poc --n 256 1024 --bits 8      # attacks bin/kryptoSAT output

Prints one markdown table row per parameter set.
"""

from __future__ import annotations

import argparse
import random
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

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


def simulate(args) -> None:
    print(HEADER)
    for beta in args.beta:
        for n in args.n:
            rng = random.Random(args.seed + 1000 * beta + n)
            results = []
            for _ in range(args.trials):
                priv, clauses = keygen(n, args.ratio * n, 3, rng)
                bit = rng.getrandbits(1)
                t0 = time.perf_counter()
                cipher = encrypt(clauses, bit, beta, rng, args.variant)
                t_enc = time.perf_counter() - t0
                assert decrypt(cipher, priv) == bit
                res = attack(clauses, cipher, n, beta)
                results.append((res.bit == bit, len(cipher), res.columns, t_enc, res.seconds))
            print(row(f"model ({args.variant})", n, args.ratio * n, beta, results), flush=True)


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


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="mode", required=True)
    for name in ("sim", "poc"):
        p = sub.add_parser(name)
        p.add_argument("--n", type=int, nargs="+", default=[64, 128, 256])
        p.add_argument("--ratio", type=int, default=5, help="clauses per variable, m/n")
    sim = sub.choices["sim"]
    sim.add_argument("--beta", type=int, nargs="+", default=[2, 3])
    sim.add_argument("--trials", type=int, default=10)
    sim.add_argument("--seed", type=int, default=2026)
    sim.add_argument("--variant", choices=["paper", "poc"], default="paper")
    pc = sub.choices["poc"]
    pc.add_argument("--bits", type=int, default=8)
    pc.add_argument("--poc-beta", type=int, default=3)
    args = parser.parse_args()
    (simulate if args.mode == "sim" else poc)(args)


if __name__ == "__main__":
    main()
