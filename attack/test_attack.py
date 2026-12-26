"""python3 -I -m unittest discover -s attack   (standard library only)."""

import random
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import cho_attack  # noqa: E402
import cho_scheme  # noqa: E402
import cho_tbl  # noqa: E402
import fq  # noqa: E402
import lp_attack  # noqa: E402
import lp_scheme  # noqa: E402
from anf import evaluate, mul, negated_clause  # noqa: E402
from linear_attack import attack  # noqa: E402
from model import (decrypt, encrypt, keygen, read_ciphers, read_cleartext,  # noqa: E402
                   read_private_key, read_public_key)

CPP_ATTACK = Path(__file__).resolve().parent.parent / "bin" / "kryptoSAT-attack"


class AnfTest(unittest.TestCase):
    def test_negated_clause_vanishes_exactly_on_satisfying_points(self):
        poly = negated_clause((1, -2, 3))
        for point in range(8):
            satisfied = bool(point & 1) or not point & 2 or bool(point & 4)
            self.assertEqual(evaluate(poly, point), int(not satisfied))

    def test_mul_is_boolean(self):
        self.assertEqual(mul({1, 0}, {1}), set())   # (x+1)*x = 0
        self.assertEqual(mul({1}, {1}), {1})        # x*x = x


class SchemeTest(unittest.TestCase):
    def test_encryption_decrypts(self):
        rng = random.Random(1)
        priv, clauses = keygen(32, 160, 3, rng)
        for variant in ("paper", "poc"):
            for bit in (0, 1):
                self.assertEqual(decrypt(encrypt(clauses, bit, 3, rng, variant), priv), bit)


class AttackTest(unittest.TestCase):
    def test_attack_recovers_bit_without_private_key(self):
        for beta, variant in ((2, "paper"), (3, "paper"), (3, "poc")):
            rng = random.Random(7 + beta)
            for bit in (0, 1):
                with self.subTest(beta=beta, variant=variant, bit=bit):
                    _, clauses = keygen(64, 320, 3, rng)
                    cipher = encrypt(clauses, bit, beta, rng, variant)
                    self.assertEqual(attack(clauses, cipher, 64, beta).bit, bit)


class LevyPerretTest(unittest.TestCase):
    def test_clause_polynomial_vanishes_exactly_on_satisfying_points(self):
        q, T, F = 7, 3, 5
        pub = lp_scheme.PublicKey(lp_scheme.Params(3, q=q), T, F, [])
        poly = pub.clause_poly((1, -2, 3))
        for bits in range(8):
            point = [T if bits >> i & 1 else F for i in range(3)]
            satisfied = bool(bits & 1) or not bits & 2 or bool(bits & 4)
            self.assertEqual(fq.evaluate(poly, point, q) == 0, satisfied)

    def test_keygen_plants_y_and_no_two_clauses_share_two_literals(self):
        params = lp_scheme.Params(60, q=11)
        y, pub = lp_scheme.keygen(params, random.Random(3))
        self.assertEqual(len(pub.clauses), params.m)
        pairs = [frozenset(p) for c in pub.clauses
                 for p in ((c[0], c[1]), (c[0], c[2]), (c[1], c[2]))]
        self.assertEqual(len(pairs), len(set(pairs)))
        for c in pub.clauses:
            self.assertEqual(fq.evaluate(pub.clause_poly(c), y, params.q), 0)

    def test_attack_recovers_message_without_secret_key(self):
        for q, terms in ((65521, "lg"), (3, "sqrt"), (5, "ln")):
            with self.subTest(q=q, terms=terms):
                rng = random.Random(q)
                params = lp_scheme.Params(40, q=q, terms=terms)
                y, pub = lp_scheme.keygen(params, rng)
                msg = rng.randrange(q)
                cipher = lp_scheme.encrypt(pub, msg, rng)
                self.assertEqual(lp_scheme.decrypt(cipher, y, q), msg)
                self.assertEqual(lp_attack.attack(pub, cipher).message, msg)


class ChoTest(unittest.TestCase):
    def test_keygen_plants_x_with_exact_true_counts(self):
        for split in (False, True):
            with self.subTest(split=split):
                params = cho_scheme.Params(40, m=10, k=2, split=split)
                x, pub = cho_scheme.keygen(params, random.Random(5))
                occurrences = 2 * params.m * params.n
                self.assertGreater(len(pub.clauses), 0.9 * occurrences / (2 * params.k + split))
                for c, t in zip(pub.clauses, pub.ntrue):
                    self.assertEqual(len({abs(lit) for lit in c}), 2 * params.k + split)
                    self.assertEqual(sum(cho_scheme.is_true(lit, x) for lit in c), t)

    def test_encryption_decrypts(self):
        rng = random.Random(6)
        x, pub = cho_scheme.keygen(cho_scheme.Params(256), rng)   # Method 3 needs n >> 2^b
        for p in range(16):
            spec = cho_scheme.encrypt_swap(pub, p, 4, 200, rng)
            self.assertEqual(cho_scheme.decrypt_swap(spec, x, pub.k), p)
        x, pub = cho_scheme.keygen(cho_scheme.Params(64, split=True), rng)
        for p in (0, 5, 31):
            spec = cho_scheme.encrypt_split(pub, p, 32, rng)
            self.assertEqual(cho_scheme.decrypt_split(spec, x, pub.k), p)

    def test_attack_recovers_a_working_key_from_the_public_key(self):
        rng = random.Random(7)
        for split in (False, True):
            with self.subTest(split=split):
                x, pub = cho_scheme.keygen(cho_scheme.Params(256, split=split), rng)
                key = cho_attack.recover_key(pub).key
                expected = [x] if split else [x, [1 - v for v in x]]
                self.assertIn(key, expected)
                if not split:
                    spec = cho_scheme.encrypt_swap(pub, 9, 4, 200, rng)
                    self.assertEqual(cho_scheme.decrypt_swap(spec, key, pub.k), 9)


class ChoTblTest(unittest.TestCase):
    def test_keygen_balances_clauses_and_literal_uses(self):
        for k, t in ((3, 2), (4, 1), (5, 4)):
            with self.subTest(k=k, t=t):
                params = cho_tbl.TblParams(6, 8, k=k, t=t)
                x, pub = cho_tbl.keygen(params, random.Random(8))
                self.assertEqual(len(pub.clauses), 2 * t * params.n)
                uses = {}
                for c, ntrue in zip(pub.clauses, pub.ntrue):
                    self.assertEqual(len({abs(lit) for lit in c}), k)
                    self.assertIn(ntrue, {k // 2, (k + 1) // 2})
                    for lit in c:
                        uses[lit] = uses.get(lit, 0) + 1
                self.assertEqual(set(uses.values()), {t * k})          # Cho: mu = t k
                self.assertEqual(pub.ntrue.count(k // 2), len(pub.clauses) // (1 + k % 2))

    def test_attack_recovers_a_working_key(self):
        rng = random.Random(9)
        for k, t in ((5, 4), (4, 5)):
            with self.subTest(k=k):
                x, pub = cho_tbl.keygen(cho_tbl.TblParams(16, 16, k=k, t=t), rng)
                key = cho_attack.recover_key(pub).key
                self.assertIn(key, [x] if k % 2 else [x, [1 - v for v in x]])
                if k % 2:
                    spec = cho_scheme.encrypt_split(pub, 700, 1024, rng)
                    self.assertEqual(cho_scheme.decrypt_split(spec, key, pub.k), 700)
                else:
                    spec = cho_scheme.encrypt_swap(pub, 9, 4, 600, rng)
                    self.assertEqual(cho_scheme.decrypt_swap(spec, key, pub.k), 9)


@unittest.skipUnless(CPP_ATTACK.exists(), "C++ attack not built (make attack)")
class CppCrossTest(unittest.TestCase):
    """C++ keys and ciphertexts decrypt in the Python model, and both attacks agree."""

    def test_cpp_instances(self):
        for beta in (2, 3):
            with self.subTest(beta=beta), tempfile.TemporaryDirectory() as tmp:
                prefix = f"{tmp}/k"
                run = lambda *a: subprocess.run([str(CPP_ATTACK), *a], check=True,  # noqa: E731
                                                capture_output=True, text=True).stdout
                run("gen", "--n", "64", "--beta", str(beta), "--bits", "4", "--seed", str(beta),
                    "--out", prefix)
                n, clauses = read_public_key(Path(f"{prefix}.pub"))
                priv = read_private_key(Path(f"{prefix}.priv"))
                text = read_cleartext(Path(f"{prefix}.text"))
                ciphers = read_ciphers(Path(f"{prefix}.cipher"))
                self.assertEqual([decrypt(g, priv) for g in ciphers], text)
                python = [attack(clauses, g, n, beta) for g in ciphers]
                self.assertEqual([r.bit for r in python], text)
                rows = [line.split("|") for line in run("file", "--pub", f"{prefix}.pub", "--cipher",
                                                        f"{prefix}.cipher").splitlines()[2:]]
                self.assertEqual([int(r[2]) for r in rows], text)


if __name__ == "__main__":
    unittest.main()
