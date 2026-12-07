"""python3 -I -m unittest discover -s attack   (standard library only)."""

import random
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from anf import evaluate, mul, negated_clause  # noqa: E402
from linear_attack import attack  # noqa: E402
from model import decrypt, encrypt, keygen  # noqa: E402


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


if __name__ == "__main__":
    unittest.main()
