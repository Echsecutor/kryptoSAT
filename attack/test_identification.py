"""python3 -I -m unittest discover -s attack   (standard library only)."""

import random
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from identification import (HIDES, commit_round, extract, respond, sign,  # noqa: E402
                            to_lit, verify, verify_signature)
from model import keygen  # noqa: E402

# The toy key of the 2015 paper, Sec. I-A: priv = (1,1,0,0,1,0,0)
TOY_PRIV = 0b0010011
TOY_PUB = [(-1, -2, -3), (-1, 4, 5), (1, 6, 7)]


class IdentificationTest(unittest.TestCase):
    def setUp(self):
        self.rng = random.Random(7)
        self.n = 40
        self.priv, self.pub = keygen(self.n, 5 * self.n, rng=self.rng)

    def test_toy_round_pulls_back_literals_to_literals(self):
        sigma = [1, 2, 3, 4, 5, 6, 0]  # v -> v+1 (1-based: 7 -> 1)
        theta = [1, 0, 1, 0, 0, 1, 0]
        rnd = commit_round(TOY_PUB, TOY_PRIV, 7, "none", self.rng, sigma, theta)
        self.assertEqual(rnd.xi, [1, 1, 0, 1, 1, 0, 0])
        # (x7 v -x1 v x2) & (x7 v x3 v x4) & (-x7 v -x5 v x6), as (u, s) with 0-based u
        self.assertEqual(rnd.literals, [[(6, 0), (0, 1), (1, 0)], [(6, 0), (2, 0), (3, 0)],
                                        [(6, 1), (4, 1), (5, 0)]])
        resp = respond(rnd, 1, self.rng)
        self.assertEqual(extract(TOY_PUB, resp, "none"), {2: 0, 4: 1, 0: 1})

    def test_honest_rounds_verify_and_tampering_fails(self):
        for hide in HIDES:
            for challenge in (0, 1):
                rnd = commit_round(self.pub, self.priv, self.n, hide, self.rng)
                resp = respond(rnd, challenge, self.rng)
                self.assertTrue(verify(self.pub, self.n, rnd.commitment, challenge, resp))
                if challenge:
                    b, (w, s), salt = resp["opened"][0]
                    resp["opened"][0] = (b, (w, 1 - s), salt)
                else:
                    resp["theta"][0] ^= 1
                self.assertFalse(verify(self.pub, self.n, rnd.commitment, challenge, resp))

    def test_wrong_assignment_cannot_answer_challenge_1(self):
        unsatisfied = next(a for a in range(1 << self.n) if not all(
            any((a >> u & 1) != s for u, s in map(to_lit, c)) for c in self.pub))
        rnd = commit_round(self.pub, unsatisfied, self.n, "full", self.rng)
        with self.assertRaises(IndexError):  # some slot clause has no true literal
            respond(rnd, 1, self.rng)

    def test_extraction_reads_off_priv_unless_slots_are_hidden(self):
        for hide in HIDES:
            rnd = commit_round(self.pub, self.priv, self.n, hide, self.rng)
            found = extract(self.pub, respond(rnd, 1, self.rng), hide)
            self.assertTrue(all(self.priv >> u & 1 == v for u, v in found.items()))
            if hide == "full":
                self.assertEqual(found, {})
            else:
                self.assertGreater(len(found), self.n // 2)
            if hide == "none":  # every clause holds an opened true literal
                self.assertTrue(all(any(found.get(u) == 1 ^ s for u, s in map(to_lit, c))
                                    for c in self.pub))

    def test_signature(self):
        sig = sign(b"message", self.pub, self.priv, self.n, rounds=16, rng=self.rng)
        self.assertTrue(verify_signature(b"message", self.pub, self.n, sig))
        self.assertFalse(verify_signature(b"other", self.pub, self.n, sig))


if __name__ == "__main__":
    unittest.main()
