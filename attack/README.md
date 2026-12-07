# kryptoSAT linear-algebra attack

A ciphertext-only attack on the 2015 kryptoSAT scheme ([arXiv:1507.08094](http://arxiv.org/abs/1507.08094)). It recovers each plaintext bit from the public key and the ciphertext by deciding ideal membership with sparse Gaussian elimination over GF(2). Pure Python 3.10+ with no dependencies.

## Files

- `anf.py`: GF(2) polynomials in algebraic normal form (monomials as bit masks)
- `model.py`: reference model of the scheme (key generation, encryption as in the 2015 paper, `variant="poc"` as in `src/encrypt.h`) and readers for the PoC file formats
- `linear_attack.py`: the attack (`attack(clauses, cipher, n, beta)`)
- `experiments.py`: prints the result table (one markdown row per parameter set)
- `test_attack.py`: unit tests

## Usage

```bash
# tests
python3 -I -m unittest discover -s attack

# simulated keys and ciphertexts (2015 paper version of the encryption)
python3 -I attack/experiments.py sim --n 64 128 256 512 --beta 2 3 --trials 10
python3 -I attack/experiments.py sim --n 1024 --beta 3 --trials 3   # recommended 2015 parameters

# ciphertexts produced by the original C++ proof of concept
make && python3 -I attack/experiments.py poc --n 128 256 1024 --bits 8
```

`attack()` returns the bit (`None` if it fails, i.e. neither `g` nor `g+1` lies in the span it built), the number of columns, the rank, the remainder size, the number of repair rounds and the time taken. A returned bit is always correct: every element of the span vanishes at the private key.
