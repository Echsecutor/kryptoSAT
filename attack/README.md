# kryptoSAT linear-algebra attack

A ciphertext-only attack on the 2015 kryptoSAT scheme ([arXiv:1507.08094](http://arxiv.org/abs/1507.08094)). It recovers each plaintext bit from the public key and the ciphertext by deciding ideal membership with sparse Gaussian elimination over GF(2). The same attack over F_q breaks the 2003 SAT-based Polly Cracker of Levy-dit-Vehel and Perret (`lp_*.py`). Gaussian elimination on the public key alone recovers the private key of the 2025 equilibrium-SAT scheme of Cho and of its 2026 topology-induced (TBL-MSE) variant (`cho_*.py`). Pure Python 3.10+ with no dependencies.

## Files

- `anf.py`: GF(2) polynomials in algebraic normal form (monomials as bit masks)
- `model.py`: reference model of the scheme (key generation, encryption as in the 2015 paper, `variant="poc"` as in `src/encrypt.h`) and readers for the PoC file formats
- `linear_attack.py`: the attack (`attack(clauses, cipher, n, beta)`)
- `experiments.py`: prints the result tables (one markdown row per parameter set)
- `fq.py`: sparse polynomials over a prime field F_q and a sparse echelon form
- `lp_scheme.py`: reference model of the SAT-based Polly Cracker of Levy-dit-Vehel and Perret (INRIA RR-4698, 2003) over F_q. Their clause generator `hgen2` is unpublished; the model reconstructs it from the report (balanced literal bag, discarding clauses the secret falsifies, no two clauses sharing two literals)
- `lp_attack.py`: the same ideal-membership attack over F_q (`attack(pub, cipher)` returns the plaintext)
- `cho_scheme.py`: reference model of the equilibrium-SAT scheme of K.-B. Cho ([arXiv:2512.02598](https://arxiv.org/abs/2512.02598), 2025): key generation, Methods 2 and 3 (literal-spectrum swaps) and Method 4 (split clause groups). See the note below
- `cho_tbl.py`: reference model of the TBL-MSE key generation of K.-B. Cho, "Topology-Induced Equilibrium-SAT-Based Post-Quantum Cryptography" ([arXiv:2612.12393](https://arxiv.org/abs/2612.12393), 2026): E-kSAT clauses from t toroidal binomial lattices with modular-stride auxiliary literals, read from its Supplementary Note 1 and Fig. SI1. Encryption is unchanged and uses `cho_scheme.py`
- `cho_attack.py`: key recovery (`recover_key(pub)`). A clause with exactly t true literals is a linear equation in the private key, which also holds modulo 2, so GF(2) elimination returns the key (up to complement for even clause length, which is an equally valid key). A returned key is checked against every clause
- `test_attack.py`: unit tests

## Usage

```bash
# tests
python3 -I -m unittest discover -s attack

# simulated keys and ciphertexts (2015 paper version of the encryption)
python3 -I attack/experiments.py sim --n 64 128 256 512 --beta 2 3 --trials 10
python3 -I attack/experiments.py sim --n 1024 --beta 3 --trials 3   # recommended 2015 parameters

# scaling: one tab-separated line per trial; "log" is the tuple length ceil(log2(m) / 3)
python3 -I attack/experiments.py sim --n 2048 4096 8192 16384 --beta 2 --trials 3 --tsv beta2.tsv
python3 -I attack/experiments.py sim --n 64 96 128 192 256 384 512 --beta log --trials 3 --tsv log.tsv

# ciphertexts produced by the original C++ proof of concept
make && python3 -I attack/experiments.py poc --n 128 256 1024 --bits 8

# Levy-dit-Vehel--Perret scheme at the parameters of their report (m = 3.5 n)
python3 -I attack/experiments.py lp --n 100 500 550 600 --terms ln lg sqrt --beta 0.3333333 0.25
python3 -I attack/experiments.py lp --q 3 5 7 --n 100 500 --terms lg sqrt --beta 0.3333333 1
python3 -I attack/experiments.py lp --n 1000 2000 4000 --trials 3   # larger keys

# Cho's equilibrium-SAT scheme at the parameters of its Table 1 (m = 20)
python3 -I attack/experiments.py cho --n 512 1024 --trials 5

# Cho's TBL-MSE keys: E-5SAT with t = 4 (its Table 1), E-4SAT t = 5, E-3SAT t = 2, E-6SAT t = 4
python3 -I attack/experiments.py tbl --shape 16x16 16x32 32x32 --k 5 4 3 6 --t 4 5 2 4
```

`attack()` returns the bit (`None` if it fails, i.e. neither `g` nor `g+1` lies in the span it built), the number of columns, the rank, the remainder size, the number of repair rounds and the time taken. A returned bit is always correct: every element of the span vanishes at the private key.

## Note on the model of Cho's scheme

`cho_scheme.py` and `cho_tbl.py` implement the schemes of Cho solely for research purposes: to generate test instances for the cryptanalysis in `cho_attack.py` and to show that the attack works. They are not implementations for use. The schemes are broken: do not use them to protect data. They are described in [arXiv:2512.02598](https://arxiv.org/abs/2512.02598) and [arXiv:2612.12393](https://arxiv.org/abs/2612.12393) and are the subject of patent rights of their author (among others KR 10-2837502, PCT/KR2025/095085). Nothing here grants or implies a license to those rights.
