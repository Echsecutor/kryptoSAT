# Added
- `attack/`: ciphertext-only linear-algebra attack on the 2015 scheme (pure Python, no dependencies)
  - `linear_attack.py::attack(clauses, cipher, n, beta)` decides whether `g` or `g+1` lies in `span{t * NOT(c_j)}` by sparse GF(2) elimination. A returned bit is always correct
    ```python
    bit = 0 if not rest else 1 if rest == {0} else None   # rest = remainder of g
    ```
  - Multipliers are chosen from the ciphertext support (direct, tuple-mate windows, repair loop, wide neighbourhood)
  - `model.py`: reference model of keygen/encryption (paper variant and the PoC variant) plus readers for the PoC DIMACS/ANF files
  - `experiments.py` (`sim` and `poc` modes) and `test_attack.py` (`python3 -I -m unittest discover -s attack`)
  - Result: 100% of ciphertexts broken for β=2,3 at n=64..1024 (m=5n), including the recommended parameters and the C++ PoC output
- `attack/README.md`; the top-level `README.md` now marks the scheme as broken and gives a repository overview

# Changed
- `.gitignore`: ignore `bin/`, `test-out/`, `__pycache__/` and `.ruff_cache/`

# Security
- The 2015 kryptoSAT scheme, including the proof of honest encryption and multi-key variants, is broken by a passive polynomial-time attack. Do not use it
