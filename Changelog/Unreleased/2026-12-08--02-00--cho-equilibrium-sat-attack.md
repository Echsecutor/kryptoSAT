# Added
- Key recovery for the equilibrium-SAT scheme of K.-B. Cho (arXiv:2512.02598, 2025)
  - `attack/cho_scheme.py`: research-only reference model (keygen with exactly k of 2k true literals per clause, literal-spectrum ciphertexts of Methods 2/3, split (2k+1)-clause groups of Method 4). Method 1 is unspecified in the source. Method 3 gives the selected variable y_i count difference i by drawing i clauses with the same literal of y_i and no other selected variable; the largest differences go to the variables with most such clauses, and the variable set is redrawn if one falls short (with m = 20 and 2^b = 16 a naive choice often fails)
  - `attack/cho_attack.py`: `recover_key(pub)`. Each clause is the integer equation `sum_{+v} x_v + sum_{-v} (1 - x_v) = t_j`, which also holds mod 2, so GF(2) elimination with int bit masks plus back substitution solves it; one free variable (the complement, for even clause length) is tried with both values, and the key is checked against every clause over the integers
  - `experiments.py cho`, three unit tests in `test_attack.py`
  - Result at the source's Table 1 parameters (m = 20, n = 512/1024, clause length 4 and 8, split clause length 5): 30/30 keys recovered, 300/300 ciphertexts decrypted with the recovered key, 0.25 s per key at n = 1024
- `attack/README.md`: files, usage, and a note that the model exists solely for research, that the scheme is broken, and that it is subject to its author's patent rights (no license implied)

# Fixed
- flake8 E127/E114/E116 in `attack/test_attack.py` and `attack/lp_scheme.py` (continuation and comment indentation)
