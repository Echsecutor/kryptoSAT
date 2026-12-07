# Added
- Attack on the SAT-based Polly Cracker of Levy-dit-Vehel and Perret (INRIA RR-4698, 2003, https://inria.hal.science/inria-00071888/document)
  - `attack/fq.py`: sparse polynomials over a prime field (monomials packed into graded-lex int keys) and a monic sparse echelon form with heap-based reduction
  - `attack/lp_scheme.py`: reference model (keygen, encrypt, decrypt) over F_q. `hgen2` is unpublished, so the generator is reconstructed from the report: balanced literal bag, discard clauses falsified by y, no two clauses share two literals, and fresh literals are added when only used variables remain (the report's own rule; without it keygen could loop forever)
  - `attack/lp_attack.py`: the plaintext is the unique constant M with c - M in span{t p_j}. Direct step: every ciphertext monomial mu proposes (j, mu / x_a x_b x_c) for each clause j on variables a, b, c dividing mu (p_j is monic). Repair step: leftover monomials propose every (j, t) they can be a term of. All m clauses are candidates, so the secret choice of m' < m clauses is irrelevant
  - `experiments.py lp`: parameter table; `test_attack.py`: clause polynomial, keygen invariants, attack for q in {3, 5, 65521}
  - Result: 489/489 ciphertexts broken (n = 100 to 4000, beta in {1/4, 1/3, 1}, h with ln n, lg n or sqrt n terms, q in {3, 5, 7, 65521}); under 2 s at the report's parameters, about 5x encryption time
- `attack/README.md`: files and usage of the `lp` attack
