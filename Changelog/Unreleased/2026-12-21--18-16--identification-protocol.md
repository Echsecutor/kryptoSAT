# Added
- `attack/identification.py`: reference implementation of the identification protocol and Fiat-Shamir signature of the 2015 paper (v2/v3, Sec. V)
  - map `phi(x) = sigma(x) XOR theta` (variable permutation plus bit flip), the only bijections of B^n that send literals to literals, so the pulled-back formula is again a k-CNF
  - commitments `sha256(salt || data)`, 16-byte salts; signed literals are committed (the 2015 text writes unsigned variables)
  - `hide="full"`: literal commitments at slot `(pi(i), tau_i(a))` with uniform `pi`, `tau_i`; challenge 0 opens `sigma, theta, pi, tau` and all salts, challenge 1 opens `xi` and one true literal per slot clause
  - `hide="literals"` (`pi` = id) and `hide="none"` (slot = public position, the 2015 list taken literally) for the leak analysis; `extract()` reads private-key bits off a challenge-1 answer
    - `none`: slot `(i, a)` is the public literal `L_{i,a}`, true under priv, so `priv_u = 1 XOR s(i,a)`
    - `literals`: the variable sets of the public clauses selecting the same renamed variable intersect in one variable
  - `main()` prints one table row per n and mode. Measured (seed 1, n = 1024, m = 5n, 3 keys, one round each): `none` 1016.3, `literals` 1016.0, `full` 0 private-key bits per round; with `none`/`literals` every clause holds a recovered true literal
- `attack/test_identification.py`: the toy key of the 2015 paper (pull-back and `xi` for `sigma(v) = v+1`, `theta = (1,0,1,0,0,1,0)`), honest rounds and tampered openings for all modes, a non-satisfying assignment cannot answer challenge 1, extraction per mode, signatures
