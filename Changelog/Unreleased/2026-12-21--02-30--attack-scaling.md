# Added
- `attack/experiments.py sim`: options for scaling experiments
  - `--beta log` uses the tuple length ceil(log2(m) / 3) suggested in the 2015 paper (k = 3), via the new helper `tuple_length()`
  - `--tsv FILE` appends one tab-separated line per trial: n, m, beta, broken, terms, columns, encrypt s, attack s
- `attack/README.md`: example invocations for both options

# Fixed
- `attack/linear_attack.py`: `_bits()` scanned all n bit positions of a monomial mask instead of only its set bits
  ```python
  # before: O(bit length) per call, dominated the attack at large n (43 of 53 s at n = 2048, beta = 2)
  return [1 << i for i in range(mask.bit_length()) if mask >> i & 1]
  # after: O(popcount)
  while mask:
      low = mask & -mask
      ...
  ```
  - Results (terms, columns, recovered bits) are unchanged for the same seeds; the attack is about three times faster at n = 2048
