# kryptoSAT

kryptoSAT is a proof-of-concept implementation of the SAT-based public key scheme proposed in [arXiv:1507.08094](http://arxiv.org/abs/1507.08094) (2015). It also contains a polynomial-time linear-algebra attack that breaks the scheme (2026). **The scheme is broken. Do not use it to protect data.**

## Repository overview

- `src/`, `Makefile`: the 2015 C++ proof of concept (key generation, encryption, decryption)
- `attack/`: the attack, a Python reference model of the scheme, tests and experiments ([attack/README.md](attack/README.md))
- `Changelog/`: change log entries

## Usage

```bash
make            # builds bin/kryptoSAT and runs a smoke test (output in test-out/)
bin/kryptoSAT -h

python3 -I -m unittest discover -s attack        # attack tests
python3 -I attack/experiments.py sim --n 256 --beta 3 --trials 5
```

## License

Copyright 2015-2026 Sebastian E. Schmittner <sebastian@schmittner.pw>

<img alt="GPLV3" style="border-width:0" src="http://www.gnu.org/graphics/gplv3-127x51.png" /><br />
kryptoSAT is free software: you can redistribute it
and/or modify it under the terms of the GNU General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.

kryptoSAT is distributed in the hope that it will
be useful, but WITHOUT ANY WARRANTY; without even the implied
warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with kryptoSAT.  If not, see
<http://www.gnu.org/licenses/>.
