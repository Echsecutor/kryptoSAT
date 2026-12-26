// Linear-algebra (ideal membership) attack on kryptoSAT ciphertexts: the C++ port of
// ../linear_attack.py (see its docstring for the method). Every element of
// V = span{ t * NOT(c_j) } vanishes at the private key, so 1 is not in V and the bit y of
// g = y + sum NOT(c_j) R_j is 0 iff g is in V and 1 iff g + 1 is in V.
//
// Deviations from the Python version (same membership answers, possibly other columns):
// graded order ties are broken by interning order instead of by bit pattern, and every
// repair round continues reducing the previous remainder instead of g (g in V iff the
// remainder is in V).
#pragma once

#include <cstddef>

#include "monomial.h"
#include "scheme.h"

struct AttackOptions {
    int beta = 3;
    int maxRounds = 10;
    size_t maxBytes = 0;  // memory budget of the attack's data structures, 0 = none
};

struct AttackResult {
    int bit = -1;            // recovered bit, -1 if neither g nor g + 1 lies in V
    size_t columns = 0;      // multiplier columns t * NOT(c_j) tried
    size_t rank = 0;         // rank of V
    size_t remainder = 0;    // terms left after reducing g
    int rounds = 0;          // repair rounds used
    size_t monomials = 0;    // distinct monomials interned
    size_t bytes = 0;        // peak bytes of the attack's own data structures
    double seconds = 0;
    bool budget = false;     // stopped because AttackOptions::maxBytes was exceeded
};

AttackResult attack(const PublicKey& pub, const Anf& cipher, const AttackOptions& opt);
