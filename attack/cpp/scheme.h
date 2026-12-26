// Reference model of the kryptoSAT scheme (arXiv 1507.08094), as in ../model.py:
// naive planted 3-SAT key generation and encryption g = y + sum NOT(c_j) * R_j.
// variant Poc reproduces src/encrypt.h (factor clause sigma(i + beta) for every R_{i,a}).
#pragma once

#include <array>
#include <cstdint>
#include <random>
#include <vector>

#include "monomial.h"

constexpr int kK = 3;  // literals per clause (the scheme and the PoC use 3-SAT)

struct PublicKey {
    int n = 0;
    std::vector<int32_t> lits;  // m * kK literals, DIMACS convention (+-(v+1))

    size_t m() const { return lits.size() / kK; }
    const int32_t* clause(size_t j) const { return lits.data() + j * kK; }
};

// Sorted variables, negated variables and positive variables of a clause.
struct ClauseVars {
    std::array<Var, kK> all{}, neg{}, pos{};
    int nneg = 0, npos = 0;

    explicit ClauseVars(const int32_t* c);
    Vars vars() const { return {all.data(), kK}; }
    Vars negs() const { return {neg.data(), static_cast<size_t>(nneg)}; }
};

// Terms of NOT(c) = prod over literals (positive x -> x + 1, negative not x -> x), each
// multiplied by t: t | neg | S for every subset S of the positive variables. f receives
// the variables of each term. Terms can repeat (and cancel) if t meets the clause.
template <class F>
void forEachNotClauseTerm(const ClauseVars& c, Vars t, F f) {
    std::array<Var, kK> s{};
    MonoBuf buf{}, term{};
    size_t tn = unite(t, c.negs(), buf);
    for (unsigned mask = 0; mask < (1u << c.npos); ++mask) {
        size_t sn = 0;
        for (int b = 0; b < c.npos; ++b)
            if (mask >> b & 1) s[sn++] = c.pos[b];
        size_t len = unite({buf.data(), tn}, {s.data(), sn}, term);
        f(Vars(term.data(), len));
    }
}

enum class Variant { Paper, Poc };

using Rng = std::mt19937_64;

PublicKey keygen(int n, size_t m, Rng& rng, std::vector<uint8_t>& priv);
// Largest tuple length: a product t * NOT(c) has degree <= beta * kK <= kMaxDegree.
constexpr int kMaxBeta = kMaxDegree / kK;

Anf encrypt(const PublicKey& pub, int bit, int beta, Rng& rng, Variant variant);
