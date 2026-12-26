#include "scheme.h"

#include <algorithm>
#include <numeric>
#include <stdexcept>

namespace {

// Random bits drawn 64 at a time.
class Bits {
public:
    explicit Bits(Rng& rng) : rng_(rng) {}
    bool next() {
        if (left_ == 0) word_ = rng_(), left_ = 64;
        --left_;
        return (word_ >> left_) & 1;
    }

private:
    Rng& rng_;
    uint64_t word_ = 0;
    int left_ = 0;
};

}  // namespace

ClauseVars::ClauseVars(const int32_t* c) {
    for (int i = 0; i < kK; ++i) {
        auto v = static_cast<Var>(std::abs(c[i]) - 1);
        all[i] = v;
        (c[i] < 0 ? neg[nneg++] : pos[npos++]) = v;
    }
    std::sort(all.begin(), all.end());
    std::sort(neg.begin(), neg.begin() + nneg);
    std::sort(pos.begin(), pos.begin() + npos);
}

PublicKey keygen(int n, size_t m, Rng& rng, std::vector<uint8_t>& priv) {
    if (n < kK || n > kMaxVars) throw std::invalid_argument("n must be in [3, 65536]");
    Bits bits(rng);
    priv.assign(n, 0);
    for (auto& x : priv) x = bits.next();
    PublicKey pub{n, {}};
    pub.lits.reserve(m * kK);
    U64Set seen;
    std::uniform_int_distribution<int> pick(0, n - 1);
    while (pub.m() < m) {
        std::array<int32_t, kK> c{};
        for (int i = 0; i < kK; ++i) {
            int v;
            do v = pick(rng);
            while (std::find(c.begin(), c.begin() + i, v + 1) != c.begin() + i);
            c[i] = v + 1;
        }
        bool sat;
        do {
            sat = false;
            for (auto& lit : c) {
                lit = bits.next() ? std::abs(lit) : -std::abs(lit);
                sat |= priv[std::abs(lit) - 1] == (lit > 0);
            }
        } while (!sat);
        std::array<int32_t, kK> key = c;  // a clause is a set of literals
        std::sort(key.begin(), key.end());
        uint64_t packed = 0;
        for (int32_t lit : key) packed = packed << 21 | static_cast<uint32_t>(lit + 0x10000);
        if (seen.insert(packed)) pub.lits.insert(pub.lits.end(), c.begin(), c.end());
    }
    return pub;
}

Anf encrypt(const PublicKey& pub, int bit, int beta, Rng& rng, Variant variant) {
    if (beta < 1 || beta > kMaxBeta) throw std::invalid_argument("beta must be in [1, 5]");
    size_t m = pub.m();
    std::vector<uint32_t> sigma(m);
    std::iota(sigma.begin(), sigma.end(), 0);
    std::shuffle(sigma.begin(), sigma.end(), rng);
    std::vector<ClauseVars> cv;
    cv.reserve(m);
    for (size_t j = 0; j < m; ++j) cv.emplace_back(pub.clause(j));

    MonoTable table;
    IdMap<uint8_t> parity(0);
    auto toggle = [&](Vars v) { parity[table.intern(v)] ^= 1; };
    if (bit) toggle({});
    Bits bits(rng);
    std::vector<Var> u, r;
    for (size_t i = 0; i < m; ++i) {
        for (int a = 0; a < beta; ++a) {
            u.clear();  // variables of R_{i,a}: those of the other clauses of the tuple
            for (int b = 0; b < beta; ++b)
                if (b != a) for (Var v : cv[sigma[(i + b) % m]].vars()) u.push_back(v);
            std::sort(u.begin(), u.end());
            u.erase(std::unique(u.begin(), u.end()), u.end());
            const ClauseVars& factor = cv[sigma[(i + (variant == Variant::Paper ? a : beta)) % m]];
            for (uint32_t mask = 0; mask < (1u << u.size()); ++mask) {
                if (!bits.next()) continue;  // every monomial of R with probability 1/2
                r.clear();
                for (size_t b = 0; b < u.size(); ++b)
                    if (mask >> b & 1) r.push_back(u[b]);
                forEachNotClauseTerm(factor, r, toggle);
            }
        }
    }
    Anf cipher;
    for (int d = 0; d <= kMaxDegree; ++d)
        for (uint32_t idx = 0; idx < table.count(d); ++idx) {
            MonoId id = static_cast<MonoId>(d) << kIndexBits | idx;
            if (parity.get(id)) cipher.push(table.vars(id));
        }
    return cipher;
}
