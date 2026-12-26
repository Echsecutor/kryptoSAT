#include "attack.h"

#include <algorithm>
#include <chrono>
#include <utility>
#include <vector>

#include "echelon.h"

namespace {

struct BudgetExceeded {};

// Calls f(subset) for every sub-list of the sorted list u (including empty and u).
template <class F>
void forEachSubset(Vars u, F f) {
    std::array<Var, kMaxDegree> buf{};
    for (uint32_t mask = 0; mask < (1u << u.size()); ++mask) {
        size_t len = 0;
        for (size_t b = 0; b < u.size(); ++b)
            if (mask >> b & 1) buf[len++] = u[b];
        f(Vars(buf.data(), len));
    }
}

// Calls f(combination) for every size-r combination of the indices 0..n-1.
template <class F>
void forEachCombination(size_t n, size_t r, F f) {
    if (r > n) return;
    std::vector<size_t> idx(r);
    for (size_t i = 0; i < r; ++i) idx[i] = i;
    while (true) {
        f(std::as_const(idx));
        size_t i = r;
        while (i > 0 && idx[i - 1] == n - r + i - 1) --i;
        if (i == 0) return;
        ++idx[i - 1];
        for (size_t j = i; j < r; ++j) idx[j] = idx[j - 1] + 1;
    }
}

uint64_t tripleKey(Var a, Var b, Var c) { return uint64_t{a} << 32 | uint64_t{b} << 16 | c; }
uint32_t pairKey(Var a, Var b) { return uint32_t{a} << 16 | b; }

// Clause lookups by variable, by variable triple and by variable pair.
struct ClauseIndex {
    std::vector<ClauseVars> cv;
    std::vector<uint32_t> varStart, varClauses;               // CSR: variable -> clauses
    std::vector<std::pair<uint64_t, uint32_t>> byTriple;      // sorted (triple key, clause)
    std::vector<std::pair<uint32_t, uint32_t>> byPair;        // sorted (pair key, clause)

    explicit ClauseIndex(const PublicKey& pub) : varStart(pub.n + 1, 0) {
        size_t m = pub.m();
        cv.reserve(m);
        for (size_t j = 0; j < m; ++j) cv.emplace_back(pub.clause(j));
        for (const auto& c : cv)
            for (Var v : c.vars()) ++varStart[v + 1];
        for (int v = 0; v < pub.n; ++v) varStart[v + 1] += varStart[v];
        varClauses.resize(varStart.back());
        std::vector<uint32_t> fill(varStart.begin(), varStart.end() - 1);
        for (uint32_t j = 0; j < m; ++j) {
            const auto& a = cv[j].all;
            for (Var v : a) varClauses[fill[v]++] = j;
            byTriple.emplace_back(tripleKey(a[0], a[1], a[2]), j);
            byPair.emplace_back(pairKey(a[0], a[1]), j);
            byPair.emplace_back(pairKey(a[0], a[2]), j);
            byPair.emplace_back(pairKey(a[1], a[2]), j);
        }
        std::ranges::sort(byTriple);
        std::ranges::sort(byPair);
    }

    std::span<const uint32_t> withVar(Var v) const {
        return {varClauses.data() + varStart[v], varStart[v + 1] - varStart[v]};
    }

    template <class Vec, class Key, class F>
    static void lookup(const Vec& index, Key key, F f) {
        auto it = std::ranges::lower_bound(index, key, {}, &Vec::value_type::first);
        for (; it != index.end() && it->first == key; ++it) f(it->second);
    }

    // f(j) for every clause whose variables all lie in mono.
    template <class F>
    void inside(Vars mono, F f) const {
        if (mono.size() < kK) return;
        forEachCombination(mono.size(), kK, [&](const std::vector<size_t>& c) {
            lookup(byTriple, tripleKey(mono[c[0]], mono[c[1]], mono[c[2]]), f);
        });
    }

    // f(j) for every clause sharing at least two variables with mono (repeats possible).
    template <class F>
    void sharingPair(Vars mono, F f) const {
        for (size_t a = 0; a < mono.size(); ++a)
            for (size_t b = a + 1; b < mono.size(); ++b) lookup(byPair, pairKey(mono[a], mono[b]), f);
    }
};

// Epoch-stamped membership marks: clear() is O(1).
class Marks {
public:
    explicit Marks(size_t n) : stamp_(n, 0) {}
    void clear() { ++epoch_; }
    bool test(size_t i) const { return stamp_[i] == epoch_; }
    bool set(size_t i) {  // returns true if i was not marked yet
        if (stamp_[i] == epoch_) return false;
        stamp_[i] = epoch_;
        return true;
    }

private:
    std::vector<uint32_t> stamp_;
    uint32_t epoch_ = 1;
};

class Attack {
public:
    Attack(const PublicKey& pub, const AttackOptions& opt)
        : opt_(opt), idx_(pub), varMark_(pub.n), clauseMark_(pub.m()) {}

    AttackResult run(const Anf& cipher) {
        auto start = std::chrono::steady_clock::now();
        std::vector<MonoId> g = internCipher(cipher);
        table_.reserve(5 * g.size());  // measured: about 4.7 monomials per term (beta = 3)
        std::vector<MonoId> rest = g;
        AttackResult res;
        auto open = [&] { return rest.size() - (!rest.empty() && rest.back() == kConstant); };
        try {
            for (bool wide : {false, true}) {
                candidates(g, wide);
                rest = ech_.reduce(std::move(rest));
                for (int r = 0; r < opt_.maxRounds && open(); ++r) {
                    ++res.rounds;
                    size_t before = used_.size();
                    for (MonoId id : rest)
                        if (id != kConstant) repair(id);
                    if (used_.size() == before) break;
                    rest = ech_.reduce(std::move(rest));
                }
                if (!open()) break;
            }
            res.bit = rest.empty() ? 0 : rest == std::vector<MonoId>{kConstant} ? 1 : -1;
        } catch (const BudgetExceeded&) {
            res.budget = true;  // the counts below show how far the attack got
        }
        res.columns = used_.size();
        res.rank = ech_.rank();
        res.remainder = rest.size();
        res.monomials = table_.count();
        res.bytes = std::max(peak_, bytes());
        res.seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
        return res;
    }

private:
    // Interns the terms of g; repeated terms cancel.
    std::vector<MonoId> internCipher(const Anf& cipher) {
        std::vector<MonoId> g;
        g.reserve(cipher.terms());
        cipher.forEach([&](Vars v) { g.push_back(table_.intern(v)); });
        std::ranges::sort(g, std::greater<>());
        std::vector<MonoId> out;
        for (size_t i = 0; i < g.size();) {
            size_t j = i;
            while (j < g.size() && g[j] == g[i]) ++j;
            if ((j - i) & 1) out.push_back(g[i]);
            i = j;
        }
        return out;
    }

    size_t bytes() const { return table_.bytes() + ech_.bytes() + used_.bytes() + extra_; }

    void checkBudget() {
        size_t b = bytes();
        peak_ = std::max(peak_, b);
        if (opt_.maxBytes && b > opt_.maxBytes) throw BudgetExceeded{};
    }

    // Adds the column t * NOT(c_j); t must not meet var(c_j).
    void add(uint32_t j, Vars t) {
        const ClauseVars& c = idx_.cv[j];
        MonoBuf buf;
        size_t len = unite(t, c.vars(), buf);
        MonoId lead = table_.intern({buf.data(), len});  // t * var(c_j) determines t
        if (!used_.insert(uint64_t{j} << 32 | lead)) return;
        row_.clear();
        // the lead is the only term of degree |t| + 3; do not look it up twice
        forEachNotClauseTerm(c, t, [&](Vars v) { row_.push_back(v.size() == len ? lead : table_.intern(v)); });
        std::ranges::sort(row_, std::greater<>());
        ech_.insert(row_);
        if ((used_.size() & 0xffff) == 0) checkBudget();
    }

    // Steps 1 and 2: direct multipliers and tuple-mate windows, clause by clause.
    void candidates(const std::vector<MonoId>& g, bool wide) {
        // links: clause j << 33 | direct << 32 | position of the monomial in g
        std::vector<uint64_t> links;
        std::vector<uint32_t> shared;
        for (uint32_t gi = 0; gi < g.size(); ++gi) {
            Vars mono = table_.vars(g[gi]);
            idx_.inside(mono, [&](uint32_t j) { links.push_back(uint64_t{j} << 33 | 1ULL << 32 | gi); });
            if (!wide) continue;
            shared.clear();
            idx_.sharingPair(mono, [&](uint32_t j) { shared.push_back(j); });
            std::ranges::sort(shared);
            auto dup = std::ranges::unique(shared);
            for (auto it = shared.begin(); it != dup.begin(); ++it) links.push_back(uint64_t{*it} << 33 | gi);
        }
        std::ranges::sort(links);
        extra_ = links.capacity() * sizeof(uint64_t);
        checkBudget();

        std::vector<Var> hood;
        std::vector<uint32_t> mates;
        auto link = links.begin();
        for (uint32_t j = 0; j < idx_.cv.size(); ++j) {
            const ClauseVars& c = idx_.cv[j];
            varMark_.clear();
            hood.assign(c.all.begin(), c.all.end());
            for (Var v : hood) varMark_.set(v);
            for (; link != links.end() && (*link >> 33) == j; ++link) {
                Vars mono = table_.vars(g[*link & 0xffffffff]);
                for (Var v : mono)
                    if (varMark_.set(v)) hood.push_back(v);
                if (*link >> 32 & 1) withoutClause(mono, c, [&](Vars t) { add(j, t); });
            }
            // tuple mates: other clauses lying entirely in the neighbourhood
            mates.clear();
            for (Var v : hood)
                for (uint32_t b : idx_.withVar(v)) {
                    const auto& a = idx_.cv[b].all;
                    if (b != j && a[0] == v && varMark_.test(a[1]) && varMark_.test(a[2])) mates.push_back(b);
                }
            forEachCombination(mates.size(), opt_.beta - 1, [&](const std::vector<size_t>& w) {
                std::vector<Var> u;
                for (size_t i : w)
                    for (Var v : idx_.cv[mates[i]].vars()) u.push_back(v);
                std::ranges::sort(u);
                u.erase(std::unique(u.begin(), u.end()), u.end());
                withoutClause(u, c, [&](Vars rest) { forEachSubset(rest, [&](Vars t) { add(j, t); }); });
            });
        }
        extra_ = 0;
    }

    // Step 3: every clause that could have produced mono proposes all multipliers t
    // inside mono minus var(c_j); it could if all its negated variables lie in mono.
    void repair(MonoId id) {
        Vars mono = table_.vars(id);
        varMark_.clear();
        for (Var v : mono) varMark_.set(v);
        clauseMark_.clear();
        for (Var v : mono)
            for (uint32_t j : idx_.withVar(v)) {
                const ClauseVars& c = idx_.cv[j];
                if (!clauseMark_.set(j) ||
                    !std::ranges::all_of(c.negs(), [&](Var x) { return varMark_.test(x); }))
                    continue;
                withoutClause(mono, c, [&](Vars u) { forEachSubset(u, [&](Vars t) { add(j, t); }); });
            }
    }

    // f(mono minus var(c)).
    template <class F>
    static void withoutClause(Vars mono, const ClauseVars& c, F f) {
        std::array<Var, kMaxDegree> buf{};
        size_t len = 0;
        for (Var v : mono)
            if (!std::ranges::binary_search(c.all, v)) buf[len++] = v;
        f(Vars(buf.data(), len));
    }

    AttackOptions opt_;
    ClauseIndex idx_;
    MonoTable table_;
    Echelon ech_;
    U64Set used_;  // (clause, leading monomial) of every column added
    Marks varMark_, clauseMark_;
    std::vector<MonoId> row_;
    size_t extra_ = 0, peak_ = 0;
};

}  // namespace

AttackResult attack(const PublicKey& pub, const Anf& cipher, const AttackOptions& opt) {
    if (opt.beta < 1 || opt.beta > kMaxBeta) throw std::invalid_argument("beta must be in [1, 5]");
    return Attack(pub, opt).run(cipher);
}
