#include "monomial.h"

#include <algorithm>
#include <utility>

namespace {

constexpr size_t kBlockBytes = size_t{4} << 20;

uint64_t hashVars(Vars v) {
    uint64_t h = v.size();
    for (Var x : v) h = (h ^ x) * 0x9e3779b97f4a7c15ULL;
    return mix64(h);
}

}  // namespace

MonoTable::MonoTable()
    : store_([]<size_t... d>(std::index_sequence<d...>) {
          // degree-d runs tile a block exactly, so offset = index * d
          return std::array<Chunked<Var>, kMaxDegree + 1>{
              Chunked<Var>(d == 0 ? 1 : (kBlockBytes / sizeof(Var) / d) * d)...};
      }(std::make_index_sequence<kMaxDegree + 1>{})) {}

uint64_t MonoTable::hashOf(MonoId id) const { return hashVars(vars(id)); }

MonoId MonoTable::intern(Vars v) {
    int d = static_cast<int>(v.size());
    if (d > kMaxDegree) throw std::length_error("monomial degree above 15");
    auto eq = [&](MonoId id) { return degree(id) == d && std::ranges::equal(vars(id), v); };
    auto make = [&] {
        if (count_[d] >> kIndexBits) throw std::length_error("more than 2^28 monomials of one degree");
        store_[d].append(v.data(), v.size());
        return (static_cast<MonoId>(d) << kIndexBits) | count_[d]++;
    };
    return hash_.findOrInsert(hashVars(v), eq, make, [this](MonoId id) { return hashOf(id); }).first;
}

void MonoTable::reserve(size_t monomials) {
    hash_.reserve(monomials, [this](MonoId id) { return hashOf(id); });
}

size_t MonoTable::bytes() const {
    size_t b = hash_.bytes();
    for (const auto& s : store_) b += s.bytes();
    return b;
}

int evaluate(const Anf& p, const std::vector<uint8_t>& point) {
    int parity = 0;
    p.forEach([&](Vars v) {
        parity ^= std::ranges::all_of(v, [&](Var x) { return point[x] != 0; });
    });
    return parity;
}
