// GF(2) monomials in algebraic normal form, interned to 32-bit ids.
//
// A monomial is a sorted list of distinct variables (0-based, < kMaxVars); the empty list is
// the constant 1. Its id carries the degree in the top 4 bits and an index within that
// degree in the lower 28, so comparing ids compares (degree, index): a graded order.
// Ties within a degree are broken by interning order. Any total order gives the same
// span membership answers; the graded one keeps the rows t * NOT(c) nearly triangular.
#pragma once

#include <array>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <vector>

#include "storage.h"

using Var = uint16_t;
using MonoId = uint32_t;

constexpr int kMaxVars = 1 << 16;  // variables are uint16
constexpr int kIndexBits = 28;
constexpr int kMaxDegree = 15;
constexpr MonoId kConstant = 0;  // degree 0, index 0
constexpr MonoId kNone = ~MonoId{0};

inline int degree(MonoId id) { return static_cast<int>(id >> kIndexBits); }
inline uint32_t indexOf(MonoId id) { return id & ((MonoId{1} << kIndexBits) - 1); }

// Variables of a monomial: a sorted, duplicate-free span.
using Vars = std::span<const Var>;

class MonoTable {
public:
    MonoTable();

    MonoId intern(Vars vars);
    Vars vars(MonoId id) const {
        int d = degree(id);
        return {store_[d].at(uint64_t{indexOf(id)} * d), static_cast<size_t>(d)};
    }
    size_t count() const { return hash_.size(); }
    size_t count(int d) const { return count_[d]; }
    void reserve(size_t monomials);
    size_t bytes() const;

private:
    uint64_t hashOf(MonoId id) const;

    std::array<Chunked<Var>, kMaxDegree + 1> store_;
    std::array<uint32_t, kMaxDegree + 1> count_{};
    FlatHash<MonoId, kNone> hash_;
};

// A value per interned monomial, grown on demand (one Chunked array per degree).
template <class T>
class IdMap {
public:
    explicit IdMap(T fill) : fill_(fill) {}
    T get(MonoId id) const {
        const auto& a = arr_[degree(id)];
        return indexOf(id) < a.size() ? *a.at(indexOf(id)) : fill_;
    }
    T& operator[](MonoId id) {
        auto& a = arr_[degree(id)];
        while (a.size() <= indexOf(id)) a.grow(1, fill_);
        return *a.at(indexOf(id));
    }
    size_t bytes() const {
        size_t b = 0;
        for (const auto& a : arr_) b += a.bytes();
        return b;
    }

private:
    T fill_;
    std::array<Chunked<T>, kMaxDegree + 1> arr_;
};

// Scratch buffer for a union of two monomials (each of degree <= kMaxDegree).
using MonoBuf = std::array<Var, 2 * kMaxDegree>;

// Union of two sorted variable lists into out (x * x = x). Returns the length.
inline size_t unite(Vars a, Vars b, MonoBuf& out) {
    size_t i = 0, j = 0, k = 0;
    while (i < a.size() && j < b.size()) {
        if (a[i] < b[j]) out[k++] = a[i++];
        else if (b[j] < a[i]) out[k++] = b[j++];
        else out[k++] = a[i++], ++j;
    }
    while (i < a.size()) out[k++] = a[i++];
    while (j < b.size()) out[k++] = b[j++];
    if (k > kMaxDegree) throw std::length_error("monomial degree above 15");
    return k;
}

// A polynomial as a flat list of monomials (degree bytes plus concatenated variables),
// independent of any MonoTable. Used for ciphertexts and file I/O.
struct Anf {
    std::vector<uint8_t> deg;
    std::vector<Var> vars;

    size_t terms() const { return deg.size(); }
    void push(Vars v) {
        deg.push_back(static_cast<uint8_t>(v.size()));
        vars.insert(vars.end(), v.begin(), v.end());
    }
    template <class F>
    void forEach(F f) const {
        size_t off = 0;
        for (uint8_t d : deg) {
            f(Vars(vars.data() + off, d));
            off += d;
        }
    }
};

// Value of p at the point whose true variables are marked in point.
int evaluate(const Anf& p, const std::vector<uint8_t>& point);
