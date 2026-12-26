// Memory-lean containers shared by the attack and the scheme model.
//
// Chunked<T>: append-only storage in fixed-size blocks. Growth never copies, so there
// is no transient 2-3x peak as with std::vector doubling, and offsets stay valid.
// FlatHash<Slot>: open-addressing hash set of fixed-size slots (linear probing).
#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <vector>

template <class T>
class Chunked {
public:
    // blockElems: elements per block. Runs never cross a block, so runs of a fixed
    // length that divides blockElems are laid out without gaps (offset = index * len).
    explicit Chunked(size_t blockElems = (size_t{4} << 20) / sizeof(T)) : block_(blockElems) {}

    // Appends a contiguous run of len elements initialised to fill; returns its offset.
    uint64_t grow(size_t len, T fill = T{}) {
        uint64_t off = reserveRun(len);
        std::fill_n(at(off), len, fill);
        return off;
    }

    uint64_t append(const T* src, size_t len) {
        uint64_t off = reserveRun(len);
        if (len) std::memcpy(at(off), src, len * sizeof(T));
        return off;
    }

    T* at(uint64_t off) { return blocks_[off / block_].get() + off % block_; }
    const T* at(uint64_t off) const { return blocks_[off / block_].get() + off % block_; }
    uint64_t size() const { return blocks_.empty() ? 0 : (blocks_.size() - 1) * block_ + fill_; }
    size_t bytes() const { return blocks_.size() * block_ * sizeof(T); }

private:
    uint64_t reserveRun(size_t len) {
        if (len > block_) throw std::length_error("Chunked: run longer than a block");
        if (blocks_.empty() || fill_ + len > block_) {
            blocks_.push_back(std::make_unique_for_overwrite<T[]>(block_));
            fill_ = 0;
        }
        uint64_t off = (blocks_.size() - 1) * block_ + fill_;
        fill_ += len;
        return off;
    }

    size_t block_;
    size_t fill_ = 0;
    std::vector<std::unique_ptr<T[]>> blocks_;
};

inline uint64_t mix64(uint64_t h) {
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdULL;
    h ^= h >> 33;
    h *= 0xc4ceb9fe1a85ec53ULL;
    return h ^ (h >> 33);
}

template <class Slot, Slot kEmpty>
class FlatHash {
public:
    // Returns the stored slot for which eq(slot) holds, or stores make() and returns it;
    // .second tells whether it was inserted. hashOf(slot) recomputes a stored slot's hash.
    template <class Eq, class Make, class HashOf>
    std::pair<Slot, bool> findOrInsert(uint64_t hash, Eq eq, Make make, HashOf hashOf) {
        if (10 * (used_ + 1) > 7 * slots_.size()) rehash(std::max<size_t>(64, 2 * slots_.size()), hashOf);
        size_t mask = slots_.size() - 1;
        for (size_t i = hash & mask;; i = (i + 1) & mask) {
            if (slots_[i] == kEmpty) {
                slots_[i] = make();
                ++used_;
                return {slots_[i], true};
            }
            if (eq(slots_[i])) return {slots_[i], false};
        }
    }

    // Pre-sizes the table for n entries, avoiding rehashes (and their transient peak).
    template <class HashOf>
    void reserve(size_t n, HashOf hashOf) {
        size_t cap = 64;
        while (7 * cap < 10 * n) cap *= 2;
        if (cap > slots_.size()) rehash(cap, hashOf);
    }

    size_t size() const { return used_; }
    size_t bytes() const { return slots_.capacity() * sizeof(Slot); }

private:
    template <class HashOf>
    void rehash(size_t cap, HashOf hashOf) {
        std::vector<Slot> old(cap, kEmpty);
        old.swap(slots_);
        size_t mask = cap - 1;
        for (Slot s : old) {
            if (s == kEmpty) continue;
            size_t i = hashOf(s) & mask;
            while (slots_[i] != kEmpty) i = (i + 1) & mask;
            slots_[i] = s;
        }
    }

    std::vector<Slot> slots_;
    size_t used_ = 0;
};

// Set of 64-bit keys (all values except ~0).
class U64Set {
public:
    bool insert(uint64_t key) {
        auto hashOf = [](uint64_t k) { return mix64(k); };
        return set_.findOrInsert(hashOf(key), [&](uint64_t s) { return s == key; },
                                 [&] { return key; }, hashOf).second;
    }
    void reserve(size_t n) { set_.reserve(n, [](uint64_t k) { return mix64(k); }); }
    size_t size() const { return set_.size(); }
    size_t bytes() const { return set_.bytes(); }

private:
    FlatHash<uint64_t, ~uint64_t{0}> set_;
};
