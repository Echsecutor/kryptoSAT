// Sparse GF(2) row echelon form keyed by leading monomial (largest MonoId).
//
// Rows are id lists sorted in descending order, stored back to back in a Chunked arena.
// A row is reduced on insertion only until its leading monomial is new (semi-reduced,
// as in ../linear_attack.py), which keeps fill-in low: rows t * NOT(c) are nearly
// triangular already.
#pragma once

#include <cstdint>
#include <vector>

#include "monomial.h"

class Echelon {
public:
    // v: distinct ids in descending order. Returns false if it reduced to zero.
    bool insert(std::vector<MonoId>& v);

    // Reduces the polynomial poly (ids in any order, repeats cancel) by all pivots and
    // returns the remaining ids in descending order. poly is consumed.
    std::vector<MonoId> reduce(std::vector<MonoId>&& poly) const;

    size_t rank() const { return rowRef_.size(); }
    size_t bytes() const { return rows_.bytes() + rowRef_.bytes() + pivot_.bytes(); }

private:
    struct Row {
        const MonoId* ids;
        size_t len;
    };
    Row row(uint32_t r) const {
        uint64_t ref = *rowRef_.at(r);
        return {rows_.at(ref >> 16), ref & 0xffff};
    }

    Chunked<MonoId> rows_;
    Chunked<uint64_t> rowRef_;            // offset << 16 | length
    IdMap<uint32_t> pivot_{~uint32_t{0}};  // leading monomial -> row
    std::vector<MonoId> scratch_;
};
