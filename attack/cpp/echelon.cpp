#include "echelon.h"

#include <algorithm>
#include <stdexcept>

namespace {

// out = a XOR b for id lists sorted descending.
void xorRows(const std::vector<MonoId>& a, const MonoId* b, size_t bn, std::vector<MonoId>& out) {
    out.clear();
    size_t i = 0, j = 0;
    while (i < a.size() && j < bn) {
        if (a[i] > b[j]) out.push_back(a[i++]);
        else if (b[j] > a[i]) out.push_back(b[j++]);
        else ++i, ++j;
    }
    out.insert(out.end(), a.begin() + i, a.end());
    out.insert(out.end(), b + j, b + bn);
}

}  // namespace

bool Echelon::insert(std::vector<MonoId>& v) {
    while (!v.empty()) {
        uint32_t r = pivot_.get(v[0]);
        if (r == ~uint32_t{0}) {
            if (v.size() > 0xffff) throw std::length_error("pivot row longer than 65535");
            uint64_t off = rows_.append(v.data(), v.size());
            pivot_[v[0]] = static_cast<uint32_t>(rowRef_.size());
            rowRef_.grow(1, off << 16 | v.size());
            return true;
        }
        Row p = row(r);
        xorRows(v, p.ids, p.len, scratch_);
        v.swap(scratch_);
    }
    return false;
}

std::vector<MonoId> Echelon::reduce(std::vector<MonoId>&& poly) const {
    // Max-heap with repeats: equal ids pop consecutively, so their parity decides.
    std::vector<MonoId>& heap = poly;
    std::make_heap(heap.begin(), heap.end());
    std::vector<MonoId> rest;
    while (!heap.empty()) {
        MonoId top = heap.front();
        int parity = 0;
        while (!heap.empty() && heap.front() == top) {
            std::pop_heap(heap.begin(), heap.end());
            heap.pop_back();
            parity ^= 1;
        }
        if (!parity) continue;
        uint32_t r = pivot_.get(top);
        if (r == ~uint32_t{0}) {
            rest.push_back(top);
            continue;
        }
        Row p = row(r);
        for (size_t i = 1; i < p.len; ++i) {  // p.ids[0] == top cancels
            heap.push_back(p.ids[i]);
            std::push_heap(heap.begin(), heap.end());
        }
    }
    return rest;
}
