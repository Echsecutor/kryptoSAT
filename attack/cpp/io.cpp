#include "io.h"

#include <algorithm>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <stdexcept>

namespace {

std::ifstream openIn(const std::string& path) {
    std::ifstream in(path);
    if (!in) throw std::runtime_error("cannot read " + path);
    return in;
}

std::ofstream openOut(const std::string& path) {
    std::ofstream out(path);
    if (!out) throw std::runtime_error("cannot write " + path);
    return out;
}

// Calls f(line) for every line that is neither empty nor a comment ('c' or '#').
template <class F>
void forEachDataLine(const std::string& path, F f) {
    std::ifstream in = openIn(path);
    std::string line;
    while (std::getline(in, line))
        if (!line.empty() && line[0] != 'c' && line[0] != '#') f(line);
}

// Integers of a line, read until its end.
std::vector<long> numbers(const std::string& line) {
    std::vector<long> out;
    const char* p = line.c_str();
    char* end;
    for (long v = std::strtol(p, &end, 10); end != p; v = std::strtol(p, &end, 10)) {
        out.push_back(v);
        p = end;
    }
    return out;
}

}  // namespace

PublicKey readPublicKey(const std::string& path) {
    PublicKey pub;
    forEachDataLine(path, [&](const std::string& line) {
        if (line[0] == 'p') {
            std::string p, format;
            std::istringstream(line) >> p >> format >> pub.n;  // "p cnf n m"
            return;
        }
        auto lits = numbers(line);
        if (lits.size() != kK + 1 || lits.back() != 0) throw std::runtime_error("expected 3-SAT clauses in " + path);
        pub.lits.insert(pub.lits.end(), lits.begin(), lits.end() - 1);
    });
    if (pub.n <= 0 || pub.n > kMaxVars) throw std::runtime_error("bad variable count in " + path);
    return pub;
}

void writePublicKey(const std::string& path, const PublicKey& pub) {
    auto out = openOut(path);
    out << "c kryptoSAT public key (planted 3-SAT, DIMACS CNF)\np cnf " << pub.n << " " << pub.m() << "\n";
    for (size_t j = 0; j < pub.m(); ++j) {
        for (int i = 0; i < kK; ++i) out << pub.clause(j)[i] << " ";
        out << "0\n";
    }
}

std::vector<uint8_t> readBits(const std::string& path) {
    std::vector<uint8_t> bits;
    forEachDataLine(path, [&](const std::string& line) {
        for (char ch : line)
            if (ch == '0' || ch == '1') bits.push_back(ch == '1');
    });
    return bits;
}

void writeBits(const std::string& path, const std::vector<uint8_t>& bits) {
    auto out = openOut(path);
    out << "c bool array\n";
    for (uint8_t b : bits) out << (b ? '1' : '0');
    out << "\n";
}

CipherFile readCiphers(const std::string& path) {
    CipherFile file;
    std::vector<Var> mono;
    forEachDataLine(path, [&](const std::string& line) {
        if (line[0] == 's') {
            auto v = numbers(line.substr(1));  // salt, length, beta
            if (v.size() >= 3) file.beta = static_cast<int>(v[2]);
        } else if (line[0] == 'p') {
            file.bits.emplace_back();
        } else {
            if (file.bits.empty()) throw std::runtime_error("summand before 'p anf' in " + path);
            mono.clear();
            for (long v : numbers(line))
                if (v > 0) mono.push_back(static_cast<Var>(v - 1));
            std::ranges::sort(mono);
            mono.erase(std::unique(mono.begin(), mono.end()), mono.end());  // x * x = x
            file.bits.back().push(mono);
        }
    });
    return file;
}

void writeCiphers(const std::string& path, const std::vector<Anf>& ciphers, int n, int beta) {
    auto out = openOut(path);
    out << "c Cipher\nc Format of the next line: 's salt textLength beta'\ns 0 " << ciphers.size() << " "
        << beta << "\n";
    for (const Anf& g : ciphers) {
        out << "c summands: indices terminated by '0', '0 0' is the constant 1\np anf " << n << " "
            << g.terms() << "\n";
        g.forEach([&](Vars v) {
            if (v.empty()) out << "0 ";
            for (Var x : v) out << x + 1 << " ";
            out << "0\n";
        });
    }
}
