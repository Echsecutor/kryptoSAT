// Unit tests of the C++ attack: make attack-test (built with sanitizers).
#include <cstdio>
#include <cstdlib>
#include <unistd.h>
#include <filesystem>
#include <iostream>

#include "attack.h"
#include "echelon.h"
#include "io.h"
#include "scheme.h"

namespace {

int failures = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::cerr << __FILE__ << ":" << __LINE__ << ": CHECK(" #cond ") failed\n"; \
            ++failures;                                                          \
        }                                                                        \
    } while (0)

void testMonoTable() {
    MonoTable t;
    std::vector<Var> a{1, 5, 9}, b{2, 5};
    MonoId ia = t.intern(a);
    CHECK(t.intern(a) == ia);
    CHECK(degree(ia) == 3);
    CHECK(std::ranges::equal(t.vars(ia), a));
    CHECK(t.intern({}) == kConstant);
    MonoBuf buf;
    size_t len = unite(a, b, buf);
    CHECK((std::vector<Var>(buf.begin(), buf.begin() + len) == std::vector<Var>{1, 2, 5, 9}));
    CHECK(t.intern(b) < ia);  // graded order: degree first
    for (int i = 0; i < 100000; ++i) t.intern(std::vector<Var>{static_cast<Var>(i % 60000), 60001});
    CHECK(t.count() == 3 + 60000);
    CHECK(std::ranges::equal(t.vars(ia), a));  // survives rehashing
}

// NOT(c) vanishes exactly on the points that satisfy c.
void testNotClause() {
    int32_t c[kK] = {1, -2, 3};
    ClauseVars cv(c);
    for (int point = 0; point < 8; ++point) {
        std::vector<uint8_t> x{static_cast<uint8_t>(point & 1), static_cast<uint8_t>(point >> 1 & 1),
                               static_cast<uint8_t>(point >> 2 & 1)};
        Anf p;
        forEachNotClauseTerm(cv, {}, [&](Vars v) { p.push(v); });
        bool sat = x[0] || !x[1] || x[2];
        CHECK(evaluate(p, x) == !sat);
    }
}

void testEchelon() {
    MonoTable t;
    MonoId x = t.intern(std::vector<Var>{0}), y = t.intern(std::vector<Var>{1}),
           xy = t.intern(std::vector<Var>{0, 1});
    Echelon e;
    std::vector<MonoId> r1{xy, x}, r2{xy, y}, r3{y, x};
    CHECK(e.insert(r1));
    CHECK(e.insert(r2));   // reduces to y + x: new lead y
    CHECK(!e.insert(r3));  // y + x is already in the span
    CHECK(e.rank() == 2);
    CHECK(e.reduce({xy, y, kConstant}) == std::vector<MonoId>{kConstant});  // xy + y = x + y + ... in span
    CHECK(e.reduce({x, x}).empty());                                       // repeats cancel
}

void testSchemeAndAttack() {
    Rng rng(7);
    for (Variant v : {Variant::Paper, Variant::Poc})
        for (int beta : {2, 3})
            for (int bit : {0, 1}) {
                std::vector<uint8_t> priv;
                PublicKey pub = keygen(64, 320, rng, priv);
                for (size_t j = 0; j < pub.m(); ++j) {  // planted: every clause satisfied
                    const int32_t* c = pub.clause(j);
                    bool sat = false;
                    for (int i = 0; i < kK; ++i) sat |= priv[std::abs(c[i]) - 1] == (c[i] > 0);
                    CHECK(sat);
                }
                Anf g = encrypt(pub, bit, beta, rng, v);
                CHECK(evaluate(g, priv) == bit);
                AttackResult r = attack(pub, g, {beta, 10, 0});
                CHECK(r.bit == bit);
                CHECK(r.columns > 0 && r.rank <= r.columns);
            }
}

void testBudget() {
    Rng rng(3);
    std::vector<uint8_t> priv;
    PublicKey pub = keygen(64, 320, rng, priv);
    Anf g = encrypt(pub, 1, 3, rng, Variant::Paper);
    AttackResult r = attack(pub, g, {3, 10, 1});
    CHECK(r.budget && r.bit == -1);
}

void testIoRoundTrip() {
    Rng rng(11);
    std::vector<uint8_t> priv;
    PublicKey pub = keygen(32, 160, rng, priv);
    std::vector<Anf> ciphers{encrypt(pub, 0, 2, rng, Variant::Paper), encrypt(pub, 1, 2, rng, Variant::Paper)};
    auto dir = std::filesystem::temp_directory_path() / ("kryptosat-attack-test-" + std::to_string(::getpid()));
    std::filesystem::create_directories(dir);
    std::string p = (dir / "k").string();
    writePublicKey(p + ".pub", pub);
    writeBits(p + ".priv", priv);
    writeCiphers(p + ".cipher", ciphers, pub.n, 2);
    PublicKey pub2 = readPublicKey(p + ".pub");
    CHECK(pub2.n == pub.n && pub2.lits == pub.lits);
    CHECK(readBits(p + ".priv") == priv);
    CipherFile cf = readCiphers(p + ".cipher");
    CHECK(cf.beta == 2 && cf.bits.size() == 2);
    for (size_t i = 0; i < 2; ++i) {
        CHECK(cf.bits[i].deg == ciphers[i].deg && cf.bits[i].vars == ciphers[i].vars);
        CHECK(evaluate(cf.bits[i], priv) == static_cast<int>(i));
    }
    std::filesystem::remove_all(dir);
}

}  // namespace

int main() {
    testMonoTable();
    testNotClause();
    testEchelon();
    testSchemeAndAttack();
    testBudget();
    testIoRoundTrip();
    std::cout << (failures ? "FAILED" : "all tests passed") << "\n";
    return failures != 0;
}
