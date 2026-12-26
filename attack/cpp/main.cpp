// Command line driver of the C++ kryptoSAT attack. Modes:
//   sim   simulated keys and ciphertexts, one markdown row per parameter set (as
//         ../experiments.py sim) and optionally one TSV line per trial
//   gen   writes a key pair, a cleartext and its ciphertexts in the PoC file formats
//   file  attacks ciphertexts read from files (PoC formats)
#include <malloc.h>

#include <chrono>
#include <cmath>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

#include "attack.h"
#include "io.h"
#include "scheme.h"

namespace {

const char* kUsage = R"(usage:
  kryptoSAT-attack sim [--n N...] [--beta B|log...] [--trials T] [--ratio R] [--seed S]
                       [--variant paper|poc] [--tsv FILE] [--max-mem GB]
  kryptoSAT-attack gen --n N --out PREFIX [--beta B] [--bits K] [--ratio R] [--seed S]
                       [--variant paper|poc]
  kryptoSAT-attack file --pub FILE --cipher FILE [--text FILE] [--beta B] [--max-mem GB]

sim TSV columns: n m beta broken terms columns encrypt_s attack_s rank rounds remainder
monomials attack_MB peak_rss_MB status (status ok or budget; peak RSS of the attack only).
"log" is the tuple length ceil(log2(m) / 3) suggested in the 2015 paper.
)";

using Args = std::map<std::string, std::vector<std::string>>;

Args parse(int argc, char** argv) {
    Args args;
    std::string key;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a.rfind("--", 0) == 0) args[key = a.substr(2)];
        else if (!key.empty()) args[key].push_back(a);
        else throw std::invalid_argument("unexpected argument " + a);
    }
    return args;
}

std::string one(const Args& args, const std::string& key, const std::string& fallback) {
    auto it = args.find(key);
    if (it == args.end() || it->second.empty()) {
        if (fallback.empty()) throw std::invalid_argument("--" + key + " is required");
        return fallback;
    }
    return it->second.front();
}

std::vector<std::string> many(const Args& args, const std::string& key, std::vector<std::string> fallback) {
    auto it = args.find(key);
    return it == args.end() || it->second.empty() ? fallback : it->second;
}

double seconds(std::chrono::steady_clock::time_point since) {
    return std::chrono::duration<double>(std::chrono::steady_clock::now() - since).count();
}

// Peak resident memory of the process (VmHWM) in MB. resetPeak() returns freed memory to
// the system and restarts the peak at the current RSS (Linux clear_refs).
void resetPeak() {
    malloc_trim(0);
    std::ofstream("/proc/self/clear_refs") << "5";
}

double peakMb() {
    std::ifstream status("/proc/self/status");
    for (std::string line; std::getline(status, line);)
        if (line.rfind("VmHWM:", 0) == 0) return std::stod(line.substr(6)) / 1024;  // kB
    return 0;
}

int tupleLength(const std::string& beta, size_t m) {
    return beta == "log" ? static_cast<int>(std::ceil(std::log2(m) / kK)) : std::stoi(beta);
}

Variant variant(const Args& args) {
    std::string v = one(args, "variant", "paper");
    if (v != "paper" && v != "poc") throw std::invalid_argument("--variant must be paper or poc");
    return v == "poc" ? Variant::Poc : Variant::Paper;
}

AttackOptions options(const Args& args, int beta) {
    return {beta, 10, static_cast<size_t>(std::stod(one(args, "max-mem", "0")) * (1ULL << 30))};
}

struct Trial {
    bool broken;
    size_t terms;
    double enc;
    AttackResult res;
    double peak;
};

Trial runTrial(int n, size_t m, int beta, Rng& rng, const Args& args) {
    std::vector<uint8_t> priv;
    PublicKey pub = keygen(n, m, rng, priv);
    int bit = static_cast<int>(rng() & 1);
    auto t0 = std::chrono::steady_clock::now();
    Anf cipher = encrypt(pub, bit, beta, rng, variant(args));
    double enc = seconds(t0);
    if (evaluate(cipher, priv) != bit) throw std::logic_error("encryption does not decrypt");
    resetPeak();
    Trial t{false, cipher.terms(), enc, {}, 0};
    try {
        t.res = attack(pub, cipher, options(args, beta));
        t.broken = t.res.bit == bit;
    } catch (const std::bad_alloc&) {
        t.res.budget = true;  // the system ran out of memory before the budget did
    }
    t.peak = peakMb();
    return t;
}

void sim(const Args& args) {
    int trials = std::stoi(one(args, "trials", "3"));
    int ratio = std::stoi(one(args, "ratio", "5"));
    uint64_t seed = std::stoull(one(args, "seed", "2026"));
    std::string tsv = args.contains("tsv") ? one(args, "tsv", "") : "";
    std::cout << "| source | n | m | beta | trials | broken | mean terms of g | mean columns | mean encrypt s "
                 "| mean attack s | mean peak RSS MB |\n|---|---|---|---|---|---|---|---|---|---|---|\n";
    for (const auto& betaArg : many(args, "beta", {"2", "3"}))
        for (const auto& nArg : many(args, "n", {"64", "128", "256"})) {
            int n = std::stoi(nArg);
            size_t m = static_cast<size_t>(ratio) * n;
            int beta = tupleLength(betaArg, m);
            Rng rng(seed + 1000 * beta + n);
            double sum[5] = {};
            int broken = 0;
            for (int i = 0; i < trials; ++i) {
                Trial t = runTrial(n, m, beta, rng, args);
                broken += t.broken;
                sum[0] += t.terms, sum[1] += t.res.columns, sum[2] += t.enc, sum[3] += t.res.seconds,
                    sum[4] += t.peak;
                if (!tsv.empty()) {
                    std::ofstream(tsv, std::ios::app)
                        << n << '\t' << m << '\t' << beta << '\t' << (t.broken ? "True" : "False") << '\t'
                        << t.terms << '\t' << t.res.columns << '\t' << t.enc << '\t' << t.res.seconds << '\t'
                        << t.res.rank << '\t' << t.res.rounds << '\t' << t.res.remainder << '\t'
                        << t.res.monomials << '\t' << t.res.bytes / 1048576.0 << '\t' << t.peak << '\t'
                        << (t.res.budget ? "budget" : "ok") << '\n';
                }
            }
            auto mean = [&](int i, int digits) {
                std::ostringstream s;
                s.setf(std::ios::fixed);
                s.precision(digits);
                s << sum[i] / trials;
                return s.str();
            };
            std::cout << "| model (" << one(args, "variant", "paper") << ", C++) | " << n << " | " << m << " | "
                      << beta << " | " << trials << " | " << broken << "/" << trials << " | " << mean(0, 0)
                      << " | " << mean(1, 0) << " | " << mean(2, 2) << " | " << mean(3, 2) << " | "
                      << mean(4, 0) << " |" << std::endl;
        }
}

void gen(const Args& args) {
    int n = std::stoi(one(args, "n", ""));
    size_t m = static_cast<size_t>(std::stoi(one(args, "ratio", "5"))) * n;
    int beta = tupleLength(one(args, "beta", "3"), m);
    int bits = std::stoi(one(args, "bits", "8"));
    std::string out = one(args, "out", "");
    Rng rng(std::stoull(one(args, "seed", "2026")));
    std::vector<uint8_t> priv, text(bits);
    PublicKey pub = keygen(n, m, rng, priv);
    std::vector<Anf> ciphers;
    for (auto& b : text) {
        b = rng() & 1;
        ciphers.push_back(encrypt(pub, b, beta, rng, variant(args)));
    }
    writePublicKey(out + ".pub", pub);
    writeBits(out + ".priv", priv);
    writeBits(out + ".text", text);
    writeCiphers(out + ".cipher", ciphers, n, beta);
}

void file(const Args& args) {
    PublicKey pub = readPublicKey(one(args, "pub", ""));
    CipherFile cf = readCiphers(one(args, "cipher", ""));
    int beta = args.contains("beta") ? std::stoi(one(args, "beta", "")) : cf.beta;
    std::vector<uint8_t> text;
    if (args.contains("text")) text = readBits(one(args, "text", ""));
    std::cout << "| bit | recovered | cleartext | terms of g | columns | rank | rounds | attack s |\n"
                 "|---|---|---|---|---|---|---|---|\n";
    for (size_t i = 0; i < cf.bits.size(); ++i) {
        AttackResult r = attack(pub, cf.bits[i], options(args, beta));
        std::cout << "| " << i << " | " << (r.bit < 0 ? "-" : std::to_string(r.bit)) << " | "
                  << (i < text.size() ? std::to_string(text[i]) : "?") << " | " << cf.bits[i].terms() << " | "
                  << r.columns << " | " << r.rank << " | " << r.rounds << " | " << r.seconds << " |" << std::endl;
    }
}

}  // namespace

int main(int argc, char** argv) {
    std::string mode = argc > 1 ? argv[1] : "";
    try {
        Args args = parse(argc, argv);
        if (mode == "sim") sim(args);
        else if (mode == "gen") gen(args);
        else if (mode == "file") file(args);
        else {
            std::cerr << kUsage;
            return 2;
        }
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n" << kUsage;
        return 1;
    }
}
