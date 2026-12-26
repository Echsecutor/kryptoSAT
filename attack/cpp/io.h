// Reading and writing the file formats of the 2015 proof of concept (src/), so that keys
// and ciphertexts can be shared with it and with ../model.py:
// public key: DIMACS CNF; private key and cleartext: bit strings; ciphertext: one
// 'p anf numberOfVariables numberOfSummands' block per bit after an 's salt length beta' line.
#pragma once

#include <string>
#include <vector>

#include "monomial.h"
#include "scheme.h"

struct CipherFile {
    int beta = 0;  // from the 's' line, 0 if missing
    std::vector<Anf> bits;
};

PublicKey readPublicKey(const std::string& path);
void writePublicKey(const std::string& path, const PublicKey& pub);
std::vector<uint8_t> readBits(const std::string& path);
void writeBits(const std::string& path, const std::vector<uint8_t>& bits);
CipherFile readCiphers(const std::string& path);
void writeCiphers(const std::string& path, const std::vector<Anf>& ciphers, int n, int beta);
