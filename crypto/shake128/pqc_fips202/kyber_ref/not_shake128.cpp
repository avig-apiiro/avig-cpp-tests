// pq-crystals reference: SHAKE use INSIDE ML-KEM (Kyber) code, plus the SHAKE256 / SHA3 functions of the same
// fips202.h. This is what vendored ML-KEM / ML-DSA trees look like (indcpa.c gen_matrix, poly.c getnoise).
//
// Expected EncryptionAlgorithm usages:
//   SHAKE256 | shake256_prf          | shake256 (one-shot)                  | (SHAKE256 label, not SHAKE128)
//   SHA3-256 | sha3_256_hash         | sha3_256                             | (SHA3-256 label, not SHAKE128)
// Expected NOT detected:
//   xof_absorb / xof_squeezeblocks (gen_matrix_row) | ML-KEM-internal macros (symmetric.h) over kyber_shake128_absorb /
//                                                   | shake128_squeezeblocks. The macro names do not name SHAKE128 and
//                                                   | are part of ML-KEM (own label); do not expand macros to find SHAKE
//   kyber_shake128_absorb                           | ML-KEM-internal wrapper (KYBER_NAMESPACE); recommended NOT matched
//   prf / kyber_shake256_prf                        | ML-KEM-internal (SHAKE256)
//   XOF_BLOCKBYTES                                  | size constant

#include "symmetric.h"

#include <cstdint>
#include <vector>

std::vector<uint8_t> gen_matrix_row(const uint8_t seed[KYBER_SYMBYTES], uint8_t i, uint8_t j)
{
    xof_state state;
    xof_absorb(&state, seed, i, j);
    std::vector<uint8_t> buf(3 * XOF_BLOCKBYTES);
    xof_squeezeblocks(buf.data(), 3, &state);
    return buf;
}

std::vector<uint8_t> noise(const uint8_t key[KYBER_SYMBYTES], uint8_t nonce)
{
    std::vector<uint8_t> out(128);
    prf(out.data(), out.size(), key, nonce);
    return out;
}

std::vector<uint8_t> shake256_prf(const std::vector<uint8_t> &in)
{
    std::vector<uint8_t> out(32);
    shake256(out.data(), out.size(), in.data(), in.size());
    return out;
}

std::vector<uint8_t> sha3_256_hash(const std::vector<uint8_t> &in)
{
    std::vector<uint8_t> out(32);
    sha3_256(out.data(), in.data(), in.size());
    return out;
}
