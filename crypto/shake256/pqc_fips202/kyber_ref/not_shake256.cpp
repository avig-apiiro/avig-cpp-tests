// pq-crystals reference: SHAKE256 use INSIDE ML-KEM (Kyber) code through symmetric.h macros, plus the SHAKE128 / SHA3
// functions of the same fips202.h. This is what vendored ML-KEM trees look like (poly.c poly_getnoise_eta1 -> prf,
// kem.c crypto_kem_dec -> rkprf).
//
// Expected EncryptionAlgorithm usages:
//   SHAKE128 | shake128_xof          | shake128 (one-shot)                  | (SHAKE128 label, not SHAKE256)
//   SHA3-256 | sha3_256_hash         | sha3_256                             | (SHA3-256 label, not SHAKE256)
//   SHA3-512 | sha3_512_hash         | sha3_512                             | (SHA3-512 label, not SHAKE256)
// Expected NOT detected:
//   prf (noise)                         | ML-KEM-internal macro (symmetric.h) for kyber_shake256_prf; the macro name does
//                                       | not name SHAKE256 and is part of ML-KEM (own label); do not expand macros
//   rkprf (implicit_reject)             | ML-KEM-internal macro for kyber_shake256_rkprf
//   kyber_shake256_prf / kyber_shake256_rkprf (direct_wrappers) | ML-KEM-internal wrappers (KYBER_NAMESPACE);
//                                       | recommended NOT matched (the name contains "shake256" but it is ML-KEM's PRF)
//   hash_h / hash_g                     | ML-KEM-internal macros for sha3_256 / sha3_512
//   KYBER_SYMBYTES / KYBER_SSBYTES      | size constants

#include "symmetric.h"

#include <cstdint>
#include <vector>

std::vector<uint8_t> noise(const uint8_t key[KYBER_SYMBYTES], uint8_t nonce)
{
    std::vector<uint8_t> out(128);
    prf(out.data(), out.size(), key, nonce);
    return out;
}

std::vector<uint8_t> implicit_reject(const uint8_t z[KYBER_SYMBYTES], const uint8_t ct[KYBER_CIPHERTEXTBYTES])
{
    std::vector<uint8_t> ss(KYBER_SSBYTES);
    rkprf(ss.data(), z, ct);
    return ss;
}

std::vector<uint8_t> direct_wrappers(const uint8_t key[KYBER_SYMBYTES], const uint8_t ct[KYBER_CIPHERTEXTBYTES])
{
    std::vector<uint8_t> out(KYBER_SSBYTES);
    kyber_shake256_prf(out.data(), out.size(), key, 0);
    kyber_shake256_rkprf(out.data(), key, ct);
    return out;
}

std::vector<uint8_t> hashes(const std::vector<uint8_t> &in)
{
    std::vector<uint8_t> out(64);
    hash_h(out.data(), in.data(), in.size());
    hash_g(out.data(), in.data(), in.size());
    return out;
}

std::vector<uint8_t> shake128_xof(const std::vector<uint8_t> &in)
{
    std::vector<uint8_t> out(32);
    shake128(out.data(), out.size(), in.data(), in.size());
    return out;
}

std::vector<uint8_t> sha3_256_hash(const std::vector<uint8_t> &in)
{
    std::vector<uint8_t> out(32);
    sha3_256(out.data(), in.data(), in.size());
    return out;
}

std::vector<uint8_t> sha3_512_hash(const std::vector<uint8_t> &in)
{
    std::vector<uint8_t> out(64);
    sha3_512(out.data(), in.data(), in.size());
    return out;
}
