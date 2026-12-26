// pq-crystals reference fips202.h (Kyber / Dilithium ref and avx2 trees; vendored as "fips202.h"). Every function is a
// macro renaming it into a namespace: `#define shake256 FIPS202_NAMESPACE(shake256)` ->
// pqcrystals_kyber_fips202_ref_shake256 (Dilithium: pqcrystals_dilithium_fips202_ref_...). Source code calls the short
// names, so match `shake256*` as written (and optionally the namespaced form). Context type is keccak_state, shared
// with SHAKE128 - only the function name decides. Dilithium (ML-DSA) ref sign.c calls shake256_init / _absorb /
// _finalize / _squeeze directly for mu / rhoprime / challenge: those ARE direct calls and are reported.
//
// Expected EncryptionAlgorithm usages:
//   SHAKE256 | shake256_oneshot        | shake256(out, outlen, in, inlen)                            |
//   SHAKE256 | shake256_stream         | shake256_init, shake256_absorb, shake256_finalize, shake256_squeeze |
//   SHAKE256 | shake256_absorb_blocks  | shake256_absorb_once, shake256_squeezeblocks                |
//   SHAKE256 | shake256_namespaced     | pqcrystals_kyber_fips202_ref_shake256 (expanded name written out) |
// Expected NOT detected:
//   keccak_state       | context shared with SHAKE128
//   SHAKE256_RATE      | size constant

#include "fips202.h"

#include <cstdint>
#include <vector>

std::vector<uint8_t> shake256_oneshot(const std::vector<uint8_t> &in, size_t outLen)
{
    std::vector<uint8_t> out(outLen);
    shake256(out.data(), out.size(), in.data(), in.size());
    return out;
}

std::vector<uint8_t> shake256_stream(const std::vector<uint8_t> &tr, const std::vector<uint8_t> &msg)
{
    keccak_state state;
    shake256_init(&state);
    shake256_absorb(&state, tr.data(), tr.size());
    shake256_absorb(&state, msg.data(), msg.size());
    shake256_finalize(&state);
    std::vector<uint8_t> mu(64);
    shake256_squeeze(mu.data(), mu.size(), &state);
    return mu;
}

std::vector<uint8_t> shake256_absorb_blocks(const uint8_t seed[64], size_t nblocks)
{
    keccak_state state;
    shake256_absorb_once(&state, seed, 64);
    std::vector<uint8_t> out(nblocks * SHAKE256_RATE);
    shake256_squeezeblocks(out.data(), nblocks, &state);
    return out;
}

std::vector<uint8_t> shake256_namespaced(const std::vector<uint8_t> &in)
{
    std::vector<uint8_t> out(32);
    pqcrystals_kyber_fips202_ref_shake256(out.data(), out.size(), in.data(), in.size());
    return out;
}
