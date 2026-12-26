// pq-crystals reference fips202.h (Kyber / Dilithium ref and avx2 trees; vendored as "fips202.h"). Every function is a
// macro renaming it into a namespace: `#define shake128_absorb_once FIPS202_NAMESPACE(shake128_absorb_once)` ->
// pqcrystals_kyber_fips202_ref_shake128_absorb_once (Dilithium: pqcrystals_dilithium_fips202_ref_...). Source code
// calls the short names, so match `shake128_*` as written (and optionally the namespaced form). Context type is
// keccak_state, shared with SHAKE256 - only the function name decides.
//
// Expected EncryptionAlgorithm usages:
//   SHAKE128 | shake128_stream         | shake128_init, shake128_absorb, shake128_finalize, shake128_squeeze |
//   SHAKE128 | shake128_absorb_blocks  | shake128_absorb_once, shake128_squeezeblocks          |
//   SHAKE128 | shake128_namespaced     | pqcrystals_kyber_fips202_ref_shake128_absorb_once (expanded name written out) |
// Expected NOT detected:
//   keccak_state       | context shared with SHAKE256
//   SHAKE128_RATE      | size constant

#include "fips202.h"

#include <cstdint>
#include <vector>

std::vector<uint8_t> shake128_stream(const std::vector<uint8_t> &seed, size_t outLen)
{
    keccak_state state;
    shake128_init(&state);
    shake128_absorb(&state, seed.data(), seed.size());
    shake128_finalize(&state);
    std::vector<uint8_t> out(outLen);
    shake128_squeeze(out.data(), out.size(), &state);
    return out;
}

std::vector<uint8_t> shake128_absorb_blocks(const uint8_t seed[34], size_t nblocks)
{
    keccak_state state;
    shake128_absorb_once(&state, seed, 34);
    std::vector<uint8_t> out(nblocks * SHAKE128_RATE);
    shake128_squeezeblocks(out.data(), nblocks, &state);
    return out;
}

std::vector<uint8_t> shake128_namespaced(const uint8_t seed[34])
{
    keccak_state state;
    pqcrystals_kyber_fips202_ref_shake128_absorb_once(&state, seed, 34);
    std::vector<uint8_t> out(SHAKE128_RATE);
    pqcrystals_kyber_fips202_ref_shake128_squeezeblocks(out.data(), 1, &state);
    return out;
}
