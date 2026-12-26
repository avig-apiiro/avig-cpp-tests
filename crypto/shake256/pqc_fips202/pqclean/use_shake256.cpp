// PQClean common/fips202.h (vendored; include as "fips202.h"). Global C functions, SHAKE256 named by the symbol:
// one-shot shake256(out, outlen, in, inlen); non-incremental shake256_absorb + shake256_squeezeblocks (+ ctx_release /
// ctx_clone) on shake256ctx; incremental shake256_inc_init / _absorb / _finalize / _squeeze / _ctx_clone /
// _ctx_release on shake256incctx. The squeezeblocks output is in 136-byte blocks (SHAKE256_RATE).
// Output length = the outlen argument (or nblocks * 136). The same header is vendored by SPHINCS+, Dilithium, Falcon,
// Kyber, Classic McEliece, HQC trees in PQClean / liboqs / many forks - a direct call is a SHAKE256 use wherever it is.
//
// Expected EncryptionAlgorithm usages:
//   SHAKE256 | shake256_oneshot       | shake256(out, outlen, in, inlen)                      |
//   SHAKE256 | shake256_blocks        | shake256_absorb, shake256_squeezeblocks               | one finding per function is enough
//   SHAKE256 | shake256_incremental   | shake256_inc_init, shake256_inc_absorb, shake256_inc_finalize, shake256_inc_squeeze |
//   SHAKE256 | XofFn function pointer | &shake256                                             |
// Expected NOT detected:
//   shake256_ctx_release / shake256_inc_ctx_release / shake256ctx / shake256incctx | cleanup and types; optional
//   SHAKE256_RATE                                                                  | size constant
//   shake128 / sha3_256 (pqclean_neighbours)                                       | SHAKE128 / SHA3-256 labels

#include "fips202.h"

#include <cstdint>
#include <vector>

std::vector<uint8_t> shake256_oneshot(const std::vector<uint8_t> &in, size_t outLen)
{
    std::vector<uint8_t> out(outLen);
    shake256(out.data(), out.size(), in.data(), in.size());
    return out;
}

std::vector<uint8_t> shake256_blocks(const std::vector<uint8_t> &seed, size_t nblocks)
{
    shake256ctx state;
    shake256_absorb(&state, seed.data(), seed.size());
    std::vector<uint8_t> out(nblocks * SHAKE256_RATE);
    shake256_squeezeblocks(out.data(), nblocks, &state);
    shake256_ctx_release(&state);
    return out;
}

std::vector<uint8_t> shake256_incremental(const std::vector<uint8_t> &pk, const std::vector<uint8_t> &msg)
{
    shake256incctx state;
    shake256_inc_init(&state);
    shake256_inc_absorb(&state, pk.data(), pk.size());
    shake256_inc_absorb(&state, msg.data(), msg.size());
    shake256_inc_finalize(&state);
    std::vector<uint8_t> out(64);
    shake256_inc_squeeze(out.data(), out.size(), &state);
    shake256_inc_ctx_release(&state);
    return out;
}

using XofFn = void (*)(uint8_t *, size_t, const uint8_t *, size_t);
XofFn xof = &shake256;

std::vector<uint8_t> pqclean_neighbours(const std::vector<uint8_t> &in)
{
    std::vector<uint8_t> out(32);
    shake128(out.data(), out.size(), in.data(), in.size());
    sha3_256(out.data(), in.data(), in.size());
    return out;
}
