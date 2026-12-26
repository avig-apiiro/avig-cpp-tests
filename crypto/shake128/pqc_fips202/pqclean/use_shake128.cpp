// PQClean common/fips202.h (vendored; include as "fips202.h"). Global C functions, SHAKE128 named by the symbol:
// one-shot shake128(out, outlen, in, inlen); non-incremental shake128_absorb + shake128_squeezeblocks (+ ctx_release /
// ctx_clone) on shake128ctx; incremental shake128_inc_init / _absorb / _finalize / _squeeze / _ctx_clone /
// _ctx_release on shake128incctx. The squeezeblocks output is in 168-byte blocks (SHAKE128_RATE).
// Output length = the outlen argument (or nblocks * 168).
//
// Expected EncryptionAlgorithm usages:
//   SHAKE128 | shake128_oneshot       | shake128(out, outlen, in, inlen)                      |
//   SHAKE128 | shake128_blocks        | shake128_absorb, shake128_squeezeblocks               | one finding per function is enough
//   SHAKE128 | shake128_incremental   | shake128_inc_init, shake128_inc_absorb, shake128_inc_finalize, shake128_inc_squeeze |
//   SHAKE128 | XofFn function pointer | &shake128                                             |
// Expected NOT detected:
//   shake128_ctx_release / shake128_inc_ctx_release / shake128ctx / shake128incctx | cleanup and types; optional
//   SHAKE128_RATE                                                                  | size constant

#include "fips202.h"

#include <cstdint>
#include <vector>

std::vector<uint8_t> shake128_oneshot(const std::vector<uint8_t> &in, size_t outLen)
{
    std::vector<uint8_t> out(outLen);
    shake128(out.data(), out.size(), in.data(), in.size());
    return out;
}

std::vector<uint8_t> shake128_blocks(const std::vector<uint8_t> &seed, size_t nblocks)
{
    shake128ctx state;
    shake128_absorb(&state, seed.data(), seed.size());
    std::vector<uint8_t> out(nblocks * SHAKE128_RATE);
    shake128_squeezeblocks(out.data(), nblocks, &state);
    shake128_ctx_release(&state);
    return out;
}

std::vector<uint8_t> shake128_incremental(const std::vector<std::vector<uint8_t>> &parts, size_t outLen)
{
    shake128incctx state;
    shake128_inc_init(&state);
    for (const auto &part : parts)
    {
        shake128_inc_absorb(&state, part.data(), part.size());
    }
    shake128_inc_finalize(&state);
    std::vector<uint8_t> out(outLen);
    shake128_inc_squeeze(out.data(), out.size(), &state);
    shake128_inc_ctx_release(&state);
    return out;
}

using XofFn = void (*)(uint8_t *, size_t, const uint8_t *, size_t);

XofFn pick_xof()
{
    XofFn fn = &shake128;
    return fn;
}
