// liboqs (checked against 0.15.0 installed headers and main 3868cd0 sources): <oqs/sha3.h> and <oqs/sha3x4.h> expose
// SHAKE128 as global C functions (not pulled in by <oqs/oqs.h>, which only includes sha3_ops.h / sha3x4_ops.h):
//   OQS_SHA3_shake128(out, outlen, in, inlen)
//   OQS_SHA3_shake128_inc_init / _inc_absorb / _inc_finalize / _inc_squeeze / _inc_ctx_release / _inc_ctx_clone /
//   _inc_ctx_reset on OQS_SHA3_shake128_inc_ctx
//   4-way: OQS_SHA3_shake128_x4(...) and OQS_SHA3_shake128_x4_inc_* on OQS_SHA3_shake128_x4_inc_ctx
// Output length = the outlen argument.
//
// Expected EncryptionAlgorithm usages:
//   SHAKE128 | oqs_shake128_oneshot     | OQS_SHA3_shake128                              |
//   SHAKE128 | oqs_shake128_incremental | OQS_SHA3_shake128_inc_init, _inc_absorb, _inc_finalize, _inc_squeeze |
//   SHAKE128 | oqs_shake128_x4          | OQS_SHA3_shake128_x4                           |
// Expected NOT detected:
//   OQS_SHA3_shake128_inc_ctx_release / OQS_SHA3_shake128_inc_ctx (type) | cleanup and types; optional
//   OQS_SHA3_shake256 (in oqs_shake256_not_128)                         | SHAKE256 label
//   OQS_KEM_new(OQS_KEM_alg_ml_kem_768) (in oqs_ml_kem_not_shake)       | ML-KEM (own label); uses SHAKE128 internally
//   OQS_SHA3_SHAKE128_RATE                                              | size constant

#include <oqs/oqs.h>
#include <oqs/sha3.h>
#include <oqs/sha3x4.h>

#include <array>
#include <cstdint>
#include <vector>

std::vector<uint8_t> oqs_shake128_oneshot(const std::vector<uint8_t> &in, size_t outLen)
{
    std::vector<uint8_t> out(outLen);
    OQS_SHA3_shake128(out.data(), out.size(), in.data(), in.size());
    return out;
}

std::vector<uint8_t> oqs_shake128_incremental(const std::vector<uint8_t> &seed, size_t outLen)
{
    OQS_SHA3_shake128_inc_ctx ctx;
    OQS_SHA3_shake128_inc_init(&ctx);
    OQS_SHA3_shake128_inc_absorb(&ctx, seed.data(), seed.size());
    OQS_SHA3_shake128_inc_finalize(&ctx);
    std::vector<uint8_t> out(outLen);
    OQS_SHA3_shake128_inc_squeeze(out.data(), out.size(), &ctx);
    OQS_SHA3_shake128_inc_ctx_release(&ctx);
    return out;
}

std::array<std::vector<uint8_t>, 4> oqs_shake128_x4(const std::array<std::vector<uint8_t>, 4> &in, size_t outLen)
{
    std::array<std::vector<uint8_t>, 4> out;
    for (auto &o : out)
    {
        o.resize(outLen);
    }
    OQS_SHA3_shake128_x4(out[0].data(), out[1].data(), out[2].data(), out[3].data(), outLen, in[0].data(),
                         in[1].data(), in[2].data(), in[3].data(), in[0].size());
    return out;
}

std::vector<uint8_t> oqs_shake256_not_128(const std::vector<uint8_t> &in)
{
    std::vector<uint8_t> out(64);
    OQS_SHA3_shake256(out.data(), out.size(), in.data(), in.size());
    return out;
}

OQS_KEM *oqs_ml_kem_not_shake()
{
    return OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
}
