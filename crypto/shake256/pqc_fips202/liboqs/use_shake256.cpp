// liboqs (checked against 0.15.0 installed headers): <oqs/sha3.h> and <oqs/sha3x4.h> expose SHAKE256 as global C
// functions (not pulled in by <oqs/oqs.h>, which only includes sha3_ops.h / sha3x4_ops.h):
//   OQS_SHA3_shake256(out, outlen, in, inlen)
//   OQS_SHA3_shake256_inc_init / _inc_absorb / _inc_finalize / _inc_squeeze / _inc_ctx_release / _inc_ctx_clone /
//   _inc_ctx_reset on OQS_SHA3_shake256_inc_ctx
//   4-way: OQS_SHA3_shake256_x4(...) and OQS_SHA3_shake256_x4_inc_* on OQS_SHA3_shake256_x4_inc_ctx
// Output length = the outlen argument. liboqs has no cSHAKE / KMAC.
//
// Expected EncryptionAlgorithm usages:
//   SHAKE256 | oqs_shake256_oneshot     | OQS_SHA3_shake256                              |
//   SHAKE256 | oqs_shake256_incremental | OQS_SHA3_shake256_inc_init, _inc_absorb, _inc_finalize, _inc_squeeze |
//   SHAKE256 | oqs_shake256_x4          | OQS_SHA3_shake256_x4                           |
// Expected NOT detected:
//   OQS_SHA3_shake256_inc_ctx_release / OQS_SHA3_shake256_inc_ctx (type) | cleanup and types; optional
//   OQS_SHA3_shake128 (in oqs_shake128_not_256)                         | SHAKE128 label
//   OQS_SIG_new(OQS_SIG_alg_ml_dsa_65) (in oqs_ml_dsa_not_shake)        | ML-DSA (own label); uses SHAKE256 internally
//   OQS_SIG_new(OQS_SIG_alg_slh_dsa_pure_shake_256s)                  | SLH-DSA (own label); "shake_256s" inside a
//                                                                       | parameter-set macro name
//   OQS_KEM_new(OQS_KEM_alg_ml_kem_1024)                                | ML-KEM (own label); uses SHAKE256 internally
//   OQS_SHA3_SHAKE256_RATE                                              | size constant

#include <oqs/oqs.h>
#include <oqs/sha3.h>
#include <oqs/sha3x4.h>

#include <array>
#include <cstdint>
#include <vector>

std::vector<uint8_t> oqs_shake256_oneshot(const std::vector<uint8_t> &in, size_t outLen)
{
    std::vector<uint8_t> out(outLen);
    OQS_SHA3_shake256(out.data(), out.size(), in.data(), in.size());
    return out;
}

std::vector<uint8_t> oqs_shake256_incremental(const std::vector<uint8_t> &in, size_t outLen)
{
    OQS_SHA3_shake256_inc_ctx ctx;
    OQS_SHA3_shake256_inc_init(&ctx);
    OQS_SHA3_shake256_inc_absorb(&ctx, in.data(), in.size());
    OQS_SHA3_shake256_inc_finalize(&ctx);
    std::vector<uint8_t> out(outLen);
    OQS_SHA3_shake256_inc_squeeze(out.data(), out.size(), &ctx);
    OQS_SHA3_shake256_inc_ctx_release(&ctx);
    return out;
}

std::array<std::vector<uint8_t>, 4> oqs_shake256_x4(const std::array<std::vector<uint8_t>, 4> &in, size_t outLen)
{
    std::array<std::vector<uint8_t>, 4> out;
    for (auto &o : out)
    {
        o.resize(outLen);
    }
    OQS_SHA3_shake256_x4(out[0].data(), out[1].data(), out[2].data(), out[3].data(), outLen, in[0].data(),
                         in[1].data(), in[2].data(), in[3].data(), in[0].size());
    return out;
}

std::vector<uint8_t> oqs_shake128_not_256(const std::vector<uint8_t> &in)
{
    std::vector<uint8_t> out(32);
    OQS_SHA3_shake128(out.data(), out.size(), in.data(), in.size());
    return out;
}

OQS_SIG *oqs_ml_dsa_not_shake()
{
    OQS_SIG *sphincs = OQS_SIG_new(OQS_SIG_alg_slh_dsa_pure_shake_256s);
    OQS_SIG_free(sphincs);
    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_1024);
    OQS_KEM_free(kem);
    return OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
}
