// BoringSSL (main) and AWS-LC (main): EVP_shake256() in openssl/digest.h, plus EVP_DigestFinalXOF / EVP_DigestSqueeze.
// BoringSSL has no NID_shake256 / SN_shake256 and no name lookup for SHAKE; AWS-LC has NID_shake256 (= 980, not
// OpenSSL's 1101: match NID names, never values). LibreSSL has no SHAKE at all.
// BoringSSL main also has EVP_turboshake256() - TurboSHAKE256 (RFC 9861), a different XOF: NOT SHAKE256.
// AWS-LC's ML-DSA "external mu" API documents mu = SHAKE256(...) - that is ML-DSA internals, not a SHAKE256 call.
//
// Expected EncryptionAlgorithm usages:
//   SHAKE256 | shake256_final_xof     | EVP_shake256                                  |
//   SHAKE256 | shake256_squeeze       | EVP_shake256 (auto variable)                  |
//   SHAKE256 | shake256_by_nid_awslc  | EVP_get_digestbynid(NID_shake256) (AWS-LC only) |
// Expected NOT detected:
//   EVP_turboshake256          | TurboSHAKE256, not SHAKE256 (BoringSSL only)
//   EVP_DigestFinalXOF / EVP_DigestSqueeze | generic XOF plumbing
//   bssl::ScopedEVP_MD_CTX     | generic RAII wrapper

#include <openssl/digest.h>
#include <openssl/nid.h>

#include <vector>

std::vector<uint8_t> shake256_final_xof(const std::vector<uint8_t> &data)
{
    std::vector<uint8_t> out(64);
    bssl::ScopedEVP_MD_CTX ctx;
    EVP_DigestInit_ex(ctx.get(), EVP_shake256(), nullptr);
    EVP_DigestUpdate(ctx.get(), data.data(), data.size());
    EVP_DigestFinalXOF(ctx.get(), out.data(), out.size());
    return out;
}

std::vector<uint8_t> shake256_squeeze(const std::vector<uint8_t> &seed)
{
    auto md = EVP_shake256();
    bssl::ScopedEVP_MD_CTX ctx;
    EVP_DigestInit(ctx.get(), md);
    EVP_DigestUpdate(ctx.get(), seed.data(), seed.size());
    std::vector<uint8_t> out(2 * 136);
    EVP_DigestSqueeze(ctx.get(), out.data(), 136);
    EVP_DigestSqueeze(ctx.get(), out.data() + 136, 136);
    return out;
}

#if defined(OPENSSL_IS_AWSLC)
const EVP_MD *shake256_by_nid_awslc()
{
    return EVP_get_digestbynid(NID_shake256);
}
#endif

#if defined(OPENSSL_IS_BORINGSSL) && !defined(OPENSSL_IS_AWSLC)
std::vector<uint8_t> turboshake256_not_shake(const std::vector<uint8_t> &data)
{
    std::vector<uint8_t> out(64);
    bssl::ScopedEVP_MD_CTX ctx;
    EVP_DigestInit_ex(ctx.get(), EVP_turboshake256(), nullptr);
    EVP_DigestUpdate(ctx.get(), data.data(), data.size());
    EVP_DigestFinalXOF(ctx.get(), out.data(), out.size());
    return out;
}
#endif
