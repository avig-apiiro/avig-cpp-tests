// BoringSSL (main) and AWS-LC (main): EVP_shake128() in openssl/digest.h, plus EVP_DigestFinalXOF / EVP_DigestSqueeze.
// BoringSSL has no NID_shake128 / SN_shake128 and no name lookup for SHAKE; AWS-LC has NID_shake128 (= 979, not
// OpenSSL's 1100: match NID names, never values). LibreSSL has no SHAKE at all.
// BoringSSL main also has EVP_turboshake128() - TurboSHAKE128 (RFC 9861), a different XOF: NOT SHAKE128.
//
// Expected EncryptionAlgorithm usages:
//   SHAKE128 | shake128_final_xof     | EVP_shake128                                  |
//   SHAKE128 | shake128_squeeze       | EVP_shake128 (auto variable)                  |
//   SHAKE128 | shake128_by_nid_awslc  | EVP_get_digestbynid(NID_shake128) (AWS-LC only) |
// Expected NOT detected:
//   EVP_turboshake128          | TurboSHAKE128, not SHAKE128 (BoringSSL only)
//   EVP_DigestFinalXOF / EVP_DigestSqueeze | generic XOF plumbing
//   bssl::ScopedEVP_MD_CTX     | generic RAII wrapper

#include <openssl/digest.h>
#include <openssl/nid.h>

#include <vector>

std::vector<uint8_t> shake128_final_xof(const std::vector<uint8_t> &data)
{
    std::vector<uint8_t> out(32);
    bssl::ScopedEVP_MD_CTX ctx;
    EVP_DigestInit_ex(ctx.get(), EVP_shake128(), nullptr);
    EVP_DigestUpdate(ctx.get(), data.data(), data.size());
    EVP_DigestFinalXOF(ctx.get(), out.data(), out.size());
    return out;
}

std::vector<uint8_t> shake128_squeeze(const std::vector<uint8_t> &seed)
{
    auto md = EVP_shake128();
    bssl::ScopedEVP_MD_CTX ctx;
    EVP_DigestInit(ctx.get(), md);
    EVP_DigestUpdate(ctx.get(), seed.data(), seed.size());
    std::vector<uint8_t> out(2 * 168);
    EVP_DigestSqueeze(ctx.get(), out.data(), 168);
    EVP_DigestSqueeze(ctx.get(), out.data() + 168, 168);
    return out;
}

#if defined(OPENSSL_IS_AWSLC)
const EVP_MD *shake128_by_nid_awslc()
{
    return EVP_get_digestbynid(NID_shake128);
}
#endif

#if defined(OPENSSL_IS_BORINGSSL) && !defined(OPENSSL_IS_AWSLC)
std::vector<uint8_t> turboshake128_not_shake(const std::vector<uint8_t> &data)
{
    std::vector<uint8_t> out(32);
    bssl::ScopedEVP_MD_CTX ctx;
    EVP_DigestInit_ex(ctx.get(), EVP_turboshake128(), nullptr);
    EVP_DigestUpdate(ctx.get(), data.data(), data.size());
    EVP_DigestFinalXOF(ctx.get(), out.data(), out.size());
    return out;
}
#endif
