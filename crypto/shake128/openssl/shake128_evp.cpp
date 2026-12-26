// OpenSSL 3.x EVP digest API. SHAKE128 is an XOF in the default provider (and the FIPS provider). OpenSSL has NO
// low-level SHAKE API (nothing in openssl/sha.h) - SHAKE128 is only reachable through EVP.
// Names accepted by EVP_MD_fetch are case-insensitive: "SHAKE-128" (canonical, EVP_MD_get0_name), "SHAKE128"
// (SN_shake128), "shake128" (LN_shake128), "shake-128", OID "2.16.840.1.101.3.4.2.11". Rejected (NULL): "SHAKE_128",
// "SHAKE128-256", "SHAKE-128(256)", "SHAKE", "id-shake128" (verified against libcrypto 3.5.2).
// The algorithm is decided by the EVP_MD (getter / name / NID) only. EVP_DigestFinalXOF and EVP_DigestSqueeze are
// generic XOF plumbing shared with SHAKE256 / cSHAKE / KECCAK-KMAC (3.5.2 even accepts EVP_DigestFinalXOF on SHA3-256).
// Since OpenSSL 3.4 SHAKE has no default output length: EVP_Digest / EVP_Q_digest / EVP_DigestFinal_ex fail unless
// "xoflen" is set (verified, rc=0). They are still SHAKE128 uses (and worked on 1.1.1 - 3.3 with a 16-byte default).
//
// Expected EncryptionAlgorithm usages:
//   SHAKE128 | shake128_final_xof              | EVP_shake128                                       |
//   SHAKE128 | shake128_squeeze_stream         | EVP_shake128 (auto variable)                       |
//   SHAKE128 | shake128_final_with_xoflen      | EVP_shake128 (argument of EVP_DigestInit_ex2)      |
//   SHAKE128 | shake128_legacy_oneshot         | EVP_shake128 (argument of EVP_Digest)              |
//   SHAKE128 | fetch_shake128                  | EVP_MD_fetch(..., "SHAKE128", ...)                 |
//   SHAKE128 | fetch_shake128_canonical        | EVP_MD_fetch(..., "SHAKE-128", ...)                |
//   SHAKE128 | fetch_shake128_lower            | EVP_MD_fetch(..., "shake128", ...)                 |
//   SHAKE128 | fetch_shake128_by_oid           | EVP_MD_fetch(..., "2.16.840.1.101.3.4.2.11", ...)  |
//   SHAKE128 | fetch_shake128_sn_macro         | EVP_MD_fetch(..., SN_shake128, ...)                |
//   SHAKE128 | shake128_by_name                | EVP_get_digestbyname("SHAKE128")                   |
//   SHAKE128 | shake128_by_name_ln_macro       | EVP_get_digestbyname(LN_shake128)                  |
//   SHAKE128 | shake128_by_nid                 | EVP_get_digestbynid(NID_shake128)                  |
//   SHAKE128 | shake128_quick_digest           | EVP_Q_digest(..., "SHAKE128", ...)                 |
//   SHAKE128 | shake128_from_constant (kShakeName) | "SHAKE-128" (constexpr later passed to EVP_MD_fetch) |
//   SHAKE128 | shake128_from_constant (FetchedMd)  | EVP_MD_fetch(..., kShakeName, ...) inside std::unique_ptr |
//   SHAKE128 | shake128_getter function pointer | EVP_shake128 (address taken, never called here)   |
//   SHAKE128 | shake128_bio_filter             | EVP_shake128 (argument of BIO_set_md)              |
//   SHAKE128 | cshake128_customized (OpenSSL 4.0+) | EVP_MD_fetch(..., "CSHAKE-128", ...)           | cSHAKE128, labeled SHAKE128 like Go NewCSHAKE128
//   SHAKE128 | cshake128_alias (OpenSSL 4.0+)  | EVP_MD_fetch(..., "CSHAKE128", ...)                |
// Expected NOT detected:
//   EVP_DigestInit_ex / EVP_DigestUpdate / EVP_DigestFinalXOF / EVP_DigestSqueeze | generic plumbing; the EVP_MD decides
//   OSSL_DIGEST_PARAM_XOFLEN / "xoflen" / "function-name" / "customization"       | parameters, not algorithms
//   EVP_MD_CTX_new / EVP_MD_free                                                   | generic

#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/objects.h>
#include <openssl/params.h>

#include <memory>
#include <string>
#include <vector>

namespace
{
struct MdCtxDeleter
{
    void operator()(EVP_MD_CTX *ctx) const { EVP_MD_CTX_free(ctx); }
};

struct MdDeleter
{
    void operator()(EVP_MD *md) const { EVP_MD_free(md); }
};

using MdCtxPtr = std::unique_ptr<EVP_MD_CTX, MdCtxDeleter>;
using FetchedMd = std::unique_ptr<EVP_MD, MdDeleter>;

std::vector<unsigned char> xof_with(const EVP_MD *md, const std::string &data, size_t outLen)
{
    std::vector<unsigned char> out(outLen);
    MdCtxPtr ctx(EVP_MD_CTX_new());
    EVP_DigestInit_ex(ctx.get(), md, nullptr);
    EVP_DigestUpdate(ctx.get(), data.data(), data.size());
    EVP_DigestFinalXOF(ctx.get(), out.data(), out.size());
    return out;
}
} // namespace

std::vector<unsigned char> shake128_final_xof(const std::string &data)
{
    std::vector<unsigned char> out(32);
    MdCtxPtr ctx(EVP_MD_CTX_new());
    EVP_DigestInit_ex(ctx.get(), EVP_shake128(), nullptr);
    EVP_DigestUpdate(ctx.get(), data.data(), data.size());
    EVP_DigestFinalXOF(ctx.get(), out.data(), out.size());
    return out;
}

std::vector<unsigned char> shake128_squeeze_stream(const std::string &seed, size_t blocks)
{
    auto md = EVP_shake128();
    MdCtxPtr ctx(EVP_MD_CTX_new());
    EVP_DigestInit_ex2(ctx.get(), md, nullptr);
    EVP_DigestUpdate(ctx.get(), seed.data(), seed.size());
    std::vector<unsigned char> out(blocks * 168);
    for (size_t i = 0; i < blocks; ++i)
    {
        EVP_DigestSqueeze(ctx.get(), out.data() + i * 168, 168);
    }
    return out;
}

std::vector<unsigned char> shake128_final_with_xoflen(const std::string &data)
{
    size_t xofLen = 32;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_size_t(OSSL_DIGEST_PARAM_XOFLEN, &xofLen),
        OSSL_PARAM_construct_end(),
    };
    std::vector<unsigned char> out(xofLen);
    unsigned int len = 0;
    MdCtxPtr ctx(EVP_MD_CTX_new());
    EVP_DigestInit_ex2(ctx.get(), EVP_shake128(), params);
    EVP_DigestUpdate(ctx.get(), data.data(), data.size());
    EVP_DigestFinal_ex(ctx.get(), out.data(), &len);
    out.resize(len);
    return out;
}

std::vector<unsigned char> shake128_legacy_oneshot(const std::string &data)
{
    std::vector<unsigned char> out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    EVP_Digest(data.data(), data.size(), out.data(), &len, EVP_shake128(), nullptr);
    out.resize(len);
    return out;
}

std::vector<unsigned char> fetch_shake128(const std::string &data)
{
    FetchedMd md(EVP_MD_fetch(nullptr, "SHAKE128", nullptr));
    return xof_with(md.get(), data, 32);
}

std::vector<unsigned char> fetch_shake128_canonical(const std::string &data)
{
    FetchedMd md(EVP_MD_fetch(nullptr, "SHAKE-128", "provider=default"));
    return xof_with(md.get(), data, 32);
}

std::vector<unsigned char> fetch_shake128_lower(const std::string &data)
{
    FetchedMd md(EVP_MD_fetch(nullptr, "shake128", nullptr));
    return xof_with(md.get(), data, 64);
}

std::vector<unsigned char> fetch_shake128_by_oid(const std::string &data)
{
    FetchedMd md(EVP_MD_fetch(nullptr, "2.16.840.1.101.3.4.2.11", nullptr));
    return xof_with(md.get(), data, 32);
}

std::vector<unsigned char> fetch_shake128_sn_macro(const std::string &data)
{
    FetchedMd md(EVP_MD_fetch(nullptr, SN_shake128, nullptr));
    return xof_with(md.get(), data, 32);
}

std::vector<unsigned char> shake128_by_name(const std::string &data)
{
    return xof_with(EVP_get_digestbyname("SHAKE128"), data, 32);
}

std::vector<unsigned char> shake128_by_name_ln_macro(const std::string &data)
{
    return xof_with(EVP_get_digestbyname(LN_shake128), data, 32);
}

std::vector<unsigned char> shake128_by_nid(const std::string &data)
{
    return xof_with(EVP_get_digestbynid(NID_shake128), data, 32);
}

std::vector<unsigned char> shake128_quick_digest(const std::string &data)
{
    std::vector<unsigned char> out(EVP_MAX_MD_SIZE);
    size_t len = 0;
    EVP_Q_digest(nullptr, "SHAKE128", nullptr, data.data(), data.size(), out.data(), &len);
    out.resize(len);
    return out;
}

constexpr const char *kShakeName = "SHAKE-128";

std::vector<unsigned char> shake128_from_constant(const std::string &data)
{
    FetchedMd md(EVP_MD_fetch(nullptr, kShakeName, nullptr));
    return xof_with(md.get(), data, 32);
}

using XofGetter = const EVP_MD *(*)();

XofGetter shake128_getter()
{
    XofGetter getter = &EVP_shake128;
    return getter;
}

BIO *shake128_bio_filter(BIO *sink)
{
    BIO *mdBio = BIO_new(BIO_f_md());
    BIO_set_md(mdBio, EVP_shake128());
    return BIO_push(mdBio, sink);
}

// cSHAKE128 (NIST SP 800-185) - OpenSSL 4.0+ only ("CSHAKE-128" / "CSHAKE128", fetch-only, no getter, no NID).
// OSSL_DIGEST_PARAM_FUNCTION_NAME / OSSL_DIGEST_PARAM_CUSTOMIZATION exist only in 4.0 headers, so the strings are used.
std::vector<unsigned char> cshake128_customized(const std::string &data, std::string customization)
{
    FetchedMd md(EVP_MD_fetch(nullptr, "CSHAKE-128", nullptr));
    char functionName[] = "";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string("function-name", functionName, 0),
        OSSL_PARAM_construct_utf8_string("customization", customization.data(), 0),
        OSSL_PARAM_construct_end(),
    };
    std::vector<unsigned char> out(32);
    MdCtxPtr ctx(EVP_MD_CTX_new());
    EVP_DigestInit_ex2(ctx.get(), md.get(), params);
    EVP_DigestUpdate(ctx.get(), data.data(), data.size());
    EVP_DigestFinalXOF(ctx.get(), out.data(), out.size());
    return out;
}

std::vector<unsigned char> cshake128_alias(const std::string &data)
{
    FetchedMd md(EVP_MD_fetch(nullptr, "CSHAKE128", nullptr));
    return xof_with(md.get(), data, 32);
}
