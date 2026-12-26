// OpenSSL 3.x EVP digest API. SHAKE256 is an XOF in the default provider (and the FIPS provider). OpenSSL has NO
// low-level SHAKE API (nothing in openssl/sha.h) - SHAKE256 is only reachable through EVP.
// Names accepted by EVP_MD_fetch are case-insensitive: "SHAKE-256" (canonical, EVP_MD_get0_name), "SHAKE256"
// (SN_shake256), "shake256" (LN_shake256), "shake-256", OID "2.16.840.1.101.3.4.2.12". Rejected (NULL): "SHAKE_256",
// "SHAKE256-512", "SHAKE-256(512)", "SHAKE256(512)", "SHAKE", "id-shake256" (verified against libcrypto 3.5.2).
// There is no OSSL_DIGEST_NAME_SHAKE256 macro in core_names.h.
// The algorithm is decided by the EVP_MD (getter / name / NID) only. EVP_DigestFinalXOF and EVP_DigestSqueeze are
// generic XOF plumbing shared with SHAKE128 / cSHAKE / KECCAK-KMAC (3.5.2 even accepts EVP_DigestFinalXOF on SHA3-256).
// Since OpenSSL 3.4 SHAKE has no default output length: EVP_Digest / EVP_Q_digest / EVP_DigestFinal_ex fail unless
// "xoflen" is set (verified, rc=0). They are still SHAKE256 uses (and worked on 1.1.1 - 3.3 with a 32-byte default).
// HMAC, HKDF, PBKDF2 and RSA/EC/Ed448 EVP_DigestSignInit all reject EVP_shake256() at runtime in 3.5.2 (verified);
// such calls are not in this file, but matching the getter alone would still label them SHAKE256 (Node parity:
// Node.Shake256CryptographyAlgorithm.json matches createHmac / pbkdf2 / hkdf with "shake256").
//
// Expected EncryptionAlgorithm usages:
//   SHAKE256 | shake256_final_xof              | EVP_shake256                                       |
//   SHAKE256 | shake256_squeeze_stream         | EVP_shake256 (auto variable)                       |
//   SHAKE256 | shake256_final_with_xoflen      | EVP_shake256 (argument of EVP_DigestInit_ex2)      | xoflen=64
//   SHAKE256 | shake256_legacy_oneshot         | EVP_shake256 (argument of EVP_Digest)              |
//   SHAKE256 | fetch_shake256                  | EVP_MD_fetch(..., "SHAKE256", ...)                 |
//   SHAKE256 | fetch_shake256_canonical        | EVP_MD_fetch(..., "SHAKE-256", ...)                |
//   SHAKE256 | fetch_shake256_lower            | EVP_MD_fetch(..., "shake256", ...)                 |
//   SHAKE256 | fetch_shake256_by_oid           | EVP_MD_fetch(..., "2.16.840.1.101.3.4.2.12", ...)  |
//   SHAKE256 | fetch_shake256_sn_macro         | EVP_MD_fetch(..., SN_shake256, ...)                |
//   SHAKE256 | shake256_by_name                | EVP_get_digestbyname("SHAKE256")                   |
//   SHAKE256 | shake256_by_name_ln_macro       | EVP_get_digestbyname(LN_shake256)                  |
//   SHAKE256 | shake256_by_nid                 | EVP_get_digestbynid(NID_shake256)                  |
//   SHAKE256 | shake256_quick_digest           | EVP_Q_digest(..., "SHAKE256", ...)                 |
//   SHAKE256 | shake256_from_constant (kShakeName) | "SHAKE-256" (constexpr later passed to EVP_MD_fetch) |
//   SHAKE256 | shake256_from_constant (FetchedMd)  | EVP_MD_fetch(..., kShakeName, ...) inside std::unique_ptr |
//   SHAKE256 | shake256_getter function pointer | EVP_shake256 (address taken, never called here)   |
//   SHAKE256 | shake256_bio_filter             | EVP_shake256 (argument of BIO_set_md)              |
//   SHAKE256 | shake256_through_helper         | EVP_shake256 (argument of a user helper)           |
//   SHAKE256 | cshake256_customized (OpenSSL 4.0+) | EVP_MD_fetch(..., "CSHAKE-256", ...)           | cSHAKE256, labeled SHAKE256 like Go NewCSHAKE256
//   SHAKE256 | cshake256_alias (OpenSSL 4.0+)  | EVP_MD_fetch(..., "CSHAKE256", ...)                |
// Expected NOT detected:
//   EVP_DigestInit_ex / EVP_DigestUpdate / EVP_DigestFinalXOF / EVP_DigestSqueeze | generic plumbing; the EVP_MD decides
//   OSSL_DIGEST_PARAM_XOFLEN / "xoflen" / "function-name" / "customization"       | parameters, not algorithms
//   EVP_MD_CTX_new / EVP_MD_free / xof_with (user helper taking const EVP_MD *)   | generic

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

std::vector<unsigned char> shake256_final_xof(const std::string &data)
{
    std::vector<unsigned char> out(64);
    MdCtxPtr ctx(EVP_MD_CTX_new());
    EVP_DigestInit_ex(ctx.get(), EVP_shake256(), nullptr);
    EVP_DigestUpdate(ctx.get(), data.data(), data.size());
    EVP_DigestFinalXOF(ctx.get(), out.data(), out.size());
    return out;
}

std::vector<unsigned char> shake256_squeeze_stream(const std::string &seed, size_t blocks)
{
    auto md = EVP_shake256();
    MdCtxPtr ctx(EVP_MD_CTX_new());
    EVP_DigestInit_ex2(ctx.get(), md, nullptr);
    EVP_DigestUpdate(ctx.get(), seed.data(), seed.size());
    std::vector<unsigned char> out(blocks * 136);
    for (size_t i = 0; i < blocks; ++i)
    {
        EVP_DigestSqueeze(ctx.get(), out.data() + i * 136, 136);
    }
    return out;
}

std::vector<unsigned char> shake256_final_with_xoflen(const std::string &data)
{
    size_t xofLen = 64;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_size_t(OSSL_DIGEST_PARAM_XOFLEN, &xofLen),
        OSSL_PARAM_construct_end(),
    };
    std::vector<unsigned char> out(xofLen);
    unsigned int len = 0;
    MdCtxPtr ctx(EVP_MD_CTX_new());
    EVP_DigestInit_ex2(ctx.get(), EVP_shake256(), params);
    EVP_DigestUpdate(ctx.get(), data.data(), data.size());
    EVP_DigestFinal_ex(ctx.get(), out.data(), &len);
    out.resize(len);
    return out;
}

std::vector<unsigned char> shake256_legacy_oneshot(const std::string &data)
{
    std::vector<unsigned char> out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    EVP_Digest(data.data(), data.size(), out.data(), &len, EVP_shake256(), nullptr);
    out.resize(len);
    return out;
}

std::vector<unsigned char> fetch_shake256(const std::string &data)
{
    FetchedMd md(EVP_MD_fetch(nullptr, "SHAKE256", nullptr));
    return xof_with(md.get(), data, 64);
}

std::vector<unsigned char> fetch_shake256_canonical(const std::string &data)
{
    FetchedMd md(EVP_MD_fetch(nullptr, "SHAKE-256", "provider=default"));
    return xof_with(md.get(), data, 64);
}

std::vector<unsigned char> fetch_shake256_lower(const std::string &data)
{
    FetchedMd md(EVP_MD_fetch(nullptr, "shake256", nullptr));
    return xof_with(md.get(), data, 114);
}

std::vector<unsigned char> fetch_shake256_by_oid(const std::string &data)
{
    FetchedMd md(EVP_MD_fetch(nullptr, "2.16.840.1.101.3.4.2.12", nullptr));
    return xof_with(md.get(), data, 64);
}

std::vector<unsigned char> fetch_shake256_sn_macro(const std::string &data)
{
    FetchedMd md(EVP_MD_fetch(nullptr, SN_shake256, nullptr));
    return xof_with(md.get(), data, 64);
}

std::vector<unsigned char> shake256_by_name(const std::string &data)
{
    return xof_with(EVP_get_digestbyname("SHAKE256"), data, 64);
}

std::vector<unsigned char> shake256_by_name_ln_macro(const std::string &data)
{
    return xof_with(EVP_get_digestbyname(LN_shake256), data, 64);
}

std::vector<unsigned char> shake256_by_nid(const std::string &data)
{
    return xof_with(EVP_get_digestbynid(NID_shake256), data, 64);
}

std::vector<unsigned char> shake256_quick_digest(const std::string &data)
{
    std::vector<unsigned char> out(EVP_MAX_MD_SIZE);
    size_t len = 0;
    EVP_Q_digest(nullptr, "SHAKE256", nullptr, data.data(), data.size(), out.data(), &len);
    out.resize(len);
    return out;
}

constexpr const char *kShakeName = "SHAKE-256";

std::vector<unsigned char> shake256_from_constant(const std::string &data)
{
    FetchedMd md(EVP_MD_fetch(nullptr, kShakeName, nullptr));
    return xof_with(md.get(), data, 64);
}

using XofGetter = const EVP_MD *(*)();

XofGetter shake256_getter()
{
    XofGetter getter = &EVP_shake256;
    return getter;
}

BIO *shake256_bio_filter(BIO *sink)
{
    BIO *mdBio = BIO_new(BIO_f_md());
    BIO_set_md(mdBio, EVP_shake256());
    return BIO_push(mdBio, sink);
}

std::vector<unsigned char> shake256_through_helper(const std::string &data)
{
    return xof_with(EVP_shake256(), data, 32);
}

// cSHAKE256 (NIST SP 800-185) - OpenSSL 4.0+ only ("CSHAKE-256" / "CSHAKE256", fetch-only, no getter, no NID).
// OSSL_DIGEST_PARAM_FUNCTION_NAME / OSSL_DIGEST_PARAM_CUSTOMIZATION exist only in 4.0 headers, so the strings are used.
std::vector<unsigned char> cshake256_customized(const std::string &data, std::string customization)
{
    FetchedMd md(EVP_MD_fetch(nullptr, "CSHAKE-256", nullptr));
    char functionName[] = "";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string("function-name", functionName, 0),
        OSSL_PARAM_construct_utf8_string("customization", customization.data(), 0),
        OSSL_PARAM_construct_end(),
    };
    std::vector<unsigned char> out(64);
    MdCtxPtr ctx(EVP_MD_CTX_new());
    EVP_DigestInit_ex2(ctx.get(), md.get(), params);
    EVP_DigestUpdate(ctx.get(), data.data(), data.size());
    EVP_DigestFinalXOF(ctx.get(), out.data(), out.size());
    return out;
}

std::vector<unsigned char> cshake256_alias(const std::string &data)
{
    FetchedMd md(EVP_MD_fetch(nullptr, "CSHAKE256", nullptr));
    return xof_with(md.get(), data, 64);
}
