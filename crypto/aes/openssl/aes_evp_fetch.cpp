// OpenSSL 3.x / 4.x provider API: AES is named only by a string argument (name lookup is case-insensitive).
// Accepted names (providers/implementations/include/prov/names.h): AES-<bits>-<mode>, legacy aliases AES128/AES192/AES256
// (= CBC), id-aes<bits>-GCM/CCM/wrap/wrap-pad, AES<bits>-WRAP[-PAD][-INV], dotted OIDs 2.16.840.1.101.3.4.1.*.
// Expected EncryptionAlgorithm usages:
//   AES | fetch_gcm                | EVP_CIPHER_fetch "AES-256-GCM"          | KeyLength=256 Mode=GCM
//   AES | fetch_lowercase          | EVP_CIPHER_fetch "aes-128-cbc"          | KeyLength=128 Mode=CBC (lowercase works)
//   AES | fetch_legacy_alias       | EVP_CIPHER_fetch "AES256"               | KeyLength=256 Mode=CBC (alias of AES-256-CBC)
//   AES | fetch_oid_style          | EVP_CIPHER_fetch "id-aes128-GCM"        | KeyLength=128 Mode=GCM
//   AES | fetch_siv_family         | EVP_CIPHER_fetch "AES-128-SIV"          | KeyLength=128 Mode=SIV (SIV takes a double-length key)
//   AES | fetch_siv_family         | EVP_CIPHER_fetch "AES-256-GCM-SIV"      | KeyLength=256 Mode=GCM-SIV (OpenSSL 3.2+)
//   AES | fetch_cts                | EVP_CIPHER_fetch "AES-256-CBC-CTS"      | KeyLength=256 Mode=CBC Padding=CTS
//   AES | fetch_wrap               | EVP_CIPHER_fetch "AES-256-WRAP-PAD"     | KeyLength=256 Mode=KWP
//   AES | fetch_wrap               | EVP_CIPHER_fetch "id-aes192-wrap"       | KeyLength=192 Mode=KW
//   AES | fetch_xts                | EVP_CIPHER_fetch "AES-128-XTS"          | KeyLength=128 Mode=XTS
//   AES | fetch_ctr_owned          | EVP_CIPHER_fetch "AES-192-CTR"          | KeyLength=192 Mode=CTR (unique_ptr<EVP_CIPHER> wrapper)
//   AES | fetch_ocb_constant       | EVP_CIPHER_fetch kCipherName="AES-128-OCB" | KeyLength=128 Mode=OCB (name via constexpr constant)
//   AES | by_name_legacy           | EVP_get_cipherbyname "aes-256-ofb"      | KeyLength=256 Mode=OFB (1.1.x-compatible lookup)
//   AES | by_name_legacy           | EVP_get_cipherbyname "AES-128-CFB8"     | KeyLength=128 Mode=CFB8
//   AES | by_nid                   | EVP_get_cipherbynid NID_aes_256_ecb     | KeyLength=256 Mode=ECB (NID constant)
//   AES | by_nid                   | EVP_get_cipherbynid NID_aes_128_ccm     | KeyLength=128 Mode=CCM
//   AES | cmac_provider            | OSSL_PARAM_construct_utf8_string cipher="AES-256-CBC" | KeyLength=256 Mode=CBC CryptoFunction=MAC (EVP_MAC "CMAC")
//   AES | gmac_provider            | OSSL_PARAM_construct_utf8_string cipher="AES-128-GCM" | KeyLength=128 Mode=GCM CryptoFunction=MAC (EVP_MAC "GMAC")
//   AES | one_shot_cmac            | EVP_Q_mac subalg "AES-128-CBC"          | KeyLength=128 Mode=CBC CryptoFunction=MAC
// Expected NOT detected:
//   EVP_CIPHER_fetch(..., name, ...) with a runtime std::string (fetch_runtime) | name not a literal; not resolvable statically
//   EVP_MAC_fetch "CMAC" / "GMAC" alone | MAC choice is cipher-agnostic; AES lives in the "cipher" param
//   EVP_CIPHER_CTX_new / EVP_CipherInit_ex2 / EVP_EncryptUpdate | cipher-agnostic

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/params.h>

#include <memory>
#include <span>
#include <string>
#include <vector>

constexpr const char* kCipherName = "AES-128-OCB";

struct CipherDeleter {
    void operator()(EVP_CIPHER* c) const { EVP_CIPHER_free(c); }
};
using FetchedCipher = std::unique_ptr<EVP_CIPHER, CipherDeleter>;

static std::vector<unsigned char> encrypt_with(const EVP_CIPHER* cipher, std::span<const unsigned char> key,
                                               std::span<const unsigned char> iv, std::span<const unsigned char> pt)
{
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    EVP_CipherInit_ex2(ctx, cipher, key.data(), iv.empty() ? nullptr : iv.data(), 1, nullptr);
    std::vector<unsigned char> out(pt.size() + 32);
    int len = 0;
    EVP_EncryptUpdate(ctx, out.data(), &len, pt.data(), static_cast<int>(pt.size()));
    int fin = 0;
    EVP_EncryptFinal_ex(ctx, out.data() + len, &fin);
    out.resize(len + fin);
    EVP_CIPHER_CTX_free(ctx);
    return out;
}

std::vector<unsigned char> fetch_gcm(OSSL_LIB_CTX* libctx, std::span<const unsigned char> key,
                                     std::span<const unsigned char> iv, std::span<const unsigned char> pt)
{
    EVP_CIPHER* cipher = EVP_CIPHER_fetch(libctx, "AES-256-GCM", nullptr);
    auto out = encrypt_with(cipher, key, iv, pt);
    EVP_CIPHER_free(cipher);
    return out;
}

EVP_CIPHER* fetch_lowercase()
{
    return EVP_CIPHER_fetch(nullptr, "aes-128-cbc", "provider=default");
}

EVP_CIPHER* fetch_legacy_alias()
{
    return EVP_CIPHER_fetch(nullptr, "AES256", nullptr);
}

EVP_CIPHER* fetch_oid_style()
{
    return EVP_CIPHER_fetch(nullptr, "id-aes128-GCM", nullptr);
}

void fetch_siv_family(std::vector<EVP_CIPHER*>& out)
{
    out.push_back(EVP_CIPHER_fetch(nullptr, "AES-128-SIV", nullptr));
    out.push_back(EVP_CIPHER_fetch(nullptr, "AES-256-GCM-SIV", nullptr));
}

EVP_CIPHER* fetch_cts()
{
    return EVP_CIPHER_fetch(nullptr, "AES-256-CBC-CTS", nullptr);
}

void fetch_wrap(std::vector<EVP_CIPHER*>& out)
{
    out.push_back(EVP_CIPHER_fetch(nullptr, "AES-256-WRAP-PAD", nullptr));
    out.push_back(EVP_CIPHER_fetch(nullptr, "id-aes192-wrap", nullptr));
}

EVP_CIPHER* fetch_xts()
{
    return EVP_CIPHER_fetch(nullptr, "AES-128-XTS", nullptr);
}

std::vector<unsigned char> fetch_ctr_owned(std::span<const unsigned char> key, std::span<const unsigned char> iv,
                                           std::span<const unsigned char> pt)
{
    FetchedCipher cipher(EVP_CIPHER_fetch(nullptr, "AES-192-CTR", nullptr));
    return encrypt_with(cipher.get(), key, iv, pt);
}

EVP_CIPHER* fetch_ocb_constant()
{
    return EVP_CIPHER_fetch(nullptr, kCipherName, nullptr);
}

EVP_CIPHER* fetch_runtime(const std::string& configured)
{
    return EVP_CIPHER_fetch(nullptr, configured.c_str(), nullptr);
}

void by_name_legacy(std::vector<const EVP_CIPHER*>& out)
{
    out.push_back(EVP_get_cipherbyname("aes-256-ofb"));
    out.push_back(EVP_get_cipherbyname("AES-128-CFB8"));
}

void by_nid(std::vector<const EVP_CIPHER*>& out)
{
    out.push_back(EVP_get_cipherbynid(NID_aes_256_ecb));
    out.push_back(EVP_get_cipherbynid(NID_aes_128_ccm));
}

std::vector<unsigned char> cmac_provider(std::span<const unsigned char> key, std::span<const unsigned char> msg)
{
    EVP_MAC* mac = EVP_MAC_fetch(nullptr, "CMAC", nullptr);
    EVP_MAC_CTX* ctx = EVP_MAC_CTX_new(mac);
    char cipherName[] = "AES-256-CBC";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_CIPHER, cipherName, 0),
        OSSL_PARAM_construct_end(),
    };
    EVP_MAC_init(ctx, key.data(), key.size(), params);
    EVP_MAC_update(ctx, msg.data(), msg.size());
    std::vector<unsigned char> out(16);
    size_t outLen = 0;
    EVP_MAC_final(ctx, out.data(), &outLen, out.size());
    EVP_MAC_CTX_free(ctx);
    EVP_MAC_free(mac);
    return out;
}

std::vector<unsigned char> gmac_provider(std::span<const unsigned char> key, std::span<unsigned char> iv,
                                         std::span<const unsigned char> msg)
{
    EVP_MAC* mac = EVP_MAC_fetch(nullptr, "GMAC", nullptr);
    EVP_MAC_CTX* ctx = EVP_MAC_CTX_new(mac);
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_CIPHER, const_cast<char*>("AES-128-GCM"), 0),
        OSSL_PARAM_construct_octet_string(OSSL_MAC_PARAM_IV, iv.data(), iv.size()),
        OSSL_PARAM_construct_end(),
    };
    EVP_MAC_init(ctx, key.data(), key.size(), params);
    EVP_MAC_update(ctx, msg.data(), msg.size());
    std::vector<unsigned char> out(16);
    size_t outLen = 0;
    EVP_MAC_final(ctx, out.data(), &outLen, out.size());
    EVP_MAC_CTX_free(ctx);
    EVP_MAC_free(mac);
    return out;
}

std::vector<unsigned char> one_shot_cmac(std::span<const unsigned char> key, std::span<const unsigned char> msg)
{
    std::vector<unsigned char> out(16);
    size_t outLen = 0;
    EVP_Q_mac(nullptr, "CMAC", nullptr, "AES-128-CBC", nullptr, key.data(), key.size(), msg.data(), msg.size(),
              out.data(), out.size(), &outLen);
    return out;
}
