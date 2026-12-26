// Expected EncryptionAlgorithm usages:
//   ChaCha20-Poly1305 | EncryptWithGetter            | EVP_chacha20_poly1305                              | KeyLength=256
//   ChaCha20-Poly1305 | DecryptWithGetter            | EVP_chacha20_poly1305                              | KeyLength=256
//   ChaCha20-Poly1305 | FetchByCanonicalName         | EVP_CIPHER_fetch(_, "ChaCha20-Poly1305", _)        | KeyLength=256
//   ChaCha20-Poly1305 | FetchByLowerCaseName         | EVP_CIPHER_fetch(_, "chacha20-poly1305", _)        | KeyLength=256
//   ChaCha20-Poly1305 | FetchWithProperties          | EVP_CIPHER_fetch(_, "CHACHA20-POLY1305", "provider=default") | KeyLength=256
//   ChaCha20-Poly1305 | FetchIntoUniquePtr           | EVP_CIPHER_fetch(_, "ChaCha20-Poly1305", _)        | KeyLength=256
//   ChaCha20-Poly1305 | LookupByShortNameMacro       | EVP_get_cipherbyname(SN_chacha20_poly1305)         | KeyLength=256
//   ChaCha20-Poly1305 | LookupByLongNameMacro        | EVP_get_cipherbyname(LN_chacha20_poly1305)         | KeyLength=256
//   ChaCha20-Poly1305 | LookupByNameString           | EVP_get_cipherbyname("ChaCha20-Poly1305")          | KeyLength=256
//   ChaCha20-Poly1305 | LookupByNid                  | EVP_get_cipherbynid(NID_chacha20_poly1305)         | KeyLength=256
//   ChaCha20-Poly1305 | kCipherGetter                | EVP_chacha20_poly1305 (function pointer, not called) | KeyLength=256
//   ChaCha20-Poly1305 | CipherFromStaticConstant     | EVP_CIPHER_fetch(_, kChaChaPolyName, _) (constant = "ChaCha20-Poly1305") | KeyLength=256 (needs constant resolution)
//   ChaCha20-Poly1305 | HpkeSuiteFromString          | OSSL_HPKE_str2suite("x25519,hkdf-sha256,chacha20-poly1305", _) | KeyLength=256 (optional: suite string, OpenSSL >= 3.2)
//   ChaCha20-Poly1305 | HpkeSuiteFromConstant        | OSSL_HPKE_AEAD_ID_CHACHA_POLY1305 in an OSSL_HPKE_SUITE initializer | KeyLength=256 (optional: aggregate init, no call)
// Expected NOT detected:
//   EVP_CIPHER_CTX_ctrl(_, EVP_CTRL_AEAD_SET_IVLEN/GET_TAG, ...) | generic AEAD controls, shared with AES-GCM/CCM
//   EVP_EncryptInit_ex / EVP_EncryptUpdate / EVP_EncryptFinal_ex  | generic, the algorithm is chosen by the EVP_CIPHER argument

#include <openssl/evp.h>
#include <openssl/hpke.h>
#include <openssl/obj_mac.h>

#include <memory>
#include <vector>

namespace {

using CipherPtr = std::unique_ptr<EVP_CIPHER, decltype(&EVP_CIPHER_free)>;
using CipherCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

constexpr const char* kChaChaPolyName = "ChaCha20-Poly1305";

const EVP_CIPHER* (*const kCipherGetter)(void) = EVP_chacha20_poly1305;

bool Seal(const EVP_CIPHER* cipher, const unsigned char* key, const unsigned char* nonce,
          const std::vector<unsigned char>& aad, const std::vector<unsigned char>& plain,
          std::vector<unsigned char>& out, unsigned char tag[16])
{
    CipherCtxPtr ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    int len = 0;
    out.resize(plain.size());
    if (EVP_EncryptInit_ex(ctx.get(), cipher, nullptr, nullptr, nullptr) != 1) {
        return false;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr) != 1) {
        return false;
    }
    if (EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key, nonce) != 1) {
        return false;
    }
    if (EVP_EncryptUpdate(ctx.get(), nullptr, &len, aad.data(), static_cast<int>(aad.size())) != 1) {
        return false;
    }
    if (EVP_EncryptUpdate(ctx.get(), out.data(), &len, plain.data(), static_cast<int>(plain.size())) != 1) {
        return false;
    }
    if (EVP_EncryptFinal_ex(ctx.get(), out.data() + len, &len) != 1) {
        return false;
    }
    return EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_GET_TAG, 16, tag) == 1;
}

}  // namespace

bool EncryptWithGetter(const unsigned char* key, const unsigned char* nonce, const std::vector<unsigned char>& plain,
                       std::vector<unsigned char>& out, unsigned char tag[16])
{
    return Seal(EVP_chacha20_poly1305(), key, nonce, {}, plain, out, tag);
}

bool DecryptWithGetter(const unsigned char* key, const unsigned char* nonce, const std::vector<unsigned char>& cipherText,
                       unsigned char tag[16], std::vector<unsigned char>& out)
{
    CipherCtxPtr ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    int len = 0;
    out.resize(cipherText.size());
    if (EVP_DecryptInit_ex(ctx.get(), EVP_chacha20_poly1305(), nullptr, key, nonce) != 1) {
        return false;
    }
    if (EVP_DecryptUpdate(ctx.get(), out.data(), &len, cipherText.data(), static_cast<int>(cipherText.size())) != 1) {
        return false;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_TAG, 16, tag) != 1) {
        return false;
    }
    return EVP_DecryptFinal_ex(ctx.get(), out.data() + len, &len) == 1;
}

bool FetchByCanonicalName(const unsigned char* key, const unsigned char* nonce, const std::vector<unsigned char>& plain,
                          std::vector<unsigned char>& out, unsigned char tag[16])
{
    EVP_CIPHER* cipher = EVP_CIPHER_fetch(nullptr, "ChaCha20-Poly1305", nullptr);
    bool ok = cipher != nullptr && Seal(cipher, key, nonce, {}, plain, out, tag);
    EVP_CIPHER_free(cipher);
    return ok;
}

EVP_CIPHER* FetchByLowerCaseName(OSSL_LIB_CTX* libCtx)
{
    return EVP_CIPHER_fetch(libCtx, "chacha20-poly1305", nullptr);
}

EVP_CIPHER* FetchWithProperties(OSSL_LIB_CTX* libCtx)
{
    return EVP_CIPHER_fetch(libCtx, "CHACHA20-POLY1305", "provider=default");
}

CipherPtr FetchIntoUniquePtr()
{
    return CipherPtr(EVP_CIPHER_fetch(nullptr, "ChaCha20-Poly1305", nullptr), &EVP_CIPHER_free);
}

const EVP_CIPHER* LookupByShortNameMacro()
{
    return EVP_get_cipherbyname(SN_chacha20_poly1305);
}

const EVP_CIPHER* LookupByLongNameMacro()
{
    return EVP_get_cipherbyname(LN_chacha20_poly1305);
}

const EVP_CIPHER* LookupByNameString()
{
    return EVP_get_cipherbyname("ChaCha20-Poly1305");
}

const EVP_CIPHER* LookupByNid()
{
    return EVP_get_cipherbynid(NID_chacha20_poly1305);
}

bool EncryptViaFunctionPointer(const unsigned char* key, const unsigned char* nonce,
                               const std::vector<unsigned char>& plain, std::vector<unsigned char>& out,
                               unsigned char tag[16])
{
    auto cipher = kCipherGetter();
    return Seal(cipher, key, nonce, {}, plain, out, tag);
}

EVP_CIPHER* CipherFromStaticConstant()
{
    return EVP_CIPHER_fetch(nullptr, kChaChaPolyName, nullptr);
}

bool HpkeSuiteFromString(OSSL_HPKE_SUITE& suite)
{
    return OSSL_HPKE_str2suite("x25519,hkdf-sha256,chacha20-poly1305", &suite) == 1;
}

OSSL_HPKE_CTX* HpkeSuiteFromConstant()
{
    OSSL_HPKE_SUITE suite = {OSSL_HPKE_KEM_ID_X25519, OSSL_HPKE_KDF_ID_HKDF_SHA256, OSSL_HPKE_AEAD_ID_CHACHA_POLY1305};
    return OSSL_HPKE_CTX_new(OSSL_HPKE_MODE_BASE, suite, OSSL_HPKE_ROLE_SENDER, nullptr, nullptr);
}
