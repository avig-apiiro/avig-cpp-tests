// Windows CNG (bcrypt.h / ncrypt.h). SHA-1 is named by the wide-string macro BCRYPT_SHA1_ALGORITHM (L"SHA1"; also
// NCRYPT_SHA1_ALGORITHM, same value) or by a pseudo-handle macro (Windows 10+): BCRYPT_SHA1_ALG_HANDLE (0x31) and
// BCRYPT_HMAC_SHA1_ALG_HANDLE (0xa1). HMAC is selected by the BCRYPT_ALG_HANDLE_HMAC_FLAG flag, so the algorithm string
// stays "SHA1". Code also passes the literal L"SHA1" directly. BCRYPT_SHA1_ALGORITHM is also the hash name inside
// padding-info structs (PKCS#1 v1.5 signatures, OAEP) and the KDF_HASH_ALGORITHM buffer of BCryptDeriveKey.
//
// Expected EncryptionAlgorithm usages:
//   SHA-1 | sha1_oneshot_pseudo_handle    | BCryptHash(BCRYPT_SHA1_ALG_HANDLE, ...)                        | CryptoFunction=digest
//   SHA-1 | hmac_sha1_pseudo_handle       | BCryptHash(BCRYPT_HMAC_SHA1_ALG_HANDLE, key, ...)              | CryptoFunction=mac
//   SHA-1 | open_sha1_provider            | BCryptOpenAlgorithmProvider(&h, BCRYPT_SHA1_ALGORITHM, ...)    | CryptoFunction=digest
//   SHA-1 | open_sha1_provider_literal    | BCryptOpenAlgorithmProvider(&h, L"SHA1", ...)                  | CryptoFunction=digest
//   SHA-1 | open_hmac_sha1_provider       | BCryptOpenAlgorithmProvider(&h, BCRYPT_SHA1_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG) | CryptoFunction=mac
//   SHA-1 | sha1_streaming (Sha1Provider) | BCryptOpenAlgorithmProvider(&h, BCRYPT_SHA1_ALGORITHM, ...) wrapped in std::unique_ptr | CryptoFunction=digest
//   SHA-1 | pbkdf2_hmac_sha1              | BCRYPT_HMAC_SHA1_ALG_HANDLE (argument of BCryptDeriveKeyPBKDF2) | CryptoFunction unset (KDF)
//   SHA-1 | kdf_hash_sha1                 | BCryptBuffer{KDF_HASH_ALGORITHM, BCRYPT_SHA1_ALGORITHM} for BCryptDeriveKey | CryptoFunction unset (KDF)
//   SHA-1 | sha1_rsa_signature_padding    | BCRYPT_PKCS1_PADDING_INFO{BCRYPT_SHA1_ALGORITHM} for BCryptSignHash | CryptoFunction=digest
//   SHA-1 | rsa_oaep_sha1                 | BCRYPT_OAEP_PADDING_INFO{BCRYPT_SHA1_ALGORITHM} for BCryptEncrypt | CryptoFunction=digest
//   SHA-1 | certificate_sha1_thumbprint2  | CryptHashCertificate2(BCRYPT_SHA1_ALGORITHM, ...)              | CryptoFunction=digest
//   SHA-1 | ncrypt_sha1_name              | NCRYPT_SHA1_ALGORITHM                                          | CryptoFunction=digest
// Expected NOT detected:
//   BCryptCreateHash / BCryptHashData / BCryptFinishHash | generic plumbing; the handle decides the algorithm
//   BCRYPT_ALG_HANDLE_HMAC_FLAG                          | flag only (no hash named)
//   BCRYPT_KDF_HASH / BCryptDeriveKey                    | KDF plumbing; the hash is in the KDF_HASH_ALGORITHM buffer
//   BCryptSignHash / BCryptEncrypt                       | RSA plumbing (label RSA comes from the key, not this file)

#include <windows.h>
#include <bcrypt.h>
#include <ncrypt.h>
#include <wincrypt.h>

#include <memory>
#include <vector>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")

namespace {

struct AlgCloser {
    void operator()(void *handle) const
    {
        BCryptCloseAlgorithmProvider(static_cast<BCRYPT_ALG_HANDLE>(handle), 0);
    }
};

} // namespace

using Sha1Provider = std::unique_ptr<void, AlgCloser>;

std::vector<UCHAR> sha1_oneshot_pseudo_handle(PUCHAR data, ULONG len)
{
    std::vector<UCHAR> out(20);
    BCryptHash(BCRYPT_SHA1_ALG_HANDLE, nullptr, 0, data, len, out.data(), static_cast<ULONG>(out.size()));
    return out;
}

std::vector<UCHAR> hmac_sha1_pseudo_handle(PUCHAR key, ULONG key_len, PUCHAR data, ULONG len)
{
    std::vector<UCHAR> out(20);
    BCryptHash(BCRYPT_HMAC_SHA1_ALG_HANDLE, key, key_len, data, len, out.data(), static_cast<ULONG>(out.size()));
    return out;
}

BCRYPT_ALG_HANDLE open_sha1_provider()
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA1_ALGORITHM, nullptr, 0);
    return alg;
}

BCRYPT_ALG_HANDLE open_sha1_provider_literal()
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCryptOpenAlgorithmProvider(&alg, L"SHA1", MS_PRIMITIVE_PROVIDER, 0);
    return alg;
}

BCRYPT_ALG_HANDLE open_hmac_sha1_provider()
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA1_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG);
    return alg;
}

std::vector<UCHAR> sha1_streaming(PUCHAR data, ULONG len)
{
    BCRYPT_ALG_HANDLE raw = nullptr;
    if (BCryptOpenAlgorithmProvider(&raw, BCRYPT_SHA1_ALGORITHM, nullptr, 0) != 0) {
        return {};
    }
    Sha1Provider alg(raw);
    BCRYPT_HASH_HANDLE hash = nullptr;
    BCryptCreateHash(static_cast<BCRYPT_ALG_HANDLE>(alg.get()), &hash, nullptr, 0, nullptr, 0, 0);
    BCryptHashData(hash, data, len, 0);
    std::vector<UCHAR> out(20);
    BCryptFinishHash(hash, out.data(), static_cast<ULONG>(out.size()), 0);
    BCryptDestroyHash(hash);
    return out;
}

std::vector<UCHAR> pbkdf2_hmac_sha1(PUCHAR password, ULONG password_len, PUCHAR salt, ULONG salt_len)
{
    std::vector<UCHAR> key(32);
    BCryptDeriveKeyPBKDF2(BCRYPT_HMAC_SHA1_ALG_HANDLE, password, password_len, salt, salt_len, 10000, key.data(),
                          static_cast<ULONG>(key.size()), 0);
    return key;
}

std::vector<UCHAR> kdf_hash_sha1(BCRYPT_SECRET_HANDLE secret)
{
    BCryptBuffer param{};
    param.BufferType = KDF_HASH_ALGORITHM;
    param.cbBuffer = sizeof(BCRYPT_SHA1_ALGORITHM);
    param.pvBuffer = const_cast<PWSTR>(BCRYPT_SHA1_ALGORITHM);
    BCryptBufferDesc params{BCRYPTBUFFER_VERSION, 1, &param};
    std::vector<UCHAR> out(20);
    ULONG written = 0;
    BCryptDeriveKey(secret, BCRYPT_KDF_HASH, &params, out.data(), static_cast<ULONG>(out.size()), &written, 0);
    return out;
}

std::vector<UCHAR> sha1_rsa_signature_padding(BCRYPT_KEY_HANDLE key, PUCHAR digest, ULONG digest_len)
{
    BCRYPT_PKCS1_PADDING_INFO padding{BCRYPT_SHA1_ALGORITHM};
    ULONG sig_len = 0;
    BCryptSignHash(key, &padding, digest, digest_len, nullptr, 0, &sig_len, BCRYPT_PAD_PKCS1);
    std::vector<UCHAR> sig(sig_len);
    BCryptSignHash(key, &padding, digest, digest_len, sig.data(), sig_len, &sig_len, BCRYPT_PAD_PKCS1);
    return sig;
}

std::vector<UCHAR> rsa_oaep_sha1(BCRYPT_KEY_HANDLE key, PUCHAR plain, ULONG plain_len)
{
    BCRYPT_OAEP_PADDING_INFO padding{};
    padding.pszAlgId = BCRYPT_SHA1_ALGORITHM;
    ULONG out_len = 0;
    BCryptEncrypt(key, plain, plain_len, &padding, nullptr, 0, nullptr, 0, &out_len, BCRYPT_PAD_OAEP);
    std::vector<UCHAR> out(out_len);
    BCryptEncrypt(key, plain, plain_len, &padding, nullptr, 0, out.data(), out_len, &out_len, BCRYPT_PAD_OAEP);
    return out;
}

std::vector<BYTE> certificate_sha1_thumbprint2(PCCERT_CONTEXT cert)
{
    DWORD size = 20;
    std::vector<BYTE> out(size);
    CryptHashCertificate2(BCRYPT_SHA1_ALGORITHM, 0, nullptr, cert->pbCertEncoded, cert->cbCertEncoded, out.data(),
                          &size);
    return out;
}

LPCWSTR ncrypt_sha1_name()
{
    return NCRYPT_SHA1_ALGORITHM;
}
