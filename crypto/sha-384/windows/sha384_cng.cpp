// Windows CNG (bcrypt.h / ncrypt.h). SHA-384 is named by the wide-string macro BCRYPT_SHA384_ALGORITHM (L"SHA384",
// no dash; NCRYPT_SHA384_ALGORITHM is defined as BCRYPT_SHA384_ALGORITHM) or by a pseudo-handle macro (Windows 10+):
// BCRYPT_SHA384_ALG_HANDLE (0x51) and BCRYPT_HMAC_SHA384_ALG_HANDLE (0xc1). HMAC is selected by the
// BCRYPT_ALG_HANDLE_HMAC_FLAG flag, so the algorithm string stays "SHA384". The same string names the hash in
// RSA padding-info structs and in KDF parameter buffers (BCRYPT_KDF_HASH_ALGORITHM / KDF_HASH_ALGORITHM).
// Code also passes the literal L"SHA384" directly.
//
// Expected EncryptionAlgorithm usages:
//   SHA-384 | sha384_oneshot_pseudo_handle | BCryptHash(BCRYPT_SHA384_ALG_HANDLE, ...)                     | CryptoFunction=digest
//   SHA-384 | hmac_sha384_pseudo_handle    | BCryptHash(BCRYPT_HMAC_SHA384_ALG_HANDLE, key, ...)           | CryptoFunction=mac
//   SHA-384 | open_sha384_provider         | BCryptOpenAlgorithmProvider(&h, BCRYPT_SHA384_ALGORITHM, ...) | CryptoFunction=digest
//   SHA-384 | open_sha384_provider_literal | BCryptOpenAlgorithmProvider(&h, L"SHA384", ...)               | CryptoFunction=digest
//   SHA-384 | open_hmac_sha384_provider    | BCryptOpenAlgorithmProvider(&h, BCRYPT_SHA384_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG) | CryptoFunction=mac
//   SHA-384 | sha384_streaming (Sha384Provider) | BCryptOpenAlgorithmProvider(&h, BCRYPT_SHA384_ALGORITHM, ...) wrapped in std::unique_ptr | CryptoFunction=digest
//   SHA-384 | pbkdf2_hmac_sha384           | BCRYPT_HMAC_SHA384_ALG_HANDLE (argument of BCryptDeriveKeyPBKDF2) | CryptoFunction unset (KDF)
//   SHA-384 | ecdh_secret_to_key_sha384    | BCryptBuffer{.., KDF_HASH_ALGORITHM, BCRYPT_SHA384_ALGORITHM} for BCryptDeriveKey | CryptoFunction unset (KDF)
//   SHA-384 | rsa_pss_sha384_sign          | BCRYPT_PSS_PADDING_INFO{BCRYPT_SHA384_ALGORITHM, 48} for BCryptSignHash | CryptoFunction=digest
//   SHA-384 | rsa_pkcs1_sha384_ncrypt      | BCRYPT_PKCS1_PADDING_INFO{NCRYPT_SHA384_ALGORITHM} for NCryptSignHash | CryptoFunction=digest
//   SHA-384 | certificate_sha384_thumbprint2 | CryptHashCertificate2(BCRYPT_SHA384_ALGORITHM, ...)         | CryptoFunction=digest
// Expected NOT detected:
//   BCryptCreateHash / BCryptHashData / BCryptFinishHash | generic plumbing; the handle decides the algorithm
//   BCRYPT_ALG_HANDLE_HMAC_FLAG                          | flag only (no hash named)
//   BCRYPT_KDF_HASH                                      | KDF type selector ("HASH"), the hash is in the buffer
//   BCryptSignHash / NCryptSignHash                      | RSA signing plumbing (label RSA comes from the key)

#include <windows.h>
#include <bcrypt.h>
#include <ncrypt.h>
#include <wincrypt.h>

#include <memory>
#include <vector>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "ncrypt.lib")
#pragma comment(lib, "crypt32.lib")

namespace {

struct AlgCloser {
    void operator()(void *handle) const
    {
        BCryptCloseAlgorithmProvider(static_cast<BCRYPT_ALG_HANDLE>(handle), 0);
    }
};

} // namespace

using Sha384Provider = std::unique_ptr<void, AlgCloser>;

std::vector<UCHAR> sha384_oneshot_pseudo_handle(PUCHAR data, ULONG len)
{
    std::vector<UCHAR> out(48);
    BCryptHash(BCRYPT_SHA384_ALG_HANDLE, nullptr, 0, data, len, out.data(), static_cast<ULONG>(out.size()));
    return out;
}

std::vector<UCHAR> hmac_sha384_pseudo_handle(PUCHAR key, ULONG key_len, PUCHAR data, ULONG len)
{
    std::vector<UCHAR> out(48);
    BCryptHash(BCRYPT_HMAC_SHA384_ALG_HANDLE, key, key_len, data, len, out.data(), static_cast<ULONG>(out.size()));
    return out;
}

BCRYPT_ALG_HANDLE open_sha384_provider()
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA384_ALGORITHM, nullptr, 0);
    return alg;
}

BCRYPT_ALG_HANDLE open_sha384_provider_literal()
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCryptOpenAlgorithmProvider(&alg, L"SHA384", MS_PRIMITIVE_PROVIDER, 0);
    return alg;
}

BCRYPT_ALG_HANDLE open_hmac_sha384_provider()
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA384_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG);
    return alg;
}

std::vector<UCHAR> sha384_streaming(PUCHAR data, ULONG len)
{
    BCRYPT_ALG_HANDLE raw = nullptr;
    BCryptOpenAlgorithmProvider(&raw, BCRYPT_SHA384_ALGORITHM, nullptr, 0);
    Sha384Provider alg(raw);
    BCRYPT_HASH_HANDLE hash = nullptr;
    BCryptCreateHash(static_cast<BCRYPT_ALG_HANDLE>(alg.get()), &hash, nullptr, 0, nullptr, 0, 0);
    BCryptHashData(hash, data, len, 0);
    std::vector<UCHAR> out(48);
    BCryptFinishHash(hash, out.data(), static_cast<ULONG>(out.size()), 0);
    BCryptDestroyHash(hash);
    return out;
}

std::vector<UCHAR> pbkdf2_hmac_sha384(PUCHAR password, ULONG password_len, PUCHAR salt, ULONG salt_len)
{
    std::vector<UCHAR> out(48);
    BCryptDeriveKeyPBKDF2(BCRYPT_HMAC_SHA384_ALG_HANDLE, password, password_len, salt, salt_len, 210000, out.data(),
                          static_cast<ULONG>(out.size()), 0);
    return out;
}

std::vector<UCHAR> ecdh_secret_to_key_sha384(BCRYPT_SECRET_HANDLE secret)
{
    BCryptBuffer param = {static_cast<ULONG>(sizeof(BCRYPT_SHA384_ALGORITHM)), KDF_HASH_ALGORITHM,
                          const_cast<PWSTR>(BCRYPT_SHA384_ALGORITHM)};
    BCryptBufferDesc params = {BCRYPTBUFFER_VERSION, 1, &param};
    ULONG size = 0;
    BCryptDeriveKey(secret, BCRYPT_KDF_HASH, &params, nullptr, 0, &size, 0);
    std::vector<UCHAR> out(size);
    BCryptDeriveKey(secret, BCRYPT_KDF_HASH, &params, out.data(), size, &size, 0);
    return out;
}

NTSTATUS rsa_pss_sha384_sign(BCRYPT_KEY_HANDLE key, PUCHAR digest, ULONG digest_len, std::vector<UCHAR> &signature)
{
    BCRYPT_PSS_PADDING_INFO padding = {BCRYPT_SHA384_ALGORITHM, 48};
    ULONG size = 0;
    BCryptSignHash(key, &padding, digest, digest_len, nullptr, 0, &size, BCRYPT_PAD_PSS);
    signature.resize(size);
    return BCryptSignHash(key, &padding, digest, digest_len, signature.data(), size, &size, BCRYPT_PAD_PSS);
}

SECURITY_STATUS rsa_pkcs1_sha384_ncrypt(NCRYPT_KEY_HANDLE key, PBYTE digest, DWORD digest_len,
                                        std::vector<BYTE> &signature)
{
    BCRYPT_PKCS1_PADDING_INFO padding = {NCRYPT_SHA384_ALGORITHM};
    DWORD size = 0;
    NCryptSignHash(key, &padding, digest, digest_len, nullptr, 0, &size, NCRYPT_PAD_PKCS1_FLAG);
    signature.resize(size);
    return NCryptSignHash(key, &padding, digest, digest_len, signature.data(), size, &size, NCRYPT_PAD_PKCS1_FLAG);
}

std::vector<BYTE> certificate_sha384_thumbprint2(PCCERT_CONTEXT cert)
{
    std::vector<BYTE> out(48);
    DWORD size = static_cast<DWORD>(out.size());
    CryptHashCertificate2(BCRYPT_SHA384_ALGORITHM, 0, nullptr, cert->pbCertEncoded, cert->cbCertEncoded, out.data(),
                          &size);
    return out;
}
