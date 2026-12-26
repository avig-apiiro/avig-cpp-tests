// Windows CNG (bcrypt.h / ncrypt.h). MD5 is named by the wide-string macro BCRYPT_MD5_ALGORITHM (L"MD5"; also
// NCRYPT_MD5_ALGORITHM, same value) or by a pseudo-handle macro (Windows 10+): BCRYPT_MD5_ALG_HANDLE (0x21) and
// BCRYPT_HMAC_MD5_ALG_HANDLE (0x91). HMAC is selected by the BCRYPT_ALG_HANDLE_HMAC_FLAG flag, so the algorithm string
// stays "MD5". Code also passes the literal L"MD5" directly.
//
// Expected EncryptionAlgorithm usages:
//   MD5 | md5_oneshot_pseudo_handle     | BCryptHash(BCRYPT_MD5_ALG_HANDLE, ...)                        | CryptoFunction=digest
//   MD5 | hmac_md5_pseudo_handle        | BCryptHash(BCRYPT_HMAC_MD5_ALG_HANDLE, key, ...)              | CryptoFunction=mac
//   MD5 | open_md5_provider             | BCryptOpenAlgorithmProvider(&h, BCRYPT_MD5_ALGORITHM, ...)    | CryptoFunction=digest
//   MD5 | open_md5_provider_literal     | BCryptOpenAlgorithmProvider(&h, L"MD5", ...)                  | CryptoFunction=digest
//   MD5 | open_hmac_md5_provider        | BCryptOpenAlgorithmProvider(&h, BCRYPT_MD5_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG) | CryptoFunction=mac
//   MD5 | Md5Provider (unique_ptr)      | BCryptOpenAlgorithmProvider(&h, BCRYPT_MD5_ALGORITHM, ...) wrapped in std::unique_ptr | CryptoFunction=digest
//   MD5 | pbkdf2_hmac_md5               | BCRYPT_HMAC_MD5_ALG_HANDLE (argument of BCryptDeriveKeyPBKDF2) | CryptoFunction unset (KDF)
//   MD5 | md5_rsa_signature_padding     | BCRYPT_PKCS1_PADDING_INFO{BCRYPT_MD5_ALGORITHM} for BCryptSignHash | CryptoFunction=digest
//   MD5 | certificate_md5_thumbprint2   | CryptHashCertificate2(BCRYPT_MD5_ALGORITHM, ...)              | CryptoFunction=digest
//   MD5 | ncrypt_md5_name               | NCRYPT_MD5_ALGORITHM                                          | CryptoFunction=digest
// Expected NOT detected:
//   BCryptCreateHash / BCryptHashData / BCryptFinishHash | generic plumbing; the handle decides the algorithm
//   BCRYPT_ALG_HANDLE_HMAC_FLAG                          | flag only (no hash named)
//   BCryptSignHash                                       | RSA signing plumbing (label RSA comes from the key, not this file)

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

using Md5Provider = std::unique_ptr<void, AlgCloser>;

std::vector<UCHAR> md5_oneshot_pseudo_handle(PUCHAR data, ULONG len)
{
    std::vector<UCHAR> out(16);
    BCryptHash(BCRYPT_MD5_ALG_HANDLE, nullptr, 0, data, len, out.data(), static_cast<ULONG>(out.size()));
    return out;
}

std::vector<UCHAR> hmac_md5_pseudo_handle(PUCHAR key, ULONG key_len, PUCHAR data, ULONG len)
{
    std::vector<UCHAR> out(16);
    BCryptHash(BCRYPT_HMAC_MD5_ALG_HANDLE, key, key_len, data, len, out.data(), static_cast<ULONG>(out.size()));
    return out;
}

BCRYPT_ALG_HANDLE open_md5_provider()
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCryptOpenAlgorithmProvider(&alg, BCRYPT_MD5_ALGORITHM, nullptr, 0);
    return alg;
}

BCRYPT_ALG_HANDLE open_md5_provider_literal()
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCryptOpenAlgorithmProvider(&alg, L"MD5", MS_PRIMITIVE_PROVIDER, 0);
    return alg;
}

BCRYPT_ALG_HANDLE open_hmac_md5_provider()
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCryptOpenAlgorithmProvider(&alg, BCRYPT_MD5_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG);
    return alg;
}

std::vector<UCHAR> md5_streaming(PUCHAR data, ULONG len)
{
    BCRYPT_ALG_HANDLE raw = nullptr;
    BCryptOpenAlgorithmProvider(&raw, BCRYPT_MD5_ALGORITHM, nullptr, 0);
    Md5Provider alg(raw);
    BCRYPT_HASH_HANDLE hash = nullptr;
    BCryptCreateHash(static_cast<BCRYPT_ALG_HANDLE>(alg.get()), &hash, nullptr, 0, nullptr, 0, 0);
    BCryptHashData(hash, data, len, 0);
    std::vector<UCHAR> out(16);
    BCryptFinishHash(hash, out.data(), static_cast<ULONG>(out.size()), 0);
    BCryptDestroyHash(hash);
    return out;
}

std::vector<UCHAR> pbkdf2_hmac_md5(PUCHAR password, ULONG password_len, PUCHAR salt, ULONG salt_len)
{
    std::vector<UCHAR> out(16);
    BCryptDeriveKeyPBKDF2(BCRYPT_HMAC_MD5_ALG_HANDLE, password, password_len, salt, salt_len, 10000, out.data(),
                          static_cast<ULONG>(out.size()), 0);
    return out;
}

NTSTATUS md5_rsa_signature_padding(BCRYPT_KEY_HANDLE key, PUCHAR digest, ULONG digest_len,
                                   std::vector<UCHAR> &signature)
{
    BCRYPT_PKCS1_PADDING_INFO padding = {BCRYPT_MD5_ALGORITHM};
    ULONG size = 0;
    BCryptSignHash(key, &padding, digest, digest_len, nullptr, 0, &size, BCRYPT_PAD_PKCS1);
    signature.resize(size);
    return BCryptSignHash(key, &padding, digest, digest_len, signature.data(), size, &size, BCRYPT_PAD_PKCS1);
}

std::vector<BYTE> certificate_md5_thumbprint2(PCCERT_CONTEXT cert)
{
    std::vector<BYTE> out(16);
    DWORD size = static_cast<DWORD>(out.size());
    CryptHashCertificate2(BCRYPT_MD5_ALGORITHM, 0, nullptr, cert->pbCertEncoded, cert->cbCertEncoded, out.data(),
                          &size);
    return out;
}

LPCWSTR ncrypt_md5_name()
{
    return NCRYPT_MD5_ALGORITHM;
}
