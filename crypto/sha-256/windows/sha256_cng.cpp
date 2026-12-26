// Windows CNG (bcrypt.h / ncrypt.h). SHA-256 is named by the wide-string macro BCRYPT_SHA256_ALGORITHM (L"SHA256"; also
// NCRYPT_SHA256_ALGORITHM, same value) or by a pseudo-handle macro (Windows 10+): BCRYPT_SHA256_ALG_HANDLE (0x41) and
// BCRYPT_HMAC_SHA256_ALG_HANDLE (0xb1). HMAC is selected by the BCRYPT_ALG_HANDLE_HMAC_FLAG flag, so the algorithm
// string stays "SHA256". The same string names the hash inside RSA padding structs, the ECDH/DH KDF parameter list
// (KDF_HASH_ALGORITHM) and the HKDF property BCRYPT_HKDF_HASH_ALGORITHM. Code also passes the literal L"SHA256".
//
// Expected EncryptionAlgorithm usages:
//   SHA-256 | sha256_oneshot_pseudo_handle   | BCryptHash(BCRYPT_SHA256_ALG_HANDLE, ...)                     | CryptoFunction=digest
//   SHA-256 | hmac_sha256_pseudo_handle      | BCryptHash(BCRYPT_HMAC_SHA256_ALG_HANDLE, key, ...)           | CryptoFunction=mac
//   SHA-256 | open_sha256_provider           | BCryptOpenAlgorithmProvider(&h, BCRYPT_SHA256_ALGORITHM, ...) | CryptoFunction=digest
//   SHA-256 | open_sha256_provider_literal   | BCryptOpenAlgorithmProvider(&h, L"SHA256", ...)               | CryptoFunction=digest
//   SHA-256 | open_hmac_sha256_provider      | BCryptOpenAlgorithmProvider(&h, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG) | CryptoFunction=mac
//   SHA-256 | sha256_streaming (Sha256Provider) | BCryptOpenAlgorithmProvider(&h, BCRYPT_SHA256_ALGORITHM, ...) wrapped in std::unique_ptr | CryptoFunction=digest
//   SHA-256 | pbkdf2_hmac_sha256             | BCRYPT_HMAC_SHA256_ALG_HANDLE (argument of BCryptDeriveKeyPBKDF2) | CryptoFunction unset (KDF)
//   SHA-256 | rsa_pkcs1_sha256_signature     | BCRYPT_PKCS1_PADDING_INFO{BCRYPT_SHA256_ALGORITHM} for BCryptSignHash | CryptoFunction=digest
//   SHA-256 | rsa_pss_sha256_signature       | BCRYPT_PSS_PADDING_INFO{BCRYPT_SHA256_ALGORITHM, 32}          | CryptoFunction=digest
//   SHA-256 | rsa_oaep_sha256_encrypt        | BCRYPT_OAEP_PADDING_INFO{BCRYPT_SHA256_ALGORITHM, ...}        | CryptoFunction=digest
//   SHA-256 | ecdh_kdf_hash_sha256           | BCryptBuffer{.., KDF_HASH_ALGORITHM, BCRYPT_SHA256_ALGORITHM} for BCryptDeriveKey | CryptoFunction unset (KDF)
//   SHA-256 | hkdf_sha256                    | BCryptSetProperty(key, BCRYPT_HKDF_HASH_ALGORITHM, BCRYPT_SHA256_ALGORITHM) | CryptoFunction unset (KDF)
//   SHA-256 | certificate_sha256_thumbprint2 | CryptHashCertificate2(BCRYPT_SHA256_ALGORITHM, ...)           | CryptoFunction=digest
//   SHA-256 | ncrypt_sha256_name             | NCRYPT_SHA256_ALGORITHM                                       | CryptoFunction=digest
// Expected NOT detected:
//   BCryptCreateHash / BCryptHashData / BCryptFinishHash | generic plumbing; the handle decides the algorithm
//   BCRYPT_ALG_HANDLE_HMAC_FLAG                          | flag only (no hash named)
//   BCRYPT_HKDF_ALG_HANDLE, BCRYPT_KDF_HASH               | KDF names; the hash is a separate parameter
//   BCryptSignHash / BCryptEncrypt                       | RSA plumbing (label RSA comes from the key, not this file)

#include <windows.h>
#include <bcrypt.h>
#include <ncrypt.h>
#include <wincrypt.h>

#include <memory>
#include <vector>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")

std::vector<UCHAR> sha256_oneshot_pseudo_handle(const std::vector<UCHAR> &data)
{
    std::vector<UCHAR> out(32);
    BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, const_cast<PUCHAR>(data.data()), static_cast<ULONG>(data.size()),
               out.data(), static_cast<ULONG>(out.size()));
    return out;
}

std::vector<UCHAR> hmac_sha256_pseudo_handle(const std::vector<UCHAR> &key, const std::vector<UCHAR> &data)
{
    std::vector<UCHAR> out(32);
    BCryptHash(BCRYPT_HMAC_SHA256_ALG_HANDLE, const_cast<PUCHAR>(key.data()), static_cast<ULONG>(key.size()),
               const_cast<PUCHAR>(data.data()), static_cast<ULONG>(data.size()), out.data(),
               static_cast<ULONG>(out.size()));
    return out;
}

BCRYPT_ALG_HANDLE open_sha256_provider()
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    return alg;
}

BCRYPT_ALG_HANDLE open_sha256_provider_literal()
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCryptOpenAlgorithmProvider(&alg, L"SHA256", MS_PRIMITIVE_PROVIDER, 0);
    return alg;
}

BCRYPT_ALG_HANDLE open_hmac_sha256_provider()
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG);
    return alg;
}

namespace
{
struct AlgCloser
{
    using pointer = BCRYPT_ALG_HANDLE;
    void operator()(BCRYPT_ALG_HANDLE h) const { BCryptCloseAlgorithmProvider(h, 0); }
};

using AlgHandle = std::unique_ptr<void, AlgCloser>;

AlgHandle Sha256Provider()
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    return AlgHandle(alg);
}
} // namespace

std::vector<UCHAR> sha256_streaming(const std::vector<std::vector<UCHAR>> &chunks)
{
    AlgHandle alg = Sha256Provider();
    BCRYPT_HASH_HANDLE hash = nullptr;
    BCryptCreateHash(alg.get(), &hash, nullptr, 0, nullptr, 0, 0);
    for (const auto &chunk : chunks) {
        BCryptHashData(hash, const_cast<PUCHAR>(chunk.data()), static_cast<ULONG>(chunk.size()), 0);
    }
    std::vector<UCHAR> out(32);
    BCryptFinishHash(hash, out.data(), static_cast<ULONG>(out.size()), 0);
    BCryptDestroyHash(hash);
    return out;
}

std::vector<UCHAR> pbkdf2_hmac_sha256(std::vector<UCHAR> password, std::vector<UCHAR> salt)
{
    std::vector<UCHAR> out(32);
    BCryptDeriveKeyPBKDF2(BCRYPT_HMAC_SHA256_ALG_HANDLE, password.data(), static_cast<ULONG>(password.size()),
                          salt.data(), static_cast<ULONG>(salt.size()), 600000, out.data(),
                          static_cast<ULONG>(out.size()), 0);
    return out;
}

std::vector<UCHAR> rsa_pkcs1_sha256_signature(BCRYPT_KEY_HANDLE key, std::vector<UCHAR> digest)
{
    BCRYPT_PKCS1_PADDING_INFO padding{BCRYPT_SHA256_ALGORITHM};
    ULONG len = 0;
    BCryptSignHash(key, &padding, digest.data(), static_cast<ULONG>(digest.size()), nullptr, 0, &len, BCRYPT_PAD_PKCS1);
    std::vector<UCHAR> sig(len);
    BCryptSignHash(key, &padding, digest.data(), static_cast<ULONG>(digest.size()), sig.data(), len, &len,
                   BCRYPT_PAD_PKCS1);
    return sig;
}

std::vector<UCHAR> rsa_pss_sha256_signature(BCRYPT_KEY_HANDLE key, std::vector<UCHAR> digest)
{
    BCRYPT_PSS_PADDING_INFO padding{BCRYPT_SHA256_ALGORITHM, 32};
    ULONG len = 0;
    BCryptSignHash(key, &padding, digest.data(), static_cast<ULONG>(digest.size()), nullptr, 0, &len, BCRYPT_PAD_PSS);
    std::vector<UCHAR> sig(len);
    BCryptSignHash(key, &padding, digest.data(), static_cast<ULONG>(digest.size()), sig.data(), len, &len,
                   BCRYPT_PAD_PSS);
    return sig;
}

std::vector<UCHAR> rsa_oaep_sha256_encrypt(BCRYPT_KEY_HANDLE key, std::vector<UCHAR> plain)
{
    BCRYPT_OAEP_PADDING_INFO padding{BCRYPT_SHA256_ALGORITHM, nullptr, 0};
    ULONG len = 0;
    BCryptEncrypt(key, plain.data(), static_cast<ULONG>(plain.size()), &padding, nullptr, 0, nullptr, 0, &len,
                  BCRYPT_PAD_OAEP);
    std::vector<UCHAR> out(len);
    BCryptEncrypt(key, plain.data(), static_cast<ULONG>(plain.size()), &padding, nullptr, 0, out.data(), len, &len,
                  BCRYPT_PAD_OAEP);
    return out;
}

std::vector<UCHAR> ecdh_kdf_hash_sha256(BCRYPT_SECRET_HANDLE secret)
{
    BCryptBuffer buffers[1];
    buffers[0].cbBuffer = sizeof(BCRYPT_SHA256_ALGORITHM);
    buffers[0].BufferType = KDF_HASH_ALGORITHM;
    buffers[0].pvBuffer = const_cast<PWSTR>(BCRYPT_SHA256_ALGORITHM);
    BCryptBufferDesc params{BCRYPTBUFFER_VERSION, 1, buffers};
    ULONG len = 0;
    BCryptDeriveKey(secret, BCRYPT_KDF_HASH, &params, nullptr, 0, &len, 0);
    std::vector<UCHAR> out(len);
    BCryptDeriveKey(secret, BCRYPT_KDF_HASH, &params, out.data(), len, &len, 0);
    return out;
}

std::vector<UCHAR> hkdf_sha256(std::vector<UCHAR> ikm, std::vector<UCHAR> salt)
{
    BCRYPT_KEY_HANDLE key = nullptr;
    BCryptGenerateSymmetricKey(BCRYPT_HKDF_ALG_HANDLE, &key, nullptr, 0, ikm.data(), static_cast<ULONG>(ikm.size()), 0);
    BCryptSetProperty(key, BCRYPT_HKDF_HASH_ALGORITHM, reinterpret_cast<PUCHAR>(const_cast<PWSTR>(BCRYPT_SHA256_ALGORITHM)),
                      sizeof(BCRYPT_SHA256_ALGORITHM), 0);
    BCryptSetProperty(key, BCRYPT_HKDF_SALT_AND_FINALIZE, salt.data(), static_cast<ULONG>(salt.size()), 0);
    std::vector<UCHAR> out(32);
    ULONG len = 0;
    BCryptKeyDerivation(key, nullptr, out.data(), static_cast<ULONG>(out.size()), &len, 0);
    BCryptDestroyKey(key);
    return out;
}

std::vector<BYTE> certificate_sha256_thumbprint2(PCCERT_CONTEXT cert)
{
    std::vector<BYTE> out(32);
    DWORD len = static_cast<DWORD>(out.size());
    CryptHashCertificate2(BCRYPT_SHA256_ALGORITHM, 0, nullptr, cert->pbCertEncoded, cert->cbCertEncoded, out.data(),
                          &len);
    return out;
}

LPCWSTR ncrypt_sha256_name()
{
    return NCRYPT_SHA256_ALGORITHM;
}
