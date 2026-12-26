// Windows CNG (bcrypt.h / ncrypt.h). RSA is named by a wide-string algorithm id (BCRYPT_RSA_ALGORITHM == L"RSA",
// BCRYPT_RSA_SIGN_ALGORITHM == L"RSA_SIGN", NCRYPT_RSA_ALGORITHM == BCRYPT_RSA_ALGORITHM) or by the Windows 10+ pseudo-handle
// BCRYPT_RSA_ALG_HANDLE / BCRYPT_RSA_SIGN_ALG_HANDLE. BCryptGenerateKeyPair / BCryptEncrypt / BCryptSignHash / NCrypt* are
// generic (also ECDSA/DH/AES); for them RSA is named by the RSA-only flags BCRYPT_PAD_OAEP / BCRYPT_PAD_PKCS1 / BCRYPT_PAD_PSS /
// BCRYPT_PAD_NONE (NCRYPT_PAD_*_FLAG), the BCRYPT_*_PADDING_INFO structs, or the RSA blob types (BCRYPT_RSAPUBLIC_BLOB
// L"RSAPUBLICBLOB", BCRYPT_RSAPRIVATE_BLOB, BCRYPT_RSAFULLPRIVATE_BLOB, LEGACY_RSAPUBLIC_BLOB / LEGACY_RSAPRIVATE_BLOB).
// KeyLength: BCryptGenerateKeyPair arg 3 (ULONG bits); NCryptSetProperty(NCRYPT_LENGTH_PROPERTY, &bits).
// OAEP/PSS/PKCS1 hash: the pszAlgId field of the padding-info struct (BCRYPT_SHA256_ALGORITHM == L"SHA256" ...).
// Expected EncryptionAlgorithm usages:
//   RSA | cng_keygen               | BCryptOpenAlgorithmProvider arg 2 BCRYPT_RSA_ALGORITHM | CryptoFunction=keygen KeyLength=2048 (BCryptGenerateKeyPair arg 3)
//   RSA | cng_keygen_pseudo        | BCRYPT_RSA_ALG_HANDLE (BCryptGenerateKeyPair arg 1)   | CryptoFunction=keygen KeyLength=3072
//   RSA | cng_encrypt_oaep         | BCryptEncrypt arg 10 BCRYPT_PAD_OAEP + BCRYPT_OAEP_PADDING_INFO{BCRYPT_SHA256_ALGORITHM} | CryptoFunction=encrypt Padding=OAEPWithSHA-256AndMGF1Padding
//   RSA | cng_decrypt_pkcs1        | BCryptDecrypt arg 10 BCRYPT_PAD_PKCS1                  | CryptoFunction=decrypt Padding=PKCS1Padding
//   RSA | cng_import_public        | BCryptOpenAlgorithmProvider arg 2 L"RSA" (literal)    | key load
//   RSA | cng_import_public        | BCryptImportKeyPair arg 3 BCRYPT_RSAPUBLIC_BLOB + BCRYPT_RSAKEY_BLOB | key load
//   RSA | ncrypt_persisted_key     | NCryptCreatePersistedKey arg 3 NCRYPT_RSA_ALGORITHM   | CryptoFunction=keygen KeyLength=4096 (NCryptSetProperty NCRYPT_LENGTH_PROPERTY)
//   RSA | ncrypt_encrypt_oaep      | NCryptEncrypt arg 8 NCRYPT_PAD_OAEP_FLAG              | CryptoFunction=encrypt Padding=OAEPWithSHA-1AndMGF1Padding (pszAlgId BCRYPT_SHA1_ALGORITHM)
// Expected DigitalSignature usages:
//   RSA | cng_sign_pss             | BCryptSignHash arg 8 BCRYPT_PAD_PSS + BCRYPT_PSS_PADDING_INFO{BCRYPT_SHA256_ALGORITHM} | CryptoFunction=sign Padding=PSS SignatureSpec=SHA256withRSA/PSS
//   RSA | cng_verify_pkcs1         | BCryptVerifySignature arg 7 BCRYPT_PAD_PKCS1 + BCRYPT_PKCS1_PADDING_INFO{BCRYPT_SHA384_ALGORITHM} | CryptoFunction=verify Padding=PKCS1Padding SignatureSpec=SHA384withRSA
//   RSA | cng_sign_provider        | BCryptOpenAlgorithmProvider arg 2 BCRYPT_RSA_SIGN_ALGORITHM | CryptoFunction=sign (sign-only RSA provider)
//   RSA | owned_provider           | BCRYPT_RSA_ALGORITHM via std::unique_ptr with custom deleter | CryptoFunction=keygen KeyLength=2048
// Expected NOT detected:
//   BCryptFinalizeKeyPair / BCryptExportKey / BCryptDestroyKey / BCryptCloseAlgorithmProvider | generic plumbing
//   BCryptEncrypt / BCryptSignHash with flags 0 or BCRYPT_BLOCK_PADDING                     | symmetric or ECDSA (see not_rsa.cpp)

#include <windows.h>

#include <bcrypt.h>
#include <ncrypt.h>

#include <memory>
#include <vector>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "ncrypt.lib")

using Bytes = std::vector<UCHAR>;

BCRYPT_KEY_HANDLE cng_keygen()
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_KEY_HANDLE key = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_RSA_ALGORITHM, nullptr, 0) == 0)
    {
        BCryptGenerateKeyPair(alg, &key, 2048, 0);
        BCryptFinalizeKeyPair(key, 0);
        BCryptCloseAlgorithmProvider(alg, 0);
    }
    return key;
}

BCRYPT_KEY_HANDLE cng_keygen_pseudo()
{
    BCRYPT_KEY_HANDLE key = nullptr;
    BCryptGenerateKeyPair(BCRYPT_RSA_ALG_HANDLE, &key, 3072, 0);
    BCryptFinalizeKeyPair(key, 0);
    return key;
}

Bytes cng_encrypt_oaep(BCRYPT_KEY_HANDLE key, Bytes in)
{
    BCRYPT_OAEP_PADDING_INFO oaep{BCRYPT_SHA256_ALGORITHM, nullptr, 0};
    ULONG out_len = 0;
    BCryptEncrypt(key, in.data(), static_cast<ULONG>(in.size()), &oaep, nullptr, 0, nullptr, 0, &out_len, BCRYPT_PAD_OAEP);
    Bytes out(out_len);
    BCryptEncrypt(key, in.data(), static_cast<ULONG>(in.size()), &oaep, nullptr, 0, out.data(), out_len, &out_len, BCRYPT_PAD_OAEP);
    return out;
}

Bytes cng_decrypt_pkcs1(BCRYPT_KEY_HANDLE key, Bytes in)
{
    ULONG out_len = static_cast<ULONG>(in.size());
    Bytes out(out_len);
    BCryptDecrypt(key, in.data(), static_cast<ULONG>(in.size()), nullptr, nullptr, 0, out.data(), out_len, &out_len, BCRYPT_PAD_PKCS1);
    out.resize(out_len);
    return out;
}

BCRYPT_KEY_HANDLE cng_import_public(Bytes blob)
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_KEY_HANDLE key = nullptr;
    BCryptOpenAlgorithmProvider(&alg, L"RSA", nullptr, 0);
    auto* header = reinterpret_cast<BCRYPT_RSAKEY_BLOB*>(blob.data());
    if (header->Magic == BCRYPT_RSAPUBLIC_MAGIC)
    {
        BCryptImportKeyPair(alg, nullptr, BCRYPT_RSAPUBLIC_BLOB, &key, blob.data(), static_cast<ULONG>(blob.size()), 0);
    }
    BCryptCloseAlgorithmProvider(alg, 0);
    return key;
}

NCRYPT_KEY_HANDLE ncrypt_persisted_key()
{
    NCRYPT_PROV_HANDLE prov = 0;
    NCRYPT_KEY_HANDLE key = 0;
    DWORD bits = 4096;
    NCryptOpenStorageProvider(&prov, MS_KEY_STORAGE_PROVIDER, 0);
    NCryptCreatePersistedKey(prov, &key, NCRYPT_RSA_ALGORITHM, L"app-signing-key", 0, 0);
    NCryptSetProperty(key, NCRYPT_LENGTH_PROPERTY, reinterpret_cast<PBYTE>(&bits), sizeof(bits), 0);
    NCryptFinalizeKey(key, 0);
    NCryptFreeObject(prov);
    return key;
}

std::vector<BYTE> ncrypt_encrypt_oaep(NCRYPT_KEY_HANDLE key, std::vector<BYTE> in)
{
    BCRYPT_OAEP_PADDING_INFO oaep{BCRYPT_SHA1_ALGORITHM, nullptr, 0};
    DWORD out_len = 0;
    NCryptEncrypt(key, in.data(), static_cast<DWORD>(in.size()), &oaep, nullptr, 0, &out_len, NCRYPT_PAD_OAEP_FLAG);
    std::vector<BYTE> out(out_len);
    NCryptEncrypt(key, in.data(), static_cast<DWORD>(in.size()), &oaep, out.data(), out_len, &out_len, NCRYPT_PAD_OAEP_FLAG);
    return out;
}

Bytes cng_sign_pss(BCRYPT_KEY_HANDLE key, Bytes hash)
{
    BCRYPT_PSS_PADDING_INFO pss{BCRYPT_SHA256_ALGORITHM, 32};
    ULONG sig_len = 0;
    BCryptSignHash(key, &pss, hash.data(), static_cast<ULONG>(hash.size()), nullptr, 0, &sig_len, BCRYPT_PAD_PSS);
    Bytes sig(sig_len);
    BCryptSignHash(key, &pss, hash.data(), static_cast<ULONG>(hash.size()), sig.data(), sig_len, &sig_len, BCRYPT_PAD_PSS);
    return sig;
}

bool cng_verify_pkcs1(BCRYPT_KEY_HANDLE key, Bytes hash, Bytes sig)
{
    BCRYPT_PKCS1_PADDING_INFO pkcs1{BCRYPT_SHA384_ALGORITHM};
    return BCryptVerifySignature(key, &pkcs1, hash.data(), static_cast<ULONG>(hash.size()), sig.data(),
                                 static_cast<ULONG>(sig.size()), BCRYPT_PAD_PKCS1) == 0;
}

BCRYPT_ALG_HANDLE cng_sign_provider()
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCryptOpenAlgorithmProvider(&alg, BCRYPT_RSA_SIGN_ALGORITHM, MS_PRIMITIVE_PROVIDER, 0);
    return alg;
}

namespace app
{
struct AlgCloser
{
    void operator()(void* alg) const { BCryptCloseAlgorithmProvider(static_cast<BCRYPT_ALG_HANDLE>(alg), 0); }
};
using AlgPtr = std::unique_ptr<void, AlgCloser>;

BCRYPT_KEY_HANDLE owned_provider()
{
    BCRYPT_ALG_HANDLE raw = nullptr;
    BCryptOpenAlgorithmProvider(&raw, BCRYPT_RSA_ALGORITHM, nullptr, 0);
    AlgPtr alg(raw);
    BCRYPT_KEY_HANDLE key = nullptr;
    BCryptGenerateKeyPair(static_cast<BCRYPT_ALG_HANDLE>(alg.get()), &key, 2048, 0);
    BCryptFinalizeKeyPair(key, 0);
    return key;
}
} // namespace app
