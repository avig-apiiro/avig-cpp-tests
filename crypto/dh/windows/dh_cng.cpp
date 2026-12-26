// Windows CNG (bcrypt.h, ncrypt.h) finite-field Diffie-Hellman. DH is named by the algorithm identifier
// BCRYPT_DH_ALGORITHM (L"DH") or NCRYPT_DH_ALGORITHM (same value) passed to BCryptOpenAlgorithmProvider /
// NCryptCreatePersistedKey, by the pseudo-handle BCRYPT_DH_ALG_HANDLE (Windows 10+), and by DH-only blob / property
// names: BCRYPT_DH_PUBLIC_BLOB (L"DHPUBLICBLOB"), BCRYPT_DH_PRIVATE_BLOB, BCRYPT_DH_PARAMETERS (L"DHParameters"),
// BCRYPT_DH_PARAMETER_HEADER, BCRYPT_DH_KEY_BLOB, BCRYPT_DH_*_MAGIC.
// KeyLength is the BCryptGenerateKeyPair dwLength argument (bits, 512..4096 in steps of 64) or NCRYPT_LENGTH_PROPERTY.
// BCryptSecretAgreement / BCryptDeriveKey / NCryptSecretAgreement are GENERIC (ECDH too).
// Expected EncryptionAlgorithm usages:
//   DH | generate_key_pair    | BCryptOpenAlgorithmProvider arg 2 BCRYPT_DH_ALGORITHM     | CryptoFunction=keygen
//   DH | generate_key_pair    | BCryptGenerateKeyPair arg 3 2048 (on the DH handle)        | KeyLength=2048
//   DH | literal_alg_id       | BCryptOpenAlgorithmProvider arg 2 L"DH"                    | CryptoFunction=keygen KeyLength=3072
//   DH | pseudo_handle        | BCRYPT_DH_ALG_HANDLE                                       | CryptoFunction=keygen KeyLength=kDhBits (constexpr 2048)
//   DH | set_group            | BCryptSetProperty arg 2 BCRYPT_DH_PARAMETERS / BCRYPT_DH_PARAMETER_HEADER | (explicit p, g)
//   DH | export_public        | BCryptExportKey arg 3 BCRYPT_DH_PUBLIC_BLOB               | (DH blob)
//   DH | import_peer          | BCryptImportKeyPair arg 3 BCRYPT_DH_PUBLIC_BLOB           | (DH blob)
//   DH | ncrypt_persisted     | NCryptCreatePersistedKey arg 3 NCRYPT_DH_ALGORITHM        | CryptoFunction=keygen KeyLength=2048 (NCRYPT_LENGTH_PROPERTY)
// Expected NOT detected:
//   BCryptSecretAgreement / BCryptDeriveKey(BCRYPT_KDF_HASH) / NCryptSecretAgreement | generic, shared with ECDH
//   BCryptFinalizeKeyPair / BCryptDestroyKey / BCryptCloseAlgorithmProvider          | generic

#include <windows.h>
#include <bcrypt.h>
#include <ncrypt.h>

#include <algorithm>
#include <vector>

namespace
{
constexpr ULONG kDhBits = 2048;
}

BCRYPT_KEY_HANDLE generate_key_pair(BCRYPT_ALG_HANDLE* alg)
{
    BCRYPT_KEY_HANDLE key = nullptr;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(alg, BCRYPT_DH_ALGORITHM, nullptr, 0)))
    {
        return nullptr;
    }
    if (!BCRYPT_SUCCESS(BCryptGenerateKeyPair(*alg, &key, 2048, 0)) || !BCRYPT_SUCCESS(BCryptFinalizeKeyPair(key, 0)))
    {
        return nullptr;
    }
    return key;
}

BCRYPT_KEY_HANDLE literal_alg_id(BCRYPT_ALG_HANDLE* alg)
{
    BCRYPT_KEY_HANDLE key = nullptr;
    if (BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(alg, L"DH", nullptr, 0)) &&
        BCRYPT_SUCCESS(BCryptGenerateKeyPair(*alg, &key, 3072, 0)))
    {
        BCryptFinalizeKeyPair(key, 0);
    }
    return key;
}

BCRYPT_KEY_HANDLE pseudo_handle()
{
    BCRYPT_KEY_HANDLE key = nullptr;
    if (BCRYPT_SUCCESS(BCryptGenerateKeyPair(BCRYPT_DH_ALG_HANDLE, &key, kDhBits, 0)))
    {
        BCryptFinalizeKeyPair(key, 0);
    }
    return key;
}

NTSTATUS set_group(BCRYPT_KEY_HANDLE key, const std::vector<UCHAR>& p, const std::vector<UCHAR>& g)
{
    const ULONG keyBytes = static_cast<ULONG>(p.size());
    std::vector<UCHAR> blob(sizeof(BCRYPT_DH_PARAMETER_HEADER) + 2 * keyBytes);
    auto* header = reinterpret_cast<BCRYPT_DH_PARAMETER_HEADER*>(blob.data());
    header->cbLength = static_cast<ULONG>(blob.size());
    header->dwMagic = BCRYPT_DH_PARAMETERS_MAGIC;
    header->cbKeyLength = keyBytes;
    std::copy(p.begin(), p.end(), blob.begin() + sizeof(BCRYPT_DH_PARAMETER_HEADER));
    std::copy(g.begin(), g.end(), blob.begin() + sizeof(BCRYPT_DH_PARAMETER_HEADER) + keyBytes);
    return BCryptSetProperty(key, BCRYPT_DH_PARAMETERS, blob.data(), static_cast<ULONG>(blob.size()), 0);
}

std::vector<UCHAR> export_public(BCRYPT_KEY_HANDLE key)
{
    ULONG size = 0;
    if (!BCRYPT_SUCCESS(BCryptExportKey(key, nullptr, BCRYPT_DH_PUBLIC_BLOB, nullptr, 0, &size, 0)))
    {
        return {};
    }
    std::vector<UCHAR> blob(size);
    if (!BCRYPT_SUCCESS(BCryptExportKey(key, nullptr, BCRYPT_DH_PUBLIC_BLOB, blob.data(), size, &size, 0)))
    {
        return {};
    }
    return blob;
}

std::vector<UCHAR> import_peer(BCRYPT_ALG_HANDLE alg, BCRYPT_KEY_HANDLE own, std::vector<UCHAR>& peerBlob)
{
    BCRYPT_KEY_HANDLE peer = nullptr;
    BCRYPT_SECRET_HANDLE secret = nullptr;
    std::vector<UCHAR> derived(32);
    ULONG derivedLen = 0;
    if (BCRYPT_SUCCESS(BCryptImportKeyPair(alg, nullptr, BCRYPT_DH_PUBLIC_BLOB, &peer, peerBlob.data(),
                                           static_cast<ULONG>(peerBlob.size()), 0)) &&
        BCRYPT_SUCCESS(BCryptSecretAgreement(own, peer, &secret, 0)))
    {
        BCryptDeriveKey(secret, BCRYPT_KDF_HASH, nullptr, derived.data(), static_cast<ULONG>(derived.size()),
                        &derivedLen, 0);
    }
    if (secret != nullptr)
    {
        BCryptDestroySecret(secret);
    }
    if (peer != nullptr)
    {
        BCryptDestroyKey(peer);
    }
    derived.resize(derivedLen);
    return derived;
}

NCRYPT_KEY_HANDLE ncrypt_persisted(NCRYPT_PROV_HANDLE provider)
{
    NCRYPT_KEY_HANDLE key = 0;
    DWORD length = 2048;
    if (NCryptCreatePersistedKey(provider, &key, NCRYPT_DH_ALGORITHM, L"app-dh-key", 0, 0) == ERROR_SUCCESS)
    {
        NCryptSetProperty(key, NCRYPT_LENGTH_PROPERTY, reinterpret_cast<PBYTE>(&length), sizeof(length), 0);
        NCryptFinalizeKey(key, 0);
    }
    return key;
}
