// Windows CNG (bcrypt.h) ML-KEM, Windows 11 24H2+ / Windows Insider SDK. Checked against Microsoft Learn docs only
// (no Windows SDK here). The algorithm is named by BCRYPT_MLKEM_ALGORITHM (L"ML-KEM") or the pseudo-handle
// BCRYPT_MLKEM_ALG_HANDLE. The parameter set is a SEPARATE property: BCryptSetProperty(key, BCRYPT_PARAMETER_SET_NAME,
// BCRYPT_MLKEM_PARAMETER_SET_512|768|1024 = L"512"|L"768"|L"1024"), or the parameter-set string embedded in an
// imported BCRYPT_MLKEM_KEY_BLOB. BCryptEncapsulate / BCryptDecapsulate are generic KEM functions.
// Expected EncryptionAlgorithm usages:
//   ML-KEM | generate_768        | BCryptGenerateKeyPair arg 1 BCRYPT_MLKEM_ALG_HANDLE     | CryptoFunction=keygen
//   ML-KEM | generate_768        | BCRYPT_MLKEM_PARAMETER_SET_768 (BCryptSetProperty arg 3) | ParameterSet=ML-KEM-768
//   ML-KEM | open_provider_1024  | BCryptOpenAlgorithmProvider arg 2 BCRYPT_MLKEM_ALGORITHM | (ML-KEM)
//   ML-KEM | open_provider_1024  | BCRYPT_MLKEM_PARAMETER_SET_1024                          | ParameterSet=ML-KEM-1024 CryptoFunction=keygen
//   ML-KEM | open_provider_lit   | BCryptOpenAlgorithmProvider arg 2 L"ML-KEM"              | (ML-KEM; literal form of BCRYPT_MLKEM_ALGORITHM)
//   ML-KEM | import_and_encap    | BCryptImportKeyPair arg 1 BCRYPT_MLKEM_ALG_HANDLE, arg 3 BCRYPT_MLKEM_ENCAPSULATION_BLOB | (ML-KEM)
//   ML-KEM | import_and_encap    | BCRYPT_MLKEM_PARAMETER_SET_512 (copied into the blob)    | ParameterSet=ML-KEM-512
//   ML-KEM | import_and_encap    | BCryptEncapsulate (same function as an ML-KEM import)   | CryptoFunction=encapsulate
//   ML-KEM | decapsulate         | BCryptDecapsulate on a key from generate_768            | CryptoFunction=decapsulate (key type not visible here)
//   ML-KEM | export_private_seed | BCryptExportKey arg 3 BCRYPT_MLKEM_PRIVATE_SEED_BLOB     | (ML-KEM)
// Expected NOT detected:
//   BCryptEncapsulate / BCryptDecapsulate alone   | generic KEM API (Composite-ML-KEM uses them too)
//   BCRYPT_PARAMETER_SET_NAME                      | shared with ML-DSA / Composite-ML-DSA / Composite-ML-KEM
//   BCRYPT_KEM_SHARED_SECRET_LENGTH / BCRYPT_KEM_CIPHERTEXT_LENGTH | generic KEM properties

#include <windows.h>
#include <bcrypt.h>

#include <cstring>
#include <vector>

#pragma comment(lib, "bcrypt.lib")

BCRYPT_KEY_HANDLE generate_768()
{
    BCRYPT_KEY_HANDLE key = nullptr;
    if (!BCRYPT_SUCCESS(BCryptGenerateKeyPair(BCRYPT_MLKEM_ALG_HANDLE, &key, 0, 0)))
    {
        return nullptr;
    }
    BCryptSetProperty(key, BCRYPT_PARAMETER_SET_NAME, (PUCHAR)BCRYPT_MLKEM_PARAMETER_SET_768,
                      sizeof(BCRYPT_MLKEM_PARAMETER_SET_768), 0);
    BCryptFinalizeKeyPair(key, 0);
    return key;
}

BCRYPT_KEY_HANDLE open_provider_1024(BCRYPT_ALG_HANDLE& alg)
{
    BCRYPT_KEY_HANDLE key = nullptr;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, BCRYPT_MLKEM_ALGORITHM, nullptr, 0)))
    {
        return nullptr;
    }
    if (BCRYPT_SUCCESS(BCryptGenerateKeyPair(alg, &key, 0, 0)))
    {
        BCryptSetProperty(key, BCRYPT_PARAMETER_SET_NAME, (PUCHAR)BCRYPT_MLKEM_PARAMETER_SET_1024,
                          sizeof(BCRYPT_MLKEM_PARAMETER_SET_1024), 0);
        BCryptFinalizeKeyPair(key, 0);
    }
    return key;
}

BCRYPT_ALG_HANDLE open_provider_lit()
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCryptOpenAlgorithmProvider(&alg, L"ML-KEM", MS_PRIMITIVE_PROVIDER, 0);
    return alg;
}

std::vector<BYTE> import_and_encap(const std::vector<BYTE>& encapsulationKey, std::vector<BYTE>& secretOut)
{
    std::vector<BYTE> blob(sizeof(BCRYPT_MLKEM_KEY_BLOB) + sizeof(BCRYPT_MLKEM_PARAMETER_SET_512) +
                           encapsulationKey.size());
    auto* header = reinterpret_cast<BCRYPT_MLKEM_KEY_BLOB*>(blob.data());
    header->dwMagic = BCRYPT_MLKEM_PUBLIC_MAGIC;
    header->cbParameterSet = sizeof(BCRYPT_MLKEM_PARAMETER_SET_512);
    header->cbKey = static_cast<ULONG>(encapsulationKey.size());
    std::memcpy(blob.data() + sizeof(BCRYPT_MLKEM_KEY_BLOB), BCRYPT_MLKEM_PARAMETER_SET_512,
                sizeof(BCRYPT_MLKEM_PARAMETER_SET_512));
    std::memcpy(blob.data() + sizeof(BCRYPT_MLKEM_KEY_BLOB) + sizeof(BCRYPT_MLKEM_PARAMETER_SET_512),
                encapsulationKey.data(), encapsulationKey.size());

    BCRYPT_KEY_HANDLE key = nullptr;
    std::vector<BYTE> ciphertext;
    if (!BCRYPT_SUCCESS(BCryptImportKeyPair(BCRYPT_MLKEM_ALG_HANDLE, nullptr, BCRYPT_MLKEM_ENCAPSULATION_BLOB, &key,
                                            blob.data(), static_cast<ULONG>(blob.size()), 0)))
    {
        return ciphertext;
    }
    ULONG secretLen = 0;
    ULONG ciphertextLen = 0;
    ULONG got = 0;
    BCryptGetProperty(key, BCRYPT_KEM_SHARED_SECRET_LENGTH, reinterpret_cast<PUCHAR>(&secretLen), sizeof(secretLen),
                      &got, 0);
    BCryptGetProperty(key, BCRYPT_KEM_CIPHERTEXT_LENGTH, reinterpret_cast<PUCHAR>(&ciphertextLen),
                      sizeof(ciphertextLen), &got, 0);
    secretOut.resize(secretLen);
    ciphertext.resize(ciphertextLen);
    BCryptEncapsulate(key, secretOut.data(), secretLen, &secretLen, ciphertext.data(), ciphertextLen, &ciphertextLen,
                      0);
    BCryptDestroyKey(key);
    return ciphertext;
}

std::vector<BYTE> decapsulate(BCRYPT_KEY_HANDLE ownKey, const std::vector<BYTE>& ciphertext)
{
    std::vector<BYTE> secret(32);
    ULONG secretLen = 0;
    BCryptDecapsulate(ownKey, const_cast<PUCHAR>(ciphertext.data()), static_cast<ULONG>(ciphertext.size()),
                      secret.data(), static_cast<ULONG>(secret.size()), &secretLen, 0);
    return secret;
}

std::vector<BYTE> export_private_seed(BCRYPT_KEY_HANDLE key)
{
    ULONG size = 0;
    BCryptExportKey(key, nullptr, BCRYPT_MLKEM_PRIVATE_SEED_BLOB, nullptr, 0, &size, 0);
    std::vector<BYTE> out(size);
    BCryptExportKey(key, nullptr, BCRYPT_MLKEM_PRIVATE_SEED_BLOB, out.data(), size, &size, 0);
    return out;
}
