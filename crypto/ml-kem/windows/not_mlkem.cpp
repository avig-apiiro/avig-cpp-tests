// Windows CNG: false-positive traps for ML-KEM. Checked against Microsoft Learn docs only.
// Expected EncryptionAlgorithm usages:
//   (none for ML-KEM)
// Expected NOT detected:
//   BCryptOpenAlgorithmProvider arg 2 BCRYPT_COMPOSITE_MLKEM_ALGORITHM (L"Composite-ML-KEM") | hybrid -> "Hybrid-ML-KEM"
//   BCRYPT_COMPOSITE_MLKEM_PARAMETER_SET_768_X25519 (L"768-X25519")                        | hybrid parameter set
//   BCryptOpenAlgorithmProvider arg 2 BCRYPT_MLDSA_ALGORITHM + BCRYPT_MLDSA_PARAMETER_SET_65 | ML-DSA signature
//   BCRYPT_PARAMETER_SET_NAME                                                              | shared property name

#include <windows.h>
#include <bcrypt.h>

BCRYPT_KEY_HANDLE composite_kem_keygen()
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_KEY_HANDLE key = nullptr;
    if (BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, BCRYPT_COMPOSITE_MLKEM_ALGORITHM, nullptr, 0)) &&
        BCRYPT_SUCCESS(BCryptGenerateKeyPair(alg, &key, 0, 0)))
    {
        BCryptSetProperty(key, BCRYPT_PARAMETER_SET_NAME, (PUCHAR)BCRYPT_COMPOSITE_MLKEM_PARAMETER_SET_768_X25519,
                          sizeof(BCRYPT_COMPOSITE_MLKEM_PARAMETER_SET_768_X25519), 0);
        BCryptFinalizeKeyPair(key, 0);
    }
    return key;
}

BCRYPT_KEY_HANDLE mldsa_keygen()
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_KEY_HANDLE key = nullptr;
    if (BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, BCRYPT_MLDSA_ALGORITHM, nullptr, 0)) &&
        BCRYPT_SUCCESS(BCryptGenerateKeyPair(alg, &key, 0, 0)))
    {
        BCryptSetProperty(key, BCRYPT_PARAMETER_SET_NAME, (PUCHAR)BCRYPT_MLDSA_PARAMETER_SET_65,
                          sizeof(BCRYPT_MLDSA_PARAMETER_SET_65), 0);
        BCryptFinalizeKeyPair(key, 0);
    }
    return key;
}
