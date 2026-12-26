// False-positive traps for DESede in Windows CNG / CryptoAPI code. Match exact identifiers: BCRYPT_DES_ALGORITHM,
// BCRYPT_DESX_ALGORITHM and BCRYPT_3DES_ALGORITHM share the BCRYPT_*DES* shape, and L"DES"/L"DESX" are siblings of L"3DES".
// Expected EncryptionAlgorithm usages:
//   DES (not DESede) | single_des    | BCRYPT_DES_ALGORITHM, BCRYPT_DES_CBC_ALG_HANDLE, CALG_DES, L"DES" | single DES
// Expected NOT detected (as DESede):
//   BCRYPT_DESX_ALGORITHM / BCRYPT_DESX_CBC_ALG_HANDLE / CALG_DESX     | DESX, a different construction
//   BCryptOpenAlgorithmProvider(&h, BCRYPT_AES_ALGORITHM, ...)          | different algorithm
//   lstrcmpiW(name, BCRYPT_3DES_ALGORITHM) == 0                         | name comparison, not a use
//   ALG_SID_3DES                                                        | SID building block of CALG_3DES; only appears in custom ALG_ID arithmetic
//   BCryptEnumAlgorithms(BCRYPT_CIPHER_OPERATION, ...)                  | capability enumeration

#include <windows.h>

#include <bcrypt.h>
#include <wincrypt.h>

void single_des(BCRYPT_ALG_HANDLE *a, BCRYPT_ALG_HANDLE *b, BCRYPT_ALG_HANDLE *c, HCRYPTPROV prov, HCRYPTKEY *key)
{
    BCryptOpenAlgorithmProvider(a, BCRYPT_DES_ALGORITHM, nullptr, 0);
    BCryptOpenAlgorithmProvider(b, L"DES", nullptr, 0);
    *c = BCRYPT_DES_CBC_ALG_HANDLE;
    CryptGenKey(prov, CALG_DES, 0, key);
}

void desx(BCRYPT_ALG_HANDLE *a, BCRYPT_ALG_HANDLE *b, HCRYPTPROV prov, HCRYPTKEY *key)
{
    BCryptOpenAlgorithmProvider(a, BCRYPT_DESX_ALGORITHM, nullptr, 0);
    *b = BCRYPT_DESX_CBC_ALG_HANDLE;
    CryptGenKey(prov, CALG_DESX, 0, key);
}

NTSTATUS unrelated(BCRYPT_ALG_HANDLE *alg)
{
    return BCryptOpenAlgorithmProvider(alg, BCRYPT_AES_ALGORITHM, nullptr, 0);
}

bool is_triple_des(LPCWSTR name)
{
    return lstrcmpiW(name, BCRYPT_3DES_ALGORITHM) == 0;
}

ALG_ID custom_alg_id()
{
    return ALG_CLASS_DATA_ENCRYPT | ALG_TYPE_BLOCK | ALG_SID_3DES;
}

NTSTATUS enumerate()
{
    ULONG count = 0;
    BCRYPT_ALGORITHM_IDENTIFIER *list = nullptr;
    NTSTATUS status = BCryptEnumAlgorithms(BCRYPT_CIPHER_OPERATION, &count, &list, 0);
    if (list != nullptr) {
        BCryptFreeBuffer(list);
    }
    return status;
}
