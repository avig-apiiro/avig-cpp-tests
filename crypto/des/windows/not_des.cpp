// Expected EncryptionAlgorithm usages:
//   (none for DES)
// Expected NOT detected:
//   BCRYPT_3DES_ALGORITHM / BCRYPT_3DES_112_ALGORITHM / L"3DES" / L"3DES_112" | 3DES (DESede label); "DES" is a substring of L"3DES"
//   BCRYPT_3DES_CBC_ALG_HANDLE / BCRYPT_3DES_112_ECB_ALG_HANDLE             | 3DES pseudo-handles; "DES_CBC_ALG_HANDLE" is a suffix
//   NCRYPT_3DES_ALGORITHM                                                  | 3DES
//   CALG_3DES / CALG_3DES_112                                              | 3DES
//   szOID_RSA_DES_EDE3_CBC                                                 | 3DES OID (1.2.840.113549.3.7)
//   CALG_MAC                                                               | CAPI block-cipher MAC; the cipher comes from the key, not this ID
//   NCRYPT_DES_ALGORITHM_GROUP                                             | algorithm group string, not a cipher selection (judgement)

#include <windows.h>

#include <bcrypt.h>
#include <ncrypt.h>
#include <wincrypt.h>

void triple_des_cng()
{
    BCRYPT_ALG_HANDLE a = nullptr;
    BCryptOpenAlgorithmProvider(&a, BCRYPT_3DES_ALGORITHM, nullptr, 0);
    BCRYPT_ALG_HANDLE b = nullptr;
    BCryptOpenAlgorithmProvider(&b, BCRYPT_3DES_112_ALGORITHM, nullptr, 0);
    BCRYPT_ALG_HANDLE c = nullptr;
    BCryptOpenAlgorithmProvider(&c, L"3DES", nullptr, 0);
    BCRYPT_KEY_HANDLE k = nullptr;
    UCHAR key[24] = {0};
    BCryptGenerateSymmetricKey(BCRYPT_3DES_CBC_ALG_HANDLE, &k, nullptr, 0, key, sizeof(key), 0);
    BCryptGenerateSymmetricKey(BCRYPT_3DES_112_ECB_ALG_HANDLE, &k, nullptr, 0, key, 16, 0);
}

SECURITY_STATUS triple_des_ncrypt(NCRYPT_PROV_HANDLE prov, NCRYPT_KEY_HANDLE *key)
{
    return NCryptCreatePersistedKey(prov, key, NCRYPT_3DES_ALGORITHM, nullptr, 0, 0);
}

void triple_des_capi(HCRYPTPROV prov)
{
    HCRYPTKEY k1 = 0;
    CryptGenKey(prov, CALG_3DES, 0, &k1);
    HCRYPTKEY k2 = 0;
    CryptGenKey(prov, CALG_3DES_112, 0, &k2);
    CRYPT_ALGORITHM_IDENTIFIER alg = {};
    alg.pszObjId = const_cast<LPSTR>(szOID_RSA_DES_EDE3_CBC);
}

BOOL generic_mac(HCRYPTPROV prov, HCRYPTKEY key, HCRYPTHASH *hash)
{
    return CryptCreateHash(prov, CALG_MAC, key, 0, hash);
}

bool is_des_group(LPCWSTR group)
{
    return lstrcmpW(group, NCRYPT_DES_ALGORITHM_GROUP) == 0;
}
