// Expected EncryptionAlgorithm usages:
//   (none for RC2)
// Expected NOT detected:
//   BCRYPT_RC4_ALGORITHM / L"RC4" / BCRYPT_RC4_ALG_HANDLE | RC4 (CNG)
//   CALG_RC4 / CALG_RC5                                  | RC4 / RC5 (CryptoAPI); same ALG_CLASS_DATA_ENCRYPT family as CALG_RC2
//   szOID_RSA_RC4 "1.2.840.113549.3.4"                    | RC4 OID; shares the 1.2.840.113549.3. arc with RC2 (.3.2)
//   szOID_RSA_RC5_CBCPad "1.2.840.113549.3.9"             | RC5 OID
//   szOID_PKCS_12_pbeWithSHA1And128BitRC4                 | PKCS#12 PBE with RC4
//   L"RC2_LOG_LEVEL" (registry value name)                | unrelated string that starts with RC2; a CNG rule must compare the whole string

#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>

BCRYPT_ALG_HANDLE rc4_provider()
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCryptOpenAlgorithmProvider(&alg, BCRYPT_RC4_ALGORITHM, nullptr, 0);
    BCryptOpenAlgorithmProvider(&alg, L"RC4", nullptr, 0);
    return alg;
}

BCRYPT_KEY_HANDLE rc4_pseudo(PUCHAR secret, ULONG len)
{
    BCRYPT_KEY_HANDLE key = nullptr;
    BCryptGenerateSymmetricKey(BCRYPT_RC4_ALG_HANDLE, &key, nullptr, 0, secret, len, 0);
    return key;
}

HCRYPTKEY capi_other_rc(HCRYPTPROV prov)
{
    HCRYPTKEY key = 0;
    CryptGenKey(prov, CALG_RC4, CRYPT_EXPORTABLE, &key);
    CryptGenKey(prov, CALG_RC5, CRYPT_EXPORTABLE, &key);
    return key;
}

LPCSTR other_oids(int which)
{
    if (which == 0) {
        return szOID_RSA_RC4;
    }
    if (which == 1) {
        return szOID_RSA_RC5_CBCPad;
    }
    return szOID_PKCS_12_pbeWithSHA1And128BitRC4;
}

DWORD read_setting(HKEY key)
{
    DWORD value = 0;
    DWORD size = sizeof(value);
    RegQueryValueExW(key, L"RC2_LOG_LEVEL", nullptr, nullptr, reinterpret_cast<LPBYTE>(&value), &size);
    return value;
}
