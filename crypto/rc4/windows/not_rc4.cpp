// False-positive traps for Windows CryptoAPI / CNG RC4 detection.
//
// Expected EncryptionAlgorithm usages:
//   (none with label RC4)
// Expected NOT detected:
//   CALG_RC2 / CALG_RC5                                  | RC2 / RC5 (same family, different ALG_SID)
//   BCRYPT_RC2_ALGORITHM / L"RC2"                        | RC2 in CNG
//   CALG_MD5 / BCRYPT_MD5_ALGORITHM                      | digest
//   L"TLS_RSA_WITH_RC4_128_SHA" (BCryptAddContextFunction / BCryptRemoveContextFunction) | TLS cipher-suite string
//   szOID_PKCS_12_pbeWithSHA1And40BitRC2                 | RC2 PBE OID (the RC4 PBE OIDs are positive, see RESEARCH.md)

#include <windows.h>

#include <bcrypt.h>
#include <ncrypt.h>
#include <wincrypt.h>

BOOL gen_rc2_key(HCRYPTPROV prov, HCRYPTKEY *key)
{
    return CryptGenKey(prov, CALG_RC2, 128 << 16, key);
}

BOOL gen_rc5_key(HCRYPTPROV prov, HCRYPTKEY *key)
{
    return CryptGenKey(prov, CALG_RC5, 0, key);
}

NTSTATUS open_rc2(BCRYPT_ALG_HANDLE *alg, bool use_literal)
{
    if (use_literal) {
        return BCryptOpenAlgorithmProvider(alg, L"RC2", nullptr, 0);
    }
    return BCryptOpenAlgorithmProvider(alg, BCRYPT_RC2_ALGORITHM, nullptr, 0);
}

BOOL md5_hash(HCRYPTPROV prov, HCRYPTHASH *hash)
{
    return CryptCreateHash(prov, CALG_MD5, 0, 0, hash);
}

NTSTATUS open_md5(BCRYPT_ALG_HANDLE *alg)
{
    return BCryptOpenAlgorithmProvider(alg, BCRYPT_MD5_ALGORITHM, nullptr, 0);
}

NTSTATUS disable_rc4_cipher_suites()
{
    NTSTATUS status = BCryptRemoveContextFunction(CRYPT_LOCAL, L"SSL", NCRYPT_SCHANNEL_INTERFACE,
                                                  L"TLS_RSA_WITH_RC4_128_SHA");
    if (status != 0) {
        return status;
    }
    return BCryptRemoveContextFunction(CRYPT_LOCAL, L"SSL", NCRYPT_SCHANNEL_INTERFACE, L"TLS_RSA_WITH_RC4_128_MD5");
}

NTSTATUS enable_rc4_cipher_suite()
{
    return BCryptAddContextFunction(CRYPT_LOCAL, L"SSL", NCRYPT_SCHANNEL_INTERFACE, L"TLS_RSA_WITH_RC4_128_SHA",
                                    CRYPT_PRIORITY_TOP);
}

LPCSTR rc2_pbe_oid()
{
    return szOID_PKCS_12_pbeWithSHA1And40BitRC2;
}
