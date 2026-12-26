// Windows false-positive traps for SHA-256.
//
// Expected EncryptionAlgorithm usages:
//   SHA-384 | sha384_provider              | BCRYPT_SHA384_ALGORITHM                       | -
//   SHA-512 | sha512_capi                  | CALG_SHA_512                                  | -
// Expected NOT detected (as SHA-256):
//   BCRYPT_SHA384_ALGORITHM / BCRYPT_SHA512_ALGORITHM / CALG_SHA_384 / CALG_SHA_512 | other SHA-2 members
//   szOID_RSA_SHA256RSA ("1.2.840.113549.1.1.11")  | sha256WithRSAEncryption: RSA signature OID (RSA label)
//   szOID_ECDSA_SHA256 ("1.2.840.10045.4.3.2")     | ecdsa-with-SHA256: ECDSA signature OID (EC label)
//   CERT_CHAIN_WEAK_SHA256_ALLOW_NAME              | chain-policy registry value name, not a hash call
//   DSA_HASH_ALGORITHM_SHA256                      | field of a BCRYPT_DSA_KEY_BLOB_V2 being parsed, not a call
//   wcscmp(alg, BCRYPT_SHA256_ALGORITHM) == 0      | comparison of a name, not a use
//   sha256_length() returning 32                   | no algorithm named

#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>

#include <cstring>

BCRYPT_ALG_HANDLE sha384_provider()
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA384_ALGORITHM, nullptr, 0);
    return alg;
}

HCRYPTHASH sha512_capi(HCRYPTPROV prov)
{
    HCRYPTHASH hash = 0;
    CryptCreateHash(prov, CALG_SHA_512, 0, 0, &hash);
    return hash;
}

bool is_rsa_sha256_signed(PCCERT_CONTEXT cert)
{
    return std::strcmp(cert->pCertInfo->SignatureAlgorithm.pszObjId, szOID_RSA_SHA256RSA) == 0;
}

bool is_ecdsa_sha256_signed(PCCERT_CONTEXT cert)
{
    return std::strcmp(cert->pCertInfo->SignatureAlgorithm.pszObjId, szOID_ECDSA_SHA256) == 0;
}

LPCWSTR weak_sha256_policy_value()
{
    return CERT_CHAIN_WEAK_SHA256_ALLOW_NAME;
}

bool dsa_blob_uses_sha256(const BCRYPT_DSA_KEY_BLOB_V2 *blob)
{
    return blob->hashAlgorithm == DSA_HASH_ALGORITHM_SHA256;
}

bool is_sha256_name(LPCWSTR alg)
{
    return wcscmp(alg, BCRYPT_SHA256_ALGORITHM) == 0;
}

DWORD sha256_length() { return 32; }
