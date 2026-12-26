// False-positive traps for Windows SHA-384 detection.
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA-384)
// Expected NOT detected:
//   CALG_SHA_512 / BCRYPT_SHA512_ALGORITHM / BCRYPT_SHA512_ALG_HANDLE | SHA-512 (adjacent ALG_SID 14, handle 0x61)
//   BCRYPT_SHA3_384_ALG_HANDLE / BCRYPT_HMAC_SHA3_384_ALG_HANDLE | SHA3-384 (Windows 11 24H2+); contains "SHA" and "384"
//   L"SHA3-384" (BCRYPT_SHA3_384_ALGORITHM in the Windows SDK) | SHA3-384 by name
//   szOID_RSA_SHA384RSA / szOID_ECDSA_SHA384 compared with SignatureAlgorithm.pszObjId | signature-OID inspection, no hashing
//   BCRYPT_ECC_CURVE_SECP384R1 / BCRYPT_ECDSA_P384_ALGORITHM / BCRYPT_ECDH_P384_ALGORITHM | the P-384 curve (EC label)
//   CERT_SHA256_HASH_PROP_ID                    | reads a cached certificate property (no SHA-384 property id exists)
//   sha384Column / L"sha384" registry value name | identifiers/strings containing "sha384"

#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>

#include <cstring>
#include <vector>

HCRYPTHASH sha512_hash(HCRYPTPROV prov)
{
    HCRYPTHASH hash = 0;
    CryptCreateHash(prov, CALG_SHA_512, 0, 0, &hash);
    return hash;
}

BCRYPT_ALG_HANDLE open_sha512()
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA512_ALGORITHM, nullptr, 0);
    return alg;
}

void sha512_oneshot(PUCHAR data, ULONG len, PUCHAR out)
{
    BCryptHash(BCRYPT_SHA512_ALG_HANDLE, nullptr, 0, data, len, out, 64);
}

void sha3_384_oneshot(PUCHAR data, ULONG len, PUCHAR out)
{
    BCryptHash(BCRYPT_SHA3_384_ALG_HANDLE, nullptr, 0, data, len, out, 48);
}

void hmac_sha3_384_oneshot(PUCHAR key, ULONG key_len, PUCHAR data, ULONG len, PUCHAR out)
{
    BCryptHash(BCRYPT_HMAC_SHA3_384_ALG_HANDLE, key, key_len, data, len, out, 48);
}

BCRYPT_ALG_HANDLE open_sha3_384()
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCryptOpenAlgorithmProvider(&alg, L"SHA3-384", nullptr, 0);
    return alg;
}

bool is_sha384_rsa_signed(PCCERT_CONTEXT cert)
{
    return std::strcmp(cert->pCertInfo->SignatureAlgorithm.pszObjId, szOID_RSA_SHA384RSA) == 0;
}

bool is_sha384_ecdsa_signed(PCCERT_CONTEXT cert)
{
    return std::strcmp(cert->pCertInfo->SignatureAlgorithm.pszObjId, szOID_ECDSA_SHA384) == 0;
}

BCRYPT_ALG_HANDLE open_ecdsa_p384()
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDSA_P384_ALGORITHM, nullptr, 0);
    return alg;
}

LPCWSTR p384_curve_name()
{
    return BCRYPT_ECC_CURVE_SECP384R1;
}

std::vector<BYTE> cached_sha256_property(PCCERT_CONTEXT cert)
{
    DWORD size = 0;
    CertGetCertificateContextProperty(cert, CERT_SHA256_HASH_PROP_ID, nullptr, &size);
    std::vector<BYTE> out(size);
    CertGetCertificateContextProperty(cert, CERT_SHA256_HASH_PROP_ID, out.data(), &size);
    return out;
}

LSTATUS sha384Column(HKEY key, std::vector<BYTE> &value)
{
    DWORD size = static_cast<DWORD>(value.size());
    return RegQueryValueExW(key, L"sha384", nullptr, nullptr, value.data(), &size);
}
