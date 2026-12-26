// False-positive traps for Windows SHA-512 detection.
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA-512)
// Expected NOT detected:
//   CALG_SHA_384 / BCRYPT_SHA384_ALGORITHM / BCRYPT_SHA384_ALG_HANDLE | SHA-384 (adjacent ALG_SID 13, handle 0x51)
//   BCRYPT_SHA3_512_ALG_HANDLE / BCRYPT_HMAC_SHA3_512_ALG_HANDLE | SHA3-512 (Windows 11 24H2+); contains "SHA" and "512"
//   L"SHA3-512" (BCRYPT_SHA3_512_ALGORITHM in the Windows SDK) | SHA3-512 by name
//   szOID_RSA_SHA512RSA / szOID_ECDSA_SHA512 compared with SignatureAlgorithm.pszObjId | signature-OID inspection, no hashing
//   BCRYPT_ECDSA_P521_ALGORITHM / BCRYPT_ECDH_P521_ALGORITHM | the P-521 curve (EC label); 521, not 512
//   CRYPT_STRING_BASE64 / the number 512 in a key-size argument | unrelated "512" (e.g. RSA-512 key bits in CryptGenKey)
//   sha512Column / L"sha512" registry value name | identifiers/strings containing "sha512"

#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>

#include <cstring>
#include <vector>

HCRYPTHASH sha384_hash(HCRYPTPROV prov)
{
    HCRYPTHASH hash = 0;
    CryptCreateHash(prov, CALG_SHA_384, 0, 0, &hash);
    return hash;
}

BCRYPT_ALG_HANDLE open_sha384()
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA384_ALGORITHM, nullptr, 0);
    return alg;
}

void sha384_oneshot(PUCHAR data, ULONG len, PUCHAR out)
{
    BCryptHash(BCRYPT_SHA384_ALG_HANDLE, nullptr, 0, data, len, out, 48);
}

void sha3_512_oneshot(PUCHAR data, ULONG len, PUCHAR out)
{
    BCryptHash(BCRYPT_SHA3_512_ALG_HANDLE, nullptr, 0, data, len, out, 64);
}

void hmac_sha3_512_oneshot(PUCHAR key, ULONG key_len, PUCHAR data, ULONG len, PUCHAR out)
{
    BCryptHash(BCRYPT_HMAC_SHA3_512_ALG_HANDLE, key, key_len, data, len, out, 64);
}

BCRYPT_ALG_HANDLE open_sha3_512()
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCryptOpenAlgorithmProvider(&alg, L"SHA3-512", nullptr, 0);
    return alg;
}

bool is_sha512_rsa_signed(PCCERT_CONTEXT cert)
{
    return std::strcmp(cert->pCertInfo->SignatureAlgorithm.pszObjId, szOID_RSA_SHA512RSA) == 0;
}

bool is_sha512_ecdsa_signed(PCCERT_CONTEXT cert)
{
    return std::strcmp(cert->pCertInfo->SignatureAlgorithm.pszObjId, szOID_ECDSA_SHA512) == 0;
}

BCRYPT_ALG_HANDLE open_ecdsa_p521()
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDSA_P521_ALGORITHM, nullptr, 0);
    return alg;
}

LPCWSTR p521_ecdh_name()
{
    return BCRYPT_ECDH_P521_ALGORITHM;
}

HCRYPTKEY weak_rsa_512_bit_key(HCRYPTPROV prov)
{
    HCRYPTKEY key = 0;
    CryptGenKey(prov, AT_SIGNATURE, 512u << 16, &key);
    return key;
}

LSTATUS sha512Column(HKEY key, std::vector<BYTE> &value)
{
    DWORD size = static_cast<DWORD>(value.size());
    return RegQueryValueExW(key, L"sha512", nullptr, nullptr, value.data(), &size);
}
