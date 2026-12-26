// False-positive traps for Windows MD5 detection.
//
// Expected EncryptionAlgorithm usages:
//   (none with label MD5)
// Expected NOT detected:
//   CALG_MD4 / CALG_MD2                        | MD4 / MD2 (adjacent ALG_SIDs 2 and 1)
//   BCRYPT_MD4_ALGORITHM / BCRYPT_MD2_ALGORITHM / BCRYPT_MD4_ALG_HANDLE | MD4 / MD2
//   CALG_SSL3_SHAMD5                           | SSL3/TLS1.0 combined MD5||SHA-1 handshake hash (Schannel internal)
//   CALG_HUGHES_MD5                            | obsolete key-exchange ALG_ID (ALG_CLASS_KEY_EXCHANGE), never a hash
//   szOID_RSA_MD5RSA compared with SignatureAlgorithm.pszObjId | signature-OID inspection, no hashing
//   CERT_MD5_HASH_PROP_ID                      | reads a cached certificate property (optional MD5 rule; not in other languages)
//   CALG_SHA_256 / BCRYPT_SHA256_ALGORITHM     | other hashes
//   md5Column / L"md5" registry value name     | identifiers/strings containing "md5"

#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>

#include <cstring>
#include <vector>

HCRYPTHASH md4_hash(HCRYPTPROV prov)
{
    HCRYPTHASH hash = 0;
    CryptCreateHash(prov, CALG_MD4, 0, 0, &hash);
    return hash;
}

HCRYPTHASH md2_hash(HCRYPTPROV prov)
{
    HCRYPTHASH hash = 0;
    CryptCreateHash(prov, CALG_MD2, 0, 0, &hash);
    return hash;
}

BCRYPT_ALG_HANDLE open_md4()
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCryptOpenAlgorithmProvider(&alg, BCRYPT_MD4_ALGORITHM, nullptr, 0);
    return alg;
}

BCRYPT_ALG_HANDLE open_md2()
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCryptOpenAlgorithmProvider(&alg, BCRYPT_MD2_ALGORITHM, nullptr, 0);
    return alg;
}

void md4_oneshot(PUCHAR data, ULONG len, PUCHAR out)
{
    BCryptHash(BCRYPT_MD4_ALG_HANDLE, nullptr, 0, data, len, out, 16);
}

HCRYPTHASH ssl3_handshake_hash(HCRYPTPROV prov)
{
    HCRYPTHASH hash = 0;
    CryptCreateHash(prov, CALG_SSL3_SHAMD5, 0, 0, &hash);
    return hash;
}

ALG_ID hughes_alg()
{
    return CALG_HUGHES_MD5;
}

bool is_md5_rsa_signed(PCCERT_CONTEXT cert)
{
    return std::strcmp(cert->pCertInfo->SignatureAlgorithm.pszObjId, szOID_RSA_MD5RSA) == 0;
}

std::vector<BYTE> cached_md5_property(PCCERT_CONTEXT cert)
{
    DWORD size = 0;
    CertGetCertificateContextProperty(cert, CERT_MD5_HASH_PROP_ID, nullptr, &size);
    std::vector<BYTE> out(size);
    CertGetCertificateContextProperty(cert, CERT_MD5_HASH_PROP_ID, out.data(), &size);
    return out;
}

BCRYPT_ALG_HANDLE open_sha256()
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    return alg;
}

HCRYPTHASH sha256_hash(HCRYPTPROV prov)
{
    HCRYPTHASH md5 = 0;
    CryptCreateHash(prov, CALG_SHA_256, 0, 0, &md5);
    return md5;
}

LSTATUS md5Column(HKEY key, std::vector<BYTE> &value)
{
    DWORD size = static_cast<DWORD>(value.size());
    return RegQueryValueExW(key, L"md5", nullptr, nullptr, value.data(), &size);
}
