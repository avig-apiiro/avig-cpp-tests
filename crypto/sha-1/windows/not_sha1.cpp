// False-positive traps for Windows SHA-1 detection.
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA-1)
// Expected NOT detected:
//   CALG_SHA_256 / CALG_SHA_384 / CALG_SHA_512     | SHA-2; a regex must not be ^CALG_SHA.* (CALG_SHA alone IS SHA-1)
//   BCRYPT_SHA256_ALGORITHM / BCRYPT_SHA256_ALG_HANDLE | SHA-2
//   CALG_SSL3_SHAMD5                           | SSL3/TLS1.0 combined MD5||SHA-1 handshake hash (Schannel internal)
//   CALG_MD5                                   | MD5
//   CERT_SHA1_HASH_PROP_ID / CERT_HASH_PROP_ID | reads the cached certificate thumbprint property (optional rule; see RESEARCH.md)
//   CERT_FIND_SHA1_HASH / CERT_FIND_HASH       | looks a certificate up by a thumbprint the caller already has
//   szOID_RSA_SHA1RSA compared with SignatureAlgorithm.pszObjId | signature-OID inspection, no hashing (and RSA label at most)
//   szOID_OIWSEC_sha ("1.3.14.3.2.18")         | SHA-0 OID; must not be matched by a prefix of szOID_OIWSEC_sha1
//   L"SHA1" registry value / sha1Column        | identifiers/strings containing "sha1"

#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>

#include <cstring>
#include <vector>

std::vector<BYTE> sha256_hash(HCRYPTPROV prov, const BYTE *data, DWORD len)
{
    HCRYPTHASH hash = 0;
    CryptCreateHash(prov, CALG_SHA_256, 0, 0, &hash);
    CryptHashData(hash, data, len, 0);
    DWORD size = 32;
    std::vector<BYTE> out(size);
    CryptGetHashParam(hash, HP_HASHVAL, out.data(), &size, 0);
    CryptDestroyHash(hash);
    return out;
}

ALG_ID other_capi_hashes(int which)
{
    if (which == 0) {
        return CALG_SHA_384;
    }
    if (which == 1) {
        return CALG_SHA_512;
    }
    if (which == 2) {
        return CALG_SSL3_SHAMD5;
    }
    return CALG_MD5;
}

std::vector<UCHAR> sha256_cng(PUCHAR data, ULONG len)
{
    std::vector<UCHAR> out(32);
    BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, data, len, out.data(), static_cast<ULONG>(out.size()));
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    BCryptCloseAlgorithmProvider(alg, 0);
    return out;
}

std::vector<BYTE> cached_thumbprint(PCCERT_CONTEXT cert)
{
    DWORD size = 0;
    CertGetCertificateContextProperty(cert, CERT_SHA1_HASH_PROP_ID, nullptr, &size);
    std::vector<BYTE> out(size);
    CertGetCertificateContextProperty(cert, CERT_HASH_PROP_ID, out.data(), &size);
    return out;
}

PCCERT_CONTEXT find_by_thumbprint(HCERTSTORE store, BYTE thumbprint[20])
{
    CRYPT_HASH_BLOB blob{20, thumbprint};
    return CertFindCertificateInStore(store, X509_ASN_ENCODING, 0, CERT_FIND_SHA1_HASH, &blob, nullptr);
}

bool is_sha1_rsa_signed(PCCERT_CONTEXT cert)
{
    return std::strcmp(cert->pCertInfo->SignatureAlgorithm.pszObjId, szOID_RSA_SHA1RSA) == 0;
}

LPCSTR sha0_oid()
{
    return szOID_OIWSEC_sha;
}

LONG read_sha1_setting(HKEY key, wchar_t *buffer, DWORD size)
{
    const wchar_t *sha1Column = L"SHA1";
    return RegQueryValueExW(key, sha1Column, nullptr, nullptr, reinterpret_cast<BYTE *>(buffer), &size);
}
