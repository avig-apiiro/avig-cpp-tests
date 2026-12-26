// Legacy Windows CryptoAPI (wincrypt.h). SHA-256 is named by the ALG_ID macro CALG_SHA_256 (0x800c; ALG_SID_SHA_256 = 12)
// and needs a PROV_RSA_AES provider (MS_ENH_RSA_AES_PROV); PROV_RSA_FULL rejects it. HMAC-SHA256 is CALG_HMAC with
// HMAC_INFO.HashAlgid = CALG_SHA_256. Message/Authenticode signing names the hash by OID szOID_NIST_sha256
// ("2.16.840.1.101.3.4.2.1"). Certificate thumbprints: CryptHashCertificate(.., CALG_SHA_256, ..) or the cached property
// CERT_SHA256_HASH_PROP_ID.
//
// Expected EncryptionAlgorithm usages:
//   SHA-256 | sha256_capi_hash              | CryptCreateHash(prov, CALG_SHA_256, ...)                     | CryptoFunction=digest
//   SHA-256 | hmac_sha256_capi              | HMAC_INFO.HashAlgid = CALG_SHA_256                           | CryptoFunction=mac
//   SHA-256 | certificate_sha256_thumbprint | CryptHashCertificate(0, CALG_SHA_256, ...)                   | CryptoFunction=digest
//   SHA-256 | certificate_sha256_property   | CertGetCertificateContextProperty(cert, CERT_SHA256_HASH_PROP_ID, ...) | CryptoFunction=digest
//   SHA-256 | sign_message_sha256           | CRYPT_SIGN_MESSAGE_PARA.HashAlgorithm.pszObjId = szOID_NIST_sha256 | CryptoFunction=digest
//   SHA-256 | create_configured_hash (kSha256AlgId) | constexpr ALG_ID kSha256AlgId = CALG_SHA_256 (later passed to CryptCreateHash) | CryptoFunction=digest
// Expected NOT detected:
//   CryptAcquireContextW(..., PROV_RSA_AES, ...)  | provider type, no hash named
//   CALG_HMAC                                     | HMAC with the hash in HMAC_INFO
//   CryptHashData / CryptGetHashParam             | plumbing; the ALG_ID decides

#include <windows.h>
#include <wincrypt.h>

#include <vector>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "crypt32.lib")

std::vector<BYTE> sha256_capi_hash(const std::vector<BYTE> &data)
{
    HCRYPTPROV prov = 0;
    HCRYPTHASH hash = 0;
    CryptAcquireContextW(&prov, nullptr, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_VERIFYCONTEXT);
    CryptCreateHash(prov, CALG_SHA_256, 0, 0, &hash);
    CryptHashData(hash, data.data(), static_cast<DWORD>(data.size()), 0);
    std::vector<BYTE> out(32);
    DWORD len = static_cast<DWORD>(out.size());
    CryptGetHashParam(hash, HP_HASHVAL, out.data(), &len, 0);
    CryptDestroyHash(hash);
    CryptReleaseContext(prov, 0);
    return out;
}

std::vector<BYTE> hmac_sha256_capi(HCRYPTPROV prov, HCRYPTKEY key, const std::vector<BYTE> &data)
{
    HCRYPTHASH hash = 0;
    CryptCreateHash(prov, CALG_HMAC, key, 0, &hash);
    HMAC_INFO info{};
    info.HashAlgid = CALG_SHA_256;
    CryptSetHashParam(hash, HP_HMAC_INFO, reinterpret_cast<const BYTE *>(&info), 0);
    CryptHashData(hash, data.data(), static_cast<DWORD>(data.size()), 0);
    std::vector<BYTE> out(32);
    DWORD len = static_cast<DWORD>(out.size());
    CryptGetHashParam(hash, HP_HASHVAL, out.data(), &len, 0);
    CryptDestroyHash(hash);
    return out;
}

std::vector<BYTE> certificate_sha256_thumbprint(PCCERT_CONTEXT cert)
{
    std::vector<BYTE> out(32);
    DWORD len = static_cast<DWORD>(out.size());
    CryptHashCertificate(0, CALG_SHA_256, 0, cert->pbCertEncoded, cert->cbCertEncoded, out.data(), &len);
    return out;
}

std::vector<BYTE> certificate_sha256_property(PCCERT_CONTEXT cert)
{
    std::vector<BYTE> out(32);
    DWORD len = static_cast<DWORD>(out.size());
    CertGetCertificateContextProperty(cert, CERT_SHA256_HASH_PROP_ID, out.data(), &len);
    return out;
}

std::vector<BYTE> sign_message_sha256(PCCERT_CONTEXT signer, const BYTE *message, DWORD message_len)
{
    CRYPT_SIGN_MESSAGE_PARA para{};
    para.cbSize = sizeof(para);
    para.dwMsgEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    para.pSigningCert = signer;
    para.HashAlgorithm.pszObjId = const_cast<LPSTR>(szOID_NIST_sha256);
    const BYTE *messages[] = {message};
    DWORD sizes[] = {message_len};
    DWORD len = 0;
    CryptSignMessage(&para, FALSE, 1, messages, sizes, nullptr, &len);
    std::vector<BYTE> out(len);
    CryptSignMessage(&para, FALSE, 1, messages, sizes, out.data(), &len);
    return out;
}

constexpr ALG_ID kSha256AlgId = CALG_SHA_256;

HCRYPTHASH create_configured_hash(HCRYPTPROV prov)
{
    HCRYPTHASH hash = 0;
    CryptCreateHash(prov, kSha256AlgId, 0, 0, &hash);
    return hash;
}
