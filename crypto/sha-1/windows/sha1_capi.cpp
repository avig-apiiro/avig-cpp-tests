// Windows legacy CryptoAPI (wincrypt.h, advapi32/crypt32). SHA-1 is named by the ALG_ID macro CALG_SHA1
// (= ALG_CLASS_HASH | ALG_TYPE_ANY | ALG_SID_SHA1 = 0x8004) or its older alias CALG_SHA - same value, and unlike
// OpenSSL's "SHA", CALG_SHA IS SHA-1 (ALG_SID_SHA == ALG_SID_SHA1 == 4). For HMAC the hash is a *field*:
// HMAC_INFO::HashAlgid. In message/certificate signing the hash is an OID string: szOID_OIWSEC_sha1
// ("1.3.14.3.2.26") in CRYPT_ALGORITHM_IDENTIFIER::pszObjId. The base providers (PROV_RSA_FULL, PROV_RSA_AES) all
// support CALG_SHA1.
//
// Expected EncryptionAlgorithm usages:
//   SHA-1 | sha1_hash_buffer              | CryptCreateHash(prov, CALG_SHA1, ...)                     | CryptoFunction=digest
//   SHA-1 | sha1_legacy_alias             | CryptCreateHash(prov, CALG_SHA, ...)                      | CryptoFunction=digest
//   SHA-1 | sha1_hash_from_constant       | CALG_SHA1 in `constexpr ALG_ID kChecksumAlg`, then CryptCreateHash | CryptoFunction=digest
//   SHA-1 | hmac_sha1                     | HMAC_INFO{.HashAlgid = CALG_SHA1} with CryptCreateHash(prov, CALG_HMAC, key, ...) | CryptoFunction=mac
//   SHA-1 | sha1_derived_aes_key          | CryptCreateHash(prov, CALG_SHA1, ...) feeding CryptDeriveKey | CryptoFunction unset (KDF)
//   SHA-1 | certificate_sha1_thumbprint   | CryptHashCertificate(0, CALG_SHA1, ...)                   | CryptoFunction=digest
//   SHA-1 | sign_message_sha1             | CRYPT_SIGN_MESSAGE_PARA.HashAlgorithm.pszObjId = szOID_OIWSEC_sha1 (CryptSignMessage) | CryptoFunction=digest
// Expected NOT detected:
//   CALG_AES_256 in sha1_derived_aes_key | AES (label AES)
//   CALG_HMAC                           | the MAC construction; the hash is in HMAC_INFO::HashAlgid
//   CryptAcquireContextW / CryptHashData / CryptGetHashParam / CryptSignMessage | generic plumbing

#include <windows.h>
#include <wincrypt.h>

#include <cstring>
#include <vector>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "crypt32.lib")

namespace {

constexpr ALG_ID kChecksumAlg = CALG_SHA1;

std::vector<BYTE> finish(HCRYPTHASH hash)
{
    DWORD size = 0;
    DWORD size_len = sizeof(size);
    CryptGetHashParam(hash, HP_HASHSIZE, reinterpret_cast<BYTE *>(&size), &size_len, 0);
    std::vector<BYTE> out(size);
    CryptGetHashParam(hash, HP_HASHVAL, out.data(), &size, 0);
    return out;
}

} // namespace

std::vector<BYTE> sha1_hash_buffer(HCRYPTPROV prov, const BYTE *data, DWORD len)
{
    HCRYPTHASH hash = 0;
    if (!CryptCreateHash(prov, CALG_SHA1, 0, 0, &hash)) {
        return {};
    }
    CryptHashData(hash, data, len, 0);
    std::vector<BYTE> out = finish(hash);
    CryptDestroyHash(hash);
    return out;
}

std::vector<BYTE> sha1_legacy_alias(HCRYPTPROV prov, const BYTE *data, DWORD len)
{
    HCRYPTHASH hash = 0;
    if (!CryptCreateHash(prov, CALG_SHA, 0, 0, &hash)) {
        return {};
    }
    CryptHashData(hash, data, len, 0);
    std::vector<BYTE> out = finish(hash);
    CryptDestroyHash(hash);
    return out;
}

std::vector<BYTE> sha1_hash_from_constant(const BYTE *data, DWORD len)
{
    HCRYPTPROV prov = 0;
    if (!CryptAcquireContextW(&prov, nullptr, nullptr, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
        return {};
    }
    HCRYPTHASH hash = 0;
    CryptCreateHash(prov, kChecksumAlg, 0, 0, &hash);
    CryptHashData(hash, data, len, 0);
    std::vector<BYTE> out = finish(hash);
    CryptDestroyHash(hash);
    CryptReleaseContext(prov, 0);
    return out;
}

std::vector<BYTE> hmac_sha1(HCRYPTPROV prov, HCRYPTKEY key, const BYTE *data, DWORD len)
{
    HMAC_INFO info;
    std::memset(&info, 0, sizeof(info));
    info.HashAlgid = CALG_SHA1;
    HCRYPTHASH hash = 0;
    CryptCreateHash(prov, CALG_HMAC, key, 0, &hash);
    CryptSetHashParam(hash, HP_HMAC_INFO, reinterpret_cast<BYTE *>(&info), 0);
    CryptHashData(hash, data, len, 0);
    std::vector<BYTE> out = finish(hash);
    CryptDestroyHash(hash);
    return out;
}

HCRYPTKEY sha1_derived_aes_key(HCRYPTPROV prov, const BYTE *password, DWORD len)
{
    HCRYPTHASH hash = 0;
    CryptCreateHash(prov, CALG_SHA1, 0, 0, &hash);
    CryptHashData(hash, password, len, 0);
    HCRYPTKEY key = 0;
    CryptDeriveKey(prov, CALG_AES_256, hash, 0, &key);
    CryptDestroyHash(hash);
    return key;
}

std::vector<BYTE> certificate_sha1_thumbprint(PCCERT_CONTEXT cert)
{
    DWORD size = 20;
    std::vector<BYTE> out(size);
    CryptHashCertificate(0, CALG_SHA1, 0, cert->pbCertEncoded, cert->cbCertEncoded, out.data(), &size);
    return out;
}

std::vector<BYTE> sign_message_sha1(PCCERT_CONTEXT signer, const BYTE *data, DWORD len)
{
    CRYPT_SIGN_MESSAGE_PARA para;
    std::memset(&para, 0, sizeof(para));
    para.cbSize = sizeof(para);
    para.dwMsgEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    para.pSigningCert = signer;
    para.HashAlgorithm.pszObjId = const_cast<LPSTR>(szOID_OIWSEC_sha1);
    const BYTE *parts[] = {data};
    DWORD sizes[] = {len};
    DWORD out_len = 0;
    CryptSignMessage(&para, FALSE, 1, parts, sizes, nullptr, &out_len);
    std::vector<BYTE> out(out_len);
    CryptSignMessage(&para, FALSE, 1, parts, sizes, out.data(), &out_len);
    return out;
}
