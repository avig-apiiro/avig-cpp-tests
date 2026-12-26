// Windows legacy CryptoAPI (wincrypt.h, advapi32/crypt32). MD5 is named by the ALG_ID macro CALG_MD5
// (= ALG_CLASS_HASH | ALG_TYPE_ANY | ALG_SID_MD5 = 0x8003). For HMAC the hash is a *field*: HMAC_INFO::HashAlgid.
// The base providers (PROV_RSA_FULL, PROV_RSA_AES) all support CALG_MD5.
//
// Expected EncryptionAlgorithm usages:
//   MD5 | md5_hash_buffer               | CryptCreateHash(prov, CALG_MD5, ...)                      | CryptoFunction=digest
//   MD5 | md5_hash_from_constant        | CALG_MD5 in `constexpr ALG_ID kChecksumAlg`, then CryptCreateHash | CryptoFunction=digest
//   MD5 | hmac_md5                      | HMAC_INFO{.HashAlgid = CALG_MD5} with CryptCreateHash(prov, CALG_HMAC, key, ...) | CryptoFunction=mac
//   MD5 | md5_derived_rc4_key           | CryptCreateHash(prov, CALG_MD5, ...) feeding CryptDeriveKey | CryptoFunction unset (KDF)
//   MD5 | certificate_md5_thumbprint    | CryptHashCertificate(0, CALG_MD5, ...)                    | CryptoFunction=digest
// Expected NOT detected:
//   CALG_RC4 in md5_derived_rc4_key     | RC4 (label RC4)
//   CALG_HMAC                           | the MAC construction; the hash is in HMAC_INFO::HashAlgid
//   CryptAcquireContextW / CryptHashData / CryptGetHashParam | generic plumbing

#include <windows.h>
#include <wincrypt.h>

#include <cstring>
#include <vector>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "crypt32.lib")

namespace {

constexpr ALG_ID kChecksumAlg = CALG_MD5;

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

std::vector<BYTE> md5_hash_buffer(HCRYPTPROV prov, const BYTE *data, DWORD len)
{
    HCRYPTHASH hash = 0;
    if (!CryptCreateHash(prov, CALG_MD5, 0, 0, &hash)) {
        return {};
    }
    CryptHashData(hash, data, len, 0);
    std::vector<BYTE> out = finish(hash);
    CryptDestroyHash(hash);
    return out;
}

std::vector<BYTE> md5_hash_from_constant(const BYTE *data, DWORD len)
{
    HCRYPTPROV prov = 0;
    CryptAcquireContextW(&prov, nullptr, nullptr, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT);
    HCRYPTHASH hash = 0;
    CryptCreateHash(prov, kChecksumAlg, 0, 0, &hash);
    CryptHashData(hash, data, len, 0);
    std::vector<BYTE> out = finish(hash);
    CryptDestroyHash(hash);
    CryptReleaseContext(prov, 0);
    return out;
}

std::vector<BYTE> hmac_md5(HCRYPTPROV prov, HCRYPTKEY key, const BYTE *data, DWORD len)
{
    HMAC_INFO info;
    std::memset(&info, 0, sizeof(info));
    info.HashAlgid = CALG_MD5;
    HCRYPTHASH hash = 0;
    CryptCreateHash(prov, CALG_HMAC, key, 0, &hash);
    CryptSetHashParam(hash, HP_HMAC_INFO, reinterpret_cast<const BYTE *>(&info), 0);
    CryptHashData(hash, data, len, 0);
    std::vector<BYTE> out = finish(hash);
    CryptDestroyHash(hash);
    return out;
}

HCRYPTKEY md5_derived_rc4_key(HCRYPTPROV prov, const BYTE *password, DWORD len)
{
    HCRYPTHASH hash = 0;
    CryptCreateHash(prov, CALG_MD5, 0, 0, &hash);
    CryptHashData(hash, password, len, 0);
    HCRYPTKEY key = 0;
    CryptDeriveKey(prov, CALG_RC4, hash, 0x00800000 /* 128-bit */, &key);
    CryptDestroyHash(hash);
    return key;
}

std::vector<BYTE> certificate_md5_thumbprint(PCCERT_CONTEXT cert)
{
    std::vector<BYTE> out(16);
    DWORD size = static_cast<DWORD>(out.size());
    CryptHashCertificate(0, CALG_MD5, 0, cert->pbCertEncoded, cert->cbCertEncoded, out.data(), &size);
    return out;
}
