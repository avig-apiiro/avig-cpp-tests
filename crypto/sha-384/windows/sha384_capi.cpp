// Windows legacy CryptoAPI (wincrypt.h, advapi32/crypt32). SHA-384 is named by the ALG_ID macro CALG_SHA_384
// (= ALG_CLASS_HASH | ALG_TYPE_ANY | ALG_SID_SHA_384 = 0x800d). Unlike MD5/SHA-1 it needs the AES provider
// (PROV_RSA_AES / MS_ENH_RSA_AES_PROV); PROV_RSA_FULL fails with NTE_BAD_ALGID. For HMAC the hash is a *field*:
// HMAC_INFO::HashAlgid.
//
// Expected EncryptionAlgorithm usages:
//   SHA-384 | sha384_hash_buffer           | CryptCreateHash(prov, CALG_SHA_384, ...)                    | CryptoFunction=digest
//   SHA-384 | sha384_hash_from_constant    | CALG_SHA_384 in `constexpr ALG_ID kChecksumAlg`, then CryptCreateHash | CryptoFunction=digest
//   SHA-384 | hmac_sha384                  | HMAC_INFO{.HashAlgid = CALG_SHA_384} with CryptCreateHash(prov, CALG_HMAC, key, ...) | CryptoFunction=mac
//   SHA-384 | sha384_derived_aes_key       | CryptCreateHash(prov, CALG_SHA_384, ...) feeding CryptDeriveKey | CryptoFunction unset (KDF)
//   SHA-384 | certificate_sha384_thumbprint | CryptHashCertificate(0, CALG_SHA_384, ...)                 | CryptoFunction=digest
//   SHA-384 | rsa_sign_sha384              | CryptCreateHash(prov, CALG_SHA_384, ...) then CryptSignHashW | CryptoFunction=digest
// Expected NOT detected:
//   CALG_AES_256 in sha384_derived_aes_key | AES (label AES)
//   CALG_HMAC                              | the MAC construction; the hash is in HMAC_INFO::HashAlgid
//   CryptAcquireContextW / CryptHashData / CryptGetHashParam / CryptSignHashW | generic plumbing
//   PROV_RSA_AES / MS_ENH_RSA_AES_PROV_W   | provider selection

#include <windows.h>
#include <wincrypt.h>

#include <cstring>
#include <vector>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "crypt32.lib")

namespace {

constexpr ALG_ID kChecksumAlg = CALG_SHA_384;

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

std::vector<BYTE> sha384_hash_buffer(HCRYPTPROV prov, const BYTE *data, DWORD len)
{
    HCRYPTHASH hash = 0;
    if (!CryptCreateHash(prov, CALG_SHA_384, 0, 0, &hash)) {
        return {};
    }
    CryptHashData(hash, data, len, 0);
    std::vector<BYTE> out = finish(hash);
    CryptDestroyHash(hash);
    return out;
}

std::vector<BYTE> sha384_hash_from_constant(const BYTE *data, DWORD len)
{
    HCRYPTPROV prov = 0;
    CryptAcquireContextW(&prov, nullptr, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_VERIFYCONTEXT);
    HCRYPTHASH hash = 0;
    CryptCreateHash(prov, kChecksumAlg, 0, 0, &hash);
    CryptHashData(hash, data, len, 0);
    std::vector<BYTE> out = finish(hash);
    CryptDestroyHash(hash);
    CryptReleaseContext(prov, 0);
    return out;
}

std::vector<BYTE> hmac_sha384(HCRYPTPROV prov, HCRYPTKEY key, const BYTE *data, DWORD len)
{
    HMAC_INFO info;
    std::memset(&info, 0, sizeof(info));
    info.HashAlgid = CALG_SHA_384;
    HCRYPTHASH hash = 0;
    CryptCreateHash(prov, CALG_HMAC, key, 0, &hash);
    CryptSetHashParam(hash, HP_HMAC_INFO, reinterpret_cast<const BYTE *>(&info), 0);
    CryptHashData(hash, data, len, 0);
    std::vector<BYTE> out = finish(hash);
    CryptDestroyHash(hash);
    return out;
}

HCRYPTKEY sha384_derived_aes_key(HCRYPTPROV prov, const BYTE *password, DWORD len)
{
    HCRYPTHASH hash = 0;
    CryptCreateHash(prov, CALG_SHA_384, 0, 0, &hash);
    CryptHashData(hash, password, len, 0);
    HCRYPTKEY key = 0;
    CryptDeriveKey(prov, CALG_AES_256, hash, 0x01000000 /* 256-bit */, &key);
    CryptDestroyHash(hash);
    return key;
}

std::vector<BYTE> certificate_sha384_thumbprint(PCCERT_CONTEXT cert)
{
    std::vector<BYTE> out(48);
    DWORD size = static_cast<DWORD>(out.size());
    CryptHashCertificate(0, CALG_SHA_384, 0, cert->pbCertEncoded, cert->cbCertEncoded, out.data(), &size);
    return out;
}

std::vector<BYTE> rsa_sign_sha384(HCRYPTPROV prov, const BYTE *data, DWORD len)
{
    HCRYPTHASH hash = 0;
    CryptCreateHash(prov, CALG_SHA_384, 0, 0, &hash);
    CryptHashData(hash, data, len, 0);
    DWORD size = 0;
    CryptSignHashW(hash, AT_SIGNATURE, nullptr, 0, nullptr, &size);
    std::vector<BYTE> signature(size);
    CryptSignHashW(hash, AT_SIGNATURE, nullptr, 0, signature.data(), &size);
    CryptDestroyHash(hash);
    return signature;
}
