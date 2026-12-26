// Windows legacy CryptoAPI (wincrypt.h, advapi32/crypt32). SHA-512 is named by the ALG_ID macro CALG_SHA_512
// (= ALG_CLASS_HASH | ALG_TYPE_ANY | ALG_SID_SHA_512 = 0x800e). Unlike MD5/SHA-1 it needs the AES provider
// (PROV_RSA_AES / MS_ENH_RSA_AES_PROV); PROV_RSA_FULL fails with NTE_BAD_ALGID. For HMAC the hash is a *field*:
// HMAC_INFO::HashAlgid.
//
// Expected EncryptionAlgorithm usages:
//   SHA-512 | sha512_hash_buffer           | CryptCreateHash(prov, CALG_SHA_512, ...)                    | CryptoFunction=digest
//   SHA-512 | sha512_hash_from_constant    | CALG_SHA_512 in `constexpr ALG_ID kChecksumAlg`, then CryptCreateHash | CryptoFunction=digest
//   SHA-512 | hmac_sha512                  | HMAC_INFO{.HashAlgid = CALG_SHA_512} with CryptCreateHash(prov, CALG_HMAC, key, ...) | CryptoFunction=mac
//   SHA-512 | sha512_derived_aes_key       | CryptCreateHash(prov, CALG_SHA_512, ...) feeding CryptDeriveKey | CryptoFunction unset (KDF)
//   SHA-512 | certificate_sha512_thumbprint | CryptHashCertificate(0, CALG_SHA_512, ...)                 | CryptoFunction=digest
//   SHA-512 | rsa_sign_sha512              | CryptCreateHash(prov, CALG_SHA_512, ...) then CryptSignHashW | CryptoFunction=digest
//   SHA-512 | cms_sign_sha512              | CRYPT_SIGN_MESSAGE_PARA.HashAlgorithm.pszObjId = szOID_NIST_sha512 ("2.16.840.1.101.3.4.2.3") for CryptSignMessage | CryptoFunction=digest (optional rule)
// Expected NOT detected:
//   CALG_AES_256 in sha512_derived_aes_key | AES (label AES)
//   CALG_HMAC                              | the MAC construction; the hash is in HMAC_INFO::HashAlgid
//   CryptAcquireContextW / CryptHashData / CryptGetHashParam / CryptSignHashW | generic plumbing
//   PROV_RSA_AES / MS_ENH_RSA_AES_PROV_W   | provider selection
//   CryptSignMessage / X509_ASN_ENCODING | PKCS_7_ASN_ENCODING | CMS plumbing; the hash is in HashAlgorithm.pszObjId

#include <windows.h>
#include <wincrypt.h>

#include <cstring>
#include <vector>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "crypt32.lib")

namespace {

constexpr ALG_ID kChecksumAlg = CALG_SHA_512;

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

std::vector<BYTE> sha512_hash_buffer(HCRYPTPROV prov, const BYTE *data, DWORD len)
{
    HCRYPTHASH hash = 0;
    if (!CryptCreateHash(prov, CALG_SHA_512, 0, 0, &hash)) {
        return {};
    }
    CryptHashData(hash, data, len, 0);
    std::vector<BYTE> out = finish(hash);
    CryptDestroyHash(hash);
    return out;
}

std::vector<BYTE> sha512_hash_from_constant(const BYTE *data, DWORD len)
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

std::vector<BYTE> hmac_sha512(HCRYPTPROV prov, HCRYPTKEY key, const BYTE *data, DWORD len)
{
    HMAC_INFO info;
    std::memset(&info, 0, sizeof(info));
    info.HashAlgid = CALG_SHA_512;
    HCRYPTHASH hash = 0;
    CryptCreateHash(prov, CALG_HMAC, key, 0, &hash);
    CryptSetHashParam(hash, HP_HMAC_INFO, reinterpret_cast<const BYTE *>(&info), 0);
    CryptHashData(hash, data, len, 0);
    std::vector<BYTE> out = finish(hash);
    CryptDestroyHash(hash);
    return out;
}

HCRYPTKEY sha512_derived_aes_key(HCRYPTPROV prov, const BYTE *password, DWORD len)
{
    HCRYPTHASH hash = 0;
    CryptCreateHash(prov, CALG_SHA_512, 0, 0, &hash);
    CryptHashData(hash, password, len, 0);
    HCRYPTKEY key = 0;
    CryptDeriveKey(prov, CALG_AES_256, hash, 0x01000000 /* 256-bit */, &key);
    CryptDestroyHash(hash);
    return key;
}

std::vector<BYTE> certificate_sha512_thumbprint(PCCERT_CONTEXT cert)
{
    std::vector<BYTE> out(64);
    DWORD size = static_cast<DWORD>(out.size());
    CryptHashCertificate(0, CALG_SHA_512, 0, cert->pbCertEncoded, cert->cbCertEncoded, out.data(), &size);
    return out;
}

std::vector<BYTE> rsa_sign_sha512(HCRYPTPROV prov, const BYTE *data, DWORD len)
{
    HCRYPTHASH hash = 0;
    CryptCreateHash(prov, CALG_SHA_512, 0, 0, &hash);
    CryptHashData(hash, data, len, 0);
    DWORD size = 0;
    CryptSignHashW(hash, AT_SIGNATURE, nullptr, 0, nullptr, &size);
    std::vector<BYTE> signature(size);
    CryptSignHashW(hash, AT_SIGNATURE, nullptr, 0, signature.data(), &size);
    CryptDestroyHash(hash);
    return signature;
}

std::vector<BYTE> cms_sign_sha512(PCCERT_CONTEXT signer, const BYTE *data, DWORD len)
{
    CRYPT_SIGN_MESSAGE_PARA para;
    std::memset(&para, 0, sizeof(para));
    para.cbSize = sizeof(para);
    para.dwMsgEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    para.pSigningCert = signer;
    para.HashAlgorithm.pszObjId = const_cast<LPSTR>(szOID_NIST_sha512);
    para.cMsgCert = 1;
    para.rgpMsgCert = &signer;
    const BYTE *parts[] = {data};
    DWORD part_sizes[] = {len};
    DWORD size = 0;
    CryptSignMessage(&para, FALSE, 1, parts, part_sizes, nullptr, &size);
    std::vector<BYTE> out(size);
    CryptSignMessage(&para, FALSE, 1, parts, part_sizes, out.data(), &size);
    out.resize(size);
    return out;
}
