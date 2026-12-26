// Legacy Windows CryptoAPI (wincrypt.h). RSA is named by the ALG_ID constants CALG_RSA_KEYX / CALG_RSA_SIGN (CryptGenKey
// arg 2, BLOBHEADER::aiKeyAlg), by RSA-specific structure ids for CryptDecodeObjectEx / CryptEncodeObjectEx
// (RSA_CSP_PUBLICKEYBLOB, PKCS_RSA_PRIVATE_KEY, CNG_RSA_PUBLIC_KEY_BLOB), and by the algorithm OIDs szOID_RSA_RSA
// ("1.2.840.113549.1.1.1"), szOID_RSAES_OAEP, szOID_RSA_SSA_PSS, szOID_RSA_SHA*RSA / szOID_RSA_MD5RSA.
// KeyLength: upper 16 bits of CryptGenKey arg 3 ((bits << 16) | flags; RSA1024BIT_KEY == 1024 << 16).
// AT_KEYEXCHANGE / AT_SIGNATURE are RSA only with a PROV_RSA_* provider (with PROV_DSS, AT_SIGNATURE is DSA): use them
// only as a supporting signal next to CALG_RSA_* or an RSA provider type in the same function.
// Expected EncryptionAlgorithm usages:
//   RSA | capi_keygen_keyx         | CryptGenKey arg 2 CALG_RSA_KEYX                   | CryptoFunction=keygen KeyLength=2048 (arg 3 = 2048 << 16)
//   RSA | capi_keygen_keyspec      | CryptGenKey arg 2 AT_KEYEXCHANGE (PROV_RSA_AES)   | CryptoFunction=keygen KeyLength=1024 (RSA1024BIT_KEY)
//   RSA | capi_encrypt_oaep        | CryptEncrypt arg 4 CRYPT_OAEP (key from CALG_RSA_KEYX) | CryptoFunction=encrypt Padding=OAEPWithSHA-1AndMGF1Padding (CAPI OAEP is SHA-1 only)
//   RSA | capi_decode_public       | CryptDecodeObjectEx arg 2 RSA_CSP_PUBLICKEYBLOB   | key load
//   RSA | capi_decode_private      | CryptDecodeObjectEx arg 2 PKCS_RSA_PRIVATE_KEY    | key load
//   RSA | capi_import_blob         | BLOBHEADER::aiKeyAlg = CALG_RSA_KEYX + CryptImportKey | key load
//   RSA | spki_oid                 | CRYPT_ALGORITHM_IDENTIFIER::pszObjId = szOID_RSA_RSA | key load (SubjectPublicKeyInfo algorithm)
// Expected DigitalSignature usages:
//   RSA | capi_keygen_sign         | CryptGenKey arg 2 CALG_RSA_SIGN                   | CryptoFunction=keygen KeyLength=3072
//   RSA | capi_sign_hash           | CryptSignHashW arg 2 AT_SIGNATURE + CryptCreateHash CALG_SHA_256 (PROV_RSA_AES) | CryptoFunction=sign Padding=PKCS1Padding SignatureSpec=SHA256withRSA
//   RSA | sig_oid                  | CRYPT_ALGORITHM_IDENTIFIER::pszObjId = szOID_RSA_SHA256RSA | SignatureSpec=SHA256withRSA (CryptSignAndEncodeCertificate etc.)
//   RSA | sig_oid_pss              | szOID_RSA_SSA_PSS                                  | Padding=PSS
// Expected NOT detected:
//   CryptAcquireContextW(..., PROV_RSA_AES / PROV_RSA_FULL, CRYPT_VERIFYCONTEXT) alone | provider type name contains RSA but is used for hashing/RNG/AES (see not_rsa.cpp)
//   CryptEncrypt / CryptDecrypt / CryptImportKey / CryptExportKey alone               | generic

#include <windows.h>

#include <wincrypt.h>

#include <vector>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "crypt32.lib")

HCRYPTKEY capi_keygen_keyx(HCRYPTPROV prov)
{
    HCRYPTKEY key = 0;
    CryptGenKey(prov, CALG_RSA_KEYX, (2048u << 16) | CRYPT_EXPORTABLE, &key);
    return key;
}

HCRYPTKEY capi_keygen_keyspec()
{
    HCRYPTPROV prov = 0;
    HCRYPTKEY key = 0;
    CryptAcquireContextW(&prov, L"app-container", MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, 0);
    CryptGenKey(prov, AT_KEYEXCHANGE, RSA1024BIT_KEY | CRYPT_EXPORTABLE, &key);
    return key;
}

std::vector<BYTE> capi_encrypt_oaep(HCRYPTPROV prov, std::vector<BYTE> data)
{
    HCRYPTKEY key = 0;
    CryptGenKey(prov, CALG_RSA_KEYX, (2048u << 16), &key);
    DWORD len = static_cast<DWORD>(data.size());
    data.resize(256);
    CryptEncrypt(key, 0, TRUE, CRYPT_OAEP, data.data(), &len, static_cast<DWORD>(data.size()));
    CryptDestroyKey(key);
    return data;
}

void* capi_decode_public(const std::vector<BYTE>& der)
{
    void* blob = nullptr;
    DWORD cb = 0;
    CryptDecodeObjectEx(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, RSA_CSP_PUBLICKEYBLOB, der.data(), static_cast<DWORD>(der.size()),
                        CRYPT_DECODE_ALLOC_FLAG, nullptr, &blob, &cb);
    return blob;
}

void* capi_decode_private(const std::vector<BYTE>& der)
{
    void* blob = nullptr;
    DWORD cb = 0;
    CryptDecodeObjectEx(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, PKCS_RSA_PRIVATE_KEY, der.data(), static_cast<DWORD>(der.size()),
                        CRYPT_DECODE_ALLOC_FLAG, nullptr, &blob, &cb);
    return blob;
}

HCRYPTKEY capi_import_blob(HCRYPTPROV prov, std::vector<BYTE> blob)
{
    auto* header = reinterpret_cast<BLOBHEADER*>(blob.data());
    header->bType = PUBLICKEYBLOB;
    header->aiKeyAlg = CALG_RSA_KEYX;
    HCRYPTKEY key = 0;
    CryptImportKey(prov, blob.data(), static_cast<DWORD>(blob.size()), 0, 0, &key);
    return key;
}

CRYPT_ALGORITHM_IDENTIFIER spki_oid()
{
    CRYPT_ALGORITHM_IDENTIFIER alg{};
    alg.pszObjId = const_cast<LPSTR>(szOID_RSA_RSA);
    return alg;
}

HCRYPTKEY capi_keygen_sign(HCRYPTPROV prov)
{
    HCRYPTKEY key = 0;
    CryptGenKey(prov, CALG_RSA_SIGN, (3072u << 16) | CRYPT_EXPORTABLE, &key);
    return key;
}

std::vector<BYTE> capi_sign_hash(const std::vector<BYTE>& msg)
{
    HCRYPTPROV prov = 0;
    HCRYPTHASH hash = 0;
    CryptAcquireContextW(&prov, L"app-container", MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, 0);
    CryptCreateHash(prov, CALG_SHA_256, 0, 0, &hash);
    CryptHashData(hash, msg.data(), static_cast<DWORD>(msg.size()), 0);
    DWORD sig_len = 0;
    CryptSignHashW(hash, AT_SIGNATURE, nullptr, 0, nullptr, &sig_len);
    std::vector<BYTE> sig(sig_len);
    CryptSignHashW(hash, AT_SIGNATURE, nullptr, 0, sig.data(), &sig_len);
    CryptDestroyHash(hash);
    CryptReleaseContext(prov, 0);
    return sig;
}

CRYPT_ALGORITHM_IDENTIFIER sig_oid()
{
    CRYPT_ALGORITHM_IDENTIFIER alg{};
    alg.pszObjId = const_cast<LPSTR>(szOID_RSA_SHA256RSA);
    return alg;
}

CRYPT_ALGORITHM_IDENTIFIER sig_oid_pss()
{
    CRYPT_ALGORITHM_IDENTIFIER alg{};
    alg.pszObjId = const_cast<LPSTR>(szOID_RSA_SSA_PSS);
    return alg;
}
