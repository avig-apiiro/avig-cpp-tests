// Legacy Windows CryptoAPI <wincrypt.h> (deprecated in favour of CNG, still very common in old Win32/MFC code).
// <wincrypt.h> is pulled in by <windows.h> unless WIN32_LEAN_AND_MEAN is defined, so many files include only
// <windows.h>. 3DES is named by an ALG_ID constant: CALG_3DES (3-key, KeyLength=168) or CALG_3DES_112 (2-key,
// KeyLength=112). The CryptoAPI default mode for block ciphers is CBC; KP_MODE changes it.
// For PKCS#7/CMS message encryption it is named by an OID string macro: szOID_RSA_DES_EDE3_CBC ("1.2.840.113549.3.7").
// Expected EncryptionAlgorithm usages:
//   DESede | gen_key_3key            | CryptGenKey(hProv, CALG_3DES, ...)                       | KeyLength=168 Mode=CBC
//   DESede | gen_key_2key            | CryptGenKey(hProv, CALG_3DES_112, ...)                   | KeyLength=112 Mode=CBC
//   DESede | derive_key_from_password| CryptDeriveKey(hProv, CALG_3DES, hHash, ...)             | KeyLength=168 Mode=CBC
//   DESede | ecb_mode                | CryptGenKey(hProv, CALG_3DES, ...) + CryptSetKeyParam(KP_MODE, CRYPT_MODE_ECB) (mode: stretch) | KeyLength=168 Mode=ECB
//   DESede | import_plaintext_key    | blob.hdr.aiKeyAlg = CALG_3DES; CryptImportKey(...) (stretch: constant in an assignment, not a call argument) | KeyLength=168 Mode=CBC
//   DESede | encrypt_message         | ContentEncryptionAlgorithm.pszObjId = szOID_RSA_DES_EDE3_CBC; CryptEncryptMessage(...) (stretch: assignment) | KeyLength=168 Mode=CBC
//   DESede | legacy_alg_constant     | constexpr ALG_ID kLegacyAlg = CALG_3DES; used in CryptGenKey (stretch: constant propagation) | KeyLength=168 Mode=CBC
// Expected NOT detected:
//   CryptAcquireContextW(..., MS_ENHANCED_PROV, PROV_RSA_FULL, ...) | provider selection, algorithm-agnostic
//   CryptCreateHash(hProv, CALG_SHA1, ...)                          | SHA-1 (separate label), not 3DES
//   CryptEncrypt / CryptDestroyKey / CryptReleaseContext           | generic plumbing

#include <windows.h>

#include <wincrypt.h>

namespace {

constexpr ALG_ID kLegacyAlg = CALG_3DES;

struct PlainKeyBlob
{
    BLOBHEADER hdr;
    DWORD len;
    BYTE key[24];
};

} // namespace

BOOL gen_key_3key(HCRYPTPROV prov, HCRYPTKEY *key)
{
    return CryptGenKey(prov, CALG_3DES, CRYPT_EXPORTABLE, key);
}

BOOL gen_key_2key(HCRYPTPROV prov, HCRYPTKEY *key)
{
    return CryptGenKey(prov, CALG_3DES_112, 0, key);
}

BOOL derive_key_from_password(HCRYPTPROV prov, const BYTE *password, DWORD len, HCRYPTKEY *key)
{
    HCRYPTHASH hash = 0;
    if (!CryptCreateHash(prov, CALG_SHA1, 0, 0, &hash)) {
        return FALSE;
    }
    BOOL ok = CryptHashData(hash, password, len, 0) && CryptDeriveKey(prov, CALG_3DES, hash, 0, key);
    CryptDestroyHash(hash);
    return ok;
}

BOOL ecb_mode(HCRYPTPROV prov, HCRYPTKEY *key)
{
    if (!CryptGenKey(prov, CALG_3DES, 0, key)) {
        return FALSE;
    }
    DWORD mode = CRYPT_MODE_ECB;
    return CryptSetKeyParam(*key, KP_MODE, reinterpret_cast<BYTE *>(&mode), 0);
}

BOOL import_plaintext_key(HCRYPTPROV prov, const BYTE raw[24], HCRYPTKEY *key)
{
    PlainKeyBlob blob{};
    blob.hdr.bType = PLAINTEXTKEYBLOB;
    blob.hdr.bVersion = CUR_BLOB_VERSION;
    blob.hdr.aiKeyAlg = CALG_3DES;
    blob.len = 24;
    for (int i = 0; i < 24; ++i) {
        blob.key[i] = raw[i];
    }
    return CryptImportKey(prov, reinterpret_cast<BYTE *>(&blob), sizeof(blob), 0, 0, key);
}

BOOL encrypt_message(PCCERT_CONTEXT recipient, const BYTE *data, DWORD len, BYTE *out, DWORD *out_len)
{
    CRYPT_ENCRYPT_MESSAGE_PARA para{};
    para.cbSize = sizeof(para);
    para.dwMsgEncodingType = PKCS_7_ASN_ENCODING | X509_ASN_ENCODING;
    para.ContentEncryptionAlgorithm.pszObjId = const_cast<LPSTR>(szOID_RSA_DES_EDE3_CBC);
    PCCERT_CONTEXT recipients[1] = {recipient};
    return CryptEncryptMessage(&para, 1, recipients, data, len, out, out_len);
}

BOOL legacy_alg_constant(HCRYPTPROV prov, HCRYPTKEY *key)
{
    return CryptGenKey(prov, kLegacyAlg, 0, key);
}

BOOL acquire(HCRYPTPROV *prov)
{
    return CryptAcquireContextW(prov, nullptr, MS_ENHANCED_PROV_W, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT);
}
