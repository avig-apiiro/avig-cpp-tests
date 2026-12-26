// Legacy Windows CryptoAPI (wincrypt.h). The algorithm is an ALG_ID constant passed to CryptGenKey / CryptDeriveKey
// or stored in BLOBHEADER::aiKeyAlg; CMS/PKCS#7 envelopes name it by OID string.
//
// Expected EncryptionAlgorithm usages:
//   DES | gen_des_key                  | CALG_DES (argument of CryptGenKey)                     | KeyLength=56 (Mode=CBC is the CAPI default; CRYPT_MODE_ECB via KP_MODE, stretch)
//   DES | derive_des_key               | CALG_DES (argument of CryptDeriveKey)                  | KeyLength=56
//   DES | import_plaintext_des_key     | CALG_DES (assigned to BLOBHEADER::aiKeyAlg)            | KeyLength=56
//   DES | gen_desx_key                 | CALG_DESX                                              | Variant=DESX
//   DES | gen_cylink_mek               | CALG_CYLINK_MEK                                        | KeyLength=40 (40-bit DES key)
//   DES | envelope_with_des            | szOID_OIWSEC_desCBC (CRYPT_ALGORITHM_IDENTIFIER::pszObjId) | KeyLength=56 Mode=CBC
//   DES | kDesAlg constant             | CALG_DES (constexpr ALG_ID initializer)                | KeyLength=56
// Expected NOT detected:
//   CALG_MD5 / CALG_SHA1 (hash for CryptDeriveKey) | other algorithms
//   KP_MODE / CRYPT_MODE_ECB                      | mode only
//   CryptEncrypt / CryptDecrypt                   | generic plumbing

#include <windows.h>

#include <wincrypt.h>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "crypt32.lib")

namespace {

constexpr ALG_ID kDesAlg = CALG_DES;

struct PlainDesKeyBlob
{
    BLOBHEADER header;
    DWORD key_size;
    BYTE key[8];
};

}

BOOL gen_des_key(HCRYPTPROV *prov, HCRYPTKEY *key)
{
    if (!CryptAcquireContextW(prov, nullptr, MS_ENHANCED_PROV_W, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
        return FALSE;
    }
    if (!CryptGenKey(*prov, CALG_DES, CRYPT_EXPORTABLE, key)) {
        return FALSE;
    }
    DWORD mode = CRYPT_MODE_ECB;
    return CryptSetKeyParam(*key, KP_MODE, reinterpret_cast<BYTE *>(&mode), 0);
}

BOOL derive_des_key(HCRYPTPROV prov, const BYTE *password, DWORD password_len, HCRYPTKEY *key)
{
    HCRYPTHASH hash = 0;
    CryptCreateHash(prov, CALG_MD5, 0, 0, &hash);
    CryptHashData(hash, password, password_len, 0);
    BOOL ok = CryptDeriveKey(prov, CALG_DES, hash, 0, key);
    CryptDestroyHash(hash);
    return ok;
}

BOOL import_plaintext_des_key(HCRYPTPROV prov, const BYTE raw[8], HCRYPTKEY *key)
{
    PlainDesKeyBlob blob = {};
    blob.header.bType = PLAINTEXTKEYBLOB;
    blob.header.bVersion = CUR_BLOB_VERSION;
    blob.header.reserved = 0;
    blob.header.aiKeyAlg = CALG_DES;
    blob.key_size = 8;
    for (int i = 0; i < 8; ++i) {
        blob.key[i] = raw[i];
    }
    return CryptImportKey(prov, reinterpret_cast<const BYTE *>(&blob), sizeof(blob), 0, 0, key);
}

BOOL gen_desx_key(HCRYPTPROV prov, HCRYPTKEY *key)
{
    return CryptGenKey(prov, CALG_DESX, 0, key);
}

BOOL gen_cylink_mek(HCRYPTPROV prov, HCRYPTKEY *key)
{
    return CryptGenKey(prov, CALG_CYLINK_MEK, 0, key);
}

BOOL envelope_with_des(PCCERT_CONTEXT recipient, const BYTE *in, DWORD in_len, BYTE *out, DWORD *out_len)
{
    CRYPT_ENCRYPT_MESSAGE_PARA para = {};
    para.cbSize = sizeof(para);
    para.dwMsgEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    para.ContentEncryptionAlgorithm.pszObjId = const_cast<LPSTR>(szOID_OIWSEC_desCBC);
    PCCERT_CONTEXT recipients[] = {recipient};
    return CryptEncryptMessage(&para, 1, recipients, in, in_len, out, out_len);
}

BOOL gen_with_constant(HCRYPTPROV prov, HCRYPTKEY *key)
{
    return CryptGenKey(prov, kDesAlg, 0, key);
}
