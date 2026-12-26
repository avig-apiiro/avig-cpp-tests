// Legacy Windows CryptoAPI (wincrypt.h). The algorithm is the ALG_ID constant CALG_RC4
// (ALG_CLASS_DATA_ENCRYPT | ALG_TYPE_STREAM | ALG_SID_RC4) passed to CryptGenKey / CryptDeriveKey, stored in
// BLOBHEADER::aiKeyAlg for CryptImportKey, kept in an ALG_ID variable, or listed in SCHANNEL_CRED::palgSupportedAlgs.
// CMS/PKCS#7 envelopes name it by the OID string szOID_RSA_RC4 ("1.2.840.113549.3.4").
// Key length: upper 16 bits of the dwFlags argument of CryptGenKey/CryptDeriveKey, in bits (e.g. 128 << 16 or
// 0x00800000). With 0 the provider default applies: 40 bits for MS_DEF_PROV, 128 for MS_ENHANCED_PROV/MS_STRONG_PROV.
// For an imported PLAINTEXTKEYBLOB the key length is the blob's byte count. For CMS it is CMSG_RC4_AUX_INFO::dwBitLen.
//
// Expected EncryptionAlgorithm usages:
//   RC4 | gen_rc4_key                  | CALG_RC4 (argument of CryptGenKey)                     | KeyLength=128 (128 << 16)
//   RC4 | derive_rc4_key               | CALG_RC4 (argument of CryptDeriveKey)                  | KeyLength=128 (0x00800000)
//   RC4 | derive_default_rc4_key       | CALG_RC4 (argument of CryptDeriveKey, flags 0)         | KeyLength=40 (MS_DEF_PROV default; stretch)
//   RC4 | import_plaintext_rc4_key     | CALG_RC4 (assigned to BLOBHEADER::aiKeyAlg)            | KeyLength=128 (16-byte blob)
//   RC4 | kRc4Alg constant             | CALG_RC4 (constexpr ALG_ID initializer)                |
//   RC4 | envelope_with_rc4            | szOID_RSA_RC4 (CRYPT_ALGORITHM_IDENTIFIER::pszObjId)   | KeyLength=128 (CMSG_RC4_AUX_INFO::dwBitLen)
//   RC4 | schannel_allow_rc4           | CALG_RC4 (element of SCHANNEL_CRED::palgSupportedAlgs) | (enables RC4 for TLS; a symbol rule cannot tell it apart, accept it)
// Expected NOT detected:
//   CALG_MD5 / CALG_SHA1 (hash for CryptDeriveKey) | other algorithms
//   CryptEncrypt / CryptDecrypt / CryptAcquireContextW | generic plumbing
//   MS_ENHANCED_PROV_W / PROV_RSA_FULL            | provider selection, used by every CAPI algorithm

#include <windows.h>

#include <wincrypt.h>
#define SECURITY_WIN32
#include <schannel.h>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "crypt32.lib")

namespace {

constexpr ALG_ID kRc4Alg = CALG_RC4;

struct PlainRc4KeyBlob
{
    BLOBHEADER header;
    DWORD key_size;
    BYTE key[16];
};

}

BOOL gen_rc4_key(HCRYPTPROV *prov, HCRYPTKEY *key)
{
    if (!CryptAcquireContextW(prov, nullptr, MS_ENHANCED_PROV_W, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
        return FALSE;
    }
    return CryptGenKey(*prov, CALG_RC4, (128 << 16) | CRYPT_EXPORTABLE, key);
}

BOOL derive_rc4_key(HCRYPTPROV prov, const BYTE *password, DWORD password_len, HCRYPTKEY *key)
{
    HCRYPTHASH hash = 0;
    if (!CryptCreateHash(prov, CALG_SHA1, 0, 0, &hash)) {
        return FALSE;
    }
    if (!CryptHashData(hash, password, password_len, 0)) {
        CryptDestroyHash(hash);
        return FALSE;
    }
    BOOL ok = CryptDeriveKey(prov, CALG_RC4, hash, 0x00800000, key);
    CryptDestroyHash(hash);
    return ok;
}

BOOL derive_default_rc4_key(HCRYPTHASH md5_hash, HCRYPTKEY *key)
{
    HCRYPTPROV prov = 0;
    if (!CryptAcquireContextW(&prov, nullptr, MS_DEF_PROV_W, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
        return FALSE;
    }
    return CryptDeriveKey(prov, CALG_RC4, md5_hash, 0, key);
}

BOOL import_plaintext_rc4_key(HCRYPTPROV prov, const BYTE (&raw)[16], HCRYPTKEY *key)
{
    PlainRc4KeyBlob blob{};
    blob.header.bType = PLAINTEXTKEYBLOB;
    blob.header.bVersion = CUR_BLOB_VERSION;
    blob.header.reserved = 0;
    blob.header.aiKeyAlg = CALG_RC4;
    blob.key_size = sizeof(raw);
    for (DWORD i = 0; i < sizeof(raw); ++i) {
        blob.key[i] = raw[i];
    }
    return CryptImportKey(prov, reinterpret_cast<const BYTE *>(&blob), sizeof(blob), 0, 0, key);
}

BOOL encrypt_with_alg_variable(HCRYPTPROV prov, BYTE *data, DWORD *data_len, DWORD buffer_len)
{
    HCRYPTKEY key = 0;
    if (!CryptGenKey(prov, kRc4Alg, 0, &key)) {
        return FALSE;
    }
    BOOL ok = CryptEncrypt(key, 0, TRUE, 0, data, data_len, buffer_len);
    CryptDestroyKey(key);
    return ok;
}

BOOL envelope_with_rc4(PCCERT_CONTEXT recipient, const BYTE *plain, DWORD plain_len, BYTE *out, DWORD *out_len)
{
    CMSG_RC4_AUX_INFO aux{};
    aux.cbSize = sizeof(aux);
    aux.dwBitLen = 128;

    CRYPT_ENCRYPT_MESSAGE_PARA para{};
    para.cbSize = sizeof(para);
    para.dwMsgEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    para.ContentEncryptionAlgorithm.pszObjId = const_cast<LPSTR>(szOID_RSA_RC4);
    para.pvEncryptionAuxInfo = &aux;

    PCCERT_CONTEXT recipients[] = {recipient};
    return CryptEncryptMessage(&para, 1, recipients, plain, plain_len, out, out_len);
}

void schannel_allow_rc4(SCHANNEL_CRED &cred)
{
    static ALG_ID allowed[] = {CALG_RC4};
    cred.dwVersion = SCHANNEL_CRED_VERSION;
    cred.cSupportedAlgs = 1;
    cred.palgSupportedAlgs = allowed;
}
